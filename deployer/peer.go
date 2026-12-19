// 本文件实现 Peer 级别的 WireGuard/BIRD 2 配置渲染、SFTP 原子下发与回滚、远端清理以及对端路由器配置模板生成 (BIRD 2 / FRR / OpenBGPD).
package deployer

import (
	"context"
	"fmt"
	"path"
	"strings"

	"autopeer/config"
	"autopeer/database"
	"autopeer/postLog"
	"autopeer/security"
	"autopeer/sshclient"
)

// PeerDeployResult 记录单次 Peer 远程下发或同步结果.
type PeerDeployResult struct {
	DeployStatus    string `json:"deployStatus"`
	BirdCheckOutput string `json:"birdCheckOutput"`
}

// ClientConfigResult 封装为对端 Peerer 生成的 WireGuard 与 BGP 配置文本.
type ClientConfigResult struct {
	WGConfigText  string `json:"wgConfigText"`
	BGPConfigText string `json:"bgpConfigText"`
}

// RenderPeerWGConfig 使用默认 AllowedIPs 渲染远端 WireGuard 接口配置文件 (/etc/wireguard/<ifName>.conf).
func RenderPeerWGConfig(node *database.Node, peer *database.Peer) string {
	return RenderPeerWGConfigWithDefaults(node, peer, config.WireGuardConfig{})
}

// RenderPeerWGConfigWithDefaults 结合管理员全局 WireGuard AllowedIPs 与 PostUp/PostDown 配置渲染远端接口文件.
func RenderPeerWGConfigWithDefaults(node *database.Node, peer *database.Peer, wgCfg config.WireGuardConfig) string {
	var b strings.Builder
	b.WriteString("# Managed by DN42-AutoPeer\n")
	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", node.WGPrivateKey))
	b.WriteString(fmt.Sprintf("ListenPort = %d\n", peer.LocalWGPort))
	if peer.MTU > 0 {
		b.WriteString(fmt.Sprintf("MTU = %d\n", peer.MTU))
	}
	b.WriteString("Table = off\n")
	if node.LocalDN42IPv4 != "" && peer.PeerIPv4 != "" {
		b.WriteString(fmt.Sprintf("PostUp = ip addr replace %s peer %s/32 dev %%i\n", node.LocalDN42IPv4, peer.PeerIPv4))
	} else if node.LocalDN42IPv4 != "" {
		b.WriteString(fmt.Sprintf("PostUp = ip addr replace %s/32 dev %%i\n", node.LocalDN42IPv4))
	}
	if node.LocalDN42IPv6 != "" {
		b.WriteString(fmt.Sprintf("PostUp = ip -6 addr replace %s/128 dev %%i\n", node.LocalDN42IPv6))
	}
	if node.LocalLinkLocal != "" {
		b.WriteString(fmt.Sprintf("PostUp = ip -6 addr replace %s/64 dev %%i\n", node.LocalLinkLocal))
	}
	b.WriteString("PostUp = sysctl -w net.ipv6.conf.%i.autoconf=0\n")
	for _, cmd := range wgCfg.PostUp {
		if trimmed := strings.TrimSpace(cmd); trimmed != "" {
			b.WriteString(fmt.Sprintf("PostUp = %s\n", trimmed))
		}
	}
	for _, cmd := range wgCfg.PostDown {
		if trimmed := strings.TrimSpace(cmd); trimmed != "" {
			b.WriteString(fmt.Sprintf("PostDown = %s\n", trimmed))
		}
	}
	b.WriteString("\n[Peer]\n")
	b.WriteString(fmt.Sprintf("PublicKey = %s\n", peer.PeerWGPubKey))
	if strings.TrimSpace(peer.PeerWGEndpoint) != "" {
		b.WriteString(fmt.Sprintf("Endpoint = %s\n", strings.TrimSpace(peer.PeerWGEndpoint)))
	}
	allowedIPs := strings.TrimSpace(wgCfg.AllowedIPs)
	if allowedIPs == "" {
		allowedIPs = config.DefaultWireGuardAllowedIPs
	}
	b.WriteString(fmt.Sprintf("AllowedIPs = %s\n", allowedIPs))
	if peer.PersistentKeepalive > 0 {
		b.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", peer.PersistentKeepalive))
	}
	return b.String()
}

// RenderPeerBirdConfig 根据节点与 Peer 参数渲染远端 BIRD 2 协议配置文件 (/etc/bird/dn42/peers/<ifName>.conf).
func RenderPeerBirdConfig(node *database.Node, peer *database.Peer) string {
	var b strings.Builder
	b.WriteString("# Managed by DN42-AutoPeer\n")

	if peer.MPBGP {
		neighbor := peer.PeerLinkLocal
		if neighbor != "" {
			neighbor = fmt.Sprintf("%s %% '%s'", neighbor, peer.IfName)
		} else if peer.PeerIPv6 != "" {
			neighbor = peer.PeerIPv6
		} else {
			neighbor = peer.PeerIPv4
		}

		b.WriteString(fmt.Sprintf("protocol bgp %s from dnpeers {\n", peer.IfName))
		b.WriteString(fmt.Sprintf("    neighbor %s as %d;\n", neighbor, peer.ASN))
		if peer.ExtendedNextHop {
			b.WriteString("    ipv4 {\n")
			b.WriteString("        extended next hop on;\n")
			b.WriteString("    };\n")
		} else if peer.PeerIPv4 == "" {
			b.WriteString("    ipv4 {\n        import none;\n        export none;\n    };\n")
		}
		b.WriteString("    ipv6 {\n")
		b.WriteString("        extended next hop on;\n")
		b.WriteString("    };\n")
		b.WriteString("}\n")
		return b.String()
	}

	// 非 MP-BGP 模式: 按地址族分别建立 IPv4 与 IPv6 eBGP 会话.
	if peer.PeerIPv4 != "" {
		b.WriteString(fmt.Sprintf("protocol bgp %s_v4 from dnpeers {\n", peer.IfName))
		b.WriteString(fmt.Sprintf("    neighbor %s as %d;\n", peer.PeerIPv4, peer.ASN))
		b.WriteString("    ipv6 {\n        import none;\n        export none;\n    };\n")
		b.WriteString("}\n\n")
	}
	if peer.PeerLinkLocal != "" || peer.PeerIPv6 != "" {
		v6Neighbor := peer.PeerIPv6
		if peer.PeerLinkLocal != "" {
			v6Neighbor = fmt.Sprintf("%s %% '%s'", peer.PeerLinkLocal, peer.IfName)
		}
		b.WriteString(fmt.Sprintf("protocol bgp %s_v6 from dnpeers {\n", peer.IfName))
		b.WriteString(fmt.Sprintf("    neighbor %s as %d;\n", v6Neighbor, peer.ASN))
		b.WriteString("    ipv4 {\n        import none;\n        export none;\n    };\n")
		b.WriteString("}\n")
	}
	return b.String()
}

// DeployPeer 通过 SFTP 原子下发 Peer 的 WireGuard 与 BIRD 2 配置, 预检失败立即回滚, 通过后热重载 WG 与 BIRD.
func (d *Deployer) DeployPeer(ctx context.Context, sshCfg sshclient.ConnectConfig, node *database.Node, peer *database.Peer) (*PeerDeployResult, error) {
	if err := security.ValidateWGInterfaceName(peer.IfName); err != nil {
		return nil, err
	}

	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return &PeerDeployResult{DeployStatus: "error", BirdCheckOutput: err.Error()}, err
	}
	defer exec.Close()

	wgPath := path.Join("/etc/wireguard", peer.IfName+".conf")
	birdPath := path.Join("/etc/bird/dn42/peers", peer.IfName+".conf")
	birdBak := birdPath + ".bak"
	wgBak := wgPath + ".bak"

	// 备份已有同接口配置文件以支持失败回滚.
	_, _, _ = exec.Run(ctx, fmt.Sprintf("if [ -f %s ]; then cp -a %s %s; fi", birdPath, birdPath, birdBak))
	_, _, _ = exec.Run(ctx, fmt.Sprintf("if [ -f %s ]; then cp -a %s %s; fi", wgPath, wgPath, wgBak))

	rollback := func() {
		_, _, _ = exec.Run(ctx, fmt.Sprintf("if [ -f %s ]; then mv -f %s %s; else rm -f %s; fi", birdBak, birdBak, birdPath, birdPath))
		_, _, _ = exec.Run(ctx, fmt.Sprintf("if [ -f %s ]; then mv -f %s %s; else rm -f %s; fi", wgBak, wgBak, wgPath, wgPath))
	}

	if err := exec.WriteFile(wgPath, []byte(RenderPeerWGConfigWithDefaults(node, peer, d.effectiveWGConfig())), 0600); err != nil {
		rollback()
		return &PeerDeployResult{DeployStatus: "error", BirdCheckOutput: err.Error()}, err
	}
	if err := exec.WriteFile(birdPath, []byte(RenderPeerBirdConfig(node, peer)), 0644); err != nil {
		rollback()
		return &PeerDeployResult{DeployStatus: "error", BirdCheckOutput: err.Error()}, err
	}

	// 执行 BIRD 语法与语义预检, 失败严禁重载.
	checkOut, checkErrOut, checkErr := exec.Run(ctx, "bird -p -c /etc/bird/bird.conf 2>&1")
	combinedCheck := strings.TrimSpace(strings.TrimSpace(checkOut) + " " + strings.TrimSpace(checkErrOut))
	if combinedCheck == "" && checkErr == nil {
		combinedCheck = "bird configuration syntax check passed"
	}
	if checkErr != nil {
		postLog.Warning(fmt.Sprintf("peer bird pre-check failed (node=%s if=%s), rolling back: %s", node.Name, peer.IfName, combinedCheck))
		rollback()
		return &PeerDeployResult{DeployStatus: "error", BirdCheckOutput: combinedCheck}, fmt.Errorf("bird pre-check failed: %s", combinedCheck)
	}

	// 清理临时备份文件并热更新 WireGuard 与 BIRD.
	_, _, _ = exec.Run(ctx, fmt.Sprintf("rm -f %s %s", birdBak, wgBak))

	if _, _, upErr := exec.Run(ctx, fmt.Sprintf("ip link show %s >/dev/null 2>&1", peer.IfName)); upErr == nil {
		if out, errOut, syncErr := exec.Run(ctx, BuildWGReloadCommand(peer.IfName)); syncErr != nil {
			return &PeerDeployResult{DeployStatus: "error", BirdCheckOutput: strings.TrimSpace(out + " " + errOut)}, fmt.Errorf("wg syncconf failed: %s %s", out, errOut)
		}
		// wg syncconf 不会应用 [Interface] 中的 MTU, 需通过 ip link 立即生效到已启动的 WireGuard 接口.
		if peer.MTU > 0 {
			if out, errOut, mtuErr := exec.Run(ctx, fmt.Sprintf("ip link set mtu %d dev %s 2>&1", peer.MTU, peer.IfName)); mtuErr != nil {
				return &PeerDeployResult{DeployStatus: "error", BirdCheckOutput: strings.TrimSpace(out + " " + errOut)}, fmt.Errorf("ip link set mtu failed: %s %s", out, errOut)
			}
		}
	} else {
		if out, errOut, startErr := exec.Run(ctx, BuildWGUpCommand(node.SystemInfo.InitSystem, peer.IfName)); startErr != nil {
			return &PeerDeployResult{DeployStatus: "error", BirdCheckOutput: strings.TrimSpace(out + " " + errOut)}, fmt.Errorf("wg-quick up failed: %s %s", out, errOut)
		}
	}

	if out, errOut, reloadErr := exec.Run(ctx, "birdc configure 2>&1"); reloadErr != nil {
		return &PeerDeployResult{DeployStatus: "error", BirdCheckOutput: strings.TrimSpace(out + " " + errOut)}, fmt.Errorf("birdc configure failed: %s %s", out, errOut)
	}

	return &PeerDeployResult{
		DeployStatus:    "deployed",
		BirdCheckOutput: combinedCheck,
	}, nil
}

// RemovePeer 从远程节点按 Init System 适配停用并清理指定 Peer 的 WireGuard 接口与 BIRD 2 配置文件.
func (d *Deployer) RemovePeer(ctx context.Context, sshCfg sshclient.ConnectConfig, ifName, initSystem string) error {
	if err := security.ValidateWGInterfaceName(ifName); err != nil {
		return err
	}

	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return err
	}
	defer exec.Close()

	wgPath := path.Join("/etc/wireguard", ifName+".conf")
	birdPath := path.Join("/etc/bird/dn42/peers", ifName+".conf")

	_, _, _ = exec.Run(ctx, BuildWGDownCommand(initSystem, ifName))
	_, _, _ = exec.Run(ctx, fmt.Sprintf("rm -f %s %s", wgPath, birdPath))
	if out, errOut, err := exec.Run(ctx, "birdc configure 2>&1"); err != nil {
		return fmt.Errorf("birdc configure after peer removal failed: %s %s (%w)", out, errOut, err)
	}
	return nil
}

// GenerateClientConfig 为对端 Peerer 生成可直接复制部署的 WireGuard 及 BIRD 2 / FRR / OpenBGPD 配置文本.
func GenerateClientConfig(node *database.Node, peer *database.Peer, routerType string) (*ClientConfigResult, error) {
	rt := strings.ToLower(strings.TrimSpace(routerType))
	if err := security.ValidateRouterType(rt); err != nil {
		return nil, err
	}

	endpointHost := strings.TrimSpace(node.DefaultPublicAddress)
	if endpointHost == "" {
		endpointHost = strings.TrimSpace(node.PublicIPv4)
	}
	if endpointHost == "" {
		endpointHost = strings.TrimSpace(node.PublicIPv6)
	}
	endpointLine := fmt.Sprintf("%s:%d", endpointHost, peer.LocalWGPort)
	if strings.Contains(endpointHost, ":") {
		endpointLine = fmt.Sprintf("[%s]:%d", endpointHost, peer.LocalWGPort)
	}

	var wg strings.Builder
	wg.WriteString(fmt.Sprintf("# WireGuard config for peering with %s (AS%d)\n", node.Name, node.DN42ASN))
	wg.WriteString("[Interface]\n")
	wg.WriteString("PrivateKey = <YOUR_WG_PRIVATE_KEY>\n")
	wg.WriteString("ListenPort = <YOUR_WG_LISTEN_PORT>\n")
	if peer.MTU > 0 {
		wg.WriteString(fmt.Sprintf("MTU = %d\n", peer.MTU))
	}
	wg.WriteString("Table = off\n")
	if peer.PeerIPv4 != "" {
		wg.WriteString(fmt.Sprintf("PostUp = ip addr replace %s peer %s/32 dev %%i\n", peer.PeerIPv4, node.LocalDN42IPv4))
	}
	if peer.PeerIPv6 != "" {
		wg.WriteString(fmt.Sprintf("PostUp = ip -6 addr replace %s/128 dev %%i\n", peer.PeerIPv6))
	}
	if peer.PeerLinkLocal != "" {
		wg.WriteString(fmt.Sprintf("PostUp = ip -6 addr replace %s/64 dev %%i\n", peer.PeerLinkLocal))
	}
	wg.WriteString("\n[Peer]\n")
	wg.WriteString(fmt.Sprintf("PublicKey = %s\n", node.WGPublicKey))
	if endpointHost != "" {
		wg.WriteString(fmt.Sprintf("Endpoint = %s\n", endpointLine))
	}
	wg.WriteString("AllowedIPs = 10.0.0.0/8, 172.20.0.0/14, 172.31.0.0/16, fd00::/8, fe80::/64\n")
	if peer.PersistentKeepalive > 0 {
		wg.WriteString(fmt.Sprintf("PersistentKeepalive = %d\n", peer.PersistentKeepalive))
	}

	var bgp strings.Builder
	protoName := fmt.Sprintf("dn42_%s", strings.ReplaceAll(node.Name, "-", "_"))
	switch rt {
	case "bird2":
		neighbor := fmt.Sprintf("%s %% '%s'", node.LocalLinkLocal, peer.IfName)
		if !peer.MPBGP && peer.PeerIPv4 != "" {
			neighbor = node.LocalDN42IPv4
		}
		bgp.WriteString(fmt.Sprintf("# BIRD 2 BGP config for %s (AS%d)\n", node.Name, node.DN42ASN))
		bgp.WriteString(fmt.Sprintf("protocol bgp %s from dnpeers {\n", protoName))
		bgp.WriteString(fmt.Sprintf("    neighbor %s as %d;\n", neighbor, node.DN42ASN))
		if peer.MPBGP && peer.ExtendedNextHop {
			bgp.WriteString("    ipv4 {\n        extended next hop on;\n    };\n")
			bgp.WriteString("    ipv6 {\n        extended next hop on;\n    };\n")
		}
		bgp.WriteString("}\n")

	case "frr":
		bgp.WriteString(fmt.Sprintf("! FRR BGP config for %s (AS%d)\n", node.Name, node.DN42ASN))
		bgp.WriteString(fmt.Sprintf("router bgp %d\n", peer.ASN))
		if peer.MPBGP {
			bgp.WriteString(fmt.Sprintf(" neighbor %s interface remote-as %d\n", peer.IfName, node.DN42ASN))
			if peer.ExtendedNextHop {
				bgp.WriteString(fmt.Sprintf(" neighbor %s capability extended-nexthop\n", peer.IfName))
			}
			bgp.WriteString(" address-family ipv4 unicast\n")
			bgp.WriteString(fmt.Sprintf("  neighbor %s activate\n", peer.IfName))
			bgp.WriteString(" exit-address-family\n")
			bgp.WriteString(" address-family ipv6 unicast\n")
			bgp.WriteString(fmt.Sprintf("  neighbor %s activate\n", peer.IfName))
			bgp.WriteString(" exit-address-family\n")
		} else {
			if node.LocalDN42IPv4 != "" {
				bgp.WriteString(fmt.Sprintf(" neighbor %s remote-as %d\n", node.LocalDN42IPv4, node.DN42ASN))
			}
			if node.LocalDN42IPv6 != "" {
				bgp.WriteString(fmt.Sprintf(" neighbor %s remote-as %d\n", node.LocalDN42IPv6, node.DN42ASN))
			}
		}
		bgp.WriteString("!\n")

	case "openbgpd":
		neighbor := fmt.Sprintf("%s%%%s", node.LocalLinkLocal, peer.IfName)
		if !peer.MPBGP && node.LocalDN42IPv4 != "" {
			neighbor = node.LocalDN42IPv4
		}
		bgp.WriteString(fmt.Sprintf("# OpenBGPD config for %s (AS%d)\n", node.Name, node.DN42ASN))
		bgp.WriteString(fmt.Sprintf("neighbor %s {\n", neighbor))
		bgp.WriteString(fmt.Sprintf("    remote-as %d\n", node.DN42ASN))
		bgp.WriteString(fmt.Sprintf("    descr \"%s\"\n", node.Name))
		if peer.MPBGP {
			bgp.WriteString("    announce IPv4 unicast\n")
			bgp.WriteString("    announce IPv6 unicast\n")
		}
		bgp.WriteString("}\n")
	}

	return &ClientConfigResult{
		WGConfigText:  wg.String(),
		BGPConfigText: bgp.String(),
	}, nil
}

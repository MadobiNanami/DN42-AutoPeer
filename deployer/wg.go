// 本文件实现管理员直接操作远程节点 WireGuard 接口的运维逻辑 (列举、查看详情、创建、编辑、删除与热重载).
package deployer

import (
	"context"
	"fmt"
	"path"
	"strconv"
	"strings"

	"autopeer/security"
	"autopeer/sshclient"
)

// WGInterfaceSummary 描述节点上单个 WireGuard 接口的基础运行状态.
type WGInterfaceSummary struct {
	IfName     string `json:"ifName"`
	ListenPort int    `json:"listenPort"`
	PeerPubKey string `json:"peerPubKey"`
	Status     string `json:"status"`
}

// WGInterfaceDetail 描述单个 WireGuard 接口的配置文件内容与实时运行输出.
type WGInterfaceDetail struct {
	ConfigContent string `json:"configContent"`
	RuntimeDump   string `json:"runtimeDump"`
}

// WGCreateParams 手动创建自定义 WireGuard 接口的配置参数.
type WGCreateParams struct {
	IfName       string
	ListenPort   int
	MTU          int
	PrivateKey   string
	Address      string
	PeerPubKey   string
	PeerEndpoint string
	AllowedIPs   string
	InitSystem   string
}

// ListWGInterfaces 枚举指定节点上的所有受管 WireGuard 接口及端口占用状态.
func (d *Deployer) ListWGInterfaces(ctx context.Context, sshCfg sshclient.ConnectConfig) ([]WGInterfaceSummary, error) {
	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return nil, err
	}
	defer exec.Close()

	dumpOut, _, _ := exec.Run(ctx, "wg show all dump 2>/dev/null || true")
	byName := make(map[string]*WGInterfaceSummary)
	for _, line := range strings.Split(dumpOut, "\n") {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		if len(fields) == 5 {
			// 接口行: ifname, privateKey, publicKey, listenPort, fwmark
			port, _ := strconv.Atoi(fields[3])
			byName[fields[0]] = &WGInterfaceSummary{
				IfName:     fields[0],
				ListenPort: port,
				Status:     "up",
			}
		} else if len(fields) >= 4 {
			// Peer 行: ifname, peerPubKey, presharedKey, endpoint, ...
			if item, ok := byName[fields[0]]; ok && item.PeerPubKey == "" {
				item.PeerPubKey = fields[1]
			}
		}
	}

	// 补充已落盘但当前未启动的 /etc/wireguard/*.conf 接口.
	lsOut, _, _ := exec.Run(ctx, "ls -1 /etc/wireguard/*.conf 2>/dev/null || true")
	for _, line := range strings.Split(lsOut, "\n") {
		p := strings.TrimSpace(line)
		if p == "" || !strings.HasSuffix(p, ".conf") {
			continue
		}
		ifName := strings.TrimSuffix(path.Base(p), ".conf")
		if _, exists := byName[ifName]; !exists {
			byName[ifName] = &WGInterfaceSummary{
				IfName: ifName,
				Status: "down",
			}
		}
	}

	result := make([]WGInterfaceSummary, 0, len(byName))
	for _, item := range byName {
		result = append(result, *item)
	}
	return result, nil
}

// GetWGInterface 获取指定节点上某 WireGuard 接口的配置文件内容与实时 wg show dump 输出.
func (d *Deployer) GetWGInterface(ctx context.Context, sshCfg sshclient.ConnectConfig, ifName string) (*WGInterfaceDetail, error) {
	if err := security.ValidateWGInterfaceName(ifName); err != nil {
		return nil, err
	}
	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return nil, err
	}
	defer exec.Close()

	confPath := path.Join("/etc/wireguard", ifName+".conf")
	cfgOut, cfgErrOut, cfgErr := exec.Run(ctx, fmt.Sprintf("cat %s 2>&1", confPath))
	if cfgErr != nil {
		return nil, fmt.Errorf("failed to read %s: %s %s", confPath, cfgOut, cfgErrOut)
	}
	dumpOut, _, _ := exec.Run(ctx, fmt.Sprintf("wg show %s dump 2>&1 || true", ifName))

	return &WGInterfaceDetail{
		ConfigContent: cfgOut,
		RuntimeDump:   dumpOut,
	}, nil
}

// CreateWGInterface 在指定节点创建自定义 WireGuard 接口配置文件并启动该接口.
func (d *Deployer) CreateWGInterface(ctx context.Context, sshCfg sshclient.ConnectConfig, params WGCreateParams) error {
	if err := security.ValidateWGInterfaceName(params.IfName); err != nil {
		return err
	}
	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return err
	}
	defer exec.Close()

	var b strings.Builder
	b.WriteString("[Interface]\n")
	b.WriteString(fmt.Sprintf("PrivateKey = %s\n", params.PrivateKey))
	b.WriteString(fmt.Sprintf("ListenPort = %d\n", params.ListenPort))
	if params.MTU > 0 {
		b.WriteString(fmt.Sprintf("MTU = %d\n", params.MTU))
	}
	if params.Address != "" {
		b.WriteString(fmt.Sprintf("Address = %s\n", params.Address))
	}
	b.WriteString("Table = off\n\n[Peer]\n")
	b.WriteString(fmt.Sprintf("PublicKey = %s\n", params.PeerPubKey))
	if params.PeerEndpoint != "" {
		b.WriteString(fmt.Sprintf("Endpoint = %s\n", params.PeerEndpoint))
	}
	b.WriteString(fmt.Sprintf("AllowedIPs = %s\n", params.AllowedIPs))
	b.WriteString("PersistentKeepalive = 25\n")

	confPath := path.Join("/etc/wireguard", params.IfName+".conf")
	if err := exec.WriteFile(confPath, []byte(b.String()), 0600); err != nil {
		return err
	}
	if out, errOut, err := exec.Run(ctx, BuildWGUpCommand(params.InitSystem, params.IfName)); err != nil {
		return fmt.Errorf("wg-quick up %s failed: %s %s (%w)", params.IfName, out, errOut, err)
	}
	return nil
}

// EditWGInterface 修改现有 WireGuard 配置文件中的 ListenPort / MTU / Endpoint / AllowedIPs 并执行热重载.
func (d *Deployer) EditWGInterface(ctx context.Context, sshCfg sshclient.ConnectConfig, ifName string, listenPort, mtu int, peerEndpoint, allowedIPs string) error {
	if err := security.ValidateWGInterfaceName(ifName); err != nil {
		return err
	}
	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return err
	}
	defer exec.Close()

	confPath := path.Join("/etc/wireguard", ifName+".conf")
	raw, errOut, err := exec.Run(ctx, fmt.Sprintf("cat %s 2>&1", confPath))
	if err != nil {
		return fmt.Errorf("failed to read %s: %s %s", confPath, raw, errOut)
	}

	lines := strings.Split(raw, "\n")
	hasListenPort := false
	hasMTU := false
	hasEndpoint := false
	interfaceLineIdx := -1
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.EqualFold(trimmed, "[Interface]"):
			interfaceLineIdx = i
		case listenPort > 0 && strings.HasPrefix(trimmed, "ListenPort"):
			lines[i] = fmt.Sprintf("ListenPort = %d", listenPort)
			hasListenPort = true
		case mtu > 0 && strings.HasPrefix(trimmed, "MTU"):
			lines[i] = fmt.Sprintf("MTU = %d", mtu)
			hasMTU = true
		case peerEndpoint != "" && strings.HasPrefix(trimmed, "Endpoint"):
			lines[i] = fmt.Sprintf("Endpoint = %s", peerEndpoint)
			hasEndpoint = true
		case allowedIPs != "" && strings.HasPrefix(trimmed, "AllowedIPs"):
			lines[i] = fmt.Sprintf("AllowedIPs = %s", allowedIPs)
		}
	}
	if listenPort > 0 && !hasListenPort && interfaceLineIdx >= 0 {
		inserted := make([]string, 0, len(lines)+1)
		inserted = append(inserted, lines[:interfaceLineIdx+1]...)
		inserted = append(inserted, fmt.Sprintf("ListenPort = %d", listenPort))
		inserted = append(inserted, lines[interfaceLineIdx+1:]...)
		lines = inserted
	}
	if mtu > 0 && !hasMTU && interfaceLineIdx >= 0 {
		inserted := make([]string, 0, len(lines)+1)
		inserted = append(inserted, lines[:interfaceLineIdx+1]...)
		inserted = append(inserted, fmt.Sprintf("MTU = %d", mtu))
		inserted = append(inserted, lines[interfaceLineIdx+1:]...)
		lines = inserted
	}
	if peerEndpoint != "" && !hasEndpoint {
		lines = append(lines, fmt.Sprintf("Endpoint = %s", peerEndpoint))
	}

	if err := exec.WriteFile(confPath, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		return err
	}
	if out, eOut, rErr := exec.Run(ctx, BuildWGReloadCommand(ifName)); rErr != nil {
		return fmt.Errorf("wg syncconf %s failed: %s %s (%w)", ifName, out, eOut, rErr)
	}
	if mtu > 0 {
		if out, eOut, mtuErr := exec.Run(ctx, fmt.Sprintf("ip link set mtu %d dev %s 2>&1", mtu, ifName)); mtuErr != nil {
			return fmt.Errorf("ip link set mtu %d dev %s failed: %s %s (%w)", mtu, ifName, out, eOut, mtuErr)
		}
	}
	return nil
}

// DeleteWGInterface 按节点 Init System 适配停止并删除远程节点上的指定 WireGuard 接口配置.
func (d *Deployer) DeleteWGInterface(ctx context.Context, sshCfg sshclient.ConnectConfig, ifName, initSystem string) error {
	if err := security.ValidateWGInterfaceName(ifName); err != nil {
		return err
	}
	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return err
	}
	defer exec.Close()

	_, _, _ = exec.Run(ctx, BuildWGDownCommand(initSystem, ifName))
	if out, errOut, err := exec.Run(ctx, fmt.Sprintf("rm -f %s 2>&1", path.Join("/etc/wireguard", ifName+".conf"))); err != nil {
		return fmt.Errorf("failed to remove wg config: %s %s (%w)", out, errOut, err)
	}
	return nil
}

// ReloadWGInterface 对远程节点指定 WireGuard 接口执行 POSIX sh 兼容的 wg syncconf 热重载并返回命令输出.
func (d *Deployer) ReloadWGInterface(ctx context.Context, sshCfg sshclient.ConnectConfig, ifName string) (string, error) {
	if err := security.ValidateWGInterfaceName(ifName); err != nil {
		return "", err
	}
	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return "", err
	}
	defer exec.Close()

	out, errOut, err := exec.Run(ctx, BuildWGReloadCommand(ifName))
	combined := strings.TrimSpace(out + " " + errOut)
	if err != nil {
		return combined, fmt.Errorf("wg syncconf %s failed: %s", ifName, combined)
	}
	if combined == "" {
		combined = "reloaded"
	}
	return combined, nil
}

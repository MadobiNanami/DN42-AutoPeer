// 本文件包含 Peer 渲染/对端模板生成以及 WG Dump 与 BIRD 协议状态解析的单元测试.
package deployer

import (
	"context"
	"os"
	"strings"
	"testing"

	"autopeer/config"
	"autopeer/database"
	"autopeer/sshclient"
)

// TestPeerRenderAndClientConfig 验证 Peer WG/BIRD 渲染及 BIRD 2 / FRR / OpenBGPD 对端配置生成.
func TestPeerRenderAndClientConfig(t *testing.T) {
	node := &database.Node{
		Name: "hk-edge-01", DN42ASN: 4242421000, PublicIPv4: "203.0.113.10",
		LocalDN42IPv4: "172.22.100.1", LocalDN42IPv6: "fd42:4242:1000::1", LocalLinkLocal: "fe80::1",
		WGPublicKey: "NODEPUBKEY", WGPrivateKey: "NODEPRIVKEY",
	}
	peer := &database.Peer{
		ASN: 4242421234, IfName: "dn42_1234", LocalWGPort: 20001,
		PeerWGPubKey: "PEERPUBKEY", PeerWGEndpoint: "198.51.100.20:51820",
		PeerIPv4: "172.22.100.2", PeerIPv6: "fd42:4242:1000::2", PeerLinkLocal: "fe80::2",
		MPBGP: true, ExtendedNextHop: true,
	}

	wgConf := RenderPeerWGConfig(node, peer)
	if !strings.Contains(wgConf, "ListenPort = 20001") || !strings.Contains(wgConf, "PublicKey = PEERPUBKEY") {
		t.Fatalf("unexpected WG peer conf:\n%s", wgConf)
	}
	customWG := RenderPeerWGConfigWithDefaults(node, peer, config.WireGuardConfig{
		AllowedIPs: "172.20.0.0/14, fd00::/8, fe80::/64",
		PostUp:     []string{"ip link set dev %i mtu 1420"},
		PostDown:   []string{"ip link delete dev %i || true"},
	})
	if !strings.Contains(customWG, "AllowedIPs = 172.20.0.0/14, fd00::/8, fe80::/64") ||
		!strings.Contains(customWG, "PostUp = ip link set dev %i mtu 1420") ||
		!strings.Contains(customWG, "PostDown = ip link delete dev %i || true") {
		t.Fatalf("expected custom global WG AllowedIPs/PostUp/PostDown in rendered conf:\n%s", customWG)
	}
	birdConf := RenderPeerBirdConfig(node, peer)
	if !strings.Contains(birdConf, "protocol bgp dn42_1234 from dnpeers") || !strings.Contains(birdConf, "extended next hop on;") {
		t.Fatalf("unexpected BIRD peer conf:\n%s", birdConf)
	}

	for _, rt := range []string{"bird2", "frr", "openbgpd"} {
		gen, err := GenerateClientConfig(node, peer, rt)
		if err != nil || gen.WGConfigText == "" || gen.BGPConfigText == "" {
			t.Fatalf("GenerateClientConfig(%s) failed: gen=%+v err=%v", rt, gen, err)
		}
	}

	// 配置了 DefaultPublicAddress (双栈域名) 时优先将其作为对端 WireGuard Endpoint.
	node.DefaultPublicAddress = "hk.dn42.example"
	genDual, err := GenerateClientConfig(node, peer, "bird2")
	if err != nil || !strings.Contains(genDual.WGConfigText, "Endpoint = hk.dn42.example:20001") {
		t.Fatalf("expected DefaultPublicAddress in generated WG Endpoint, got:\n%s (err=%v)", genDual.WGConfigText, err)
	}
}

// TestProbeParsers 验证 wg show all dump 与 birdc show protocols all 的输出解析.
func TestProbeParsers(t *testing.T) {
	wgRaw := "dn42_1234\tPRIV\tPUB\t20001\toff\n" +
		"dn42_1234\tPEERPUB\t(none)\t198.51.100.20:51820\t172.20.0.0/14\t1700000000\t1024\t2048\t25\n"
	wgMap := ParseWGDump(wgRaw)
	if s, ok := wgMap["dn42_1234"]; !ok || s.RXBytes != 1024 || s.TXBytes != 2048 || s.LatestHandshake == nil {
		t.Fatalf("unexpected ParseWGDump result: %+v", wgMap)
	}

	birdRaw := `BIRD 2.16.1 ready.
Name       Proto      Table      State  Since         Info
dn42_1234  BGP        ---        up     2026-12-17    Established
  BGP state:          Established
  Last error:         Hold timer expired
  Channel ipv4
    Routes:         120 imported, 5 exported, 120 preferred
  Channel ipv6
    Routes:         80 imported, 3 exported, 80 preferred
`
	birdMap := ParseBirdProtocolsAll(birdRaw)
	st, ok := birdMap["dn42_1234"]
	if !ok || st.State != "Established" || st.Imported != 200 || st.Exported != 8 || st.LastError != "Hold timer expired" {
		t.Fatalf("unexpected ParseBirdProtocolsAll result: %+v", st)
	}
}

type inspectMockExec struct {
	responses map[string]string
}

func (m *inspectMockExec) Run(_ context.Context, cmd string) (string, string, error) {
	for prefix, resp := range m.responses {
		if strings.HasPrefix(cmd, prefix) {
			return resp, "", nil
		}
	}
	return "", "", nil
}
func (m *inspectMockExec) WriteFile(string, []byte, os.FileMode) error { return nil }
func (m *inspectMockExec) MkdirAll(string) error                       { return nil }
func (m *inspectMockExec) Close() error                                { return nil }

// TestInspectPeer 验证 MP-BGP / 分离双栈协议的远端 BIRD/WireGuard/IP 检视命令选择以及私钥行兜底脱敏.
func TestInspectPeer(t *testing.T) {
	mockExec := &inspectMockExec{
		responses: map[string]string{
			"birdc show protocols all dn42_2001":    "BIRD 2.16.1 ready.\nName Proto Table State Since Info\ndn42_2001 BGP --- up 2026-12-26 Established\n",
			"birdc show protocols all dn42_2002_v4": "BIRD 2.16.1 ready.\ndn42_2002_v4 BGP --- up 2026-12-26 Established\n",
			"birdc show protocols all dn42_2002_v6": "BIRD 2.16.1 ready.\ndn42_2002_v6 BGP --- up 2026-12-26 Established\n",
			"wg show dn42_2001":                     "interface: dn42_2001\n  public key: PUB1\n  private key: SHOULD_NOT_LEAK\n  listening port: 20001\n",
			"wg show dn42_2002":                     "interface: dn42_2002\n  public key: PUB2\n  private key: (hidden)\n  listening port: 20002\n",
			"ip addr show dev dn42_2001":            "10: dn42_2001: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420\n    inet 172.22.100.1 peer 172.22.100.2/32 scope global dn42_2001\n",
			"ip addr show dev dn42_2002":            "11: dn42_2002: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420\n",
		},
	}

	d := New("", nil, func(_ context.Context, _ sshclient.ConnectConfig) (sshclient.Executor, error) {
		return mockExec, nil
	})

	res1, err := d.InspectPeer(context.Background(), sshclient.ConnectConfig{}, "dn42_2001", true)
	if err != nil {
		t.Fatalf("InspectPeer(mpBGP=true) failed: %v", err)
	}
	if res1.BirdCommand != "birdc show protocols all dn42_2001" || !strings.Contains(res1.BirdOutput, "Established") {
		t.Fatalf("unexpected MP-BGP bird inspect result: %+v", res1)
	}
	if strings.Contains(res1.WGOutput, "SHOULD_NOT_LEAK") || !strings.Contains(res1.WGOutput, "private key: (hidden)") {
		t.Fatalf("expected private key line redacted in wg output, got:\n%s", res1.WGOutput)
	}
	if !strings.Contains(res1.IPOutput, "mtu 1420") {
		t.Fatalf("unexpected ip output: %s", res1.IPOutput)
	}

	res2, err := d.InspectPeer(context.Background(), sshclient.ConnectConfig{}, "dn42_2002", false)
	if err != nil {
		t.Fatalf("InspectPeer(mpBGP=false) failed: %v", err)
	}
	if !strings.Contains(res2.BirdCommand, "dn42_2002_v4") || !strings.Contains(res2.BirdCommand, "dn42_2002_v6") ||
		!strings.Contains(res2.BirdOutput, "dn42_2002_v4") || !strings.Contains(res2.BirdOutput, "dn42_2002_v6") {
		t.Fatalf("expected split v4/v6 bird inspect output, got: %+v", res2)
	}
}

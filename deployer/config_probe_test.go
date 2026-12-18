// 本文件测试添加节点向导的远端配置探测、既有 DN42 Peer 解析、配置目录非空探测以及 /etc/{name}.bak 备份逻辑.
package deployer

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"autopeer/sshclient"
)

type probeMockExec struct {
	files    map[string]string
	dirLists map[string][]string
	commands []string
	written  map[string]string
}

func (m *probeMockExec) Run(_ context.Context, cmd string) (string, string, error) {
	m.commands = append(m.commands, cmd)
	switch {
	case strings.Contains(cmd, "ls -1 /etc/bird/dn42/peers/*.conf"):
		var out []string
		for p := range m.files {
			if strings.HasPrefix(p, "/etc/bird/dn42/peers/") && strings.HasSuffix(p, ".conf") {
				out = append(out, p)
			}
		}
		return strings.Join(out, "\n"), "", nil
	case strings.Contains(cmd, "ls -1A /etc/bird"):
		entries := m.dirLists["/etc/bird"]
		if entries == nil {
			return "EXISTS=0\n", "", nil
		}
		return "EXISTS=1\n" + strings.Join(entries, "\n"), "", nil
	case strings.Contains(cmd, "ls -1A /etc/wireguard"):
		entries := m.dirLists["/etc/wireguard"]
		if entries == nil {
			return "EXISTS=0\n", "", nil
		}
		return "EXISTS=1\n" + strings.Join(entries, "\n"), "", nil
	case strings.Contains(cmd, "ls -A /etc/bird"):
		if len(m.dirLists["/etc/bird"]) > 0 {
			return "NONEMPTY\n", "", nil
		}
		return "", "", nil
	case strings.Contains(cmd, "ls -A /etc/wireguard"):
		if len(m.dirLists["/etc/wireguard"]) > 0 {
			return "NONEMPTY\n", "", nil
		}
		return "", "", nil
	case strings.Contains(cmd, "cat "):
		for p, content := range m.files {
			if strings.Contains(cmd, p) {
				return content, "", nil
			}
		}
		return "", "", nil
	default:
		return "ok", "", nil
	}
}

func (m *probeMockExec) WriteFile(remotePath string, data []byte, _ os.FileMode) error {
	if m.written == nil {
		m.written = make(map[string]string)
	}
	m.written[remotePath] = string(data)
	return nil
}

func (m *probeMockExec) MkdirAll(_ string) error { return nil }
func (m *probeMockExec) Close() error            { return nil }

// TestProbeBirdConfigAndPeers 验证按服务端模板键值探测节点 BIRD 配置及已有 DN42 Peer.
func TestProbeBirdConfigAndPeers(t *testing.T) {
	mock := &probeMockExec{
		files: map[string]string{
			"/etc/bird/bird.conf": `log syslog all;
router id 172.22.100.1;
include "common.conf";
include "dn42/dn42.conf";
`,
			"/etc/bird/common.conf": `function is_intra_net4() {
    return net ~ [ 192.168.10.0/24+, 10.20.0.0/16+ ];
}
function is_intra_net6() {
    return net ~ [ fd10:1234::/48+ ];
}
`,
			"/etc/bird/dn42/defs.conf": `define DN42_OWNAS       = 4242421234;
define DN42_OWNIP       = 172.22.100.1;
define DN42_OWNIPv6     = fd42:1234::1;
define DN42_REGION      = 52;
define DN42_OWNNETSET   = [ 172.22.100.0/24+ ];
define DN42_OWNNETSETv6 = [ fd42:1234::/48+ ];
`,
			"/etc/bird/dn42/rpki.conf": `roa4 table dn42_roa;
protocol rpki dn42_rpki_0 {
    remote "rpki.akae.re" port 8082;
}
protocol rpki dn42_rpki_1 {
    remote "rpki.dn42.milu.moe" port 8082;
}
`,
			"/etc/bird/dn42/peers/dn42_2001.conf": `protocol bgp dn42_2001 from dnpeers {
    neighbor fe80::2001 % 'dn42_2001' as 4242422001;
    ipv4 {
        extended next hop on;
    };
    ipv6 {
        extended next hop on;
    };
}
`,
			"/etc/wireguard/dn42_2001.conf": `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
ListenPort = 20001
PostUp = ip addr replace 172.22.100.1 peer 172.22.200.1/32 dev %i
PostUp = ip -6 addr replace fe80::1/64 dev %i

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = peer2001.example.net:51820
PersistentKeepalive = 25
`,
		},
		dirLists: map[string][]string{
			"/etc/bird":      {"bird.conf", "common.conf", "dn42"},
			"/etc/wireguard": {"dn42_2001.conf"},
		},
	}

	res, err := ProbeNodeBirdConfig(context.Background(), mock)
	if err != nil {
		t.Fatalf("ProbeNodeBirdConfig failed: %v", err)
	}
	if !res.TemplateMatched {
		t.Fatalf("expected TemplateMatched=true")
	}
	if res.DN42ASN != 4242421234 || res.RouterID != "172.22.100.1" || res.LocalDN42IPv4 != "172.22.100.1" || res.LocalDN42IPv6 != "fd42:1234::1" || res.LocalLinkLocal != "fe80::1" {
		t.Fatalf("unexpected parsed node fields: %+v", res)
	}
	if len(res.DN42OwnNetsV4) != 1 || res.DN42OwnNetsV4[0] != "172.22.100.0/24" || len(res.IntraNetsV4) != 2 || len(res.RPKIServers) != 2 {
		t.Fatalf("unexpected parsed slices: %+v", res)
	}
	if res.WGPrivateKey != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" || res.WGPublicKey == "" || res.WGPublicKey == res.WGPrivateKey {
		t.Fatalf("expected node WireGuard keypair to be extracted and derived: priv=%q pub=%q", res.WGPrivateKey, res.WGPublicKey)
	}
	if len(res.DetectedPeers) != 1 {
		t.Fatalf("expected 1 detected peer, got %d", len(res.DetectedPeers))
	}
	p := res.DetectedPeers[0]
	if p.ASN != 4242422001 || p.IfName != "dn42_2001" || p.LocalWGPort != 20001 || p.PeerLinkLocal != "fe80::2001" || p.PeerIPv4 != "172.22.200.1" || !p.MPBGP || !p.ExtendedNextHop {
		t.Fatalf("unexpected detected peer: %+v", p)
	}

	// 验证目录非空探测及备份到 /etc/{name}.bak.
	dirs, err := ProbeNodeConfigDirs(context.Background(), mock)
	if err != nil {
		t.Fatalf("ProbeNodeConfigDirs failed: %v", err)
	}
	if !dirs.HasExisting || !dirs.Bird.NonEmpty || !dirs.WireGuard.NonEmpty || dirs.Bird.BackupPath != "/etc/bird.bak" || dirs.WireGuard.BackupPath != "/etc/wireguard.bak" {
		t.Fatalf("unexpected dirs probe: %+v", dirs)
	}

	d := New(filepath.Join("..", "template", "bird"), []string{"rpki.akae.re:8082"}, func(_ context.Context, _ sshclient.ConnectConfig) (sshclient.Executor, error) {
		return mock, nil
	})
	initRes, err := d.InitNodeBirdWithOptions(context.Background(), sshclient.ConnectConfig{}, BirdNodeParams{
		Name:          "hk-01",
		Region:        "AP-HK",
		RouterID:      "172.22.100.1",
		DN42ASN:       4242421234,
		LocalDN42IPv4: "172.22.100.1",
		LocalDN42IPv6: "fd42:1234::1",
		OwnNetsV4:     []string{"172.22.100.0/24"},
		OwnNetsV6:     []string{"fd42:1234::/48"},
	}, BirdInitOptions{BackupExistingConfig: true})
	if err != nil {
		t.Fatalf("InitNodeBirdWithOptions failed: %v", err)
	}
	if !initRes.BirdInitialized || initRes.BirdBackupPath != "/etc/bird.bak" || initRes.WGBackupPath != "/etc/wireguard.bak" {
		t.Fatalf("unexpected init result: %+v", initRes)
	}
}

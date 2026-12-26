// 本文件包含 Peer 管理、WireGuard 运维、探针/Looking Glass 及系统管理全部 21 个 HTTP 端点的集成测试.
package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"autopeer/auth"
	"autopeer/database"
	"autopeer/deployer"
	"autopeer/global"
	"autopeer/sshclient"
)

type opsMockSSH struct {
	mu           sync.Mutex
	writtenFiles map[string]string
	commands     []string
}

func (m *opsMockSSH) Run(_ context.Context, cmd string) (string, string, error) {
	m.mu.Lock()
	m.commands = append(m.commands, cmd)
	m.mu.Unlock()

	switch {
	case cmd == "bird --version 2>&1":
		return "BIRD version 2.16.1", "", nil
	case strings.Contains(cmd, "/proc/loadavg"):
		return "0.15 0.20 0.18 1/120 42\n---MEM---\nMemTotal:        2048000 kB\nMemAvailable:    1536000 kB\n---UPTIME---\n86400.00 172000.00\n", "", nil
	case strings.HasPrefix(cmd, "wg show all dump"):
		now := time.Now().Unix() - 25
		return fmt.Sprintf("dn42_2001\tpriv\tpub\t20000\toff\ndn42_2001\tpeerpub\t(none)\t198.51.100.20:51820\t0.0.0.0/0\t%d\t10240\t20480\t25\n", now), "", nil
	case strings.HasPrefix(cmd, "birdc show protocols all"):
		return `BIRD 2.16.1 ready.
Name       Proto      Table      State  Since         Info
dn42_2001_v4 BGP        ---        up     2026-01-01    Established
  BGP state:          Established
  Routes:             120 imported, 45 exported, 120 preferred
`, "", nil
	case strings.Contains(cmd, "ls /etc/wireguard/*.conf"):
		return "/etc/wireguard/wg_ops1.conf\n", "", nil
	case strings.HasPrefix(cmd, "cat /etc/wireguard/"):
		m.mu.Lock()
		defer m.mu.Unlock()
		for p, content := range m.writtenFiles {
			if strings.HasSuffix(cmd, p) {
				return content, "", nil
			}
		}
		return "[Interface]\nListenPort = 25000\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 198.51.100.30:51820\nAllowedIPs = 172.20.0.0/14\n", "", nil
	case strings.HasPrefix(cmd, "wg show "):
		return "interface: wg_ops1\n  listening port: 25000\n", "", nil
	case strings.HasPrefix(cmd, "ping "):
		return "PING 172.22.0.1 (172.22.0.1) 56(84) bytes of data.\n64 bytes from 172.22.0.1: icmp_seq=1 ttl=64 time=1.23 ms\n", "", nil
	case strings.HasPrefix(cmd, "birdc show route"):
		return "BIRD 2.16.1 ready.\nTable master4:\n172.22.0.0/24 unicast [dn42_4242422001_v4]\n", "", nil
	default:
		return "ok", "", nil
	}
}

func (m *opsMockSSH) WriteFile(remotePath string, data []byte, _ os.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.writtenFiles == nil {
		m.writtenFiles = make(map[string]string)
	}
	m.writtenFiles[remotePath] = string(data)
	return nil
}

func (m *opsMockSSH) MkdirAll(_ string) error { return nil }
func (m *opsMockSSH) Close() error            { return nil }

// TestPeersWGProbeSystemFullFlow 端到端测试 Peers、WireGuard、Probe/LookingGlass 及 System 全部接口.
func TestPeersWGProbeSystemFullFlow(t *testing.T) {
	srv := newTestServer(t, nil)
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)
	srv.SetRegistryResolver(&mockRegistryResolver{
		records: map[int64]*auth.ASNRegistryInfo{
			4242422001: {
				ASN:     4242422001,
				Mntners: []string{"PEER2001-MNT"},
				Emails:  []string{"noc@peer2001.dn42.example"},
			},
		},
	})
	mockSSH := &opsMockSSH{}
	srv.SetDeployer(deployer.New(
		filepath.Join("..", "template", "bird"),
		[]string{"rpki1.dn42.us:8082"},
		func(_ context.Context, _ sshclient.ConnectConfig) (sshclient.Executor, error) {
			return mockSSH, nil
		},
	))

	// 注册并完成邮箱验证: 管理员、普通用户 A、普通用户 B.
	for _, u := range []struct{ name, email string }{
		{"opsadmin", "opsadmin@dn42.example"},
		{"peeruser", "peeruser@dn42.example"},
		{"otheruser", "otheruser@dn42.example"},
	} {
		registerAndVerifyUser(t, srv, mailCap, u.name, "StrongPassword123!", u.email)
	}
	login := func(username string) string {
		_, resp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
			"username": username,
			"password": "StrongPassword123!",
		})
		return resp.Data.(map[string]any)["token"].(string)
	}
	adminToken := login("opsadmin")
	userToken := login("peeruser")
	otherToken := login("otheruser")

	// peeruser 通过 DN42 Registry E-Mail 验证码绑定 ASN 4242422001.
	code, asnChResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/asnChallenge", userToken, map[string]any{
		"asn":    "AS4242422001",
		"method": "email",
	})
	if code != http.StatusOK || !asnChResp.Success {
		t.Fatalf("asnChallenge failed: code=%d resp=%+v", code, asnChResp)
	}
	asnCode := extractCodeFromHTML(t, mailCap.last().HTMLBody)
	code, bindResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", userToken, map[string]any{
		"action":           "bind",
		"asn":              "AS4242422001",
		"method":           "email",
		"challengeId":      asnChResp.Data.(map[string]any)["challengeId"].(string),
		"verificationCode": asnCode,
	})
	if code != http.StatusOK || !bindResp.Success {
		t.Fatalf("bindAsn failed: code=%d resp=%+v", code, bindResp)
	}

	// 管理员生成托管 SSH Key 并添加节点.
	_, genResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/utils/sshKey/generate", adminToken, map[string]any{
		"algorithm":     "ed25519",
		"comment":       "ops-node",
		"saveAsManaged": true,
	})
	sshKeyID := genResp.Data.(map[string]any)["sshKeyId"].(string)

	nodePub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	nodePriv := base64.StdEncoding.EncodeToString(make([]byte, 32))
	peerPubBytes := make([]byte, 32)
	peerPubBytes[0] = 7
	peerPub := base64.StdEncoding.EncodeToString(peerPubBytes)

	code, addNodeResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/nodes/add", adminToken, map[string]any{
		"name":           "eu-fra-01",
		"region":         "EU-DE",
		"sshHost":        "203.0.113.50",
		"sshPort":        22,
		"sshUser":        "root",
		"sshKeyId":       sshKeyID,
		"dn42Asn":        "AS4242421000",
		"publicIpv4":     "203.0.113.50",
		"localDn42Ipv4":  "172.22.100.1",
		"localDn42Ipv6":  "fd42:1000::1",
		"localLinkLocal": "fe80::1000",
		"wgPubKey":       nodePub,
		"wgPrivKey":      nodePriv,
		"portRangeStart": 20000,
		"portRangeEnd":   20010,
		"maxPeers":       50,
	})
	if code != http.StatusOK || !addNodeResp.Success {
		t.Fatalf("nodes/add failed: code=%d resp=%+v", code, addNodeResp)
	}
	nodeID := int64(addNodeResp.Data.(map[string]any)["nodeId"].(float64))

	// === 1. Peers API ===
	// 1a. 未绑定 ASN 或未验证 (verified_by 为空) 的 ASN 应被 403 拒绝.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", userToken, map[string]any{
		"nodeId":     nodeID,
		"asn":        4242429999,
		"wgEndpoint": "198.51.100.20:51820",
		"wgPubKey":   peerPub,
		"ipv4":       "172.22.200.1",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for unbound ASN, got %d", code)
	}
	if peerUserRow, uErr := srv.db.GetUserByUsername("peeruser"); uErr == nil {
		_ = srv.db.UpsertUserASN(&database.UserASN{
			UserID:     peerUserRow.ID,
			ASN:        4242429998,
			Mntner:     "UNVERIFIED-MNT",
			VerifiedBy: "",
		})
		code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", userToken, map[string]any{
			"nodeId":     nodeID,
			"asn":        4242429998,
			"wgEndpoint": "198.51.100.20:51820",
			"wgPubKey":   peerPub,
			"ipv4":       "172.22.200.1",
		})
		if code != http.StatusForbidden {
			t.Fatalf("expected 403 for unverified ASN (empty verified_by), got %d", code)
		}
		_ = srv.db.DeleteUserASN(peerUserRow.ID, 4242429998)
	}

	// 1b. SSRF 内网 Endpoint 应被 400 拒绝.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", userToken, map[string]any{
		"nodeId":     nodeID,
		"asn":        4242422001,
		"wgEndpoint": "127.0.0.1:51820",
		"wgPubKey":   peerPub,
		"ipv4":       "172.22.200.1",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for loopback wgEndpoint, got %d", code)
	}

	// 1b-2. 普通用户不得指定自定义 localWgPort (应返回 403).
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", userToken, map[string]any{
		"nodeId":      nodeID,
		"asn":         "AS4242422001",
		"localWgPort": 51888,
		"wgEndpoint":  "198.51.100.20:51820",
		"wgPubKey":    peerPub,
		"ipv4":        "172.22.200.1",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin specifying custom localWgPort, got %d", code)
	}

	// 1b-3. 管理员添加 Peer 时可显式指定自定义 localWgPort, 写入远端 ListenPort 且同节点端口冲突返回 409.
	code, adminPortPeerResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", adminToken, map[string]any{
		"nodeId":        nodeID,
		"asn":           "AS4242422099",
		"localWgPort":   51888,
		"wgEndpoint":    "198.51.100.99:51820",
		"wgPubKey":      peerPub,
		"linkLocalIpv6": "fe80::2099",
	})
	if code != http.StatusOK || !adminPortPeerResp.Success {
		t.Fatalf("admin peers/add with custom localWgPort failed: code=%d resp=%+v", code, adminPortPeerResp)
	}
	adminPortPeerData := adminPortPeerResp.Data.(map[string]any)
	adminPortPeerID := int64(adminPortPeerData["peerId"].(float64))
	if int(adminPortPeerData["allocatedPort"].(float64)) != 51888 || adminPortPeerData["isPassed"] != true {
		t.Fatalf("expected allocatedPort=51888 and isPassed=true, got %+v", adminPortPeerData)
	}
	mockSSH.mu.Lock()
	customPortConf := mockSSH.writtenFiles["/etc/wireguard/dn42_2099.conf"]
	mockSSH.mu.Unlock()
	if !strings.Contains(customPortConf, "ListenPort = 51888") {
		t.Fatalf("expected ListenPort = 51888 in deployed WG config, got:\n%s", customPortConf)
	}
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", adminToken, map[string]any{
		"nodeId":        nodeID,
		"asn":           "AS4242422098",
		"localWgPort":   51888,
		"wgEndpoint":    "198.51.100.98:51820",
		"wgPubKey":      peerPub,
		"linkLocalIpv6": "fe80::2098",
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate localWgPort on same node, got %d", code)
	}
	// 清理该测试 Peer 以避免影响后续单 Peer 数量断言.
	code, _ = doJSONRequest(t, srv, http.MethodDelete, "/api/v1/peers/delete", adminToken, map[string]any{
		"peerId": adminPortPeerID,
	})
	if code != http.StatusOK {
		t.Fatalf("cleanup admin custom-port peer failed: code=%d", code)
	}

	// 1c. 普通用户申请 Peer (非法 MTU 被拒 400; 自定义 persistentKeepalive=30 与 mtu=1380 应进入待审核状态, 不得写入节点配置文件).
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", userToken, map[string]any{
		"nodeId":        nodeID,
		"asn":           "AS4242422001",
		"wgPubKey":      peerPub,
		"mtu":           1200,
		"linkLocalIpv6": "fe80::2001",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid mtu=1200, got %d", code)
	}

	filesBeforePeerAdd := len(mockSSH.writtenFiles)
	code, addPeerResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", userToken, map[string]any{
		"nodeId":              nodeID,
		"asn":                 "AS4242422001",
		"wgEndpoint":          "198.51.100.20:51820",
		"wgPubKey":            peerPub,
		"persistentKeepalive": 30,
		"mtu":                 1380,
		"ipv4":                "172.22.200.1",
		"ipv6":                "fd42:2001::1",
		"linkLocalIpv6":       "fe80::2001",
		"mpBgp":               true,
		"extendedNextHop":     true,
	})
	if code != http.StatusOK || !addPeerResp.Success {
		t.Fatalf("peers/add failed: code=%d resp=%+v", code, addPeerResp)
	}
	addPeerData := addPeerResp.Data.(map[string]any)
	peerID := int64(addPeerData["peerId"].(float64))
	if int(addPeerData["allocatedPort"].(float64)) != 20000 ||
		addPeerData["deployStatus"] != "awaiting_pass" ||
		addPeerData["isPassed"] != false {
		t.Fatalf("unexpected peer add data: %+v", addPeerData)
	}
	if len(mockSSH.writtenFiles) != filesBeforePeerAdd {
		t.Fatalf("unpassed peer must not write any files to edge node, before=%d after=%d", filesBeforePeerAdd, len(mockSSH.writtenFiles))
	}

	// 1d. 越权访问他人 Peer 详情应返回 403.
	code, _ = doJSONRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/peers/getInfo?peerId=%d", peerID), otherToken, nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for other user reading peer, got %d", code)
	}

	// 1e. 列表与 isPassed 筛选查询: 未通过前仅在 isPassed=false 中出现.
	code, listPeersResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/peers/list", userToken, nil)
	if code != http.StatusOK || len(listPeersResp.Data.(map[string]any)["peers"].([]any)) != 1 {
		t.Fatalf("peers/list failed: code=%d resp=%+v", code, listPeersResp)
	}
	code, awaitingListResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/peers/list?isPassed=false", userToken, nil)
	if code != http.StatusOK || len(awaitingListResp.Data.(map[string]any)["peers"].([]any)) != 1 {
		t.Fatalf("peers/list?isPassed=false failed: code=%d resp=%+v", code, awaitingListResp)
	}
	code, passedListResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/peers/list?isPassed=true", userToken, nil)
	if code != http.StatusOK || len(passedListResp.Data.(map[string]any)["peers"].([]any)) != 0 {
		t.Fatalf("peers/list?isPassed=true expected 0 before pass, got code=%d resp=%+v", code, passedListResp)
	}

	// 1e-2. 未通过审核前: 编辑仅保存数据库不下发, sync/toggle 被 409 拒绝, 普通用户调 pass 返回 403.
	code, editPendingResp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/peers/edit", userToken, map[string]any{
		"peerId":              peerID,
		"wgEndpoint":          "198.51.100.22:51820",
		"persistentKeepalive": 35,
	})
	if code != http.StatusOK || editPendingResp.Data.(map[string]any)["deployStatus"] != "awaiting_pass" || len(mockSSH.writtenFiles) != filesBeforePeerAdd {
		t.Fatalf("editing unpassed peer should not deploy to node: code=%d resp=%+v before=%d after=%d", code, editPendingResp, filesBeforePeerAdd, len(mockSSH.writtenFiles))
	}

	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/sync", userToken, map[string]any{"peerId": peerID})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 syncing unpassed peer, got %d", code)
	}
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/toggle", adminToken, map[string]any{"peerId": peerID, "action": "suspended"})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 toggling unpassed peer, got %d", code)
	}
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/pass", userToken, map[string]any{"peerId": peerID})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin calling peers/pass, got %d", code)
	}

	// 1e-3. 管理员手动 Pass 后, Peer 变为 isPassed=true 并写入节点配置文件; 重复 Pass 返回 409.
	code, passResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/pass", adminToken, map[string]any{"peerId": peerID})
	if code != http.StatusOK || !passResp.Success ||
		passResp.Data.(map[string]any)["isPassed"] != true ||
		passResp.Data.(map[string]any)["deployStatus"] != "deployed" {
		t.Fatalf("admin peers/pass failed: code=%d resp=%+v", code, passResp)
	}
	if len(mockSSH.writtenFiles) <= filesBeforePeerAdd {
		t.Fatalf("expected edge node config files to be written after admin pass")
	}
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/pass", adminToken, map[string]any{"peerId": peerID})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 for passing already-passed peer, got %d", code)
	}
	code, passedListAfter := doJSONRequest(t, srv, http.MethodGet, "/api/v1/peers/list?isPassed=true", userToken, nil)
	if code != http.StatusOK || len(passedListAfter.Data.(map[string]any)["peers"].([]any)) != 1 {
		t.Fatalf("peers/list?isPassed=true expected 1 after pass, got code=%d resp=%+v", code, passedListAfter)
	}

	// 1f. 编辑已通过审核的 Peer (更新 wgEndpoint 与 persistentKeepalive=45) 与强制同步; 普通用户修改 localWgPort 返回 403, 管理员可修改端口并下发.
	code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/peers/edit", userToken, map[string]any{
		"peerId":      peerID,
		"localWgPort": 20008,
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin editing peer localWgPort, got %d", code)
	}

	code, adminEditPortResp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/peers/edit", adminToken, map[string]any{
		"peerId":      peerID,
		"localWgPort": 20008,
	})
	if code != http.StatusOK || !adminEditPortResp.Success {
		t.Fatalf("admin peers/edit localWgPort failed: code=%d resp=%+v", code, adminEditPortResp)
	}
	mockSSH.mu.Lock()
	editedPortConf := mockSSH.writtenFiles["/etc/wireguard/dn42_2001.conf"]
	mockSSH.mu.Unlock()
	if !strings.Contains(editedPortConf, "ListenPort = 20008") {
		t.Fatalf("expected ListenPort = 20008 after admin peers/edit, got:\n%s", editedPortConf)
	}

	code, editPeerResp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/peers/edit", userToken, map[string]any{
		"peerId":              peerID,
		"wgEndpoint":          "198.51.100.25:51821",
		"persistentKeepalive": 45,
		"mtu":                 1400,
	})
	if code != http.StatusOK || !editPeerResp.Success {
		t.Fatalf("peers/edit failed: code=%d resp=%+v", code, editPeerResp)
	}
	code, adminEditMTUResp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/peers/edit", adminToken, map[string]any{
		"peerId": peerID,
		"mtu":    1440,
	})
	if code != http.StatusOK || !adminEditMTUResp.Success {
		t.Fatalf("admin peers/edit mtu failed: code=%d resp=%+v", code, adminEditMTUResp)
	}

	code, syncResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/sync", userToken, map[string]any{
		"peerId": peerID,
	})
	if code != http.StatusOK || !syncResp.Success {
		t.Fatalf("peers/sync failed: code=%d resp=%+v", code, syncResp)
	}

	// 1g. 生成 BIRD 2 / FRR / OpenBGPD 对端配置.
	for _, rt := range []string{"bird2", "frr", "openbgpd"} {
		code, genCfgResp := doJSONRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/peers/generateConfig?peerId=%d&routerType=%s", peerID, rt), userToken, nil)
		if code != http.StatusOK || !genCfgResp.Success {
			t.Fatalf("generateConfig(%s) failed: code=%d resp=%+v", rt, code, genCfgResp)
		}
		cfgData := genCfgResp.Data.(map[string]any)
		if cfgData["wgConfigText"].(string) == "" || cfgData["bgpConfigText"].(string) == "" {
			t.Fatalf("empty generated config for %s: %+v", rt, cfgData)
		}
		if !strings.Contains(cfgData["wgConfigText"].(string), "MTU = 1440") {
			t.Fatalf("expected MTU = 1440 in generated client WG config:\n%s", cfgData["wgConfigText"].(string))
		}
	}

	// 1h. Toggle: 普通用户 403, 管理员挂起释放端口再重新启用.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/toggle", userToken, map[string]any{
		"peerId": peerID,
		"action": "suspended",
	})
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for user calling peers/toggle, got %d", code)
	}

	code, toggleSusp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/toggle", adminToken, map[string]any{
		"peerId": peerID,
		"action": "suspended",
	})
	if code != http.StatusOK || int(toggleSusp.Data.(map[string]any)["allocatedPort"].(float64)) != 0 {
		t.Fatalf("peers/toggle suspend failed: code=%d resp=%+v", code, toggleSusp)
	}

	code, toggleAct := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/toggle", adminToken, map[string]any{
		"peerId": peerID,
		"action": "active",
	})
	if code != http.StatusOK || int(toggleAct.Data.(map[string]any)["allocatedPort"].(float64)) != 20000 {
		t.Fatalf("peers/toggle active failed: code=%d resp=%+v", code, toggleAct)
	}

	// === 2. Probe & Looking Glass API ===
	srv.GetMonitor().RunProbeOnce(context.Background())

	// 2a. /probe/nodes 公开访问.
	code, pNodesResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/probe/nodes", "", nil)
	if code != http.StatusOK || len(pNodesResp.Data.(map[string]any)["metrics"].([]any)) != 1 {
		t.Fatalf("probe/nodes failed: code=%d resp=%+v", code, pNodesResp)
	}
	nodeMetric := pNodesResp.Data.(map[string]any)["metrics"].([]any)[0].(map[string]any)
	if nodeMetric["isUp"] != true {
		t.Fatalf("expected probed node isUp=true: %+v", nodeMetric)
	}

	// 2b. /probe/peers 与 /probe/wireguard.
	code, pPeersResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/probe/peers", userToken, nil)
	if code != http.StatusOK {
		t.Fatalf("probe/peers failed: code=%d resp=%+v", code, pPeersResp)
	}
	sessions := pPeersResp.Data.(map[string]any)["bgpSessions"].([]any)
	if len(sessions) != 1 || sessions[0].(map[string]any)["state"] != "Established" || sessions[0].(map[string]any)["nodeName"] != "eu-fra-01" || sessions[0].(map[string]any)["nodeRegion"] != "EU-DE" {
		t.Fatalf("unexpected probe/peers sessions: %+v", sessions)
	}

	code, pWGResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/probe/wireguard", userToken, nil)
	if code != http.StatusOK {
		t.Fatalf("probe/wireguard failed: code=%d resp=%+v", code, pWGResp)
	}
	tunnels := pWGResp.Data.(map[string]any)["wgTunnels"].([]any)
	if len(tunnels) != 1 || tunnels[0].(map[string]any)["isUp"] != true || tunnels[0].(map[string]any)["nodeName"] != "eu-fra-01" || tunnels[0].(map[string]any)["nodeRegion"] != "EU-DE" {
		t.Fatalf("unexpected probe/wireguard tunnels: %+v", tunnels)
	}

	// 2c. Looking Glass: DN42 IP 放行, 公网 IP 拒绝.
	code, lgOK := doJSONRequest(t, srv, http.MethodPost, "/api/v1/probe/lookingGlass", userToken, map[string]any{
		"nodeId":  nodeID,
		"command": "ping",
		"target":  "172.22.0.1",
	})
	if code != http.StatusOK || !strings.Contains(lgOK.Data.(map[string]any)["rawOutput"].(string), "172.22.0.1") {
		t.Fatalf("lookingGlass valid ping failed: code=%d resp=%+v", code, lgOK)
	}

	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/probe/lookingGlass", userToken, map[string]any{
		"nodeId":  nodeID,
		"command": "ping",
		"target":  "8.8.8.8",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-DN42 lookingGlass target, got %d", code)
	}

	// === 3. WireGuard Admin Ops API ===
	code, _ = doJSONRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/wg/list?nodeId=%d", nodeID), userToken, nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for user accessing wg/list, got %d", code)
	}

	code, wgCreateResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/wg/create", adminToken, map[string]any{
		"nodeId":       nodeID,
		"ifName":       "wg_ops1",
		"listenPort":   25000,
		"privateKey":   nodePriv,
		"address":      "172.22.100.1/32",
		"peerPubKey":   peerPub,
		"peerEndpoint": "198.51.100.30:51820",
	})
	if code != http.StatusOK || !wgCreateResp.Success {
		t.Fatalf("wg/create failed: code=%d resp=%+v", code, wgCreateResp)
	}

	code, wgListResp := doJSONRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/wg/list?nodeId=%d", nodeID), adminToken, nil)
	if code != http.StatusOK || len(wgListResp.Data.(map[string]any)["interfaces"].([]any)) != 1 {
		t.Fatalf("wg/list failed: code=%d resp=%+v", code, wgListResp)
	}

	code, wgInfoResp := doJSONRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/wg/getInfo?nodeId=%d&ifName=wg_ops1", nodeID), adminToken, nil)
	if code != http.StatusOK || !strings.Contains(wgInfoResp.Data.(map[string]any)["configContent"].(string), "ListenPort = 25000") || !strings.Contains(wgInfoResp.Data.(map[string]any)["runtimeDump"].(string), "wg_ops1") {
		t.Fatalf("wg/getInfo failed: code=%d resp=%+v", code, wgInfoResp)
	}

	code, wgEditResp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/wg/edit", adminToken, map[string]any{
		"nodeId":       nodeID,
		"ifName":       "wg_ops1",
		"listenPort":   25001,
		"peerEndpoint": "198.51.100.31:51820",
	})
	if code != http.StatusOK || !wgEditResp.Success || wgEditResp.Data.(map[string]any)["peerPortSynced"] != false {
		t.Fatalf("wg/edit on standalone interface failed: code=%d resp=%+v", code, wgEditResp)
	}

	// 编辑与 Peer 关联的 WireGuard 接口 (dn42_2001) 的 ListenPort, 应同步更新 peers 表中的 local_wg_port.
	code, wgPeerEditResp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/wg/edit", adminToken, map[string]any{
		"nodeId":     nodeID,
		"ifName":     "dn42_2001",
		"listenPort": 20009,
	})
	if code != http.StatusOK || !wgPeerEditResp.Success || wgPeerEditResp.Data.(map[string]any)["peerPortSynced"] != true {
		t.Fatalf("wg/edit on peer interface failed to sync peer port: code=%d resp=%+v", code, wgPeerEditResp)
	}
	code, peerInfoAfterWGEdit := doJSONRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/peers/getInfo?peerId=%d", peerID), adminToken, nil)
	if code != http.StatusOK || int(peerInfoAfterWGEdit.Data.(map[string]any)["peerInfo"].(map[string]any)["localWgPort"].(float64)) != 20009 {
		t.Fatalf("expected peers.local_wg_port updated to 20009 after wg/edit, got code=%d resp=%+v", code, peerInfoAfterWGEdit)
	}
	// 其他接口尝试占用同一节点已分配给 dn42_2001 的端口 20009 应返回 409.
	code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/wg/edit", adminToken, map[string]any{
		"nodeId":     nodeID,
		"ifName":     "wg_ops1",
		"listenPort": 20009,
	})
	if code != http.StatusConflict {
		t.Fatalf("expected 409 when wg/edit conflicts with another peer port, got %d", code)
	}

	code, wgReloadResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/wg/reload", adminToken, map[string]any{
		"nodeId": nodeID,
		"ifName": "wg_ops1",
	})
	if code != http.StatusOK || !wgReloadResp.Success {
		t.Fatalf("wg/reload failed: code=%d resp=%+v", code, wgReloadResp)
	}

	code, wgDelResp := doJSONRequest(t, srv, http.MethodDelete, "/api/v1/wg/delete", adminToken, map[string]any{
		"nodeId": nodeID,
		"ifName": "wg_ops1",
	})
	if code != http.StatusOK || !wgDelResp.Success {
		t.Fatalf("wg/delete failed: code=%d resp=%+v", code, wgDelResp)
	}

	// === 4. System Settings, Audit Log & Zombie Cleanup ===
	code, _ = doJSONRequest(t, srv, http.MethodGet, "/api/v1/system/settings", userToken, nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for user accessing system/settings, got %d", code)
	}

	code, sysGet := doJSONRequest(t, srv, http.MethodGet, "/api/v1/system/settings", adminToken, nil)
	if code != http.StatusOK || !sysGet.Success {
		t.Fatalf("GET system/settings failed: code=%d resp=%+v", code, sysGet)
	}

	code, sysPut := doJSONRequest(t, srv, http.MethodPut, "/api/v1/system/settings", adminToken, map[string]any{
		"siteName":           "Nanami DN42 AutoPeer",
		"domain":             "https://peer.dn42.example",
		"zombieDays":         45,
		"whoisServer":        "whois.dn42",
		"defaultRpkiServers": []string{"rpki1.dn42.us:8082", "rpki2.dn42.us:8082"},
		"smtp": map[string]any{
			"enabled":     true,
			"host":        "smtp.dn42.example",
			"port":        587,
			"username":    "mailer",
			"password":    "secret-pass",
			"fromAddress": "noreply@dn42.example",
			"encryption":  "starttls",
		},
		"wireguard": map[string]any{
			"allowedIps": "172.20.0.0/14, fd00::/8, fe80::/64",
			"postUp":     []string{"ip link set dev %i mtu 1420"},
			"postDown":   []string{"ip link delete dev %i || true"},
		},
	})
	if code != http.StatusOK || !sysPut.Success {
		t.Fatalf("PUT system/settings failed: code=%d resp=%+v", code, sysPut)
	}
	settingsData := sysPut.Data.(map[string]any)["settings"].(map[string]any)
	smtpView := settingsData["smtp"].(map[string]any)
	wgView := settingsData["wireguard"].(map[string]any)
	if settingsData["siteName"] != "Nanami DN42 AutoPeer" || int(settingsData["zombieDays"].(float64)) != 45 || settingsData["whoisServer"] != "whois.dn42:43" || settingsData["oauthCallbackUrl"] != "https://peer.dn42.example/oauth/callback" || smtpView["enabled"] != true || smtpView["passwordConfigured"] != true || wgView["allowedIps"] != "172.20.0.0/14, fd00::/8, fe80::/64" {
		t.Fatalf("unexpected updated settings: %+v", settingsData)
	}
	if resolver, ok := srv.registry.(*auth.DN42RegistryResolver); ok && resolver.GetWhoisServer() != "whois.dn42:43" {
		t.Fatalf("expected live registry resolver whoisServer to hot-update to whois.dn42:43, got %s", resolver.GetWhoisServer())
	}

	// 同步 Peer 验证全局 WireGuard AllowedIPs 与 PostUp/PostDown 已自动写入远端 WG 配置文件.
	code, syncWGResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/sync", userToken, map[string]any{
		"peerId": peerID,
	})
	if code != http.StatusOK || !syncWGResp.Success {
		t.Fatalf("peers/sync after WG settings update failed: code=%d resp=%+v", code, syncWGResp)
	}
	mockSSH.mu.Lock()
	renderedPeerWG := mockSSH.writtenFiles["/etc/wireguard/dn42_2001.conf"]
	mockSSH.mu.Unlock()
	if !strings.Contains(renderedPeerWG, "AllowedIPs = 172.20.0.0/14, fd00::/8, fe80::/64") ||
		!strings.Contains(renderedPeerWG, "MTU = 1440") ||
		!strings.Contains(renderedPeerWG, "PostUp = ip link set dev %i mtu 1420") ||
		!strings.Contains(renderedPeerWG, "PostDown = ip link delete dev %i || true") ||
		!strings.Contains(renderedPeerWG, "PersistentKeepalive = 45") {
		t.Fatalf("expected global WG defaults, MTU, and persistentKeepalive in deployed peer config:\n%s", renderedPeerWG)
	}

	code, infoResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/system/info", "", nil)
	if code != http.StatusOK || infoResp.Data.(map[string]any)["siteName"] != "Nanami DN42 AutoPeer" {
		t.Fatalf("GET system/info failed: code=%d resp=%+v", code, infoResp)
	}

	code, testSMTPResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/system/testSmtp", adminToken, map[string]any{
		"host":       "smtp.dn42.example",
		"port":       587,
		"encryption": "starttls",
	})
	if code != http.StatusOK || !testSMTPResp.Success {
		t.Fatalf("POST system/testSmtp failed: code=%d resp=%+v", code, testSMTPResp)
	}

	code, testEmailResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/system/testEmail", adminToken, map[string]any{
		"to": "opsadmin@dn42.example",
	})
	if code != http.StatusOK || !testEmailResp.Success || mailCap.last().To != "opsadmin@dn42.example" {
		t.Fatalf("POST system/testEmail failed: code=%d resp=%+v", code, testEmailResp)
	}

	// 将 Peer 的 last_active_at 拨回 60 天前, 测试僵尸清理 dryRun 与实际执行.
	if err := srv.db.TouchPeerLastActive(peerID, time.Now().UTC().AddDate(0, 0, -60)); err != nil {
		t.Fatalf("TouchPeerLastActive failed: %v", err)
	}
	code, dryResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/system/cleanupZombies", adminToken, map[string]any{
		"dryRun": true,
	})
	if code != http.StatusOK || dryResp.Data.(map[string]any)["dryRun"] != true || int(dryResp.Data.(map[string]any)["affectedCount"].(float64)) != 1 {
		t.Fatalf("cleanupZombies dryRun unexpected: code=%d resp=%+v", code, dryResp)
	}

	code, cleanResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/system/cleanupZombies", adminToken, map[string]any{
		"dryRun": false,
	})
	if code != http.StatusOK || cleanResp.Data.(map[string]any)["dryRun"] != false || int(cleanResp.Data.(map[string]any)["affectedCount"].(float64)) != 1 {
		t.Fatalf("cleanupZombies real run unexpected: code=%d resp=%+v", code, cleanResp)
	}

	// 查询审计日志确认已有记录.
	code, auditResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/system/auditLog?page=1&pageSize=10", adminToken, nil)
	if code != http.StatusOK || int(auditResp.Data.(map[string]any)["total"].(float64)) == 0 {
		t.Fatalf("system/auditLog failed: code=%d resp=%+v", code, auditResp)
	}

	// 最后删除 Peer 确认清理完成.
	code, delPeerResp := doJSONRequest(t, srv, http.MethodDelete, "/api/v1/peers/delete", userToken, map[string]any{
		"peerId": peerID,
	})
	if code != http.StatusOK || !delPeerResp.Success {
		t.Fatalf("peers/delete failed: code=%d resp=%+v", code, delPeerResp)
	}
}

// TestHealthEndpointPublic 验证 GET /api/v1/health 无需鉴权且完整返回 server 与 softwareInfo 字段.
func TestHealthEndpointPublic(t *testing.T) {
	srv := newTestServer(t, nil)
	srv.cfg.Server.Name = "NanamiNet DN42"
	srv.cfg.Server.Hoster = "NanamiNet"
	srv.cfg.Server.Notes = "Tokyo & Hong Kong DN42 peering"

	code, resp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/health", "", nil)
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("GET /api/v1/health failed: code=%d resp=%+v", code, resp)
	}

	data := resp.Data.(map[string]any)
	serverMap := data["server"].(map[string]any)
	swMap := data["softwareInfo"].(map[string]any)
	expectedSW := global.GetSoftwareInfo()

	if serverMap["name"] != "NanamiNet DN42" ||
		serverMap["hoster"] != "NanamiNet" ||
		serverMap["notes"] != "Tokyo & Hong Kong DN42 peering" {
		t.Fatalf("unexpected server section in /health: %+v", serverMap)
	}
	if swMap["name"] != expectedSW.Name ||
		swMap["version"] != expectedSW.Version ||
		swMap["developer"] != expectedSW.Developer ||
		int16(swMap["buildVer"].(float64)) != expectedSW.BuildVer ||
		swMap["notes"] != expectedSW.Notes {
		t.Fatalf("unexpected softwareInfo section in /health: %+v (expected %+v)", swMap, expectedSW)
	}
}

// TestPeerAddAndPassRollbackOnDeployError 验证远端节点部署失败时, 管理员 peers/add 自动删除回滚数据库记录, peers/pass 自动回退为未通过状态, 且均返回 HTTP 502.
func TestPeerAddAndPassRollbackOnDeployError(t *testing.T) {
	srv := newTestServer(t, nil)
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)

	registerAndVerifyUser(t, srv, mailCap, "rbadmin", "AdminPass123!", "rbadmin@dn42.example")
	registerAndVerifyUser(t, srv, mailCap, "rbuser", "UserPass123!", "rbuser@dn42.example")

	_, adminLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "rbadmin", "password": "AdminPass123!",
	})
	adminToken := adminLogin.Data.(map[string]any)["token"].(string)

	_, userLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "rbuser", "password": "UserPass123!",
	})
	userToken := userLogin.Data.(map[string]any)["token"].(string)

	// 绑定测试 ASN 给普通用户.
	rbUser, _ := srv.db.GetUserByUsername("rbuser")
	_ = srv.db.UpsertUserASN(&database.UserASN{
		UserID: rbUser.ID, ASN: 4242422426, Mntner: "RB-MNT", VerifiedBy: "admin",
	})

	// 注入始终失败的 SSH Dialer 以模拟远端部署失败.
	srv.SetDeployer(deployer.New("", nil, func(_ context.Context, _ sshclient.ConnectConfig) (sshclient.Executor, error) {
		return nil, fmt.Errorf("simulated ssh dial timeout")
	}))

	_, keyResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/utils/sshKey/generate", adminToken, map[string]any{
		"algorithm": "ed25519", "comment": "rb-node", "saveAsManaged": true,
	})
	sshKeyID := keyResp.Data.(map[string]any)["sshKeyId"].(string)

	nodePub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	nodePriv := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	peerPub := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))

	code, addNodeResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/nodes/add", adminToken, map[string]any{
		"name":           "uslax01",
		"region":         "US-LAX",
		"sshHost":        "203.0.113.60",
		"sshPort":        22,
		"sshUser":        "root",
		"sshKeyId":       sshKeyID,
		"dn42Asn":        "AS4242421000",
		"localDn42Ipv4":  "172.22.100.1",
		"localDn42Ipv6":  "fd42:1000::1",
		"localLinkLocal": "fe80::1000",
		"wgPubKey":       nodePub,
		"wgPrivKey":      nodePriv,
		"portRangeStart": 22000,
		"portRangeEnd":   22999,
		"maxPeers":       50,
		"autoInitBird":   false,
	})
	if code != http.StatusOK {
		t.Fatalf("nodes/add failed: code=%d resp=%+v", code, addNodeResp)
	}
	nodeID := int64(addNodeResp.Data.(map[string]any)["nodeId"].(float64))

	// 1. 管理员直接添加 Peer 时若远端下发失败, 必须返回 502 并回滚删除数据库记录 (不得残留 error Peer).
	code, failAddResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", adminToken, map[string]any{
		"nodeId":        nodeID,
		"asn":           "AS4242422426",
		"localWgPort":   22426,
		"wgEndpoint":    "198.51.100.20:51820",
		"wgPubKey":      peerPub,
		"linkLocalIpv6": "fe80::2426",
	})
	if code != http.StatusBadGateway || failAddResp.Success {
		t.Fatalf("expected 502 on failed peer deploy, got code=%d resp=%+v", code, failAddResp)
	}
	peersAfterFailAdd, err := srv.db.ListPeers(0, true, nodeID, 0)
	if err != nil || len(peersAfterFailAdd) != 0 {
		t.Fatalf("expected peer row rolled back from DB after deploy failure, got %+v err=%v", peersAfterFailAdd, err)
	}

	// 2. 普通用户申请 Peer 成功落库 (isPassed=false), 管理员 Pass 时若远端部署失败, 必须返回 502 且回退为 isPassed=false / status=pending.
	code, reqResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", userToken, map[string]any{
		"nodeId":        nodeID,
		"asn":           "AS4242422426",
		"wgEndpoint":    "198.51.100.20:51820",
		"wgPubKey":      peerPub,
		"linkLocalIpv6": "fe80::2426",
	})
	if code != http.StatusOK || !reqResp.Success {
		t.Fatalf("user peer request failed: code=%d resp=%+v", code, reqResp)
	}
	pendingPeerID := int64(reqResp.Data.(map[string]any)["peerId"].(float64))

	code, failPassResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/pass", adminToken, map[string]any{
		"peerId": pendingPeerID,
	})
	if code != http.StatusBadGateway || failPassResp.Success {
		t.Fatalf("expected 502 on failed peer pass deploy, got code=%d resp=%+v", code, failPassResp)
	}
	reloadedPeer, err := srv.db.GetPeerByID(pendingPeerID)
	if err != nil || reloadedPeer.IsPassed || reloadedPeer.Status != "pending" {
		t.Fatalf("expected peer rolled back to isPassed=false status=pending after pass deploy failure, got %+v err=%v", reloadedPeer, err)
	}
}

// TestAdminAddedPeerOwnerMatchesASN 验证管理员手动添加 Peer 时自动将 Owner 归属至该 ASN 的已验证持有者,
// 以及在管理员先代建 Peer、用户后绑定 ASN 时自动将既有 Peer 的归属迁移给对应 ASN 持有者.
func TestAdminAddedPeerOwnerMatchesASN(t *testing.T) {
	srv := newTestServer(t, nil)
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)

	mockSSH := &opsMockSSH{}
	srv.SetDeployer(deployer.New(
		filepath.Join("..", "template", "bird"),
		[]string{"rpki1.dn42.us:8082"},
		func(_ context.Context, _ sshclient.ConnectConfig) (sshclient.Executor, error) {
			return mockSSH, nil
		},
	))

	registerAndVerifyUser(t, srv, mailCap, "owner_admin", "AdminPass123!", "owneradmin@dn42.example")
	_, adminLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "owner_admin",
		"password": "AdminPass123!",
	})
	adminToken := adminLogin.Data.(map[string]any)["token"].(string)
	adminUser, _ := srv.db.GetUserByUsername("owner_admin")

	registerAndVerifyUser(t, srv, mailCap, "asn_member", "UserPass123!", "asnmember@dn42.example")
	_, userLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "asn_member",
		"password": "UserPass123!",
	})
	userToken := userLogin.Data.(map[string]any)["token"].(string)
	memberUser, _ := srv.db.GetUserByUsername("asn_member")

	// 生成托管 SSH 密钥并添加一个在线节点.
	code, keyResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/utils/sshKey/generate", adminToken, map[string]any{
		"algorithm":     "ed25519",
		"comment":       "owner-test-key",
		"saveAsManaged": true,
	})
	if code != http.StatusOK || !keyResp.Success {
		t.Fatalf("generate ssh key failed: code=%d resp=%+v", code, keyResp)
	}
	keyID := keyResp.Data.(map[string]any)["sshKeyId"].(string)

	code, addNodeResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/nodes/add", adminToken, map[string]any{
		"name":           "owner-node-01",
		"region":         "JP",
		"sshHost":        "203.0.113.55",
		"sshPort":        22,
		"sshUser":        "root",
		"sshKeyId":       keyID,
		"dn42Asn":        "AS4242420001",
		"localDn42Ipv4":  "172.22.0.1",
		"localDn42Ipv6":  "fd42:100::1",
		"localLinkLocal": "fe80::1",
		"wgPubKey":       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"wgPrivKey":      "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		"portRangeStart": 20000,
		"portRangeEnd":   20100,
		"maxPeers":       50,
	})
	if code != http.StatusOK || !addNodeResp.Success {
		t.Fatalf("nodes/add failed: code=%d resp=%+v", code, addNodeResp)
	}
	nodeID := int64(addNodeResp.Data.(map[string]any)["nodeId"].(float64))

	// 场景 1: asn_member 已绑定 AS4242424101 -> 管理员手动添加该 ASN 的 Peer 时, Owner 应直接为 asn_member.
	if err := srv.db.UpsertUserASN(&database.UserASN{
		UserID:     memberUser.ID,
		ASN:        4242424101,
		Mntner:     "MEMBER-MNT",
		VerifiedBy: "kioubit_oauth",
	}); err != nil {
		t.Fatalf("UpsertUserASN failed: %v", err)
	}

	code, p1Resp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", adminToken, map[string]any{
		"nodeId":        nodeID,
		"asn":           4242424101,
		"wgEndpoint":    "198.51.100.10:51820",
		"wgPubKey":      "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
		"ipv4":          "172.22.10.1",
		"linkLocalIpv6": "fe80::4101",
	})
	if code != http.StatusOK || !p1Resp.Success {
		t.Fatalf("admin peers/add for bound ASN failed: code=%d resp=%+v", code, p1Resp)
	}
	p1Data := p1Resp.Data.(map[string]any)
	p1ID := int64(p1Data["peerId"].(float64))
	if int64(p1Data["userId"].(float64)) != memberUser.ID {
		t.Fatalf("expected admin-added peer userId=%d (asn_member), got %+v", memberUser.ID, p1Data)
	}
	p1DB, err := srv.db.GetPeerByID(p1ID)
	if err != nil || p1DB.UserID != memberUser.ID {
		t.Fatalf("expected peer in DB owned by memberUser id=%d, got %+v err=%v", memberUser.ID, p1DB, err)
	}

	// 普通用户查询 /peers/list 应能直接看到管理员为其 ASN 添加的 Peer.
	code, memberListResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/peers/list", userToken, nil)
	if code != http.StatusOK || !memberListResp.Success {
		t.Fatalf("member peers/list failed: code=%d resp=%+v", code, memberListResp)
	}
	memberPeers := memberListResp.Data.(map[string]any)["peers"].([]any)
	if len(memberPeers) != 1 || int64(memberPeers[0].(map[string]any)["id"].(float64)) != p1ID {
		t.Fatalf("expected member to see peer id=%d, got %+v", p1ID, memberPeers)
	}

	// 场景 2: 管理员先为尚未有人绑定的 AS4242424102 添加 Peer (暂挂管理员名下), 随后 asn_member 绑定该 ASN 时应自动过户给 asn_member.
	code, p2Resp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", adminToken, map[string]any{
		"nodeId":        nodeID,
		"asn":           4242424102,
		"wgEndpoint":    "198.51.100.11:51820",
		"wgPubKey":      "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=",
		"ipv4":          "172.22.10.2",
		"linkLocalIpv6": "fe80::4102",
	})
	if code != http.StatusOK || !p2Resp.Success {
		t.Fatalf("admin peers/add for unbound ASN failed: code=%d resp=%+v", code, p2Resp)
	}
	p2ID := int64(p2Resp.Data.(map[string]any)["peerId"].(float64))
	p2Before, _ := srv.db.GetPeerByID(p2ID)
	if p2Before.UserID != adminUser.ID {
		t.Fatalf("expected unbound ASN peer initially owned by admin id=%d, got %+v", adminUser.ID, p2Before)
	}

	if err := srv.db.UpsertUserASN(&database.UserASN{
		UserID:     memberUser.ID,
		ASN:        4242424102,
		Mntner:     "MEMBER-MNT",
		VerifiedBy: "email",
	}); err != nil {
		t.Fatalf("UpsertUserASN for AS4242424102 failed: %v", err)
	}
	p2After, _ := srv.db.GetPeerByID(p2ID)
	if p2After.UserID != memberUser.ID {
		t.Fatalf("expected peer id=%d ownership transferred to memberUser id=%d after ASN bind, got %+v", p2ID, memberUser.ID, p2After)
	}

	// 场景 3: 通过 SyncOAuthASNs 绑定 AS4242424103 时, 同样将先前管理员代建的 Peer 自动过户给对应用户.
	code, p3Resp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", adminToken, map[string]any{
		"nodeId":        nodeID,
		"asn":           4242424103,
		"wgEndpoint":    "198.51.100.12:51820",
		"wgPubKey":      "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE=",
		"ipv4":          "172.22.10.3",
		"linkLocalIpv6": "fe80::4103",
	})
	if code != http.StatusOK || !p3Resp.Success {
		t.Fatalf("admin peers/add for AS4242424103 failed: code=%d resp=%+v", code, p3Resp)
	}
	p3ID := int64(p3Resp.Data.(map[string]any)["peerId"].(float64))
	if _, err := srv.db.SyncOAuthASNs(memberUser.ID, "MEMBER-MNT", "kioubit_oauth", []int64{4242424101, 4242424103}); err != nil {
		t.Fatalf("SyncOAuthASNs failed: %v", err)
	}
	p3After, _ := srv.db.GetPeerByID(p3ID)
	if p3After.UserID != memberUser.ID {
		t.Fatalf("expected peer id=%d ownership transferred to memberUser id=%d after SyncOAuthASNs, got %+v", p3ID, memberUser.ID, p3After)
	}
}

// TestSMTPNewPeerRequestNotification 验证 SMTP 未启用时禁止开启新 Peer 申请邮件通知, 开启后普通用户提交 Peer 申请会自动向目标邮箱发送包含 Peer 信息的通知邮件, 关闭 SMTP 时自动禁用扩展通知.
func TestSMTPNewPeerRequestNotification(t *testing.T) {
	srv := newTestServer(t, nil)
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)

	mockSSH := &opsMockSSH{}
	srv.SetDeployer(deployer.New(
		filepath.Join("..", "template", "bird"),
		[]string{"rpki1.dn42.us:8082"},
		func(_ context.Context, _ sshclient.ConnectConfig) (sshclient.Executor, error) {
			return mockSSH, nil
		},
	))

	registerAndVerifyUser(t, srv, mailCap, "notifyadmin", "AdminPass123!", "notifyadmin@dn42.example")
	registerAndVerifyUser(t, srv, mailCap, "notifyuser", "UserPass123!", "notifyuser@dn42.example")

	_, adminLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "notifyadmin", "password": "AdminPass123!",
	})
	adminToken := adminLogin.Data.(map[string]any)["token"].(string)

	_, userLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "notifyuser", "password": "UserPass123!",
	})
	userToken := userLogin.Data.(map[string]any)["token"].(string)

	// 1. SMTP 未启用时禁止开启新 Peer 申请邮件通知.
	code, resp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/system/settings", adminToken, map[string]any{
		"smtp": map[string]any{
			"enabled":              false,
			"notifyNewPeerRequest": true,
			"notifyNewPeerEmail":   "noc@dn42.example",
		},
	})
	if code != http.StatusBadRequest || resp.Success {
		t.Fatalf("expected 400 when enabling notifyNewPeerRequest with SMTP disabled, got code=%d resp=%+v", code, resp)
	}

	// 2. 开启通知但未填写目标邮箱时必须返回 400.
	code, resp = doJSONRequest(t, srv, http.MethodPut, "/api/v1/system/settings", adminToken, map[string]any{
		"smtp": map[string]any{
			"enabled":              true,
			"host":                 "smtp.dn42.example",
			"port":                 587,
			"fromAddress":          "noreply@dn42.example",
			"encryption":           "starttls",
			"notifyNewPeerRequest": true,
			"notifyNewPeerEmail":   "",
		},
	})
	if code != http.StatusBadRequest || resp.Success {
		t.Fatalf("expected 400 when notifyNewPeerEmail is missing, got code=%d resp=%+v", code, resp)
	}

	// 3. 启用 SMTP 并启用新 Peer 申请邮件通知.
	code, resp = doJSONRequest(t, srv, http.MethodPut, "/api/v1/system/settings", adminToken, map[string]any{
		"smtp": map[string]any{
			"enabled":              true,
			"host":                 "smtp.dn42.example",
			"port":                 587,
			"fromAddress":          "noreply@dn42.example",
			"encryption":           "starttls",
			"notifyNewPeerRequest": true,
			"notifyNewPeerEmail":   "noc@dn42.example",
		},
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("failed to enable SMTP peer notification: code=%d resp=%+v", code, resp)
	}
	smtpView := resp.Data.(map[string]any)["settings"].(map[string]any)["smtp"].(map[string]any)
	if smtpView["notifyNewPeerRequest"] != true || smtpView["notifyNewPeerEmail"] != "noc@dn42.example" {
		t.Fatalf("unexpected smtp settings response: %+v", smtpView)
	}

	// 准备节点与普通用户绑定的 ASN.
	_, keyResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/utils/sshKey/generate", adminToken, map[string]any{
		"algorithm": "ed25519", "comment": "notify-node", "saveAsManaged": true,
	})
	sshKeyID := keyResp.Data.(map[string]any)["sshKeyId"].(string)

	nodePub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	nodePriv := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	peerPub := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))

	code, nodeResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/nodes/add", adminToken, map[string]any{
		"name":           "hk-edge-01",
		"region":         "AP-HK",
		"sshHost":        "203.0.113.70",
		"sshPort":        22,
		"sshUser":        "root",
		"sshKeyId":       sshKeyID,
		"dn42Asn":        "AS4242421000",
		"localDn42Ipv4":  "172.22.100.1",
		"localDn42Ipv6":  "fd42:1000::1",
		"localLinkLocal": "fe80::1000",
		"wgPubKey":       nodePub,
		"wgPrivKey":      nodePriv,
		"portRangeStart": 23000,
		"portRangeEnd":   23999,
		"maxPeers":       50,
		"autoInitBird":   false,
	})
	if code != http.StatusOK || !nodeResp.Success {
		t.Fatalf("nodes/add failed: code=%d resp=%+v", code, nodeResp)
	}
	nodeID := int64(nodeResp.Data.(map[string]any)["nodeId"].(float64))

	nu, _ := srv.db.GetUserByUsername("notifyuser")
	_ = srv.db.UpsertUserASN(&database.UserASN{
		UserID: nu.ID, ASN: 4242423101, Mntner: "NOTIFY-MNT", VerifiedBy: "email",
	})

	mailCap.mu.Lock()
	beforeCount := len(mailCap.mails)
	mailCap.mu.Unlock()

	// 4. 普通用户提交新 Peer 申请 -> 异步发送通知邮件至 noc@dn42.example.
	code, peerResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", userToken, map[string]any{
		"nodeId":        nodeID,
		"asn":           "AS4242423101",
		"wgEndpoint":    "198.51.100.88:51820",
		"wgPubKey":      peerPub,
		"ipv4":          "172.22.100.2",
		"ipv6":          "fd42:3101::2",
		"linkLocalIpv6": "fe80::3101",
	})
	if code != http.StatusOK || !peerResp.Success {
		t.Fatalf("user peers/add failed: code=%d resp=%+v", code, peerResp)
	}

	deadline := time.Now().Add(2 * time.Second)
	var notified capturedMail
	for time.Now().Before(deadline) {
		mailCap.mu.Lock()
		if len(mailCap.mails) > beforeCount {
			notified = mailCap.mails[len(mailCap.mails)-1]
			mailCap.mu.Unlock()
			break
		}
		mailCap.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	if notified.To != "noc@dn42.example" {
		t.Fatalf("expected notification email to noc@dn42.example, got %+v", notified)
	}
	for _, want := range []string{"AS4242423101", "hk-edge-01", "AP-HK", "notifyuser", "198.51.100.88:51820", peerPub, "172.22.100.2", "fe80::3101"} {
		if !strings.Contains(notified.HTMLBody, want) {
			t.Fatalf("notification email body missing %q", want)
		}
	}

	// 5. 关闭 SMTP 时, 扩展通知开关自动置为 false.
	code, disableResp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/system/settings", adminToken, map[string]any{
		"smtp": map[string]any{
			"enabled": false,
		},
	})
	if code != http.StatusOK || !disableResp.Success {
		t.Fatalf("failed to disable SMTP: code=%d resp=%+v", code, disableResp)
	}
	disabledSMTP := disableResp.Data.(map[string]any)["settings"].(map[string]any)["smtp"].(map[string]any)
	if disabledSMTP["enabled"] != false || disabledSMTP["notifyNewPeerRequest"] != false {
		t.Fatalf("expected notifyNewPeerRequest auto-disabled when SMTP disabled, got %+v", disabledSMTP)
	}
}

// TestProbeInspectPeer 验证 /api/v1/probe/inspect 的权限隔离、未通过审核 Peer 拦截以及目标节点 BIRD/WireGuard/IP 实时输出.
func TestProbeInspectPeer(t *testing.T) {
	srv := newTestServer(t, nil)
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)

	mockSSH := &opsMockSSH{}
	srv.SetDeployer(deployer.New(
		filepath.Join("..", "template", "bird"),
		[]string{"rpki1.dn42.us:8082"},
		func(_ context.Context, _ sshclient.ConnectConfig) (sshclient.Executor, error) {
			return mockSSH, nil
		},
	))

	registerAndVerifyUser(t, srv, mailCap, "inspadmin", "AdminPass123!", "inspadmin@dn42.example")
	registerAndVerifyUser(t, srv, mailCap, "inspowner", "UserPass123!", "inspowner@dn42.example")
	registerAndVerifyUser(t, srv, mailCap, "inspother", "UserPass123!", "inspother@dn42.example")

	login := func(username, password string) string {
		_, resp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
			"username": username, "password": password,
		})
		return resp.Data.(map[string]any)["token"].(string)
	}
	adminToken := login("inspadmin", "AdminPass123!")
	ownerToken := login("inspowner", "UserPass123!")
	otherToken := login("inspother", "UserPass123!")

	_, keyResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/utils/sshKey/generate", adminToken, map[string]any{
		"algorithm": "ed25519", "comment": "insp-node", "saveAsManaged": true,
	})
	sshKeyID := keyResp.Data.(map[string]any)["sshKeyId"].(string)

	nodePub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	nodePriv := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	peerPub := base64.StdEncoding.EncodeToString([]byte("fedcba9876543210fedcba9876543210"))

	code, nodeResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/nodes/add", adminToken, map[string]any{
		"name":           "sg-edge-01",
		"region":         "AP-SG",
		"sshHost":        "203.0.113.80",
		"sshPort":        22,
		"sshUser":        "root",
		"sshKeyId":       sshKeyID,
		"dn42Asn":        "AS4242421000",
		"localDn42Ipv4":  "172.22.100.1",
		"localDn42Ipv6":  "fd42:1000::1",
		"localLinkLocal": "fe80::1000",
		"wgPubKey":       nodePub,
		"wgPrivKey":      nodePriv,
		"portRangeStart": 24000,
		"portRangeEnd":   24999,
		"maxPeers":       50,
		"autoInitBird":   false,
	})
	if code != http.StatusOK {
		t.Fatalf("nodes/add failed: code=%d resp=%+v", code, nodeResp)
	}
	nodeID := int64(nodeResp.Data.(map[string]any)["nodeId"].(float64))

	ownerUser, _ := srv.db.GetUserByUsername("inspowner")
	_ = srv.db.UpsertUserASN(&database.UserASN{
		UserID: ownerUser.ID, ASN: 4242422001, Mntner: "INSP-MNT", VerifiedBy: "email",
	})

	// 1. 普通用户提交尚未审核通过的 Peer -> inspect 返回 409 Conflict.
	code, reqResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/add", ownerToken, map[string]any{
		"nodeId":        nodeID,
		"asn":           "AS4242422001",
		"wgEndpoint":    "198.51.100.20:51820",
		"wgPubKey":      peerPub,
		"linkLocalIpv6": "fe80::2001",
	})
	if code != http.StatusOK || !reqResp.Success {
		t.Fatalf("user peers/add failed: code=%d resp=%+v", code, reqResp)
	}
	peerID := int64(reqResp.Data.(map[string]any)["peerId"].(float64))

	code, pendingInsp := doJSONRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/probe/inspect?peerId=%d", peerID), ownerToken, nil)
	if code != http.StatusConflict || pendingInsp.Success {
		t.Fatalf("expected 409 when inspecting unpassed peer, got code=%d resp=%+v", code, pendingInsp)
	}

	// 2. 管理员审核通过该 Peer.
	code, passResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/peers/pass", adminToken, map[string]any{"peerId": peerID})
	if code != http.StatusOK || !passResp.Success {
		t.Fatalf("peers/pass failed: code=%d resp=%+v", code, passResp)
	}

	// 3. 非归属普通用户试图越权 inspect -> 返回 403 Forbidden.
	code, forbidResp := doJSONRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/probe/inspect?peerId=%d", peerID), otherToken, nil)
	if code != http.StatusForbidden || forbidResp.Success {
		t.Fatalf("expected 403 for non-owner inspect, got code=%d resp=%+v", code, forbidResp)
	}

	// 4. 归属用户与管理员均可正常 inspect 并获取 BIRD / WireGuard 输出.
	for _, token := range []string{ownerToken, adminToken} {
		code, inspResp := doJSONRequest(t, srv, http.MethodGet, fmt.Sprintf("/api/v1/probe/inspect?peerId=%d", peerID), token, nil)
		if code != http.StatusOK || !inspResp.Success {
			t.Fatalf("probe/inspect failed: code=%d resp=%+v", code, inspResp)
		}
		data := inspResp.Data.(map[string]any)
		if data["nodeName"] != "sg-edge-01" || data["nodeRegion"] != "AP-SG" || data["ifName"] != "dn42_2001" {
			t.Fatalf("unexpected inspect metadata: %+v", data)
		}
		if !strings.Contains(data["birdOutput"].(string), "Established") {
			t.Fatalf("expected Established in birdOutput, got %+v", data["birdOutput"])
		}
		if !strings.Contains(data["wgOutput"].(string), "listening port") {
			t.Fatalf("expected wg show output in wgOutput, got %+v", data["wgOutput"])
		}
	}
}

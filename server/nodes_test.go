// 本文件包含 SSH 密钥工具接口与节点管理全部 10 个 HTTP 端点的集成测试.
package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"autopeer/deployer"
	"autopeer/sshclient"
)

type testSSHExec struct {
	writtenFiles map[string]string
}

func (e *testSSHExec) Run(_ context.Context, cmd string) (string, string, error) {
	switch {
	case strings.Contains(cmd, "BIRDSVC="):
		return "OS=Alpine Linux v3.21\nKERNEL=6.12.9-0-lts\nARCH=x86_64\nINIT=openrc\nBIRDSVC=bird\nCPU=AMD EPYC 7763\nCORES=2\nMEMKB=2097152\nDISKMB=20480\nBIRDVER=BIRD version 2.16.1\nWGVER=wireguard-tools v1.0.20210914\n", "", nil
	case cmd == "bird --version 2>&1":
		return "BIRD version 2.16.1", "", nil
	case cmd == "test -f /etc/bird/bird.conf":
		return "", "", nil
	default:
		return "ok", "", nil
	}
}

func (e *testSSHExec) WriteFile(remotePath string, data []byte, _ os.FileMode) error {
	if e.writtenFiles == nil {
		e.writtenFiles = make(map[string]string)
	}
	e.writtenFiles[remotePath] = string(data)
	return nil
}

func (e *testSSHExec) MkdirAll(_ string) error { return nil }
func (e *testSSHExec) Close() error            { return nil }

// TestSSHKeyUtilsAndNodesFullFlow 验证 SSH 密钥生成/校验以及节点列表、详情、添加、密码拦截、编辑、SSH 测试、BIRD 初始化与删除全流程.
func TestSSHKeyUtilsAndNodesFullFlow(t *testing.T) {
	srv := newTestServer(t, nil)
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)
	mockExec := &testSSHExec{}
	srv.SetDeployer(deployer.New(
		filepath.Join("..", "template", "bird"),
		[]string{"rpki1.dn42.us:8082"},
		func(_ context.Context, _ sshclient.ConnectConfig) (sshclient.Executor, error) {
			return mockExec, nil
		},
	))

	// 注册并验证管理员与普通用户邮箱后登录.
	registerAndVerifyUser(t, srv, mailCap, "nodeadmin", "AdminPassword123!", "admin@dn42.example")
	registerAndVerifyUser(t, srv, mailCap, "nodeuser", "UserPassword123!", "user@dn42.example")
	_, adminLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "nodeadmin",
		"password": "AdminPassword123!",
	})
	adminToken := adminLogin.Data.(map[string]any)["token"].(string)

	_, userLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "nodeuser",
		"password": "UserPassword123!",
	})
	userToken := userLogin.Data.(map[string]any)["token"].(string)

	// 1. 普通用户调用管理员工具接口应被 403 拒绝.
	code, _ := doJSONRequest(t, srv, http.MethodGet, "/api/v1/utils/sshKey/algorithms", userToken, nil)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for user accessing sshKey algorithms, got %d", code)
	}

	// 2. 管理员查询支持的 SSH 密钥算法并生成托管密钥.
	code, algoResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/utils/sshKey/algorithms", adminToken, nil)
	if code != http.StatusOK || algoResp.Data.(map[string]any)["defaultAlgorithm"] != "ed25519" {
		t.Fatalf("unexpected sshKey algorithms response: code=%d resp=%+v", code, algoResp)
	}

	code, genResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/utils/sshKey/generate", adminToken, map[string]any{
		"algorithm":     "ed25519",
		"comment":       "edge-hk",
		"saveAsManaged": true,
	})
	if code != http.StatusOK || !genResp.Success {
		t.Fatalf("managed ssh key generate failed: code=%d resp=%+v", code, genResp)
	}
	genData := genResp.Data.(map[string]any)
	sshKeyID := genData["sshKeyId"].(string)
	if sshKeyID == "" || genData["privateKey"] != nil {
		t.Fatalf("managed key response must contain sshKeyId and omit privateKey: %+v", genData)
	}

	// 3. 无状态生成并调用 validate 接口校验私钥.
	code, statelessResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/utils/sshKey/generate", adminToken, map[string]any{
		"algorithm":     "ecdsa",
		"curve":         "P256",
		"saveAsManaged": false,
	})
	if code != http.StatusOK || !statelessResp.Success {
		t.Fatalf("stateless ssh key generate failed: code=%d resp=%+v", code, statelessResp)
	}
	statelessPriv := statelessResp.Data.(map[string]any)["privateKey"].(string)

	code, valResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/utils/sshKey/validate", adminToken, map[string]any{
		"privateKey": statelessPriv,
	})
	if code != http.StatusOK || valResp.Data.(map[string]any)["valid"] != true {
		t.Fatalf("sshKey validate failed: code=%d resp=%+v", code, valResp)
	}

	// 导入私钥为托管密钥, 查询列表并删除未绑定密钥.
	code, importResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/utils/sshKey/import", adminToken, map[string]any{
		"privateKey": statelessPriv,
		"comment":    "imported-test",
	})
	if code != http.StatusOK || !importResp.Success {
		t.Fatalf("sshKey import failed: code=%d resp=%+v", code, importResp)
	}
	importedKeyID := importResp.Data.(map[string]any)["sshKeyId"].(string)

	code, keysResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/utils/sshKey/list", adminToken, nil)
	if code != http.StatusOK || len(keysResp.Data.(map[string]any)["keys"].([]any)) != 2 {
		t.Fatalf("sshKey list unexpected: code=%d resp=%+v", code, keysResp)
	}

	code, delKeyResp := doJSONRequest(t, srv, http.MethodDelete, "/api/v1/utils/sshKey/delete", adminToken, map[string]any{
		"sshKeyId": importedKeyID,
	})
	if code != http.StatusOK || !delKeyResp.Success {
		t.Fatalf("sshKey delete unbound key failed: code=%d resp=%+v", code, delKeyResp)
	}

	wgPub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	wgPriv := base64.StdEncoding.EncodeToString(make([]byte, 32))

	// 4. 添加节点时严禁传入 sshPassword.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/nodes/add", adminToken, map[string]any{
		"name":        "bad-node",
		"sshPassword": "forbidden",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 when sshPassword is provided, got %d", code)
	}

	// 5. 使用托管 sshKeyId 添加节点并自动初始化 BIRD 2.
	code, addResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/nodes/add", adminToken, map[string]any{
		"name":           "hk-edge-01",
		"region":         "AP-HK",
		"sshHost":        "203.0.113.10",
		"sshPort":        22,
		"sshUser":        "root",
		"sshKeyId":       sshKeyID,
		"dn42Asn":        "AS4242421234",
		"publicIpv4":     "203.0.113.10",
		"localDn42Ipv4":  "172.22.100.1",
		"localDn42Ipv6":  "fd42:4242:1234::1",
		"localLinkLocal": "fe80::1",
		"dn42OwnNetsV4":  []string{"172.22.100.0/24"},
		"dn42OwnNetsV6":  []string{"fd42:4242:1234::/48"},
		"intraNetsV4":    []string{"192.168.1.0/24"},
		"wgPubKey":       wgPub,
		"wgPrivKey":      wgPriv,
		"portRangeStart": 20000,
		"portRangeEnd":   29999,
		"maxPeers":       100,
	})
	if code != http.StatusOK || !addResp.Success {
		t.Fatalf("nodes/add failed: code=%d resp=%+v", code, addResp)
	}
	addData := addResp.Data.(map[string]any)
	nodeID := int64(addData["nodeId"].(float64))
	if addData["birdInitialized"] != true || len(mockExec.writtenFiles) != 10 {
		t.Fatalf("expected auto BIRD init to succeed and write 10 files: data=%+v files=%d", addData, len(mockExec.writtenFiles))
	}
	sysInfoMap := addData["systemInfo"].(map[string]any)
	if sysInfoMap["osDistro"] != "Alpine Linux v3.21" || sysInfoMap["initSystem"] != "openrc" || sysInfoMap["kernelVersion"] != "6.12.9-0-lts" {
		t.Fatalf("expected probed systemInfo in nodes/add response: %+v", sysInfoMap)
	}

	// 6. 公开访问 /nodes/list (不暴露 systemInfo)、管理员访问 /nodes/list 与 /nodes/getInfo 可见 systemInfo.
	code, listResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/nodes/list", "", nil)
	if code != http.StatusOK || len(listResp.Data.(map[string]any)["nodes"].([]any)) != 1 {
		t.Fatalf("public nodes/list failed: code=%d resp=%+v", code, listResp)
	}
	if listResp.Data.(map[string]any)["nodes"].([]any)[0].(map[string]any)["systemInfo"] != nil {
		t.Fatalf("public nodes/list must not leak systemInfo")
	}

	code, adminInfoResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/nodes/getInfo?nodeId=1", adminToken, nil)
	if code != http.StatusOK || adminInfoResp.Data.(map[string]any)["nodeInfo"].(map[string]any)["systemInfo"].(map[string]any)["initSystem"] != "openrc" {
		t.Fatalf("admin nodes/getInfo missing systemInfo: code=%d resp=%+v", code, adminInfoResp)
	}

	code, userInfoResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/nodes/getInfo?nodeId=1", userToken, nil)
	if code != http.StatusOK || !userInfoResp.Success {
		t.Fatalf("user nodes/getInfo failed: code=%d resp=%+v", code, userInfoResp)
	}
	userNodeInfo := userInfoResp.Data.(map[string]any)["nodeInfo"].(map[string]any)
	if userNodeInfo["wgPrivKey"] != nil || userNodeInfo["sshHost"] != nil || userNodeInfo["systemInfo"] != nil {
		t.Fatalf("regular user nodeInfo leaked sensitive fields: %+v", userNodeInfo)
	}

	// 7. 管理员编辑节点切换维护模式、修改 BIRD 参数 (RouterID/ASN/网段/RPKI) 并轮换为自定义私钥, 验证本地镜像精确替换并同步远端.
	code, editResp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/nodes/edit", adminToken, map[string]any{
		"nodeId":        nodeID,
		"status":        "maintenance",
		"maxPeers":      120,
		"routerId":      "172.22.100.99",
		"dn42Asn":       "AS4242425555",
		"dn42OwnNetsV4": []string{"172.22.100.0/24", "172.22.101.0/24"},
		"rpkiServers":   []string{"rpki2.dn42.us:8082"},
		"sshPrivateKey": statelessPriv,
	})
	if code != http.StatusOK || !editResp.Success {
		t.Fatalf("nodes/edit failed: code=%d resp=%+v", code, editResp)
	}
	editData := editResp.Data.(map[string]any)
	if editData["birdSynced"] != true {
		t.Fatalf("expected nodes/edit to sync changed BIRD configs: %+v", editData)
	}
	if !strings.Contains(mockExec.writtenFiles["/etc/bird/bird.conf"], "router id 172.22.100.99;") ||
		!strings.Contains(mockExec.writtenFiles["/etc/bird/dn42/defs.conf"], "define DN42_OWNAS       = 4242425555;") ||
		!strings.Contains(mockExec.writtenFiles["/etc/bird/dn42/static.conf"], "route 172.22.101.0/24 reject;") ||
		!strings.Contains(mockExec.writtenFiles["/etc/bird/dn42/rpki.conf"], `remote "rpki2.dn42.us" port 8082;`) {
		t.Fatalf("expected updated BIRD files on remote node after edit: bird=%q defs=%q", mockExec.writtenFiles["/etc/bird/bird.conf"], mockExec.writtenFiles["/etc/bird/dn42/defs.conf"])
	}

	// 8. 测试 SSH 连通性与手动 initBird.
	code, testResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/nodes/testSsh", adminToken, map[string]any{
		"nodeId": nodeID,
	})
	if code != http.StatusOK || !strings.Contains(testResp.Data.(map[string]any)["birdVersion"].(string), "2.16.1") {
		t.Fatalf("nodes/testSsh failed: code=%d resp=%+v", code, testResp)
	}

	code, initResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/nodes/initBird", adminToken, map[string]any{
		"nodeId": nodeID,
	})
	if code != http.StatusOK || initResp.Data.(map[string]any)["birdInitialized"] != true {
		t.Fatalf("nodes/initBird failed: code=%d resp=%+v", code, initResp)
	}

	// 9. 删除节点后确认列表清空, 且原托管 SSH Key 依然完好保留 (完全解耦).
	code, delResp := doJSONRequest(t, srv, http.MethodDelete, "/api/v1/nodes/delete", adminToken, map[string]any{
		"nodeId": nodeID,
	})
	if code != http.StatusOK || !delResp.Success {
		t.Fatalf("nodes/delete failed: code=%d resp=%+v", code, delResp)
	}
	_, listAfter := doJSONRequest(t, srv, http.MethodGet, "/api/v1/nodes/list", "", nil)
	if len(listAfter.Data.(map[string]any)["nodes"].([]any)) != 0 {
		t.Fatalf("expected 0 nodes after deletion: %+v", listAfter.Data)
	}

	code, keysAfterNodeDel := doJSONRequest(t, srv, http.MethodGet, "/api/v1/utils/sshKey/list", adminToken, nil)
	if code != http.StatusOK || len(keysAfterNodeDel.Data.(map[string]any)["keys"].([]any)) != 1 {
		t.Fatalf("expected managed ssh key to remain intact after node deletion: code=%d resp=%+v", code, keysAfterNodeDel)
	}

	// 10. 使用同一托管 SSH Key 创建新节点, 然后直接删除该 SSH Key: 应保留节点且自动清空其 SSH Key 配置.
	code, addSecondResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/nodes/add", adminToken, map[string]any{
		"name":           "sg-edge-02",
		"region":         "AP-SG",
		"sshHost":        "203.0.113.20",
		"sshPort":        22,
		"sshUser":        "root",
		"sshKeyId":       sshKeyID,
		"dn42Asn":        "AS4242421234",
		"publicIpv4":     "203.0.113.20",
		"localDn42Ipv4":  "172.22.100.2",
		"localDn42Ipv6":  "fd42:4242:1234::2",
		"localLinkLocal": "fe80::2",
		"wgPubKey":       wgPub,
		"wgPrivKey":      wgPriv,
		"portRangeStart": 20000,
		"portRangeEnd":   29999,
		"maxPeers":       100,
	})
	if code != http.StatusOK || !addSecondResp.Success {
		t.Fatalf("nodes/add reusing preserved sshKeyId failed: code=%d resp=%+v", code, addSecondResp)
	}
	secondNodeID := int64(addSecondResp.Data.(map[string]any)["nodeId"].(float64))

	code, delRefKeyResp := doJSONRequest(t, srv, http.MethodDelete, "/api/v1/utils/sshKey/delete", adminToken, map[string]any{
		"sshKeyId": sshKeyID,
	})
	if code != http.StatusOK || !delRefKeyResp.Success || int(delRefKeyResp.Data.(map[string]any)["detachedNodes"].(float64)) != 1 {
		t.Fatalf("deleting referenced sshKey failed: code=%d resp=%+v", code, delRefKeyResp)
	}

	// 确认节点仍然存在, 且其 sshKeyAlgo 与 sshPublicKey 均已置空.
	code, detachedNodeResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/nodes/getInfo?nodeId="+strings.TrimSpace(fmt.Sprintf("%d", secondNodeID)), adminToken, nil)
	if code != http.StatusOK || !detachedNodeResp.Success {
		t.Fatalf("expected node to remain intact after ssh key deletion: code=%d resp=%+v", code, detachedNodeResp)
	}
	detachedInfo := detachedNodeResp.Data.(map[string]any)["nodeInfo"].(map[string]any)
	if detachedInfo["sshKeyAlgo"] != "" || detachedInfo["sshPublicKey"] != "" {
		t.Fatalf("expected node ssh key config to be cleared after key deletion: %+v", detachedInfo)
	}

	// 未重新分配 SSH Key 前调用 testSsh 应返回明确错误.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/nodes/testSsh", adminToken, map[string]any{
		"nodeId": secondNodeID,
	})
	if code == http.StatusOK {
		t.Fatalf("expected testSsh to fail when node ssh key has been cleared")
	}
}

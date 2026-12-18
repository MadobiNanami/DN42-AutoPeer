// 本文件包含 SQLite 驱动的单元测试, 覆盖数据库自检、首用户自动提权、ASN 绑定冲突及账号注销级联清理.
package sqlite

import (
	"errors"
	"testing"
	"time"

	"autopeer/config"
	"autopeer/database"
)

// TestSQLiteLifecycleAndUserCRUD 验证 SQLite 初始化自检、用户注册、ASN 绑定以及级联注销全流程.
func TestSQLiteLifecycleAndUserCRUD(t *testing.T) {
	cfg := &config.Config{
		UserdataDir: t.TempDir(),
		Database: config.DatabaseConfig{
			Type:       "sqlite",
			SQLiteFile: "test.db",
		},
	}

	ctrl, err := database.NewController(cfg)
	if err != nil {
		t.Fatalf("初始化 SQLite 控制器失败: %v", err)
	}
	defer ctrl.Close()

	// 1. 第一个本地用户应自动为 admin 且 creator 为 system.
	first, err := ctrl.CreateLocalUser(&database.User{
		Username:     "admin01",
		PasswordHash: "hashed_pw_1",
		Email:        "admin@dn42.example",
	})
	if err != nil {
		t.Fatalf("创建首个用户失败: %v", err)
	}
	if first.Role != "admin" || first.Creator != "system" {
		t.Fatalf("首个用户角色或来源不符预期: role=%s creator=%s", first.Role, first.Creator)
	}

	// 2. 第二个本地用户应为普通 user 且 creator 为 register.
	second, err := ctrl.CreateLocalUser(&database.User{
		Username:     "peer01",
		PasswordHash: "hashed_pw_2",
		Email:        "peer01@dn42.example",
	})
	if err != nil {
		t.Fatalf("创建第二个用户失败: %v", err)
	}
	if second.Role != "user" || second.Creator != "register" {
		t.Fatalf("第二个用户角色或来源不符预期: role=%s creator=%s", second.Role, second.Creator)
	}

	// 3. 重复用户名应返回 ErrAlreadyExists, 重复邮箱 (大小写不敏感) 应返回 ErrEmailAlreadyExists.
	if _, err := ctrl.CreateLocalUser(&database.User{
		Username:     "peer01",
		PasswordHash: "hashed_pw_dup",
		Email:        "dup@dn42.example",
	}); !errors.Is(err, database.ErrAlreadyExists) {
		t.Fatalf("重复用户名预期返回 ErrAlreadyExists, 实际: %v", err)
	}
	if _, err := ctrl.CreateLocalUser(&database.User{
		Username:     "peer02",
		PasswordHash: "hashed_pw_dup_email",
		Email:        "ADMIN@dn42.example",
	}); !errors.Is(err, database.ErrEmailAlreadyExists) {
		t.Fatalf("重复邮箱预期返回 ErrEmailAlreadyExists, 实际: %v", err)
	}

	// 4. SQL 注入输入应在数据库执行前被控制器拦截.
	if _, err := ctrl.GetUserByUsername("admin' OR '1'='1"); err == nil {
		t.Fatalf("预期 SQL 注入用户名被拦截, 实际未拦截")
	}

	// 5. 绑定与冲突校验 ASN.
	if err := ctrl.UpsertUserASN(&database.UserASN{
		UserID:     first.ID,
		ASN:        4242421234,
		Mntner:     "ADMIN-MNT",
		VerifiedBy: "admin",
	}); err != nil {
		t.Fatalf("绑定 ASN 失败: %v", err)
	}
	if err := ctrl.UpsertUserASN(&database.UserASN{
		UserID:     second.ID,
		ASN:        4242421234,
		Mntner:     "OTHER-MNT",
		VerifiedBy: "kioubit_oauth",
	}); !errors.Is(err, database.ErrAlreadyExists) {
		t.Fatalf("重复绑定他人 ASN 预期返回 ErrAlreadyExists, 实际: %v", err)
	}

	asns, err := ctrl.ListUserASNs(first.ID)
	if err != nil || len(asns) != 1 || asns[0].ASN != 4242421234 {
		t.Fatalf("查询用户 ASN 列表不符合预期: asns=%+v err=%v", asns, err)
	}

	// 6. 更新邮箱与密码 (冲突邮箱应拦截).
	if err := ctrl.UpdateUser(second.ID, "ADMIN@dn42.example", ""); !errors.Is(err, database.ErrEmailAlreadyExists) {
		t.Fatalf("更新为他人已占用邮箱预期返回 ErrEmailAlreadyExists, 实际: %v", err)
	}
	if err := ctrl.UpdateUser(second.ID, "new_peer01@dn42.example", "new_hash"); err != nil {
		t.Fatalf("更新用户信息失败: %v", err)
	}
	updated, err := ctrl.GetUserByID(second.ID)
	if err != nil || updated.Email != "new_peer01@dn42.example" || updated.PasswordHash != "new_hash" {
		t.Fatalf("更新后的用户信息不匹配: %+v err=%v", updated, err)
	}

	// 7. 审计日志写入.
	if err := ctrl.CreateAuditLog(&database.AuditLog{
		UserID:     first.ID,
		Action:     "user.register",
		TargetType: "user",
		TargetID:   first.ID,
		Success:    true,
		Detail:     "ok",
	}); err != nil {
		t.Fatalf("写入审计日志失败: %v", err)
	}

	// 8. 删除用户并清理关联数据.
	if _, err := ctrl.DeleteUserAndRelatedData(first.ID); err != nil {
		t.Fatalf("注销用户失败: %v", err)
	}
	if _, err := ctrl.GetUserByID(first.ID); !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("注销后预期查无此用户, 实际: %v", err)
	}
	if _, err := ctrl.GetUserASNByASN(4242421234); !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("注销后关联 ASN 应一并删除, 实际: %v", err)
	}
}

// TestMultiASNSyncAndDeleteProtection 验证多 ASN 事务同步、冲突跳过、管理员绑定保留以及活跃 Peer 删除保护.
func TestMultiASNSyncAndDeleteProtection(t *testing.T) {
	cfg := &config.Config{
		UserdataDir: t.TempDir(),
		Database: config.DatabaseConfig{
			Type:       "sqlite",
			SQLiteFile: "multi_asn.db",
		},
	}

	ctrl, err := database.NewController(cfg)
	if err != nil {
		t.Fatalf("failed to init sqlite controller: %v", err)
	}
	defer ctrl.Close()

	u1, err := ctrl.CreateOAuthUser(&database.User{
		Username:      "oauth_u1",
		PasswordHash:  "hash1",
		Email:         "u1@dn42.example",
		OAuthProvider: "kioubit",
		OAuthSub:      "sub-u1",
	})
	if err != nil {
		t.Fatalf("failed to create u1: %v", err)
	}
	u2, err := ctrl.CreateOAuthUser(&database.User{
		Username:      "oauth_u2",
		PasswordHash:  "hash2",
		Email:         "u2@dn42.example",
		OAuthProvider: "kioubit",
		OAuthSub:      "sub-u2",
	})
	if err != nil {
		t.Fatalf("failed to create u2: %v", err)
	}

	// 1. 管理员为 u1 绑定一个固定 ASN, u2 占有一个冲突 ASN.
	if err := ctrl.UpsertUserASN(&database.UserASN{
		UserID:     u1.ID,
		ASN:        4242421000,
		Mntner:     "ADMIN-PINNED",
		VerifiedBy: "admin",
	}); err != nil {
		t.Fatalf("failed to bind admin ASN: %v", err)
	}
	if err := ctrl.UpsertUserASN(&database.UserASN{
		UserID:     u2.ID,
		ASN:        4242422000,
		Mntner:     "U2-MNT",
		VerifiedBy: "kioubit_oauth",
	}); err != nil {
		t.Fatalf("failed to bind u2 ASN: %v", err)
	}

	// 2. 初次 OAuth 同步: u1 获得 1001 和 1002, 2000 冲突被跳过.
	res1, err := ctrl.SyncOAuthASNs(u1.ID, "U1-MNT", "kioubit_oauth", []int64{4242421001, 4242421002, 4242422000})
	if err != nil {
		t.Fatalf("first sync failed: %v", err)
	}
	if len(res1.Added) != 2 || len(res1.Conflicts) != 1 || res1.Conflicts[0] != 4242422000 {
		t.Fatalf("unexpected first sync result: %+v", res1)
	}

	owned, err := ctrl.HasUserASN(u1.ID, 4242421001)
	if err != nil || !owned {
		t.Fatalf("expected u1 to own 4242421001, owned=%v err=%v", owned, err)
	}

	// 3. 二次 OAuth 同步: 1002 被移出 Maintainer, 新增 1003; admin 绑定的 1000 必须保留.
	res2, err := ctrl.SyncOAuthASNs(u1.ID, "U1-MNT-V2", "kioubit_oauth", []int64{4242421001, 4242421003})
	if err != nil {
		t.Fatalf("second sync failed: %v", err)
	}
	if len(res2.Added) != 1 || len(res2.Updated) != 1 || len(res2.Removed) != 1 || res2.Removed[0] != 4242421002 {
		t.Fatalf("unexpected second sync result: %+v", res2)
	}

	stillAdminOwned, _ := ctrl.HasUserASN(u1.ID, 4242421000)
	if !stillAdminOwned {
		t.Fatalf("admin-bound ASN 4242421000 must not be pruned by OAuth sync")
	}

	// 4. 删除无活跃 Peer 的 ASN 应成功.
	if err := ctrl.DeleteUserASN(u1.ID, 4242421003); err != nil {
		t.Fatalf("failed to unbind unused ASN: %v", err)
	}
	ownedAfterDel, _ := ctrl.HasUserASN(u1.ID, 4242421003)
	if ownedAfterDel {
		t.Fatalf("ASN 4242421003 should no longer be owned after delete")
	}
}

// TestNodeAndSSHKeyCRUD 验证托管 SSH 密钥绑定、节点创建/更新/密钥轮换、BIRD 状态更新与删除清理.
func TestNodeAndSSHKeyCRUD(t *testing.T) {
	cfg := &config.Config{
		UserdataDir: t.TempDir(),
		Database: config.DatabaseConfig{
			Type:       "sqlite",
			SQLiteFile: "nodes.db",
		},
	}
	ctrl, err := database.NewController(cfg)
	if err != nil {
		t.Fatalf("failed to init sqlite controller: %v", err)
	}
	defer ctrl.Close()

	k1, err := ctrl.CreateSSHKey(&database.SSHKey{
		KeyID:          "key-uuid-1",
		Algorithm:      "ed25519",
		Fingerprint:    "SHA256:abc",
		PublicKey:      "ssh-ed25519 AAAAtest1",
		PrivateKeyPath: "key-uuid-1.key",
		Comment:        "edge-1",
	})
	if err != nil || k1.ID == 0 {
		t.Fatalf("CreateSSHKey failed: k1=%+v err=%v", k1, err)
	}
	k2, err := ctrl.CreateSSHKey(&database.SSHKey{
		KeyID:          "key-uuid-2",
		Algorithm:      "ed25519",
		Fingerprint:    "SHA256:def",
		PublicKey:      "ssh-ed25519 AAAAtest2",
		PrivateKeyPath: "key-uuid-2.key",
	})
	if err != nil || k2.ID == 0 {
		t.Fatalf("CreateSSHKey k2 failed: %v", err)
	}

	node, err := ctrl.CreateNode(&database.Node{
		Name:           "hk-edge-01",
		Region:         "AP-HK",
		SSHHost:        "203.0.113.10",
		SSHPort:        22,
		SSHUser:        "root",
		SSHKeyPath:     k1.PrivateKeyPath,
		SSHKeyAlgo:     k1.Algorithm,
		SSHPublicKey:   k1.PublicKey,
		RouterID:       "172.22.100.1",
		DN42ASN:        4242421234,
		PublicIPv4:     "203.0.113.10",
		LocalDN42IPv4:  "172.22.100.1",
		LocalDN42IPv6:  "fd42:4242:1234::1",
		LocalLinkLocal: "fe80::1",
		DN42OwnNetsV4:  []string{"172.22.100.0/24"},
		DN42OwnNetsV6:  []string{"fd42:4242:1234::/48"},
		IntraNetsV4:    []string{"192.168.1.0/24"},
		RPKIServers:    []string{"rpki1.dn42.us:8082"},
		WGPublicKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		WGPrivateKey:   "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		PortRangeStart: 20000,
		PortRangeEnd:   29999,
		MaxPeers:       100,
		Status:         "online",
	}, k1.KeyID)
	if err != nil || node.ID == 0 {
		t.Fatalf("CreateNode failed: node=%+v err=%v", node, err)
	}

	// 节点与托管 SSH Key 完全解耦: 同一托管密钥允许被多个节点同时引用.
	dupNode := *node
	dupNode.Name = "hk-edge-02"
	node2, err := ctrl.CreateNode(&dupNode, k1.KeyID)
	if err != nil || node2.ID == 0 {
		t.Fatalf("expected reusing managed ssh key across nodes to succeed, got node2=%+v err=%v", node2, err)
	}

	// 切换节点 SSH Key 为 k2 时, 绝不删除原托管密钥 k1 (oldPath 为空).
	node.SSHKeyPath = k2.PrivateKeyPath
	node.SSHKeyAlgo = k2.Algorithm
	node.SSHPublicKey = k2.PublicKey
	node.Status = "maintenance"
	oldPath, err := ctrl.UpdateNode(node, k2.KeyID)
	if err != nil || oldPath != "" {
		t.Fatalf("UpdateNode managed key switch must not delete old managed key: oldPath=%q err=%v", oldPath, err)
	}

	if err := ctrl.UpdateNodeBirdInitialized(node.ID, true); err != nil {
		t.Fatalf("UpdateNodeBirdInitialized failed: %v", err)
	}
	loaded, err := ctrl.GetNodeByID(node.ID)
	if err != nil || !loaded.BirdInitialized || loaded.Status != "maintenance" || len(loaded.DN42OwnNetsV4) != 1 {
		t.Fatalf("GetNodeByID mismatch: loaded=%+v err=%v", loaded, err)
	}

	list, err := ctrl.ListNodes()
	if err != nil || len(list) != 2 {
		t.Fatalf("ListNodes unexpected: list=%+v err=%v", list, err)
	}

	// 删除节点 hk-edge-01 绝不删除其引用的托管密钥 k2 (delKeyPath 为空, k2 仍存在).
	delKeyPath, err := ctrl.DeleteNode(node.ID)
	if err != nil || delKeyPath != "" {
		t.Fatalf("DeleteNode must preserve managed ssh key: delKeyPath=%q err=%v", delKeyPath, err)
	}
	if _, err := ctrl.GetNodeByID(node.ID); !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after node deletion, got %v", err)
	}
	if _, err := ctrl.GetSSHKeyByKeyID(k2.KeyID); err != nil {
		t.Fatalf("expected managed ssh key k2 to survive node deletion: %v", err)
	}

	// 删除仍被 node2 引用的托管密钥 k1: 不删除 node2, 并将 node2 的 SSH Key 配置清空.
	removedKeyPath, detachedCount, err := ctrl.DeleteSSHKeyByKeyID(k1.KeyID)
	if err != nil || removedKeyPath != k1.PrivateKeyPath || detachedCount != 1 {
		t.Fatalf("DeleteSSHKeyByKeyID unexpected: path=%q detached=%d err=%v", removedKeyPath, detachedCount, err)
	}
	node2After, err := ctrl.GetNodeByID(node2.ID)
	if err != nil {
		t.Fatalf("expected node2 to survive ssh key deletion: %v", err)
	}
	if node2After.SSHKeyPath != "" || node2After.SSHKeyAlgo != "" || node2After.SSHPublicKey != "" {
		t.Fatalf("expected node2 ssh key fields to be cleared: %+v", node2After)
	}
}

// TestPeerPortAllocProbeAndAudit 验证 Peer 自动端口分配、冲突拦截、挂起释放端口、探针快照覆盖及审计日志分页.
func TestPeerPortAllocProbeAndAudit(t *testing.T) {
	cfg := &config.Config{
		UserdataDir: t.TempDir(),
		Database:    config.DatabaseConfig{Type: "sqlite", SQLiteFile: "ops.db"},
	}
	ctrl, err := database.NewController(cfg)
	if err != nil {
		t.Fatalf("init sqlite failed: %v", err)
	}
	defer ctrl.Close()

	u, _ := ctrl.CreateLocalUser(&database.User{Username: "opuser", PasswordHash: "h", Email: "op@dn42.example"})
	n, _ := ctrl.CreateNode(&database.Node{
		Name: "edge-01", Region: "AP-HK", SSHHost: "203.0.113.10", SSHPort: 22, SSHUser: "root",
		SSHKeyPath: "k.key", SSHKeyAlgo: "ed25519", SSHPublicKey: "ssh-ed25519 AAAA",
		RouterID: "172.22.100.1", DN42ASN: 4242421000, LocalDN42IPv4: "172.22.100.1",
		LocalDN42IPv6: "fd42:4242:1000::1", LocalLinkLocal: "fe80::1",
		WGPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", WGPrivateKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		PortRangeStart: 20000, PortRangeEnd: 20002, MaxPeers: 10, Status: "online",
	}, "")

	p1, err := ctrl.CreatePeer(&database.Peer{
		UserID: u.ID, NodeID: n.ID, ASN: 4242421234, PeerWGPubKey: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
		PeerIPv4: "172.22.100.2", PeerIPv6: "fd42:4242:1000::2", PeerLinkLocal: "fe80::2", MPBGP: true, ExtendedNextHop: true,
	})
	if err != nil || p1.LocalWGPort != 20000 || p1.IfName != "dn42_1234" || p1.IsPassed || p1.Status != "pending" {
		t.Fatalf("CreatePeer p1 unexpected: p1=%+v err=%v", p1, err)
	}

	// 未通过审核的 Peer 不应被僵尸清理扫描命中.
	oldTime := time.Now().UTC().Add(-40 * 24 * time.Hour)
	_ = ctrl.TouchPeerLastActive(p1.ID, oldTime)
	staleBeforePass, err := ctrl.ListStaleActivePeers(time.Now().UTC().Add(-30 * 24 * time.Hour))
	if err != nil || len(staleBeforePass) != 0 {
		t.Fatalf("expected 0 stale peers before pass, got %+v err=%v", staleBeforePass, err)
	}

	// 管理员审核通过后 is_passed=true 且状态变为 active.
	passedPort, err := ctrl.SetPeerPassed(p1.ID, true)
	if err != nil || passedPort != 20000 {
		t.Fatalf("SetPeerPassed failed: port=%d err=%v", passedPort, err)
	}
	p1Reloaded, err := ctrl.GetPeerByID(p1.ID)
	if err != nil || !p1Reloaded.IsPassed || p1Reloaded.Status != "active" {
		t.Fatalf("expected passed active peer, got %+v err=%v", p1Reloaded, err)
	}

	// 同节点 IP 冲突应返回 ErrPeerConflict.
	if _, err := ctrl.CreatePeer(&database.Peer{
		UserID: u.ID, NodeID: n.ID, ASN: 4242425678, PeerWGPubKey: "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=",
		PeerIPv4: "172.22.100.2",
	}); !errors.Is(err, database.ErrPeerConflict) {
		t.Fatalf("expected ErrPeerConflict, got %v", err)
	}

	// 挂起释放端口, 重新激活再次分配.
	port, err := ctrl.UpdatePeerStatus(p1.ID, "suspended")
	if err != nil || port != 0 {
		t.Fatalf("suspend peer failed: port=%d err=%v", port, err)
	}
	port, err = ctrl.UpdatePeerStatus(p1.ID, "active")
	if err != nil || port != 20000 {
		t.Fatalf("reactivate peer failed: port=%d err=%v", port, err)
	}

	// 僵尸 Peer 查询 (仅已通过审核且 active 的 Peer).
	_ = ctrl.TouchPeerLastActive(p1.ID, oldTime)
	stale, err := ctrl.ListStaleActivePeers(time.Now().UTC().Add(-30 * 24 * time.Hour))
	if err != nil || len(stale) != 1 {
		t.Fatalf("expected 1 stale peer, got %+v err=%v", stale, err)
	}

	// 探针快照写入与更新.
	now := time.Now().UTC()
	if err := ctrl.UpsertProbeSnapshot(&database.ProbeSnapshot{
		TargetType: "peer", TargetID: p1.ID, IsUp: true, BGPState: "Established", BGPImported: 42, WGHandshakeAt: &now,
	}); err != nil {
		t.Fatalf("UpsertProbeSnapshot failed: %v", err)
	}
	snaps, err := ctrl.ListProbeSnapshots("peer")
	if err != nil || len(snaps) != 1 || snaps[0].BGPImported != 42 {
		t.Fatalf("ListProbeSnapshots unexpected: %+v err=%v", snaps, err)
	}

	// 审计日志分页查询.
	_ = ctrl.CreateAuditLog(&database.AuditLog{UserID: u.ID, Action: "peer.create", TargetType: "peer", TargetID: p1.ID, Success: true})
	total, logs, err := ctrl.ListAuditLogs(1, 10, "peer")
	if err != nil || total != 1 || len(logs) != 1 {
		t.Fatalf("ListAuditLogs unexpected: total=%d logs=%+v err=%v", total, logs, err)
	}
}

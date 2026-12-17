// 本文件包含 SQLite 驱动的单元测试, 覆盖数据库自检、首用户自动提权、ASN 绑定冲突及账号注销级联清理.
package sqlite

import (
	"errors"
	"testing"

	"autopeer/config"
	"autopeer/database"
)

// TestSQLiteLifecycleAndUserCRUD 验证 SQLite 初始化自检、用户注册、ASN 绑定以及级联注销全流程.
// t: Go 测试上下文对象.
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

	// 3. 重复用户名应返回 ErrAlreadyExists.
	if _, err := ctrl.CreateLocalUser(&database.User{
		Username:     "peer01",
		PasswordHash: "hashed_pw_dup",
		Email:        "dup@dn42.example",
	}); !errors.Is(err, database.ErrAlreadyExists) {
		t.Fatalf("重复用户名预期返回 ErrAlreadyExists, 实际: %v", err)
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

	// 6. 更新邮箱与密码.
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
// t: Go 测试上下文对象.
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

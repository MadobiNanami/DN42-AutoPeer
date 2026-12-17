// 本文件包含 JWT 令牌签发、校验、吊销及 bcrypt 密码哈希的单元测试.
package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestTokenLifecycle 验证 JWT 签发、解析、篡改检测、单令牌吊销、用户级吊销与过期清理行为.
// t: Go 测试上下文对象.
func TestTokenLifecycle(t *testing.T) {
	tm := NewTokenManager("unit-test-secret-key-1234567890", time.Hour)

	token, exp, err := tm.GenerateToken(42, "alice", RoleUser)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}
	if exp.Before(time.Now()) {
		t.Fatalf("unexpected token expiration: %v", exp)
	}

	claims, err := tm.ParseAndValidate(token)
	if err != nil {
		t.Fatalf("failed to validate valid token: %v", err)
	}
	if claims.UserID != 42 || claims.Username != "alice" || claims.Role != RoleUser {
		t.Fatalf("claims mismatch: %+v", claims)
	}

	// 篡改令牌尾部应返回 ErrInvalidToken.
	if _, err := tm.ParseAndValidate(token + "tampered"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for tampered token, got: %v", err)
	}

	// 单令牌吊销.
	tm.RevokeToken(claims.JTI, claims.ExpireAt)
	if _, err := tm.ParseAndValidate(token); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked after revoke, got: %v", err)
	}

	// 用户级批量吊销.
	token2, _, err := tm.GenerateToken(42, "alice", RoleUser)
	if err != nil {
		t.Fatalf("failed to generate second token: %v", err)
	}
	tm.RevokeAllForUser(42)
	if _, err := tm.ParseAndValidate(token2); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("expected ErrTokenRevoked after user-level revoke, got: %v", err)
	}

	// 同秒内重新签发的新令牌应有效.
	token3, _, err := tm.GenerateToken(42, "alice", RoleUser)
	if err != nil {
		t.Fatalf("failed to generate third token: %v", err)
	}
	if _, err := tm.ParseAndValidate(token3); err != nil {
		t.Fatalf("newly issued token after revoke should be valid, got: %v", err)
	}

	// 后台清理器应安全运行并响应上下文取消.
	ctx, cancel := context.WithCancel(context.Background())
	tm.StartCleaner(ctx, 5*time.Millisecond)
	tm.PruneExpired()
	cancel()
}

// TestPasswordHashAndVerify 验证 bcrypt 加密、等时防枚举校验与随机占位哈希功能.
// t: Go 测试上下文对象.
func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("MySecret#2026")
	if err != nil {
		t.Fatalf("failed to hash password: %v", err)
	}
	if !VerifyPassword(hash, "MySecret#2026") {
		t.Fatalf("expected valid password to pass verification")
	}
	if VerifyPassword(hash, "WrongPassword") {
		t.Fatalf("expected wrong password to fail verification")
	}
	if VerifyPassword("", "AnyPassword") {
		t.Fatalf("expected empty hash to fail verification")
	}

	placeholder, err := GenerateRandomPlaceholderHash()
	if err != nil || placeholder == "" {
		t.Fatalf("failed to generate placeholder hash: %v", err)
	}
}

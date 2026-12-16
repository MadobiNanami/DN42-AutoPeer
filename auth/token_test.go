// 本文件包含 JWT 令牌签发、校验、吊销及 bcrypt 密码哈希的单元测试.
package auth

import (
	"errors"
	"testing"
	"time"
)

// TestTokenLifecycle 验证 JWT 签发、解析、篡改检测、单令牌吊销与用户级吊销行为.
// t: Go 测试上下文对象.
func TestTokenLifecycle(t *testing.T) {
	tm := NewTokenManager("unit-test-secret-key-1234567890", time.Hour)

	token, exp, err := tm.GenerateToken(42, "alice", RoleUser)
	if err != nil {
		t.Fatalf("签发令牌失败: %v", err)
	}
	if exp.Before(time.Now()) {
		t.Fatalf("令牌过期时间异常: %v", exp)
	}

	claims, err := tm.ParseAndValidate(token)
	if err != nil {
		t.Fatalf("校验合法令牌失败: %v", err)
	}
	if claims.UserID != 42 || claims.Username != "alice" || claims.Role != RoleUser {
		t.Fatalf("解析出的载荷不匹配: %+v", claims)
	}

	// 篡改令牌尾部应返回 ErrInvalidToken.
	if _, err := tm.ParseAndValidate(token + "tampered"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("篡改令牌预期返回 ErrInvalidToken, 实际: %v", err)
	}

	// 单令牌吊销.
	tm.RevokeToken(claims.JTI, claims.ExpireAt)
	if _, err := tm.ParseAndValidate(token); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("吊销后预期返回 ErrTokenRevoked, 实际: %v", err)
	}

	// 用户级批量吊销.
	token2, _, err := tm.GenerateToken(42, "alice", RoleUser)
	if err != nil {
		t.Fatalf("签发第二个令牌失败: %v", err)
	}
	tm.RevokeAllForUser(42)
	if _, err := tm.ParseAndValidate(token2); !errors.Is(err, ErrTokenRevoked) {
		t.Fatalf("用户级吊销后预期返回 ErrTokenRevoked, 实际: %v", err)
	}

	// 同秒内重新签发的新令牌应有效.
	token3, _, err := tm.GenerateToken(42, "alice", RoleUser)
	if err != nil {
		t.Fatalf("重新签发令牌失败: %v", err)
	}
	if _, err := tm.ParseAndValidate(token3); err != nil {
		t.Fatalf("吊销后新签发的令牌应有效, 实际报错: %v", err)
	}
}

// TestPasswordHashAndVerify 验证 bcrypt 加密、校验与随机占位哈希功能.
// t: Go 测试上下文对象.
func TestPasswordHashAndVerify(t *testing.T) {
	hash, err := HashPassword("MySecret#2026")
	if err != nil {
		t.Fatalf("密码哈希失败: %v", err)
	}
	if !VerifyPassword(hash, "MySecret#2026") {
		t.Fatalf("正确密码校验失败")
	}
	if VerifyPassword(hash, "WrongPassword") {
		t.Fatalf("错误密码不应校验通过")
	}

	placeholder, err := GenerateRandomPlaceholderHash()
	if err != nil || placeholder == "" {
		t.Fatalf("生成随机占位密码失败: %v", err)
	}
}

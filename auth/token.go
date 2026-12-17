// 本文件实现 HS256 JWT 令牌签发、校验、后台吊销清理以及防时序攻击的 bcrypt 密码哈希工具.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const maxFutureSkewSeconds = 60

var (
	// ErrInvalidToken 表示令牌格式非法、签名无效或签发时间异常.
	ErrInvalidToken = errors.New("invalid token")
	// ErrTokenExpired 表示令牌已过期.
	ErrTokenExpired = errors.New("token expired")
	// ErrTokenRevoked 表示令牌已被注销或吊销.
	ErrTokenRevoked = errors.New("token revoked")

	dummyHashOnce sync.Once
	dummyHash     []byte
)

// Claims JWT 令牌载荷声明结构.
type Claims struct {
	JTI        string `json:"jti"`
	UserID     int64  `json:"userId"`
	Username   string `json:"username"`
	Role       Role   `json:"role"`
	IssuedAt   int64  `json:"iat"`
	IssuedAtNs int64  `json:"iatNs"`
	ExpireAt   int64  `json:"exp"`
}

// TokenManager 管理 JWT 令牌签发、验证与带过期回收的内存吊销表.
type TokenManager struct {
	secret        []byte
	ttl           time.Duration
	mu            sync.RWMutex
	revokedJTIs   map[string]int64
	revokedBefore map[int64]int64
}

// NewTokenManager 创建 JWT 令牌管理器实例.
// secret: HS256 签名密钥; ttl: 令牌有效期时长.
func NewTokenManager(secret string, ttl time.Duration) *TokenManager {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	return &TokenManager{
		secret:        []byte(secret),
		ttl:           ttl,
		revokedJTIs:   make(map[string]int64),
		revokedBefore: make(map[int64]int64),
	}
}

// StartCleaner 启动后台定时协程清理已过期的吊销记录, 防止长期运行内存无限增长.
// ctx: 控制清理协程退出的上下文; interval: 清理周期 (小于等于 0 时默认 10 分钟).
func (tm *TokenManager) StartCleaner(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 10 * time.Minute
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				tm.PruneExpired()
			}
		}
	}()
}

// PruneExpired 立即清理已过期的单令牌吊销条目以及超过令牌有效期上限的用户级吊销时间戳.
func (tm *TokenManager) PruneExpired() {
	now := time.Now().UTC()
	nowUnix := now.Unix()
	cutoffLimit := now.Add(-tm.ttl - time.Minute).UnixNano()

	tm.mu.Lock()
	defer tm.mu.Unlock()
	for jti, exp := range tm.revokedJTIs {
		if exp <= nowUnix {
			delete(tm.revokedJTIs, jti)
		}
	}
	for uid, revokedAtNs := range tm.revokedBefore {
		if revokedAtNs < cutoffLimit {
			delete(tm.revokedBefore, uid)
		}
	}
}

// GenerateToken 为指定用户签发新的 HS256 JWT 令牌及过期时间.
// userID: 用户唯一 ID; username: 用户名; role: 用户当前角色.
func (tm *TokenManager) GenerateToken(userID int64, username string, role Role) (string, time.Time, error) {
	if userID <= 0 {
		return "", time.Time{}, errors.New("invalid user id for token generation")
	}

	jtiBytes := make([]byte, 16)
	if _, err := rand.Read(jtiBytes); err != nil {
		return "", time.Time{}, fmt.Errorf("failed to generate token id: %w", err)
	}

	now := time.Now().UTC()
	exp := now.Add(tm.ttl)
	claims := Claims{
		JTI:        hex.EncodeToString(jtiBytes),
		UserID:     userID,
		Username:   username,
		Role:       role,
		IssuedAt:   now.Unix(),
		IssuedAtNs: now.UnixNano(),
		ExpireAt:   exp.Unix(),
	}

	headerJSON := `{"alg":"HS256","typ":"JWT"}`
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to marshal token claims: %w", err)
	}

	enc := base64.RawURLEncoding
	unsigned := enc.EncodeToString([]byte(headerJSON)) + "." + enc.EncodeToString(payloadJSON)

	mac := hmac.New(sha256.New, tm.secret)
	_, _ = mac.Write([]byte(unsigned))
	sig := enc.EncodeToString(mac.Sum(nil))

	return unsigned + "." + sig, exp, nil
}

// ParseAndValidate 解析并校验 JWT 令牌签名、头部类型、签发时间、有效期与吊销状态.
// tokenStr: 待校验的 JWT 字符串.
func (tm *TokenManager) ParseAndValidate(tokenStr string) (*Claims, error) {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidToken
	}

	enc := base64.RawURLEncoding
	headerBytes, err := enc.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil || header.Alg != "HS256" || (header.Typ != "" && header.Typ != "JWT") {
		return nil, ErrInvalidToken
	}

	unsigned := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, tm.secret)
	_, _ = mac.Write([]byte(unsigned))
	expectedSig := mac.Sum(nil)

	actualSig, err := enc.DecodeString(parts[2])
	if err != nil || !hmac.Equal(expectedSig, actualSig) {
		return nil, ErrInvalidToken
	}

	payloadBytes, err := enc.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidToken
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, ErrInvalidToken
	}
	if claims.UserID <= 0 || claims.JTI == "" {
		return nil, ErrInvalidToken
	}

	nowUnix := time.Now().UTC().Unix()
	if claims.IssuedAt > nowUnix+maxFutureSkewSeconds {
		return nil, ErrInvalidToken
	}
	if nowUnix >= claims.ExpireAt {
		return nil, ErrTokenExpired
	}

	tm.mu.RLock()
	_, jtiRevoked := tm.revokedJTIs[claims.JTI]
	cutoff, hasCutoff := tm.revokedBefore[claims.UserID]
	tm.mu.RUnlock()

	if jtiRevoked || (hasCutoff && claims.IssuedAtNs <= cutoff) {
		return nil, ErrTokenRevoked
	}

	return &claims, nil
}

// RevokeToken 将单个令牌标识加入吊销列表并清理已过期条目.
// jti: 令牌唯一标识; expireAtUnix: 该令牌的过期 Unix 时间戳.
func (tm *TokenManager) RevokeToken(jti string, expireAtUnix int64) {
	nowUnix := time.Now().UTC().Unix()
	tm.mu.Lock()
	defer tm.mu.Unlock()
	for k, exp := range tm.revokedJTIs {
		if exp <= nowUnix {
			delete(tm.revokedJTIs, k)
		}
	}
	if jti != "" && expireAtUnix > nowUnix {
		tm.revokedJTIs[jti] = expireAtUnix
	}
}

// RevokeAllForUser 吊销指定用户在当前时刻及之前签发的所有令牌.
// userID: 目标用户 ID.
func (tm *TokenManager) RevokeAllForUser(userID int64) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.revokedBefore[userID] = time.Now().UTC().UnixNano()
}

// HashPassword 使用 bcrypt 对明文密码进行单向哈希加密.
// password: 待加密的明文密码.
func HashPassword(password string) (string, error) {
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("failed to hash password: %w", err)
	}
	return string(hashed), nil
}

// VerifyPassword 校验明文密码是否与存储的 bcrypt 哈希值匹配; 当 hash 为空时仍执行等时虚拟校验以防止用户名时序枚举.
// hash: 数据库中存储的密码哈希 (为空时执行虚拟哈希比对并返回 false); password: 用户提交的明文密码.
func VerifyPassword(hash, password string) bool {
	if hash == "" {
		dummyHashOnce.Do(func() {
			h, err := bcrypt.GenerateFromPassword([]byte("autopeer-dummy-timing-guard"), bcrypt.DefaultCost)
			if err == nil {
				dummyHash = h
			}
		})
		if len(dummyHash) > 0 {
			_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(password))
		}
		return false
	}
	if password == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// GenerateRandomPlaceholderHash 为 OAuth 自动创建的用户生成随机不可猜测的占位密码哈希.
func GenerateRandomPlaceholderHash() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("failed to generate random placeholder password: %w", err)
	}
	return HashPassword(hex.EncodeToString(buf))
}

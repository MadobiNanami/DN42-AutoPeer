// 本文件实现注册邮箱验证码与 DN42 ASN 绑定验证 (E-Mail / PGP) 的一次性挑战码存储与防暴力破解控制.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
)

const (
	defaultChallengeTTL = 15 * time.Minute
	defaultMaxAttempts  = 5
)

var (
	// ErrChallengeNotFound 表示挑战记录不存在或已过期.
	ErrChallengeNotFound = errors.New("verification challenge not found or expired")
	// ErrChallengeMismatch 表示提交的验证码与记录不匹配.
	ErrChallengeMismatch = errors.New("invalid verification code")
	// ErrChallengeLocked 表示验证码输错次数过多已失效.
	ErrChallengeLocked = errors.New("too many failed verification attempts; please request a new code")
	// ErrResendTooFrequent 表示重发验证码过于频繁.
	ErrResendTooFrequent = errors.New("verification code was sent recently; please wait before requesting another")
)

// RegisterCodeChallenge 记录单个用户的注册邮箱验证挑战.
type RegisterCodeChallenge struct {
	UserID    int64
	Email     string
	Code      string
	CreatedAt time.Time
	ExpiresAt time.Time
	Attempts  int
}

// EmailChangeChallenge 记录单个用户的修改邮箱验证挑战.
type EmailChangeChallenge struct {
	UserID    int64
	NewEmail  string
	Code      string
	CreatedAt time.Time
	ExpiresAt time.Time
	Attempts  int
}

// ASNChallenge 记录单次 DN42 ASN 归属验证挑战 (支持 email 验证码与 pgp 签名挑战).
type ASNChallenge struct {
	ID              string
	UserID          int64
	ASN             int64
	Method          string // "email" | "pgp"
	Mntner          string
	Email           string
	Code            string
	ChallengeText   string
	PGPFingerprints []string
	PGPPublicKeys   []string
	CreatedAt       time.Time
	ExpiresAt       time.Time
	Attempts        int
}

// ChallengeStore 线程安全地管理注册邮箱验证码、修改邮箱验证码与 ASN 绑定挑战的生命周期.
type ChallengeStore struct {
	mu               sync.Mutex
	ttl              time.Duration
	resendCooldown   time.Duration
	registerCodes    map[int64]*RegisterCodeChallenge
	emailChangeCodes map[int64]*EmailChangeChallenge
	asnChallenges    map[string]*ASNChallenge
}

// NewChallengeStore 创建挑战码存储实例 (默认有效期 15 分钟, 重发冷却 60 秒).
func NewChallengeStore() *ChallengeStore {
	return &ChallengeStore{
		ttl:              defaultChallengeTTL,
		resendCooldown:   60 * time.Second,
		registerCodes:    make(map[int64]*RegisterCodeChallenge),
		emailChangeCodes: make(map[int64]*EmailChangeChallenge),
		asnChallenges:    make(map[string]*ASNChallenge),
	}
}

// SetResendCooldown 调整重发冷却间隔 (单元测试可设为 0).
func (cs *ChallengeStore) SetResendCooldown(d time.Duration) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.resendCooldown = d
}

// GetTTLMinutes 返回当前验证码有效期 (分钟).
func (cs *ChallengeStore) GetTTLMinutes() int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	m := int(cs.ttl / time.Minute)
	if m <= 0 {
		return 15
	}
	return m
}

// GenerateNumericCode 使用加密安全随机数生成 6 位数字验证码.
func GenerateNumericCode() (string, error) {
	max := big.NewInt(1000000)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", fmt.Errorf("failed to generate verification code: %w", err)
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

// CreateRegisterCode 为指定用户生成或刷新注册邮箱验证码, 受重发冷却时间保护.
func (cs *ChallengeStore) CreateRegisterCode(userID int64, email string, enforceCooldown bool) (*RegisterCodeChallenge, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	now := time.Now().UTC()
	cs.pruneLocked(now)

	if enforceCooldown && cs.resendCooldown > 0 {
		if existing, ok := cs.registerCodes[userID]; ok && now.Sub(existing.CreatedAt) < cs.resendCooldown {
			return nil, ErrResendTooFrequent
		}
	}

	code, err := GenerateNumericCode()
	if err != nil {
		return nil, err
	}
	ch := &RegisterCodeChallenge{
		UserID:    userID,
		Email:     strings.TrimSpace(email),
		Code:      code,
		CreatedAt: now,
		ExpiresAt: now.Add(cs.ttl),
	}
	cs.registerCodes[userID] = ch
	copied := *ch
	return &copied, nil
}

// VerifyRegisterCode 校验并一次性消费指定用户的注册邮箱验证码.
func (cs *ChallengeStore) VerifyRegisterCode(userID int64, code string) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	now := time.Now().UTC()
	cs.pruneLocked(now)

	ch, ok := cs.registerCodes[userID]
	if !ok || now.After(ch.ExpiresAt) {
		delete(cs.registerCodes, userID)
		return ErrChallengeNotFound
	}

	trimmed := strings.TrimSpace(code)
	if subtle.ConstantTimeCompare([]byte(ch.Code), []byte(trimmed)) != 1 {
		ch.Attempts++
		if ch.Attempts >= defaultMaxAttempts {
			delete(cs.registerCodes, userID)
			return ErrChallengeLocked
		}
		return ErrChallengeMismatch
	}

	delete(cs.registerCodes, userID)
	return nil
}

// CreateEmailChangeCode 为指定用户生成或刷新修改邮箱的 6 位验证码, 受重发冷却时间保护.
func (cs *ChallengeStore) CreateEmailChangeCode(userID int64, newEmail string, enforceCooldown bool) (*EmailChangeChallenge, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	now := time.Now().UTC()
	cs.pruneLocked(now)

	if enforceCooldown && cs.resendCooldown > 0 {
		if existing, ok := cs.emailChangeCodes[userID]; ok && now.Sub(existing.CreatedAt) < cs.resendCooldown {
			return nil, ErrResendTooFrequent
		}
	}

	code, err := GenerateNumericCode()
	if err != nil {
		return nil, err
	}
	ch := &EmailChangeChallenge{
		UserID:    userID,
		NewEmail:  strings.TrimSpace(newEmail),
		Code:      code,
		CreatedAt: now,
		ExpiresAt: now.Add(cs.ttl),
	}
	cs.emailChangeCodes[userID] = ch
	copied := *ch
	return &copied, nil
}

// CancelEmailChangeCode 撤销指定用户的待验证修改邮箱挑战 (用于邮件发送失败时释放冷却限制).
func (cs *ChallengeStore) CancelEmailChangeCode(userID int64) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	delete(cs.emailChangeCodes, userID)
}

// VerifyEmailChangeCode 校验并一次性消费指定用户的新邮箱验证码, 同时校验目标新邮箱完全一致.
func (cs *ChallengeStore) VerifyEmailChangeCode(userID int64, newEmail, code string) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	now := time.Now().UTC()
	cs.pruneLocked(now)

	ch, ok := cs.emailChangeCodes[userID]
	if !ok || now.After(ch.ExpiresAt) || !strings.EqualFold(ch.NewEmail, strings.TrimSpace(newEmail)) {
		return ErrChallengeNotFound
	}

	trimmed := strings.TrimSpace(code)
	if subtle.ConstantTimeCompare([]byte(ch.Code), []byte(trimmed)) != 1 {
		ch.Attempts++
		if ch.Attempts >= defaultMaxAttempts {
			delete(cs.emailChangeCodes, userID)
			return ErrChallengeLocked
		}
		return ErrChallengeMismatch
	}

	delete(cs.emailChangeCodes, userID)
	return nil
}

// CreateASNEmailChallenge 创建 DN42 ASN 邮箱验证码验证挑战.
func (cs *ChallengeStore) CreateASNEmailChallenge(userID, asn int64, mntner, targetEmail string) (*ASNChallenge, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	now := time.Now().UTC()
	cs.pruneLocked(now)

	code, err := GenerateNumericCode()
	if err != nil {
		return nil, err
	}
	ch := &ASNChallenge{
		ID:        uuid.NewString(),
		UserID:    userID,
		ASN:       asn,
		Method:    "email",
		Mntner:    strings.TrimSpace(mntner),
		Email:     strings.TrimSpace(targetEmail),
		Code:      code,
		CreatedAt: now,
		ExpiresAt: now.Add(cs.ttl),
	}
	cs.asnChallenges[ch.ID] = ch
	copied := *ch
	return &copied, nil
}

// VerifyASNEmailChallenge 校验并一次性消费 ASN 邮箱验证码挑战.
func (cs *ChallengeStore) VerifyASNEmailChallenge(challengeID string, userID, asn int64, code string) (*ASNChallenge, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	now := time.Now().UTC()
	cs.pruneLocked(now)

	ch, ok := cs.asnChallenges[strings.TrimSpace(challengeID)]
	if !ok || now.After(ch.ExpiresAt) || ch.Method != "email" || ch.UserID != userID || ch.ASN != asn {
		return nil, ErrChallengeNotFound
	}

	if subtle.ConstantTimeCompare([]byte(ch.Code), []byte(strings.TrimSpace(code))) != 1 {
		ch.Attempts++
		if ch.Attempts >= defaultMaxAttempts {
			delete(cs.asnChallenges, ch.ID)
			return nil, ErrChallengeLocked
		}
		return nil, ErrChallengeMismatch
	}

	delete(cs.asnChallenges, ch.ID)
	copied := *ch
	return &copied, nil
}

// CreateASNPGPChallenge 创建 DN42 ASN PGP 签名验证挑战并返回待签名的明文挑战字符串.
func (cs *ChallengeStore) CreateASNPGPChallenge(userID, asn int64, username, mntner string, fingerprints, publicKeys []string) (*ASNChallenge, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	now := time.Now().UTC()
	cs.pruneLocked(now)

	nonceBytes := make([]byte, 16)
	if _, err := rand.Read(nonceBytes); err != nil {
		return nil, fmt.Errorf("failed to generate PGP challenge nonce: %w", err)
	}
	nonce := hex.EncodeToString(nonceBytes)

	challengeText := fmt.Sprintf(
		"DN42-AutoPeer ASN Verification\nASN: AS%d\nUsername: %s\nChallenge: %s\nIssued-At: %s",
		asn, username, nonce, now.Format(time.RFC3339),
	)

	ch := &ASNChallenge{
		ID:              uuid.NewString(),
		UserID:          userID,
		ASN:             asn,
		Method:          "pgp",
		Mntner:          strings.TrimSpace(mntner),
		ChallengeText:   challengeText,
		PGPFingerprints: append([]string(nil), fingerprints...),
		PGPPublicKeys:   append([]string(nil), publicKeys...),
		CreatedAt:       now,
		ExpiresAt:       now.Add(cs.ttl),
	}
	cs.asnChallenges[ch.ID] = ch
	copied := *ch
	return &copied, nil
}

// GetASNPGPChallenge 读取并校验 PGP 挑战归属与有效期 (校验签名通过后再由 ConsumeASNChallenge 消费).
func (cs *ChallengeStore) GetASNPGPChallenge(challengeID string, userID, asn int64) (*ASNChallenge, error) {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	now := time.Now().UTC()
	cs.pruneLocked(now)

	ch, ok := cs.asnChallenges[strings.TrimSpace(challengeID)]
	if !ok || now.After(ch.ExpiresAt) || ch.Method != "pgp" || ch.UserID != userID || ch.ASN != asn {
		return nil, ErrChallengeNotFound
	}
	copied := *ch
	copied.PGPFingerprints = append([]string(nil), ch.PGPFingerprints...)
	copied.PGPPublicKeys = append([]string(nil), ch.PGPPublicKeys...)
	return &copied, nil
}

// RecordASNChallengeFailure 记录一次 PGP 签名验证失败并在达到上限时销毁挑战.
func (cs *ChallengeStore) RecordASNChallengeFailure(challengeID string) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	ch, ok := cs.asnChallenges[strings.TrimSpace(challengeID)]
	if !ok {
		return ErrChallengeNotFound
	}
	ch.Attempts++
	if ch.Attempts >= defaultMaxAttempts {
		delete(cs.asnChallenges, ch.ID)
		return ErrChallengeLocked
	}
	return nil
}

// ConsumeASNChallenge 在验证成功后一次性销毁挑战记录防止重放.
func (cs *ChallengeStore) ConsumeASNChallenge(challengeID string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	delete(cs.asnChallenges, strings.TrimSpace(challengeID))
}

func (cs *ChallengeStore) pruneLocked(now time.Time) {
	for uid, ch := range cs.registerCodes {
		if now.After(ch.ExpiresAt) {
			delete(cs.registerCodes, uid)
		}
	}
	for uid, ch := range cs.emailChangeCodes {
		if now.After(ch.ExpiresAt) {
			delete(cs.emailChangeCodes, uid)
		}
	}
	for id, ch := range cs.asnChallenges {
		if now.After(ch.ExpiresAt) {
			delete(cs.asnChallenges, id)
		}
	}
}

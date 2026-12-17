// 本文件定义可扩展的 OAuth2 提供商接口、提供商注册表、授权码防重放以及 Kioubit DN42 OAuth2 客户端实现.
package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"autopeer/config"
	"autopeer/security"
)

const (
	// ProviderKioubit Kioubit DN42 OAuth2 提供商标准标识.
	ProviderKioubit = "kioubit"
	codeReplayTTL   = 10 * time.Minute
)

// OAuthUserInfo 从 OAuth2 提供商解析出的标准化 DN42 身份与 ASN 数据.
type OAuthUserInfo struct {
	Provider string
	Sub      string
	Username string
	Email    string
	Mntner   string
	ASNs     []int64
}

// OAuthProvider 定义所有 OAuth2 身份源必须实现的统一接口, 便于后期扩展多源登录.
type OAuthProvider interface {
	Name() string
	ExchangeAndFetch(ctx context.Context, code string) (*OAuthUserInfo, error)
	FetchUserInfo(ctx context.Context, accessToken string) (*OAuthUserInfo, error)
}

// OAuthRegistry 管理已注册的多源 OAuth2 提供商并提供授权码一次性防重放保护.
type OAuthRegistry struct {
	mu           sync.RWMutex
	providers    map[string]OAuthProvider
	defaultName  string
	consumedMu   sync.Mutex
	consumedCode map[string]time.Time
}

// NewOAuthRegistry 创建 OAuth2 提供商注册表.
// defaultProvider: 默认提供商标识 (为空时默认使用 "kioubit").
func NewOAuthRegistry(defaultProvider string) *OAuthRegistry {
	name := strings.ToLower(strings.TrimSpace(defaultProvider))
	if name == "" {
		name = ProviderKioubit
	}
	return &OAuthRegistry{
		providers:    make(map[string]OAuthProvider),
		defaultName:  name,
		consumedCode: make(map[string]time.Time),
	}
}

// Register 向注册表挂载一个 OAuth2 提供商实现.
// provider: 实现了 OAuthProvider 接口的客户端实例.
func (r *OAuthRegistry) Register(provider OAuthProvider) {
	if provider == nil {
		return
	}
	name := strings.ToLower(strings.TrimSpace(provider.Name()))
	if name == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providers[name] = provider
}

// Get 根据名称获取已注册的 OAuth2 提供商; 当 name 为空时返回默认提供商.
// name: 目标提供商名称 (可选).
func (r *OAuthRegistry) Get(name string) (OAuthProvider, error) {
	key := strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		key = r.defaultName
	}
	r.mu.RLock()
	p, ok := r.providers[key]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unsupported oauth provider: %s", key)
	}
	return p, nil
}

// ConsumeCode 校验并标记某 OAuth 授权码已被消费, 防止回调授权码在有效期内被重放攻击.
// provider: 提供商名称; code: 回调授权码.
func (r *OAuthRegistry) ConsumeCode(provider, code string) error {
	key := strings.ToLower(strings.TrimSpace(provider)) + ":" + code
	now := time.Now().UTC()

	r.consumedMu.Lock()
	defer r.consumedMu.Unlock()
	for k, exp := range r.consumedCode {
		if now.After(exp) {
			delete(r.consumedCode, k)
		}
	}
	if _, exists := r.consumedCode[key]; exists {
		return errors.New("oauth authorization code has already been used")
	}
	r.consumedCode[key] = now.Add(codeReplayTTL)
	return nil
}

// KioubitClient 封装与 Kioubit DN42 OAuth2 服务的通信逻辑.
type KioubitClient struct {
	cfg        config.KioubitOAuthConfig
	httpClient *http.Client
}

// NewKioubitClient 创建 Kioubit DN42 OAuth2 客户端实例.
// cfg: Kioubit OAuth2 接入配置; httpClient: 可选的自定义 HTTP 客户端 (传入 nil 则使用默认超时客户端).
func NewKioubitClient(cfg config.KioubitOAuthConfig, httpClient *http.Client) *KioubitClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &KioubitClient{
		cfg:        cfg,
		httpClient: httpClient,
	}
}

// Name 返回当前 OAuth2 提供商标识 ("kioubit").
func (c *KioubitClient) Name() string {
	return ProviderKioubit
}

// ExchangeAndFetch 使用 OAuth2 回调授权码换取访问令牌并拉取用户身份与 ASN 列表, 同时兼容合并 id_token 声明.
// ctx: 请求上下文; code: OAuth2 授权回调码.
func (c *KioubitClient) ExchangeAndFetch(ctx context.Context, code string) (*OAuthUserInfo, error) {
	if c.cfg.ClientID == "" || c.cfg.ClientSecret == "" {
		return nil, errors.New("kioubit oauth2 clientId or clientSecret is not configured")
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_secret", c.cfg.ClientSecret)
	if c.cfg.RedirectURI != "" {
		form.Set("redirect_uri", c.cfg.RedirectURI)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, fmt.Errorf("failed to build oauth token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oauth token request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("failed to read oauth token response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("oauth token endpoint returned status %d", resp.StatusCode)
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		IDToken     string `json:"id_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("failed to parse oauth token response: %w", err)
	}
	if tokenResp.Error != "" {
		return nil, fmt.Errorf("oauth authorization failed: %s", tokenResp.Error)
	}
	if tokenResp.AccessToken == "" {
		return nil, errors.New("oauth token response missing access_token")
	}

	info, err := c.FetchUserInfo(ctx, tokenResp.AccessToken)
	if err != nil {
		return nil, err
	}

	// 若令牌响应同时包含 OIDC id_token, 补充解析其中的邮箱、用户名与 ASN 声明.
	if tokenResp.IDToken != "" {
		if idClaims := decodeJWTPayload(tokenResp.IDToken); idClaims != nil {
			mergeOAuthClaims(info, idClaims)
		}
	}

	return info, nil
}

// FetchUserInfo 使用 OAuth2 访问令牌拉取并解析用户的 Maintainer 及名下有效 DN42 ASN 列表.
// ctx: 请求上下文; accessToken: OAuth2 访问令牌.
func (c *KioubitClient) FetchUserInfo(ctx context.Context, accessToken string) (*OAuthUserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.UserInfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build oauth userinfo request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oauth userinfo request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("failed to read oauth userinfo response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("oauth userinfo endpoint returned status %d", resp.StatusCode)
	}

	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("failed to parse oauth userinfo response: %w", err)
	}

	info := &OAuthUserInfo{Provider: ProviderKioubit}
	mergeOAuthClaims(info, raw)

	if info.Sub == "" {
		info.Sub = info.Mntner
	}
	if info.Sub == "" {
		return nil, errors.New("oauth userinfo response missing sub identifier")
	}
	if info.Username == "" {
		info.Username = info.Mntner
	}
	if info.Username == "" {
		info.Username = "dn42_" + info.Sub
		if len(info.Username) > 48 {
			info.Username = info.Username[:48]
		}
	}

	return info, nil
}

// mergeOAuthClaims 将原始 JSON 声明映射中的身份字段与有效 DN42 ASN 合并至 OAuthUserInfo 中.
// info: 目标标准化用户信息; raw: 原始 OAuth/OIDC 声明映射.
func mergeOAuthClaims(info *OAuthUserInfo, raw map[string]any) {
	if info.Sub == "" {
		info.Sub = firstNonEmptyString(raw, "sub", "id")
	}
	if info.Username == "" {
		info.Username = firstNonEmptyString(raw, "preferred_username", "username", "name")
	}
	if info.Email == "" {
		info.Email = firstNonEmptyString(raw, "email")
	}
	if info.Mntner == "" {
		info.Mntner = firstNonEmptyString(raw, "mntner", "active_mnt")
	}

	asnSet := make(map[int64]struct{}, len(info.ASNs))
	for _, a := range info.ASNs {
		asnSet[a] = struct{}{}
	}
	collectASNs(raw["asns"], asnSet)
	collectASNs(raw["asn"], asnSet)

	// 兼容嵌套 dn42 声明结构 (如标准 DN42 OIDC 响应).
	if dn42Obj, ok := raw["dn42"].(map[string]any); ok {
		if info.Mntner == "" {
			info.Mntner = firstNonEmptyString(dn42Obj, "active_mnt", "mntner")
		}
		if info.Email == "" {
			info.Email = firstNonEmptyString(dn42Obj, "active_email", "email")
		}
		if info.Username == "" {
			info.Username = firstNonEmptyString(dn42Obj, "active_name", "active_person")
		}
		collectASNs(dn42Obj["asns"], asnSet)
		collectASNs(dn42Obj["asn"], asnSet)
	}

	asns := make([]int64, 0, len(asnSet))
	for asn := range asnSet {
		asns = append(asns, asn)
	}
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	info.ASNs = asns
}

// decodeJWTPayload 解码 OIDC id_token 的载荷 JSON (仅用于补充经授权服务器直连返回的非敏感字段).
// token: 授权服务器令牌端点直接返回的 id_token 字符串.
func decodeJWTPayload(token string) map[string]any {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil
	}
	return claims
}

// firstNonEmptyString 按顺序从 JSON 对象中提取首个非空字符串值.
// m: 解析后的 JSON 映射; keys: 候选字段名列表.
func firstNonEmptyString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok {
				s = strings.TrimSpace(s)
				if s != "" {
					return s
				}
			}
		}
	}
	return ""
}

// collectASNs 解析数值、字符串或数组形式的 ASN 声明, 仅收集符合 DN42 合法范围的 ASN.
// val: JSON 中解析出的原始值; out: 用于去重收集有效 ASN 的集合.
func collectASNs(val any, out map[int64]struct{}) {
	if val == nil {
		return
	}
	switch v := val.(type) {
	case float64:
		asn := int64(v)
		if security.ValidateDN42ASN(asn) == nil {
			out[asn] = struct{}{}
		}
	case string:
		cleaned := strings.TrimSpace(strings.ToUpper(v))
		cleaned = strings.TrimPrefix(cleaned, "AS")
		if asn, err := strconv.ParseInt(cleaned, 10, 64); err == nil && security.ValidateDN42ASN(asn) == nil {
			out[asn] = struct{}{}
		}
	case []any:
		for _, item := range v {
			collectASNs(item, out)
		}
	}
}

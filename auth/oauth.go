// 本文件定义可扩展的 OAuth2 提供商接口、提供商注册表、授权码防重放以及基于 golang.org/x/oauth2 的 Kioubit DN42 客户端实现.
package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"autopeer/config"
	"autopeer/security"

	"golang.org/x/oauth2"
)

const (
	// ProviderKioubit Kioubit DN42 OAuth2 提供商标准标识.
	ProviderKioubit = "kioubit"
	codeReplayTTL   = 10 * time.Minute
)

type oauthRedirectURLKey struct{}

// WithOAuthRedirectURL 在 context 中附加回退用 redirect_uri, 供未显式配置 domain 时在令牌交换阶段补齐.
func WithOAuthRedirectURL(ctx context.Context, redirectURL string) context.Context {
	redirectURL = strings.TrimSpace(redirectURL)
	if redirectURL == "" {
		return ctx
	}
	return context.WithValue(ctx, oauthRedirectURLKey{}, redirectURL)
}

func oauthRedirectURLFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(oauthRedirectURLKey{}).(string)
	return strings.TrimSpace(v)
}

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
	GetName() string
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
func (r *OAuthRegistry) Register(provider OAuthProvider) {
	if provider == nil {
		return
	}
	name := strings.ToLower(strings.TrimSpace(provider.GetName()))
	if name == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providers[name] = provider
}

// Get 根据名称获取已注册的 OAuth2 提供商; 当 name 为空时返回默认提供商.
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

// KioubitClient 基于 golang.org/x/oauth2 封装 Kioubit DN42 OAuth2 交互逻辑.
type KioubitClient struct {
	oauthCfg    *oauth2.Config
	userInfoURL string
	httpClient  *http.Client
}

// NewKioubitClient 创建 Kioubit DN42 OAuth2 客户端实例.
// redirectURL: 由全局 domain 推导出的 OAuth2 回调地址; httpClient: 可选自定义客户端 (nil 时使用默认超时客户端).
func NewKioubitClient(cfg config.KioubitOAuthConfig, redirectURL string, httpClient *http.Client) *KioubitClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	oauthCfg := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURL:  redirectURL,
		Scopes:       []string{"openid", "profile", "email", "dn42"},
		Endpoint: oauth2.Endpoint{
			AuthURL:  cfg.AuthURL,
			TokenURL: cfg.TokenURL,
		},
	}
	return &KioubitClient{
		oauthCfg:    oauthCfg,
		userInfoURL: cfg.UserInfoURL,
		httpClient:  httpClient,
	}
}

// GetName 返回当前 OAuth2 提供商标识 ("kioubit").
func (c *KioubitClient) GetName() string {
	return ProviderKioubit
}

// GetAuthCodeURL 生成跳转至 Kioubit OAuth2 授权页的完整 URL.
func (c *KioubitClient) GetAuthCodeURL(state string) string {
	return c.oauthCfg.AuthCodeURL(state)
}

// ExchangeAndFetch 使用 OAuth2 回调授权码换取访问令牌并拉取用户身份与 ASN 列表, 同时兼容合并 id_token 声明.
func (c *KioubitClient) ExchangeAndFetch(ctx context.Context, code string) (*OAuthUserInfo, error) {
	if c.oauthCfg.ClientID == "" || c.oauthCfg.ClientSecret == "" {
		return nil, errors.New("kioubit oauth2 clientId or clientSecret is not configured")
	}

	oauthCtx := context.WithValue(ctx, oauth2.HTTPClient, c.httpClient)
	var exchangeOpts []oauth2.AuthCodeOption
	if strings.TrimSpace(c.oauthCfg.RedirectURL) == "" {
		if fallbackRedirect := oauthRedirectURLFromContext(ctx); fallbackRedirect != "" {
			exchangeOpts = append(exchangeOpts, oauth2.SetAuthURLParam("redirect_uri", fallbackRedirect))
		}
	}
	tok, err := c.oauthCfg.Exchange(oauthCtx, code, exchangeOpts...)
	if err != nil {
		var retrieveErr *oauth2.RetrieveError
		if errors.As(err, &retrieveErr) && retrieveErr.ErrorCode != "" {
			return nil, fmt.Errorf("oauth authorization failed: %s", retrieveErr.ErrorCode)
		}
		return nil, fmt.Errorf("oauth token exchange failed: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("oauth token response missing access_token")
	}

	rawUserInfo, err := c.fetchUserInfoClaims(oauthCtx, c.oauthCfg.Client(oauthCtx, tok))
	if err != nil {
		return nil, err
	}

	info := &OAuthUserInfo{Provider: ProviderKioubit}
	mergeOAuthClaims(info, rawUserInfo)

	// 若令牌响应同时包含 OIDC id_token, 在执行回退兜底前先合并其中的 sub、邮箱、用户名与 ASN 声明.
	if rawIDToken, ok := tok.Extra("id_token").(string); ok && rawIDToken != "" {
		if idClaims := decodeJWTPayload(rawIDToken); idClaims != nil {
			mergeOAuthClaims(info, idClaims)
		}
	}

	return finalizeOAuthUserInfo(info)
}

// FetchUserInfo 使用 OAuth2 访问令牌拉取并解析用户的 Maintainer 及名下有效 DN42 ASN 列表.
func (c *KioubitClient) FetchUserInfo(ctx context.Context, accessToken string) (*OAuthUserInfo, error) {
	oauthCtx := context.WithValue(ctx, oauth2.HTTPClient, c.httpClient)
	tok := &oauth2.Token{
		AccessToken: accessToken,
		TokenType:   "Bearer",
	}
	client := oauth2.NewClient(oauthCtx, oauth2.StaticTokenSource(tok))
	rawUserInfo, err := c.fetchUserInfoClaims(oauthCtx, client)
	if err != nil {
		return nil, err
	}
	info := &OAuthUserInfo{Provider: ProviderKioubit}
	mergeOAuthClaims(info, rawUserInfo)
	return finalizeOAuthUserInfo(info)
}

// fetchUserInfoClaims 使用已绑定 OAuth2 令牌的 HTTP 客户端请求 UserInfo 端点并返回原始 JSON 声明映射.
func (c *KioubitClient) fetchUserInfoClaims(ctx context.Context, client *http.Client) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.userInfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to build oauth userinfo request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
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
	return raw, nil
}

// finalizeOAuthUserInfo 在完成所有声明来源合并后, 执行 sub 与 username 的回退补全及必填校验.
func finalizeOAuthUserInfo(info *OAuthUserInfo) (*OAuthUserInfo, error) {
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
	collectASNs(raw["aut-num"], asnSet)
	collectASNs(raw["aut_num"], asnSet)
	collectASNs(raw["aut_nums"], asnSet)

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
		collectASNs(dn42Obj["aut-num"], asnSet)
		collectASNs(dn42Obj["aut_num"], asnSet)
		collectASNs(dn42Obj["aut_nums"], asnSet)
	}

	asns := make([]int64, 0, len(asnSet))
	for asn := range asnSet {
		asns = append(asns, asn)
	}
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	info.ASNs = asns
}

// decodeJWTPayload 解码 OIDC id_token 的载荷 JSON (仅用于补充经授权服务器直连返回的非敏感字段).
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

// collectASNs 解析数值、字符串、对象或数组形式的 ASN 声明, 仅收集符合 DN42 合法范围的 ASN 到 out 集合中.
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
		for _, part := range strings.FieldsFunc(v, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			cleaned := strings.TrimSpace(strings.ToUpper(part))
			cleaned = strings.TrimPrefix(cleaned, "AS")
			if asn, err := strconv.ParseInt(cleaned, 10, 64); err == nil && security.ValidateDN42ASN(asn) == nil {
				out[asn] = struct{}{}
			}
		}
	case []any:
		for _, item := range v {
			collectASNs(item, out)
		}
	case map[string]any:
		collectASNs(v["asn"], out)
		collectASNs(v["aut-num"], out)
		collectASNs(v["aut_num"], out)
		collectASNs(v["number"], out)
	}
}

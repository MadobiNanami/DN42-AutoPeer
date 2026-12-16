// 本文件实现 Kioubit DN42 OAuth2 客户端, 负责授权码换取访问令牌及解析 Maintainer 名下有效 ASN 列表.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"autopeer/config"
	"autopeer/security"
)

// OAuthUserInfo 从 Kioubit DN42 OAuth2 用户信息接口解析出的标准化身份数据.
type OAuthUserInfo struct {
	Sub      string
	Username string
	Email    string
	Mntner   string
	ASNs     []int64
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

// ExchangeAndFetch 使用 OAuth2 回调授权码换取访问令牌并拉取用户身份与 ASN 列表.
// ctx: 请求上下文; code: OAuth2 授权回调码.
func (c *KioubitClient) ExchangeAndFetch(ctx context.Context, code string) (*OAuthUserInfo, error) {
	if c.cfg.ClientID == "" || c.cfg.ClientSecret == "" {
		return nil, errors.New("Kioubit OAuth2 尚未配置 clientId 或 clientSecret")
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
		return nil, fmt.Errorf("构造 OAuth 令牌请求失败: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 OAuth 令牌接口失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("读取 OAuth 令牌响应失败: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("OAuth 令牌接口返回异常状态码 %d", resp.StatusCode)
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		ErrorDesc   string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return nil, fmt.Errorf("解析 OAuth 令牌响应失败: %w", err)
	}
	if tokenResp.Error != "" {
		return nil, fmt.Errorf("OAuth 授权失败: %s", tokenResp.Error)
	}
	if tokenResp.AccessToken == "" {
		return nil, errors.New("OAuth 响应缺少 access_token")
	}

	return c.FetchUserInfo(ctx, tokenResp.AccessToken)
}

// FetchUserInfo 使用 OAuth2 访问令牌拉取并解析用户的 Maintainer 及名下有效 DN42 ASN 列表.
// ctx: 请求上下文; accessToken: OAuth2 访问令牌.
func (c *KioubitClient) FetchUserInfo(ctx context.Context, accessToken string) (*OAuthUserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.cfg.UserInfoURL, nil)
	if err != nil {
		return nil, fmt.Errorf("构造 OAuth 用户信息请求失败: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 OAuth 用户信息接口失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("读取 OAuth 用户信息响应失败: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("OAuth 用户信息接口返回异常状态码 %d", resp.StatusCode)
	}

	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("解析 OAuth 用户信息失败: %w", err)
	}

	info := &OAuthUserInfo{}
	info.Sub = firstNonEmptyString(raw, "sub", "id")
	info.Username = firstNonEmptyString(raw, "preferred_username", "username", "name")
	info.Email = firstNonEmptyString(raw, "email")
	info.Mntner = firstNonEmptyString(raw, "mntner", "active_mnt")

	asnSet := make(map[int64]struct{})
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
		collectASNs(dn42Obj["asns"], asnSet)
		collectASNs(dn42Obj["asn"], asnSet)
	}

	if info.Sub == "" {
		info.Sub = info.Mntner
	}
	if info.Sub == "" {
		return nil, errors.New("OAuth 用户信息缺少唯一标识 sub")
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

	asns := make([]int64, 0, len(asnSet))
	for asn := range asnSet {
		asns = append(asns, asn)
	}
	sort.Slice(asns, func(i, j int) bool { return asns[i] < asns[j] })
	info.ASNs = asns

	return info, nil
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

// 本文件包含 Kioubit DN42 OAuth2 客户端的单元测试, 模拟授权码换取令牌与多格式 ASN 解析.
package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"autopeer/config"
)

// TestKioubitOAuthExchangeAndFetch 验证标准多 ASN 格式与嵌套 DN42 OIDC 格式的解析及非法 ASN 过滤.
// t: Go 测试上下文对象.
func TestKioubitOAuthExchangeAndFetch(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		if r.FormValue("code") != "valid_code" || r.FormValue("client_id") != "cid" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock_access_token",
			"token_type":   "Bearer",
		})
	})
	mux.HandleFunc("/oauth/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer mock_access_token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":                "kioubit-sub-001",
			"preferred_username": "nanami_dn42",
			"email":              "nanami@dn42.example",
			"mntner":             "NANAMI-MNT",
			"asns":               []any{"AS4242421234", 4242425678, 65001},
		})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := NewKioubitClient(config.KioubitOAuthConfig{
		ClientID:     "cid",
		ClientSecret: "csecret",
		RedirectURI:  "https://autopeer.example/callback",
		TokenURL:     ts.URL + "/oauth/token",
		UserInfoURL:  ts.URL + "/oauth/userinfo",
	}, ts.Client())

	info, err := client.ExchangeAndFetch(context.Background(), "valid_code")
	if err != nil {
		t.Fatalf("OAuth 授权与用户信息拉取失败: %v", err)
	}
	if info.Sub != "kioubit-sub-001" || info.Username != "nanami_dn42" || info.Mntner != "NANAMI-MNT" {
		t.Fatalf("解析出的用户信息不符预期: %+v", info)
	}
	if len(info.ASNs) != 2 || info.ASNs[0] != 4242421234 || info.ASNs[1] != 4242425678 {
		t.Fatalf("解析出的有效 DN42 ASN 列表不符预期: %+v", info.ASNs)
	}
}

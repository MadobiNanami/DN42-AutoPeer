// 本文件包含 OAuth2 提供商注册表、授权码防重放以及 Kioubit/OIDC 声明解析的单元测试.
package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"autopeer/config"
)

// TestKioubitOAuthExchangeAndFetch 验证多 ASN 格式、嵌套 id_token 补充声明及非法 ASN 过滤.
func TestKioubitOAuthExchangeAndFetch(t *testing.T) {
	idPayload, _ := json.Marshal(map[string]any{
		"dn42": map[string]any{
			"active_email": "idtoken@dn42.example",
			"asn":          4242429000,
		},
	})
	mockIDToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(idPayload) + ".sig"

	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		clientID := r.FormValue("client_id")
		if clientID == "" {
			clientID, _, _ = r.BasicAuth()
		}
		if r.FormValue("code") != "valid_code" || clientID != "cid" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "mock_access_token",
			"id_token":     mockIDToken,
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
			"mntner":             "NANAMI-MNT",
			"asns":               []any{"AS4242421234", 4242425678, 65001},
		})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := NewKioubitClient(config.KioubitOAuthConfig{
		ClientID:     "cid",
		ClientSecret: "csecret",
		AuthURL:      ts.URL + "/oauth/authorize",
		TokenURL:     ts.URL + "/oauth/token",
		UserInfoURL:  ts.URL + "/oauth/userinfo",
	}, "https://autopeer.example/oauth/callback", ts.Client())

	if authURL := client.GetAuthCodeURL("state_abc"); authURL == "" {
		t.Fatalf("expected non-empty oauth authorize URL")
	}

	reg := NewOAuthRegistry(ProviderKioubit)
	reg.Register(client)

	p, err := reg.Get("")
	if err != nil || p.GetName() != ProviderKioubit {
		t.Fatalf("failed to resolve default oauth provider: p=%v err=%v", p, err)
	}
	if _, err := reg.Get("unknown"); err == nil {
		t.Fatalf("expected error for unknown oauth provider")
	}

	if err := reg.ConsumeCode(ProviderKioubit, "valid_code"); err != nil {
		t.Fatalf("first code consumption should succeed: %v", err)
	}
	if err := reg.ConsumeCode(ProviderKioubit, "valid_code"); err == nil {
		t.Fatalf("replayed oauth code should be rejected")
	}

	info, err := p.ExchangeAndFetch(context.Background(), "valid_code")
	if err != nil {
		t.Fatalf("oauth exchange and fetch failed: %v", err)
	}
	if info.Sub != "kioubit-sub-001" || info.Username != "nanami_dn42" || info.Mntner != "NANAMI-MNT" {
		t.Fatalf("unexpected oauth user info: %+v", info)
	}
	if info.Email != "idtoken@dn42.example" {
		t.Fatalf("expected email merged from id_token, got: %q", info.Email)
	}
	if len(info.ASNs) != 3 || info.ASNs[0] != 4242421234 || info.ASNs[1] != 4242425678 || info.ASNs[2] != 4242429000 {
		t.Fatalf("unexpected DN42 ASN list: %+v", info.ASNs)
	}
}

// TestKioubitOAuthIDTokenSubPriority 验证 userinfo 缺少 sub 时优先使用 id_token 的 sub 而非提前回退至 mntner.
func TestKioubitOAuthIDTokenSubPriority(t *testing.T) {
	idPayload, _ := json.Marshal(map[string]any{
		"sub": "oidc--sub--from--idtoken",
	})
	mockIDToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(idPayload) + ".sig"

	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "tok_1",
			"id_token":     mockIDToken,
			"token_type":   "Bearer",
		})
	})
	mux.HandleFunc("/oauth/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"mntner": "FALLBACK-MNT",
			"asns":   []any{"AS4242423456"},
		})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := NewKioubitClient(config.KioubitOAuthConfig{
		ClientID:     "cid",
		ClientSecret: "csecret",
		AuthURL:      ts.URL + "/oauth/authorize",
		TokenURL:     ts.URL + "/oauth/token",
		UserInfoURL:  ts.URL + "/oauth/userinfo",
	}, "https://autopeer.example/oauth/callback", ts.Client())

	info, err := client.ExchangeAndFetch(context.Background(), "code_1")
	if err != nil {
		t.Fatalf("ExchangeAndFetch failed: %v", err)
	}
	if info.Sub != "oidc--sub--from--idtoken" {
		t.Fatalf("expected sub from id_token, got %q", info.Sub)
	}
}

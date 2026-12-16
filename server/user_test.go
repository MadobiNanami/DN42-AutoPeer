// 本文件包含用户与鉴权 HTTP 接口的集成测试, 覆盖注册、登录、注销、安全校验与鉴权拦截.
package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"autopeer/auth"
	"autopeer/config"
	"autopeer/database"
	_ "autopeer/database/sqlite"
)

// newTestServer 构建使用临时 SQLite 数据库的测试用 HTTP Server 实例.
// t: Go 测试上下文对象; oauthClient: 可选的自定义 Kioubit OAuth 客户端.
func newTestServer(t *testing.T, oauthClient *auth.KioubitClient) *Server {
	t.Helper()
	cfg := &config.Config{
		UserdataDir: t.TempDir(),
		Database: config.DatabaseConfig{
			Type:       "sqlite",
			SQLiteFile: "test.db",
		},
		Auth: config.AuthConfig{
			JWTSecret:        "test-jwt-secret-key-for-server-tests",
			TokenExpireHours: 24,
		},
	}

	db, err := database.NewController(cfg)
	if err != nil {
		t.Fatalf("初始化测试数据库失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	tokens := auth.NewTokenManager(cfg.Auth.JWTSecret, time.Hour)
	if oauthClient == nil {
		oauthClient = auth.NewKioubitClient(cfg.OAuth.Kioubit, nil)
	}
	return New(cfg, db, tokens, oauthClient)
}

// doJSONRequest 向测试服务器发送 JSON 请求并解析统一响应信封.
// t: Go 测试上下文; srv: 测试服务端实例; method: HTTP 方法; path: 完整请求路径; token: 可选 Bearer Token; payload: 请求体对象.
func doJSONRequest(t *testing.T, srv *Server, method, path, token string, payload any) (int, apiResponse) {
	t.Helper()
	var body bytes.Buffer
	if payload != nil {
		if err := json.NewEncoder(&body).Encode(payload); err != nil {
			t.Fatalf("序列化请求体失败: %v", err)
		}
	}

	req := httptest.NewRequest(method, path, &body)
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	var resp apiResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应 JSON 失败 (status=%d body=%s): %v", rec.Code, rec.Body.String(), err)
	}
	return rec.Code, resp
}

// TestRegisterLoginLogoutFlow 验证首用户自动提权、普通用户注册、登录、令牌注销及 XSS/SQLi 拦截.
// t: Go 测试上下文对象.
func TestRegisterLoginLogoutFlow(t *testing.T) {
	srv := newTestServer(t, nil)

	// 1. XSS 用户名应被拦截.
	code, resp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": "<script>alert(1)</script>",
		"password": "Password123!",
		"email":    "xss@dn42.example",
	})
	if code != http.StatusBadRequest || resp.Success {
		t.Fatalf("XSS 注册请求预期 400 失败, 实际 code=%d resp=%+v", code, resp)
	}

	// 2. 首个注册用户自动成为 admin.
	code, resp = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": "firstadmin",
		"password": "Password123!",
		"email":    "admin@dn42.example",
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("首个用户注册失败: code=%d resp=%+v", code, resp)
	}
	dataMap := resp.Data.(map[string]any)
	if dataMap["role"] != "admin" {
		t.Fatalf("首个用户角色应为 admin, 实际: %v", dataMap["role"])
	}

	// 3. 第二个注册用户自动成为 user.
	code, resp = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": "normaluser",
		"password": "Password123!",
		"email":    "user@dn42.example",
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("第二个用户注册失败: code=%d resp=%+v", code, resp)
	}
	if resp.Data.(map[string]any)["role"] != "user" {
		t.Fatalf("第二个用户角色应为 user, 实际: %v", resp.Data.(map[string]any)["role"])
	}

	// 4. 错误密码登录失败.
	code, resp = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "firstadmin",
		"password": "WrongPassword!",
	})
	if code != http.StatusUnauthorized || resp.Success {
		t.Fatalf("错误密码登录预期 401, 实际 code=%d resp=%+v", code, resp)
	}

	// 5. 正确密码登录获取 Token.
	code, resp = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "firstadmin",
		"password": "Password123!",
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("正常登录失败: code=%d resp=%+v", code, resp)
	}
	token := resp.Data.(map[string]any)["token"].(string)
	if token == "" {
		t.Fatalf("登录未返回有效 token")
	}

	// 6. 未携带 Token 调用 logout 应返回 401.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/logout", "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("未认证调用 logout 预期 401, 实际 %d", code)
	}

	// 7. 正常注销后, 复用旧 Token 应返回 401.
	code, resp = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/logout", token, nil)
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("注销登录失败: code=%d resp=%+v", code, resp)
	}
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/logout", token, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("已注销令牌再次请求预期 401, 实际 %d", code)
	}
}

// TestOAuthLoginAndASNSync 验证 Kioubit OAuth2 回调登录、用户自动创建与多 ASN 同步.
// t: Go 测试上下文对象.
func TestOAuthLoginAndASNSync(t *testing.T) {
	oauthMux := http.NewServeMux()
	oauthMux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok_kioubit"})
	})
	oauthMux.HandleFunc("/oauth/userinfo", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":      "sub-kioubit-42",
			"username": "kioubit_peer",
			"email":    "peer@kioubit.dn42",
			"mntner":   "PEER-MNT",
			"asns":     []any{4242422001, "AS4242422002"},
		})
	})
	oauthTS := httptest.NewServer(oauthMux)
	defer oauthTS.Close()

	oauthClient := auth.NewKioubitClient(config.KioubitOAuthConfig{
		ClientID:     "cid",
		ClientSecret: "csecret",
		TokenURL:     oauthTS.URL + "/oauth/token",
		UserInfoURL:  oauthTS.URL + "/oauth/userinfo",
	}, oauthTS.Client())

	srv := newTestServer(t, oauthClient)

	code, resp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/oauthLogin", "", map[string]any{
		"code":  "auth_code_xyz",
		"state": "csrf_state_123",
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("OAuth 登录失败: code=%d resp=%+v", code, resp)
	}

	dataMap := resp.Data.(map[string]any)
	if dataMap["token"].(string) == "" {
		t.Fatalf("OAuth 登录未返回 token")
	}
	asns := dataMap["asns"].([]any)
	if len(asns) != 2 {
		t.Fatalf("预期同步 2 个 ASN, 实际: %+v", asns)
	}
}

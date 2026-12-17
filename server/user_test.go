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
// oauthProvider: 可选自定义 OAuth2 提供商 (nil 时使用默认 Kioubit 客户端).
func newTestServer(t *testing.T, oauthProvider auth.OAuthProvider) *Server {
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
	registry := auth.NewOAuthRegistry(auth.ProviderKioubit)
	if oauthProvider != nil {
		registry.Register(oauthProvider)
	} else {
		registry.Register(auth.NewKioubitClient(cfg.OAuth.Kioubit, cfg.OAuthCallbackURL(), nil))
	}
	return New(cfg, db, tokens, registry)
}

// doJSONRequest 向测试服务器发送 JSON 请求并解析统一响应信封 (token 与 payload 均可为空).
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
func TestOAuthLoginAndASNSync(t *testing.T) {
	oauthMux := http.NewServeMux()
	oauthMux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok_kioubit", "token_type": "Bearer"})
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
	}, "https://autopeer.example/oauth/callback", oauthTS.Client())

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

// TestUserGetInfoAndEdit 验证用户信息查询、邮箱修改与修改密码后旧令牌自动失效行为.
func TestUserGetInfoAndEdit(t *testing.T) {
	srv := newTestServer(t, nil)

	_, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": "edituser",
		"password": "OldPassword123!",
		"email":    "old@dn42.example",
	})
	_, loginResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "edituser",
		"password": "OldPassword123!",
	})
	token := loginResp.Data.(map[string]any)["token"].(string)

	// 1. 查询用户信息.
	code, infoResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", token, nil)
	if code != http.StatusOK || !infoResp.Success {
		t.Fatalf("获取用户信息失败: code=%d resp=%+v", code, infoResp)
	}
	infoMap := infoResp.Data.(map[string]any)
	if infoMap["username"] != "edituser" || infoMap["email"] != "old@dn42.example" {
		t.Fatalf("用户信息不符预期: %+v", infoMap)
	}

	// 2. 仅更新邮箱.
	code, resp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", token, map[string]any{
		"email": "new@dn42.example",
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("更新邮箱失败: code=%d resp=%+v", code, resp)
	}
	_, infoResp = doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", token, nil)
	if infoResp.Data.(map[string]any)["email"] != "new@dn42.example" {
		t.Fatalf("邮箱更新未生效: %+v", infoResp.Data)
	}

	// 3. 原密码错误修改密码应失败.
	code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", token, map[string]any{
		"oldPassword": "WrongOldPassword!",
		"newPassword": "NewPassword456!",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("错误原密码修改预期 401, 实际 %d", code)
	}

	// 4. 正确原密码修改密码后, 旧 Token 失效且可用新密码重新登录.
	code, resp = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", token, map[string]any{
		"oldPassword": "OldPassword123!",
		"newPassword": "NewPassword456!",
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("修改密码失败: code=%d resp=%+v", code, resp)
	}

	code, _ = doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", token, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("修改密码后旧令牌应失效, 实际状态码 %d", code)
	}

	code, newLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "edituser",
		"password": "NewPassword456!",
	})
	if code != http.StatusOK || !newLogin.Success {
		t.Fatalf("使用新密码重新登录失败: code=%d resp=%+v", code, newLogin)
	}
}

// TestBindASNAndDestroyFlow 验证管理员免校验绑定 ASN、普通用户越权拦截以及注销账号后的令牌失效与数据清理.
func TestBindASNAndDestroyFlow(t *testing.T) {
	srv := newTestServer(t, nil)

	// 注册管理员和普通用户.
	_, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": "rootadmin",
		"password": "AdminPassword123!",
		"email":    "root@dn42.example",
	})
	_, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": "peeruser",
		"password": "PeerPassword123!",
		"email":    "peer@dn42.example",
	})

	_, adminLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "rootadmin",
		"password": "AdminPassword123!",
	})
	adminToken := adminLogin.Data.(map[string]any)["token"].(string)

	_, userLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "peeruser",
		"password": "PeerPassword123!",
	})
	userToken := userLogin.Data.(map[string]any)["token"].(string)

	// 1. 非法 DN42 ASN 应被拒绝.
	code, _ := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", adminToken, map[string]any{
		"asn": 65000,
	})
	if code != http.StatusBadRequest {
		t.Fatalf("非 DN42 范围 ASN 预期 400, 实际 %d", code)
	}

	// 2. 普通用户未经 OAuth 校验直接绑定新 ASN 应返回 403.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", userToken, map[string]any{
		"asn": 4242423333,
	})
	if code != http.StatusForbidden {
		t.Fatalf("普通用户无 OAuth 校验绑定新 ASN 预期 403, 实际 %d", code)
	}

	// 3. 管理员跳过校验绑定 ASN 应成功.
	code, bindResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", adminToken, map[string]any{
		"asn":    4242423333,
		"mntner": "ROOT-MNT",
	})
	if code != http.StatusOK || !bindResp.Success {
		t.Fatalf("管理员绑定 ASN 失败: code=%d resp=%+v", code, bindResp)
	}
	if len(bindResp.Data.(map[string]any)["asns"].([]any)) != 1 {
		t.Fatalf("绑定后 ASN 列表长度应为 1: %+v", bindResp.Data)
	}

	// 4. 错误密码注销账号应返回 401.
	code, _ = doJSONRequest(t, srv, http.MethodDelete, "/api/v1/user/destroy", userToken, map[string]any{
		"password": "WrongPassword!",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("错误密码注销预期 401, 实际 %d", code)
	}

	// 5. 正确密码注销账号成功, 注销后旧 Token 访问 getInfo 应返回 401 且无法重新登录.
	code, destroyResp := doJSONRequest(t, srv, http.MethodDelete, "/api/v1/user/destroy", userToken, map[string]any{
		"password": "PeerPassword123!",
	})
	if code != http.StatusOK || !destroyResp.Success {
		t.Fatalf("注销账号失败: code=%d resp=%+v", code, destroyResp)
	}

	code, _ = doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", userToken, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("注销后访问 getInfo 预期 401, 实际 %d", code)
	}
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "peeruser",
		"password": "PeerPassword123!",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("注销后再次登录预期 401, 实际 %d", code)
	}

	// 6. 方法不匹配应返回统一 JSON 405 响应.
	code, methodResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/register", "", nil)
	if code != http.StatusMethodNotAllowed || methodResp.Success {
		t.Fatalf("错误 HTTP 方法预期 405 JSON 失败响应, 实际 code=%d resp=%+v", code, methodResp)
	}
}

// TestOAuthReplayAndMultiASNManagement 验证 OAuth 授权码防重放、二次登录多 ASN 增量/清理同步、FlexASN 绑定解绑以及限流与查询参数 XSS 防护.
func TestOAuthReplayAndMultiASNManagement(t *testing.T) {
	oauthCall := 0
	oauthMux := http.NewServeMux()
	oauthMux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok_multi", "token_type": "Bearer"})
	})
	oauthMux.HandleFunc("/oauth/userinfo", func(w http.ResponseWriter, r *http.Request) {
		oauthCall++
		asns := []any{4242424001, "AS4242424002"}
		if oauthCall >= 2 {
			// 第二次同步移除了 4002 并新增了 4003.
			asns = []any{4242424001, 4242424003}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"sub":      "sub-multi-asn",
			"username": "multiasn_peer",
			"email":    "multi@dn42.example",
			"mntner":   "MULTI-MNT",
			"asns":     asns,
		})
	})
	oauthTS := httptest.NewServer(oauthMux)
	defer oauthTS.Close()

	oauthClient := auth.NewKioubitClient(config.KioubitOAuthConfig{
		ClientID:     "cid",
		ClientSecret: "csecret",
		TokenURL:     oauthTS.URL + "/oauth/token",
		UserInfoURL:  oauthTS.URL + "/oauth/userinfo",
	}, "https://autopeer.example/oauth/callback", oauthTS.Client())

	srv := newTestServer(t, oauthClient)

	// 1. 首次 OAuth 登录同步 4001 和 4002.
	code, resp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/oauthLogin", "", map[string]any{
		"code":  "code_once_1",
		"state": "state_1",
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("first oauth login failed: code=%d resp=%+v", code, resp)
	}
	token := resp.Data.(map[string]any)["token"].(string)

	// 2. 重放同一 OAuth code 应被拦截返回 401.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/oauthLogin", "", map[string]any{
		"code":  "code_once_1",
		"state": "state_1",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("replayed oauth code expected 401, got %d", code)
	}

	// 3. 使用新 code 再次登录触发多 ASN 对账同步 (保留 4001, 移除 4002, 新增 4003).
	code, resp2 := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/oauthLogin", "", map[string]any{
		"code":  "code_once_2",
		"state": "state_2",
	})
	if code != http.StatusOK || !resp2.Success {
		t.Fatalf("second oauth login failed: code=%d resp=%+v", code, resp2)
	}
	asns := resp2.Data.(map[string]any)["asns"].([]any)
	if len(asns) != 2 {
		t.Fatalf("expected 2 reconciled ASNs after second login, got %+v", asns)
	}

	// 4. 使用带 AS 前缀的 FlexASN 解绑 4003.
	code, unbindResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", token, map[string]any{
		"asn":    "AS4242424003",
		"action": "unbind",
	})
	if code != http.StatusOK || !unbindResp.Success {
		t.Fatalf("unbind ASN failed: code=%d resp=%+v", code, unbindResp)
	}
	if len(unbindResp.Data.(map[string]any)["asns"].([]any)) != 1 {
		t.Fatalf("expected 1 ASN remaining after unbind, got %+v", unbindResp.Data)
	}

	// 5. URL 查询参数含 XSS 载荷应被中间件直接拒绝.
	code, _ = doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo?x=<script>alert(1)</script>", token, nil)
	if code != http.StatusBadRequest {
		t.Fatalf("XSS query param expected 400, got %d", code)
	}

	// 6. 鉴权接口超出限流阈值应返回 429.
	srv.SetAuthRateLimit(2, time.Minute)
	for i := 0; i < 2; i++ {
		_, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
			"username": "nobody",
			"password": "WrongPassword123!",
		})
	}
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "nobody",
		"password": "WrongPassword123!",
	})
	if code != http.StatusTooManyRequests {
		t.Fatalf("rate limit exceeded expected 429, got %d", code)
	}
}

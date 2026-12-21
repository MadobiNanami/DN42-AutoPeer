// 本文件包含用户与鉴权 HTTP 接口的集成测试, 覆盖注册、登录、注销、安全校验与鉴权拦截.
package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"autopeer/auth"
	"autopeer/config"
	"autopeer/database"
	_ "autopeer/database/sqlite"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
)

type capturedMail struct {
	To       string
	Subject  string
	HTMLBody string
}

type testMailCapture struct {
	mu    sync.Mutex
	mails []capturedMail
}

func (c *testMailCapture) record(_ context.Context, _ config.SMTPConfig, to, subject, htmlBody string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.mails = append(c.mails, capturedMail{To: to, Subject: subject, HTMLBody: htmlBody})
	return nil
}

func (c *testMailCapture) last() capturedMail {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.mails) == 0 {
		return capturedMail{}
	}
	return c.mails[len(c.mails)-1]
}

var sixDigitCodeRe = regexp.MustCompile(`>(\d{6})<`)

// extractCodeFromHTML 从渲染后的 HTML 邮件正文中提取 6 位数字验证码.
func extractCodeFromHTML(t *testing.T, htmlBody string) string {
	t.Helper()
	m := sixDigitCodeRe.FindStringSubmatch(htmlBody)
	if len(m) < 2 {
		t.Fatalf("failed to extract 6-digit verification code from HTML email: %s", htmlBody)
	}
	return m[1]
}

type mockRegistryResolver struct {
	records map[int64]*auth.ASNRegistryInfo
}

func (m *mockRegistryResolver) LookupASN(_ context.Context, asn int64) (*auth.ASNRegistryInfo, error) {
	if info, ok := m.records[asn]; ok {
		return info, nil
	}
	return nil, fmt.Errorf("ASN AS%d not found in mock registry", asn)
}

// registerAndVerifyUser 完成本地注册并通过邮件验证码验证邮箱, 供集成测试复用.
func registerAndVerifyUser(t *testing.T, srv *Server, cap *testMailCapture, username, password, emailAddr string) apiResponse {
	t.Helper()
	code, resp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": username,
		"password": password,
		"email":    emailAddr,
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("register failed (%s): code=%d resp=%+v", username, code, resp)
	}
	vCode := extractCodeFromHTML(t, cap.last().HTMLBody)
	vStatus, vResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/verifyEmail", "", map[string]any{
		"username": username,
		"code":     vCode,
	})
	if vStatus != http.StatusOK || !vResp.Success {
		t.Fatalf("verifyEmail failed (%s): code=%d resp=%+v", username, vStatus, vResp)
	}
	return resp
}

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
		registry.Register(auth.NewKioubitClient(cfg.OAuth.Kioubit, cfg.GetOAuthCallbackURL(), nil))
	}
	srv := New(cfg, db, tokens, registry)
	srv.GetChallenges().SetResendCooldown(0)
	return srv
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
	srv.GetHandler().ServeHTTP(rec, req)

	var resp apiResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析响应 JSON 失败 (status=%d body=%s): %v", rec.Code, rec.Body.String(), err)
	}
	return rec.Code, resp
}

// TestRegisterLoginLogoutFlow 验证首用户自动提权、注册邮件验证码拦截未验证登录、验证后正常登录、令牌注销及 XSS/SQLi 拦截.
func TestRegisterLoginLogoutFlow(t *testing.T) {
	srv := newTestServer(t, nil)
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)

	// 1. XSS 用户名应被拦截.
	code, resp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": "<script>alert(1)</script>",
		"password": "Password123!",
		"email":    "xss@dn42.example",
	})
	if code != http.StatusBadRequest || resp.Success {
		t.Fatalf("XSS 注册请求预期 400 失败, 实际 code=%d resp=%+v", code, resp)
	}

	// 2. 首个注册用户自动成为 admin 且初始 email_verified=false 并已发送验证邮件.
	code, resp = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": "firstadmin",
		"password": "Password123!",
		"email":    "admin@dn42.example",
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("首个用户注册失败: code=%d resp=%+v", code, resp)
	}
	dataMap := resp.Data.(map[string]any)
	if dataMap["role"] != "admin" || dataMap["emailVerified"] != false || dataMap["emailSent"] != true {
		t.Fatalf("首个用户注册响应不符预期: %+v", dataMap)
	}
	firstMail := mailCap.last()
	if firstMail.To != "admin@dn42.example" {
		t.Fatalf("未捕获到发往 admin@dn42.example 的验证邮件: %+v", firstMail)
	}

	// 3. 邮箱未验证前登录应被 403 拒绝并返回 requiresEmailVerification 标记.
	code, unverifiedResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "firstadmin",
		"password": "Password123!",
	})
	if code != http.StatusForbidden || unverifiedResp.Success || unverifiedResp.Data.(map[string]any)["requiresEmailVerification"] != true {
		t.Fatalf("未验证邮箱登录预期 403 拦截, 实际 code=%d resp=%+v", code, unverifiedResp)
	}

	// 4. 重发验证码并通过 register.html 中的 6 位验证码完成验证.
	code, resendResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/resendVerifyEmail", "", map[string]any{
		"username": "firstadmin",
	})
	if code != http.StatusOK || !resendResp.Success {
		t.Fatalf("重发验证邮件失败: code=%d resp=%+v", code, resendResp)
	}
	vCode := extractCodeFromHTML(t, mailCap.last().HTMLBody)
	code, verifyResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/verifyEmail", "", map[string]any{
		"username": "firstadmin",
		"code":     vCode,
	})
	if code != http.StatusOK || !verifyResp.Success {
		t.Fatalf("验证邮箱失败: code=%d resp=%+v", code, verifyResp)
	}

	// 5. 重复邮箱注册 (含大小写差异) 应返回 409 Conflict; 新邮箱第二个注册用户自动成为 user.
	code, dupEmailResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": "anotheruser",
		"password": "Password123!",
		"email":    "ADMIN@dn42.example",
	})
	if code != http.StatusConflict || dupEmailResp.Success {
		t.Fatalf("重复邮箱注册预期 409 Conflict, 实际 code=%d resp=%+v", code, dupEmailResp)
	}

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

	// 6. 错误密码登录失败.
	code, resp = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "firstadmin",
		"password": "WrongPassword!",
	})
	if code != http.StatusUnauthorized || resp.Success {
		t.Fatalf("错误密码登录预期 401, 实际 code=%d resp=%+v", code, resp)
	}

	// 7. 已验证邮箱后正确密码登录获取 Token.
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

	// 8. 未携带 Token 调用 logout 应返回 401.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/logout", "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("未认证调用 logout 预期 401, 实际 %d", code)
	}

	// 9. 正常注销后, 复用旧 Token 应返回 401.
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
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)

	registerAndVerifyUser(t, srv, mailCap, "edituser", "OldPassword123!", "old@dn42.example")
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

	// 2. 更新邮箱: 必须先向新邮箱发送并校验验证码, 且拦截他人已占用邮箱或相同邮箱.
	registerAndVerifyUser(t, srv, mailCap, "otheruser", "OtherPassword123!", "taken@dn42.example")

	// 2a. 未提供 emailCode 直接修改邮箱应被拒绝.
	code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", token, map[string]any{
		"email": "new@dn42.example",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("未携带验证码直接修改邮箱预期 400, 实际 %d", code)
	}

	// 2b. 申请修改为已被他人使用的邮箱应返回 409.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/emailChangeChallenge", token, map[string]any{
		"email": "TAKEN@dn42.example",
	})
	if code != http.StatusConflict {
		t.Fatalf("修改为已被占用邮箱预期 409, 实际 %d", code)
	}

	// 2c. 申请修改为当前相同邮箱应返回 400.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/emailChangeChallenge", token, map[string]any{
		"email": "old@dn42.example",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("修改为当前相同邮箱预期 400, 实际 %d", code)
	}

	// 2d. 申请修改为有效新邮箱并收到 6 位验证码.
	code, chResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/emailChangeChallenge", token, map[string]any{
		"email": "new@dn42.example",
	})
	if code != http.StatusOK || !chResp.Success {
		t.Fatalf("发送新邮箱验证码失败: code=%d resp=%+v", code, chResp)
	}
	changeMail := mailCap.last()
	if changeMail.To != "new@dn42.example" {
		t.Fatalf("验证码邮件目标地址不符预期: %+v", changeMail)
	}
	changeCode := extractCodeFromHTML(t, changeMail.HTMLBody)

	// 2e. 错误验证码应被拒绝.
	code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", token, map[string]any{
		"email":     "new@dn42.example",
		"emailCode": "000000",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("错误邮箱验证码预期 400, 实际 %d", code)
	}

	// 2f. 正确验证码修改邮箱成功.
	code, resp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", token, map[string]any{
		"email":     "new@dn42.example",
		"emailCode": changeCode,
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("验证新邮箱后更新邮箱失败: code=%d resp=%+v", code, resp)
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

// TestBindASNAndDestroyFlow 验证无论 Admin 还是普通 User 绑定 ASN 均强制要求验证 (E-Mail / PGP / OAuth) 以及注销账号清理.
func TestBindASNAndDestroyFlow(t *testing.T) {
	srv := newTestServer(t, nil)
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)

	// 生成用于 PGP ASN 验证的测试密钥对.
	pgpEntity, err := openpgp.NewEntity("Peer User", "dn42", "peer@dn42.example", nil)
	if err != nil {
		t.Fatalf("openpgp.NewEntity failed: %v", err)
	}
	pgpFP := strings.ToUpper(hex.EncodeToString(pgpEntity.PrimaryKey.Fingerprint))
	var pgpPubBuf bytes.Buffer
	aw, _ := armor.Encode(&pgpPubBuf, openpgp.PublicKeyType, nil)
	_ = pgpEntity.Serialize(aw)
	_ = aw.Close()
	pgpPubArmored := pgpPubBuf.String()

	srv.SetRegistryResolver(&mockRegistryResolver{
		records: map[int64]*auth.ASNRegistryInfo{
			4242423333: {
				ASN:             4242423333,
				Mntners:         []string{"ROOT-MNT"},
				Emails:          []string{"noc@root.dn42.example"},
				PGPFingerprints: []string{pgpFP},
			},
			4242423444: {
				ASN:             4242423444,
				Mntners:         []string{"PEER-MNT"},
				Emails:          []string{"noc@peer.dn42.example"},
				PGPFingerprints: []string{pgpFP},
			},
		},
	})

	// 注册并验证管理员和普通用户.
	registerAndVerifyUser(t, srv, mailCap, "rootadmin", "AdminPassword123!", "root@dn42.example")
	registerAndVerifyUser(t, srv, mailCap, "peeruser", "PeerPassword123!", "peer@dn42.example")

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

	// 2. 管理员与普通用户未经验证直接绑定 ASN 均应返回 403.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", adminToken, map[string]any{
		"asn": 4242423333,
	})
	if code != http.StatusForbidden {
		t.Fatalf("管理员无验证直接绑定 ASN 预期 403, 实际 %d", code)
	}
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", userToken, map[string]any{
		"asn": 4242423444,
	})
	if code != http.StatusForbidden {
		t.Fatalf("普通用户无验证直接绑定 ASN 预期 403, 实际 %d", code)
	}

	// 3. 查询可用验证方式 (/user/asnMethods).
	code, methodsResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/asnMethods?asn=AS4242423333", adminToken, nil)
	if code != http.StatusOK || !methodsResp.Success {
		t.Fatalf("asnMethods 查询失败: code=%d resp=%+v", code, methodsResp)
	}

	// 4. 管理员通过 DN42 Registry E-Mail 验证码绑定 AS4242423333.
	code, emailChResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/asnChallenge", adminToken, map[string]any{
		"asn":    4242423333,
		"method": "email",
		"email":  "noc@root.dn42.example",
	})
	if code != http.StatusOK || !emailChResp.Success {
		t.Fatalf("发起 ASN 邮箱挑战失败: code=%d resp=%+v", code, emailChResp)
	}
	emailChallengeID := emailChResp.Data.(map[string]any)["challengeId"].(string)
	asnEmailCode := extractCodeFromHTML(t, mailCap.last().HTMLBody)

	code, bindResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", adminToken, map[string]any{
		"asn":              4242423333,
		"method":           "email",
		"challengeId":      emailChallengeID,
		"verificationCode": asnEmailCode,
	})
	if code != http.StatusOK || !bindResp.Success {
		t.Fatalf("管理员通过 E-Mail 验证绑定 ASN 失败: code=%d resp=%+v", code, bindResp)
	}
	boundList := bindResp.Data.(map[string]any)["asns"].([]any)
	if len(boundList) != 1 || boundList[0].(map[string]any)["verifiedBy"] != "email" {
		t.Fatalf("绑定后 ASN 列表不符预期: %+v", bindResp.Data)
	}

	// 5. 普通用户通过 PGP Clearsign 签名绑定 AS4242423444.
	code, pgpChResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/asnChallenge", userToken, map[string]any{
		"asn":    4242423444,
		"method": "pgp",
	})
	if code != http.StatusOK || !pgpChResp.Success {
		t.Fatalf("发起 ASN PGP 挑战失败: code=%d resp=%+v", code, pgpChResp)
	}
	pgpChData := pgpChResp.Data.(map[string]any)
	var signedBuf bytes.Buffer
	csW, _ := clearsign.Encode(&signedBuf, pgpEntity.PrivateKey, nil)
	_, _ = csW.Write([]byte(pgpChData["challengeText"].(string)))
	_ = csW.Close()

	code, pgpBindResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", userToken, map[string]any{
		"asn":          4242423444,
		"method":       "pgp",
		"challengeId":  pgpChData["challengeId"].(string),
		"pgpSignature": signedBuf.String(),
		"pgpPublicKey": pgpPubArmored,
	})
	if code != http.StatusOK || !pgpBindResp.Success {
		t.Fatalf("普通用户通过 PGP 验证绑定 ASN 失败: code=%d resp=%+v", code, pgpBindResp)
	}
	pgpBoundList := pgpBindResp.Data.(map[string]any)["asns"].([]any)
	if len(pgpBoundList) != 1 || pgpBoundList[0].(map[string]any)["verifiedBy"] != "pgp" {
		t.Fatalf("PGP 绑定后 ASN 列表不符预期: %+v", pgpBindResp.Data)
	}

	// 6. 错误密码注销账号应返回 401.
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

// TestUserListAdminOnly 验证 /api/v1/user/list 仅管理员可访问并返回完整用户及绑定 ASN 字段.
func TestUserListAdminOnly(t *testing.T) {
	srv := newTestServer(t, nil)
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)

	registerAndVerifyUser(t, srv, mailCap, "listadmin", "AdminPass123!", "listadmin@dn42.example")
	registerAndVerifyUser(t, srv, mailCap, "listmember", "MemberPass123!", "listmember@dn42.example")

	_, adminLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "listadmin",
		"password": "AdminPass123!",
	})
	adminToken := adminLogin.Data.(map[string]any)["token"].(string)

	_, memberLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "listmember",
		"password": "MemberPass123!",
	})
	memberToken := memberLogin.Data.(map[string]any)["token"].(string)

	// 为普通用户绑定一个 ASN 以验证关联字段展示.
	memberUser, err := srv.db.GetUserByUsername("listmember")
	if err != nil {
		t.Fatalf("failed to load listmember: %v", err)
	}
	if err := srv.db.UpsertUserASN(&database.UserASN{
		UserID:     memberUser.ID,
		ASN:        4242423456,
		Mntner:     "MEMBER-MNT",
		VerifiedBy: "registry_email",
	}); err != nil {
		t.Fatalf("failed to bind ASN for listmember: %v", err)
	}

	// 1. 未登录返回 401.
	code, _ := doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/list", "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /user/list expected 401, got %d", code)
	}

	// 2. 普通用户返回 403.
	code, _ = doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/list", memberToken, nil)
	if code != http.StatusForbidden {
		t.Fatalf("non-admin /user/list expected 403, got %d", code)
	}

	// 3. 管理员返回 200 并包含所有预期字段 (不含 passwordHash).
	code, resp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/list", adminToken, nil)
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("admin /user/list failed: code=%d resp=%+v", code, resp)
	}
	usersList := resp.Data.(map[string]any)["users"].([]any)
	if len(usersList) != 2 {
		t.Fatalf("expected 2 users, got %d: %+v", len(usersList), usersList)
	}

	second := usersList[1].(map[string]any)
	if second["username"] != "listmember" || second["email"] != "listmember@dn42.example" ||
		second["emailVerified"] != true || second["role"] != "user" ||
		second["creator"] != "register" || second["createdAt"] == "" ||
		int64(second["asn"].(float64)) != 4242423456 || second["mntner"] != "MEMBER-MNT" ||
		second["verifiedBy"] != "registry_email" {
		t.Fatalf("unexpected user list item: %+v", second)
	}
	if _, leaked := second["passwordHash"]; leaked {
		t.Fatalf("passwordHash must not be present in /user/list response")
	}
	asns := second["asns"].([]any)
	if len(asns) != 1 {
		t.Fatalf("expected 1 bound ASN in user.asns, got %+v", asns)
	}
}

// TestAdminEditAndDestroyOtherUsers 验证管理员可通过 /user/edit 与 /user/destroy 管理任意用户, 普通用户越权被拒绝.
func TestAdminEditAndDestroyOtherUsers(t *testing.T) {
	srv := newTestServer(t, nil)
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)

	registerAndVerifyUser(t, srv, mailCap, "bossadmin", "AdminPass123!", "bossadmin@dn42.example")
	registerAndVerifyUser(t, srv, mailCap, "regularjoe", "MemberPass123!", "regularjoe@dn42.example")

	_, adminLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "bossadmin",
		"password": "AdminPass123!",
	})
	adminToken := adminLogin.Data.(map[string]any)["token"].(string)

	_, memberLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "regularjoe",
		"password": "MemberPass123!",
	})
	memberToken := memberLogin.Data.(map[string]any)["token"].(string)

	adminUser, err := srv.db.GetUserByUsername("bossadmin")
	if err != nil {
		t.Fatalf("failed to load bossadmin: %v", err)
	}
	memberUser, err := srv.db.GetUserByUsername("regularjoe")
	if err != nil {
		t.Fatalf("failed to load regularjoe: %v", err)
	}

	// 1. 普通用户尝试编辑其他用户、修改自身角色或邮箱验证状态、删除其他用户均应返回 403.
	code, _ := doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", memberToken, map[string]any{
		"userId": adminUser.ID,
		"email":  "hijack@dn42.example",
	})
	if code != http.StatusForbidden {
		t.Fatalf("non-admin editing another user expected 403, got %d", code)
	}

	code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", memberToken, map[string]any{
		"role": "admin",
	})
	if code != http.StatusForbidden {
		t.Fatalf("non-admin escalating role expected 403, got %d", code)
	}

	code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", memberToken, map[string]any{
		"emailVerified": false,
	})
	if code != http.StatusForbidden {
		t.Fatalf("non-admin changing emailVerified expected 403, got %d", code)
	}

	code, _ = doJSONRequest(t, srv, http.MethodDelete, "/api/v1/user/destroy", memberToken, map[string]any{
		"userId": adminUser.ID,
	})
	if code != http.StatusForbidden {
		t.Fatalf("non-admin deleting another user expected 403, got %d", code)
	}

	// 2. 禁止降级系统内最后一名管理员.
	code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", adminToken, map[string]any{
		"userId": adminUser.ID,
		"role":   "user",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("demoting last admin expected 400, got %d", code)
	}

	// 3. 管理员直接编辑其他用户的邮箱、密码、角色与邮箱验证状态 (无需 emailCode 与 oldPassword).
	code, resp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", adminToken, map[string]any{
		"userId":        memberUser.ID,
		"email":         "joe.new@dn42.example",
		"newPassword":   "ResetPass456!",
		"role":          "admin",
		"emailVerified": false,
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("admin editing another user failed: code=%d resp=%+v", code, resp)
	}

	// 修改密码/角色后目标用户旧 Token 必须失效.
	code, _ = doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", memberToken, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("revoked member token expected 401, got %d", code)
	}

	updatedMember, err := srv.db.GetUserByID(memberUser.ID)
	if err != nil {
		t.Fatalf("failed to reload updated member: %v", err)
	}
	if updatedMember.Email != "joe.new@dn42.example" || updatedMember.Role != "admin" || updatedMember.EmailVerified {
		t.Fatalf("unexpected updated member state: %+v", updatedMember)
	}

	// 管理员恢复目标用户邮箱验证状态后, 目标用户可使用新密码登录.
	code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", adminToken, map[string]any{
		"userId":        memberUser.ID,
		"emailVerified": true,
	})
	if code != http.StatusOK {
		t.Fatalf("admin re-verifying member email failed: code=%d", code)
	}

	code, newMemberLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "regularjoe",
		"password": "ResetPass456!",
	})
	if code != http.StatusOK || !newMemberLogin.Success {
		t.Fatalf("member login with admin-reset password failed: code=%d resp=%+v", code, newMemberLogin)
	}
	newMemberToken := newMemberLogin.Data.(map[string]any)["token"].(string)

	// 4. 管理员无需目标用户密码即可删除其他用户, 且其 Token 立即失效.
	code, resp = doJSONRequest(t, srv, http.MethodDelete, "/api/v1/user/destroy", adminToken, map[string]any{
		"userId": memberUser.ID,
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("admin destroying another user failed: code=%d resp=%+v", code, resp)
	}

	code, _ = doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", newMemberToken, nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("destroyed user token expected 401, got %d", code)
	}

	if _, err := srv.db.GetUserByID(memberUser.ID); !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("destroyed user should not exist, got err=%v", err)
	}
}

// TestUserEditUsername 验证普通用户与管理员均可修改自身用户名, 管理员可修改他人用户名, 且校验格式与唯一性.
func TestUserEditUsername(t *testing.T) {
	srv := newTestServer(t, nil)
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)

	registerAndVerifyUser(t, srv, mailCap, "rootadmin", "AdminPass123!", "rootadmin@dn42.example")
	registerAndVerifyUser(t, srv, mailCap, "plainuser", "MemberPass123!", "plainuser@dn42.example")

	_, adminLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "rootadmin",
		"password": "AdminPass123!",
	})
	adminToken := adminLogin.Data.(map[string]any)["token"].(string)

	_, memberLogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "plainuser",
		"password": "MemberPass123!",
	})
	memberToken := memberLogin.Data.(map[string]any)["token"].(string)

	memberUser, err := srv.db.GetUserByUsername("plainuser")
	if err != nil {
		t.Fatalf("failed to load plainuser: %v", err)
	}

	// 1. 非法用户名格式返回 400.
	code, _ := doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", memberToken, map[string]any{
		"username": "ab",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("too short username expected 400, got %d", code)
	}

	// 2. 与当前用户名相同时返回 400.
	code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", memberToken, map[string]any{
		"username": "plainuser",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("same username expected 400, got %d", code)
	}

	// 3. 冲突用户名 (含大小写不敏感碰撞) 返回 409.
	code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", memberToken, map[string]any{
		"username": "RootAdmin",
	})
	if code != http.StatusConflict {
		t.Fatalf("conflicting username expected 409, got %d", code)
	}

	// 4. 普通用户修改自身用户名成功, 当前会话仍有效且 /user/getInfo 返回新用户名.
	code, resp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", memberToken, map[string]any{
		"username": "renamed_member",
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("member self username rename failed: code=%d resp=%+v", code, resp)
	}

	code, infoResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", memberToken, nil)
	if code != http.StatusOK || infoResp.Data.(map[string]any)["username"] != "renamed_member" {
		t.Fatalf("expected updated username in /user/getInfo, got code=%d resp=%+v", code, infoResp)
	}

	// 旧用户名无法再登录, 新用户名可正常登录.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "plainuser",
		"password": "MemberPass123!",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("login with old username expected 401, got %d", code)
	}

	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "renamed_member",
		"password": "MemberPass123!",
	})
	if code != http.StatusOK {
		t.Fatalf("login with new username expected 200, got %d", code)
	}

	// 5. 管理员修改自身用户名成功.
	code, resp = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", adminToken, map[string]any{
		"username": "chief_admin",
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("admin self username rename failed: code=%d resp=%+v", code, resp)
	}
	code, adminInfo := doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", adminToken, nil)
	if code != http.StatusOK || adminInfo.Data.(map[string]any)["username"] != "chief_admin" {
		t.Fatalf("expected chief_admin in /user/getInfo, got code=%d resp=%+v", code, adminInfo)
	}

	// 6. 管理员可通过 userId 修改他人用户名.
	code, resp = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", adminToken, map[string]any{
		"userId":   memberUser.ID,
		"username": "admin_renamed_user",
	})
	if code != http.StatusOK || !resp.Success {
		t.Fatalf("admin renaming another user failed: code=%d resp=%+v", code, resp)
	}
	reloaded, err := srv.db.GetUserByID(memberUser.ID)
	if err != nil || reloaded.Username != "admin_renamed_user" {
		t.Fatalf("expected admin_renamed_user in db, got user=%+v err=%v", reloaded, err)
	}

	// 7. 尝试更改为以 AS 开头 (不区分大小写) 的用户名应直接返回 400 并保持原用户名不变.
	for _, reserved := range []string{"AS4242421234", "as4242421234", "AsTestUser"} {
		code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", memberToken, map[string]any{
			"username": reserved,
		})
		if code != http.StatusBadRequest {
			t.Fatalf("renaming self to %q expected 400, got %d", reserved, code)
		}
		code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", adminToken, map[string]any{
			"userId":   memberUser.ID,
			"username": reserved,
		})
		if code != http.StatusBadRequest {
			t.Fatalf("admin renaming user to %q expected 400, got %d", reserved, code)
		}
	}
	reloaded, _ = srv.db.GetUserByID(memberUser.ID)
	if reloaded.Username != "admin_renamed_user" {
		t.Fatalf("username should remain unchanged after rejected AS-prefix attempts, got %q", reloaded.Username)
	}

	// 8. 管理员修改他人用户名与现有账号重复 (完全相同或大小写不同) 应返回 409.
	for _, dup := range []string{"chief_admin", "CHIEF_ADMIN"} {
		code, _ = doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", adminToken, map[string]any{
			"userId":   memberUser.ID,
			"username": dup,
		})
		if code != http.StatusConflict {
			t.Fatalf("admin renaming user to duplicate %q expected 409, got %d", dup, code)
		}
	}
}

type stubCodeOAuthProvider struct {
	info *auth.OAuthUserInfo
}

func (p *stubCodeOAuthProvider) GetName() string { return auth.ProviderKioubit }

func (p *stubCodeOAuthProvider) ExchangeAndFetch(_ context.Context, code string) (*auth.OAuthUserInfo, error) {
	if code == "bad_code" {
		return nil, fmt.Errorf("invalid authorization code")
	}
	return p.info, nil
}

func (p *stubCodeOAuthProvider) FetchUserInfo(_ context.Context, _ string) (*auth.OAuthUserInfo, error) {
	return p.info, nil
}

// TestOAuthSystemInfoAndCodeBindASN 验证 /system/info 公开非敏感 OAuth 跳转参数, 以及 /user/bindAsn 支持通过 OAuth 授权码 code 绑定和同步 ASN.
func TestOAuthSystemInfoAndCodeBindASN(t *testing.T) {
	stub := &stubCodeOAuthProvider{
		info: &auth.OAuthUserInfo{
			Provider: auth.ProviderKioubit,
			Sub:      "KIOUBIT-SUB-1",
			Username: "kioubit_user",
			Email:    "kioubit@dn42.example",
			Mntner:   "KIOUBIT-MNT",
			ASNs:     []int64{4242421111, 4242422222},
		},
	}
	srv := newTestServer(t, stub)
	srv.cfg.Domain = "https://autopeer.dn42.example"
	srv.cfg.OAuth.Kioubit.ClientID = "test-client-id"
	srv.cfg.OAuth.Kioubit.ClientSecret = "super-secret-do-not-leak"
	srv.cfg.OAuth.Kioubit.AuthURL = "https://auth.kioubit.dn42/oauth/authorize"

	// 1. /api/v1/system/info 公开返回非敏感 Kioubit OAuth 跳转配置且不得泄露 clientSecret.
	code, infoResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/system/info", "", nil)
	if code != http.StatusOK || !infoResp.Success {
		t.Fatalf("/system/info failed: code=%d resp=%+v", code, infoResp)
	}
	oauthMap := infoResp.Data.(map[string]any)["oauth"].(map[string]any)
	kioubitMap := oauthMap["kioubit"].(map[string]any)
	if kioubitMap["enabled"] != true ||
		kioubitMap["clientId"] != "test-client-id" ||
		kioubitMap["authUrl"] != "https://auth.kioubit.dn42/oauth/authorize" ||
		kioubitMap["redirectUri"] != "https://autopeer.dn42.example/oauth/callback" {
		t.Fatalf("unexpected oauth.kioubit config: %+v", kioubitMap)
	}
	if _, leaked := kioubitMap["clientSecret"]; leaked {
		t.Fatalf("clientSecret must never be exposed in /system/info")
	}

	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)
	registerAndVerifyUser(t, srv, mailCap, "bindcodeuser", "Password123!", "bindcode@dn42.example")
	_, loginResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "bindcodeuser",
		"password": "Password123!",
	})
	token := loginResp.Data.(map[string]any)["token"].(string)

	// 2. 通过 OAuth code 绑定单个指定 ASN 成功, 且自动将本地账号关联至 Kioubit OAuth 身份.
	code, bindResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", token, map[string]any{
		"method": "oauth",
		"asn":    4242421111,
		"code":   "bind_code_single_1",
		"state":  "state_abc_1",
	})
	if code != http.StatusOK || !bindResp.Success {
		t.Fatalf("single ASN bind via oauth code failed: code=%d resp=%+v", code, bindResp)
	}
	bindData := bindResp.Data.(map[string]any)
	asns := bindData["asns"].([]any)
	if len(asns) != 1 || bindData["oauthLinked"] != true {
		t.Fatalf("expected 1 bound ASN and oauthLinked=true after single bind, got %+v", bindData)
	}

	linkedUser, err := srv.db.GetUserByUsername("bindcodeuser")
	if err != nil || linkedUser.OAuthProvider != auth.ProviderKioubit || linkedUser.OAuthSub != "KIOUBIT-SUB-1" {
		t.Fatalf("expected local user to be linked with kioubit oauth identity, got user=%+v err=%v", linkedUser, err)
	}

	// 关联成功后, 后续直接通过 Kioubit OAuth 登录应直接登录到同一账号而不重复建号.
	code, oauthLoginResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/oauthLogin", "", map[string]any{
		"code":  "oauth_login_linked_account_1",
		"state": "state_login_1",
	})
	if code != http.StatusOK || !oauthLoginResp.Success {
		t.Fatalf("oauthLogin for linked account failed: code=%d resp=%+v", code, oauthLoginResp)
	}
	oauthLoginToken := oauthLoginResp.Data.(map[string]any)["token"].(string)
	code, oauthInfoResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", oauthLoginToken, nil)
	if code != http.StatusOK || int64(oauthInfoResp.Data.(map[string]any)["userId"].(float64)) != linkedUser.ID ||
		oauthInfoResp.Data.(map[string]any)["oauthProvider"] != auth.ProviderKioubit {
		t.Fatalf("expected oauthLogin to sign into linked account id=%d, got code=%d resp=%+v", linkedUser.ID, code, oauthInfoResp)
	}

	// 3. 重放同一授权码应返回 401.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", token, map[string]any{
		"method": "oauth",
		"asn":    4242421111,
		"code":   "bind_code_single_1",
		"state":  "state_abc_1",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("replayed oauth code expected 401, got %d", code)
	}

	// 4. 尝试绑定不属于该 OAuth Maintainer 的 ASN 返回 403.
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", token, map[string]any{
		"method": "oauth",
		"asn":    4242429999,
		"code":   "bind_code_unowned_2",
		"state":  "state_abc_2",
	})
	if code != http.StatusForbidden {
		t.Fatalf("unowned ASN expected 403, got %d", code)
	}

	// 5. 未指定单个 ASN 时通过 OAuth code 全量同步名下全部 ASN.
	code, syncResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", token, map[string]any{
		"method": "oauth",
		"code":   "bind_code_sync_all_3",
		"state":  "state_abc_3",
	})
	if code != http.StatusOK || !syncResp.Success {
		t.Fatalf("full ASN sync via oauth code failed: code=%d resp=%+v", code, syncResp)
	}
	syncedASNs := syncResp.Data.(map[string]any)["asns"].([]any)
	if len(syncedASNs) != 2 {
		t.Fatalf("expected 2 synced ASNs, got %+v", syncedASNs)
	}
}

// TestManualUserOAuthBindAndDirectLogin 验证手动注册用户通过 Kioubit OAuth 绑定 ASN 后自动关联 oauth_provider/oauth_sub 并支持 OAuth 直登,
// 以及历史已绑定 ASN 但尚未写入 oauth_provider 的手动注册账号在 OAuth 登录时自动关联原账号而不重复建号.
func TestManualUserOAuthBindAndDirectLogin(t *testing.T) {
	stub := &stubCodeOAuthProvider{
		info: &auth.OAuthUserInfo{
			Provider: auth.ProviderKioubit,
			Sub:      "kioubit--sub--double-dash-01",
			Username: "kioubit_sync_user",
			Email:    "sync@dn42.example",
			Mntner:   "SYNC-MNT",
			ASNs:     []int64{4242423101},
		},
	}
	srv := newTestServer(t, stub)
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)

	// 1. 手动注册本地账号 (首用户为 admin) 并通过 OAuth 全量同步 (asn=0) 绑定 ASN, 且 sub/code 均含 "--".
	registerAndVerifyUser(t, srv, mailCap, "manual_owner", "Password123!", "manual@dn42.example")
	_, loginResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "manual_owner",
		"password": "Password123!",
	})
	adminToken := loginResp.Data.(map[string]any)["token"].(string)

	code, bindResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/bindAsn", adminToken, map[string]any{
		"method": "oauth",
		"code":   "oauth--code--sync--01",
		"state":  "oauth--state--01",
	})
	if code != http.StatusOK || !bindResp.Success {
		t.Fatalf("full oauth bind failed: code=%d resp=%+v", code, bindResp)
	}
	bindData := bindResp.Data.(map[string]any)
	if bindData["oauthLinked"] != true || bindData["oauthProvider"] != auth.ProviderKioubit {
		t.Fatalf("expected oauthLinked=true and oauthProvider=kioubit, got %+v", bindData)
	}

	manualUser, err := srv.db.GetUserByUsername("manual_owner")
	if err != nil || manualUser.OAuthProvider != auth.ProviderKioubit || manualUser.OAuthSub != "kioubit--sub--double-dash-01" {
		t.Fatalf("expected manual_owner linked in db, got user=%+v err=%v", manualUser, err)
	}

	// 直接使用 Kioubit OAuth 登录应落入同一手动注册账号, 且不会重复建号.
	code, oauthLoginResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/oauthLogin", "", map[string]any{
		"code":  "oauth--login--code--01",
		"state": "oauth--login--state--01",
	})
	if code != http.StatusOK || !oauthLoginResp.Success {
		t.Fatalf("oauthLogin for manual_owner failed: code=%d resp=%+v", code, oauthLoginResp)
	}
	oauthToken := oauthLoginResp.Data.(map[string]any)["token"].(string)
	code, infoResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", oauthToken, nil)
	if code != http.StatusOK || int64(infoResp.Data.(map[string]any)["userId"].(float64)) != manualUser.ID ||
		infoResp.Data.(map[string]any)["oauthProvider"] != auth.ProviderKioubit {
		t.Fatalf("expected oauthLogin to authenticate manual_owner (id=%d), got code=%d resp=%+v", manualUser.ID, code, infoResp)
	}

	// 2. 历史手动注册账号已通过 Kioubit OAuth 绑定 ASN 但 users.oauth_provider 仍为空时, 直接 OAuth 登录应自动关联原账号而不新建重复用户.
	registerAndVerifyUser(t, srv, mailCap, "legacy_manual", "Password123!", "legacy@dn42.example")
	legacyUser, err := srv.db.GetUserByUsername("legacy_manual")
	if err != nil {
		t.Fatalf("failed to load legacy_manual: %v", err)
	}
	if err := srv.db.UpsertUserASN(&database.UserASN{
		UserID:     legacyUser.ID,
		ASN:        4242423202,
		Mntner:     "LEGACY-MNT",
		VerifiedBy: "kioubit_oauth",
	}); err != nil {
		t.Fatalf("failed to seed legacy ASN binding: %v", err)
	}

	stub.info = &auth.OAuthUserInfo{
		Provider: auth.ProviderKioubit,
		Sub:      "kioubit--legacy--sub-02",
		Username: "legacy_oauth_name",
		Email:    "legacy-oauth@dn42.example",
		Mntner:   "LEGACY-MNT",
		ASNs:     []int64{4242423202},
	}

	usersBefore, _ := srv.db.ListUsers()
	code, legacyOAuthResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/oauthLogin", "", map[string]any{
		"code":  "oauth--login--legacy--02",
		"state": "oauth--state--legacy--02",
	})
	if code != http.StatusOK || !legacyOAuthResp.Success {
		t.Fatalf("oauthLogin for legacy_manual failed: code=%d resp=%+v", code, legacyOAuthResp)
	}
	usersAfter, _ := srv.db.ListUsers()
	if len(usersAfter) != len(usersBefore) {
		t.Fatalf("expected no duplicate user created, before=%d after=%d", len(usersBefore), len(usersAfter))
	}

	reloadedLegacy, err := srv.db.GetUserByID(legacyUser.ID)
	if err != nil || reloadedLegacy.OAuthProvider != auth.ProviderKioubit || reloadedLegacy.OAuthSub != "kioubit--legacy--sub-02" {
		t.Fatalf("expected legacy_manual auto-linked to kioubit oauth, got user=%+v err=%v", reloadedLegacy, err)
	}
	legacyToken := legacyOAuthResp.Data.(map[string]any)["token"].(string)
	code, legacyInfoResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", legacyToken, nil)
	if code != http.StatusOK || int64(legacyInfoResp.Data.(map[string]any)["userId"].(float64)) != legacyUser.ID {
		t.Fatalf("expected oauthLogin token to belong to legacy_manual (id=%d), got code=%d resp=%+v", legacyUser.ID, code, legacyInfoResp)
	}

	// 3. 若某个 OAuth 令牌返回的多个 ASN 分属两个不同本地用户, 则不得错误合并到其中任意一个账号.
	registerAndVerifyUser(t, srv, mailCap, "split_owner_a", "Password123!", "splita@dn42.example")
	registerAndVerifyUser(t, srv, mailCap, "split_owner_b", "Password123!", "splitb@dn42.example")
	splitA, _ := srv.db.GetUserByUsername("split_owner_a")
	splitB, _ := srv.db.GetUserByUsername("split_owner_b")
	_ = srv.db.UpsertUserASN(&database.UserASN{UserID: splitA.ID, ASN: 4242423301, Mntner: "SPLIT-MNT", VerifiedBy: "email"})
	_ = srv.db.UpsertUserASN(&database.UserASN{UserID: splitB.ID, ASN: 4242423302, Mntner: "SPLIT-MNT", VerifiedBy: "email"})

	stub.info = &auth.OAuthUserInfo{
		Provider: auth.ProviderKioubit,
		Sub:      "kioubit--split--sub-03",
		Username: "split_oauth_user",
		Mntner:   "SPLIT-MNT",
		ASNs:     []int64{4242423301, 4242423302},
	}
	code, _ = doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/oauthLogin", "", map[string]any{
		"code":  "oauth--login--split--03",
		"state": "oauth--state--split--03",
	})
	if code != http.StatusOK {
		t.Fatalf("expected ambiguous split oauthLogin to succeed without hijacking, got %d", code)
	}
	splitAReloaded, _ := srv.db.GetUserByID(splitA.ID)
	splitBReloaded, _ := srv.db.GetUserByID(splitB.ID)
	if splitAReloaded.OAuthProvider != "" || splitBReloaded.OAuthProvider != "" {
		t.Fatalf("ambiguous multi-owner ASNs must not auto-link either user: a=%+v b=%+v", splitAReloaded, splitBReloaded)
	}

	// 4. 通过 Registry E-Mail 绑定 ASN 的既有账号, 首次使用 Kioubit OAuth 登录时应直接登录到原账号而非新建账号.
	registerAndVerifyUser(t, srv, mailCap, "email_bound_user", "Password123!", "emailbound@dn42.example")
	emailBoundUser, err := srv.db.GetUserByUsername("email_bound_user")
	if err != nil {
		t.Fatalf("failed to load email_bound_user: %v", err)
	}
	if err := srv.db.UpsertUserASN(&database.UserASN{
		UserID:     emailBoundUser.ID,
		ASN:        4242423401,
		Mntner:     "EMAIL-MNT",
		VerifiedBy: "email",
	}); err != nil {
		t.Fatalf("failed to bind ASN via email: %v", err)
	}
	stub.info = &auth.OAuthUserInfo{
		Provider: auth.ProviderKioubit,
		Sub:      "kioubit--email--owner-04",
		Username: "email_oauth_new",
		Mntner:   "EMAIL-MNT",
		ASNs:     []int64{4242423401},
	}
	beforeEmailLogin, _ := srv.db.ListUsers()
	code, emailOAuthResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/oauthLogin", "", map[string]any{
		"code":  "oauth--login--email--04",
		"state": "oauth--state--email--04",
	})
	if code != http.StatusOK || !emailOAuthResp.Success {
		t.Fatalf("oauthLogin for email_bound_user failed: code=%d resp=%+v", code, emailOAuthResp)
	}
	afterEmailLogin, _ := srv.db.ListUsers()
	if len(afterEmailLogin) != len(beforeEmailLogin) {
		t.Fatalf("expected no duplicate user created for email-bound user, before=%d after=%d", len(beforeEmailLogin), len(afterEmailLogin))
	}
	emailOAuthToken := emailOAuthResp.Data.(map[string]any)["token"].(string)
	code, emailInfoResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", emailOAuthToken, nil)
	if code != http.StatusOK || int64(emailInfoResp.Data.(map[string]any)["userId"].(float64)) != emailBoundUser.ID ||
		emailInfoResp.Data.(map[string]any)["oauthProvider"] != auth.ProviderKioubit {
		t.Fatalf("expected oauthLogin to sign into email_bound_user (id=%d), got code=%d resp=%+v", emailBoundUser.ID, code, emailInfoResp)
	}

	// 5. 若历史曾因未关联产生过无 ASN/无 Peer 的重复 OAuth 空壳账号, 再次使用 Kioubit OAuth 登录应自动回收空壳并登录到原 ASN 持有者账号.
	registerAndVerifyUser(t, srv, mailCap, "real_asn_owner", "Password123!", "realowner@dn42.example")
	realOwner, _ := srv.db.GetUserByUsername("real_asn_owner")
	_ = srv.db.UpsertUserASN(&database.UserASN{
		UserID:     realOwner.ID,
		ASN:        4242423501,
		Mntner:     "REAL-MNT",
		VerifiedBy: "pgp",
	})
	placeholderHash, _ := auth.GenerateRandomPlaceholderHash()
	shellUser, err := srv.db.CreateOAuthUser(&database.User{
		Username:      "orphan_oauth_shell",
		PasswordHash:  placeholderHash,
		Role:          string(auth.RoleUser),
		OAuthProvider: auth.ProviderKioubit,
		OAuthSub:      "kioubit--shell--sub-05",
		Creator:       "oauth",
	})
	if err != nil {
		t.Fatalf("failed to seed empty oauth shell: %v", err)
	}
	stub.info = &auth.OAuthUserInfo{
		Provider: auth.ProviderKioubit,
		Sub:      "kioubit--shell--sub-05",
		Username: "orphan_oauth_shell",
		Mntner:   "REAL-MNT",
		ASNs:     []int64{4242423501},
	}
	code, recoverResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/oauthLogin", "", map[string]any{
		"code":  "oauth--login--recover--05",
		"state": "oauth--state--recover--05",
	})
	if code != http.StatusOK || !recoverResp.Success {
		t.Fatalf("oauthLogin recovery from empty shell failed: code=%d resp=%+v", code, recoverResp)
	}
	recoverToken := recoverResp.Data.(map[string]any)["token"].(string)
	code, recoverInfo := doJSONRequest(t, srv, http.MethodGet, "/api/v1/user/getInfo", recoverToken, nil)
	if code != http.StatusOK || int64(recoverInfo.Data.(map[string]any)["userId"].(float64)) != realOwner.ID {
		t.Fatalf("expected recovery login to authenticate real_asn_owner (id=%d), got code=%d resp=%+v", realOwner.ID, code, recoverInfo)
	}
	if _, err := srv.db.GetUserByID(shellUser.ID); !errors.Is(err, database.ErrNotFound) {
		t.Fatalf("expected empty duplicate shell user id=%d to be deleted, err=%v", shellUser.ID, err)
	}
	reloadedRealOwner, _ := srv.db.GetUserByID(realOwner.ID)
	if reloadedRealOwner.OAuthProvider != auth.ProviderKioubit || reloadedRealOwner.OAuthSub != "kioubit--shell--sub-05" {
		t.Fatalf("expected real_asn_owner linked with kioubit oauth, got %+v", reloadedRealOwner)
	}

	// 6. 同一 Kioubit 提供商下若外部 sub 变更 (如旧版 mntner 回退切换至正式 OIDC sub), 仍应直接登录既有 ASN 持有者并更新 sub 而不重复建号.
	stub.info = &auth.OAuthUserInfo{
		Provider: auth.ProviderKioubit,
		Sub:      "kioubit--migrated--sub-06",
		Username: "real_asn_owner_new",
		Mntner:   "REAL-MNT",
		ASNs:     []int64{4242423501},
	}
	beforeSubMigration, _ := srv.db.ListUsers()
	code, migratedResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/oauthLogin", "", map[string]any{
		"code":  "oauth--login--migrate--06",
		"state": "oauth--state--migrate--06",
	})
	if code != http.StatusOK || !migratedResp.Success {
		t.Fatalf("oauthLogin with updated sub failed: code=%d resp=%+v", code, migratedResp)
	}
	afterSubMigration, _ := srv.db.ListUsers()
	if len(afterSubMigration) != len(beforeSubMigration) {
		t.Fatalf("expected no duplicate user on sub migration, before=%d after=%d", len(beforeSubMigration), len(afterSubMigration))
	}
	reloadedRealOwner, _ = srv.db.GetUserByID(realOwner.ID)
	if reloadedRealOwner.OAuthSub != "kioubit--migrated--sub-06" {
		t.Fatalf("expected real_asn_owner oauth_sub updated, got %+v", reloadedRealOwner)
	}
}

// TestSMTPDisabledEmailPolicy 验证 SMTP 未开启时前后端邮箱策略: 不要求也不允许用户配置/验证邮箱, 且可直接登录, 开启 SMTP 后历史无邮箱用户不死锁并可正常绑定邮箱.
func TestSMTPDisabledEmailPolicy(t *testing.T) {
	srv := newTestServer(t, nil)
	// 不注入 sendHook 且 cfg.SMTP.Enabled=false, 模拟 SMTP 未开启状态.

	// 1. /api/v1/system/info 应返回 smtpEnabled=false.
	code, infoResp := doJSONRequest(t, srv, http.MethodGet, "/api/v1/system/info", "", nil)
	if code != http.StatusOK || !infoResp.Success {
		t.Fatalf("GET /api/v1/system/info failed: code=%d resp=%+v", code, infoResp)
	}
	if infoResp.Data.(map[string]any)["smtpEnabled"] != false {
		t.Fatalf("expected smtpEnabled=false in system/info, got %+v", infoResp.Data)
	}

	// 2. SMTP 关闭时注册若携带 email 应被 403 拒绝.
	code, rejectResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": "nosmtp_admin",
		"password": "Password123!",
		"email":    "blocked@dn42.example",
	})
	if code != http.StatusForbidden || rejectResp.Success {
		t.Fatalf("register with email while SMTP disabled expected 403, got code=%d resp=%+v", code, rejectResp)
	}

	// 3. 不携带 email 注册首位管理员与普通用户应成功且 verificationRequired=false.
	code, regAdmin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": "nosmtp_admin",
		"password": "Password123!",
	})
	if code != http.StatusOK || !regAdmin.Success {
		t.Fatalf("register admin without email failed: code=%d resp=%+v", code, regAdmin)
	}
	regAdminData := regAdmin.Data.(map[string]any)
	if regAdminData["role"] != "admin" || regAdminData["verificationRequired"] != false || regAdminData["smtpEnabled"] != false {
		t.Fatalf("unexpected register response while SMTP disabled: %+v", regAdminData)
	}

	code, regUser := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/register", "", map[string]any{
		"username": "nosmtp_user",
		"password": "Password123!",
	})
	if code != http.StatusOK || !regUser.Success {
		t.Fatalf("register second user without email failed: code=%d resp=%+v", code, regUser)
	}

	// 4. 直接登录应成功, 无需邮箱验证.
	code, loginAdmin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "nosmtp_admin",
		"password": "Password123!",
	})
	if code != http.StatusOK || !loginAdmin.Success {
		t.Fatalf("admin login without email failed: code=%d resp=%+v", code, loginAdmin)
	}
	adminToken := loginAdmin.Data.(map[string]any)["token"].(string)

	code, loginUser := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "nosmtp_user",
		"password": "Password123!",
	})
	if code != http.StatusOK || !loginUser.Success {
		t.Fatalf("user login without email failed: code=%d resp=%+v", code, loginUser)
	}
	userToken := loginUser.Data.(map[string]any)["token"].(string)

	// 5. 邮箱验证/重发/改绑挑战/ASN 邮箱挑战/编辑邮箱与 emailVerified 均应被 403 拒绝.
	if code, _ := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/verifyEmail", "", map[string]any{
		"username": "nosmtp_user",
		"code":     "123456",
	}); code != http.StatusForbidden {
		t.Fatalf("verifyEmail while SMTP disabled expected 403, got %d", code)
	}
	if code, _ := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/resendVerifyEmail", "", map[string]any{
		"username": "nosmtp_user",
	}); code != http.StatusForbidden {
		t.Fatalf("resendVerifyEmail while SMTP disabled expected 403, got %d", code)
	}
	if code, _ := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/emailChangeChallenge", userToken, map[string]any{
		"email": "try@dn42.example",
	}); code != http.StatusForbidden {
		t.Fatalf("emailChangeChallenge while SMTP disabled expected 403, got %d", code)
	}
	if code, _ := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/asnChallenge", userToken, map[string]any{
		"asn":    4242423601,
		"method": "email",
	}); code != http.StatusForbidden {
		t.Fatalf("asnChallenge(method=email) while SMTP disabled expected 403, got %d", code)
	}

	member, err := srv.db.GetUserByUsername("nosmtp_user")
	if err != nil {
		t.Fatalf("load nosmtp_user failed: %v", err)
	}
	if code, _ := doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", adminToken, map[string]any{
		"userId": member.ID,
		"email":  "adminset@dn42.example",
	}); code != http.StatusForbidden {
		t.Fatalf("admin setting user email while SMTP disabled expected 403, got %d", code)
	}
	if code, _ := doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", adminToken, map[string]any{
		"userId":        member.ID,
		"emailVerified": true,
	}); code != http.StatusForbidden {
		t.Fatalf("admin setting emailVerified while SMTP disabled expected 403, got %d", code)
	}

	// 修改用户名等非邮箱字段仍正常可用.
	if code, editResp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", userToken, map[string]any{
		"username": "nosmtp_renamed",
	}); code != http.StatusOK || !editResp.Success {
		t.Fatalf("renaming user while SMTP disabled failed: code=%d resp=%+v", code, editResp)
	}

	// 6. 后续开启 SMTP 后, 无邮箱老用户仍可正常登录并能通过验证码绑定新邮箱.
	mailCap := &testMailCapture{}
	srv.GetMailer().SetSendHook(mailCap.record)

	code, infoAfter := doJSONRequest(t, srv, http.MethodGet, "/api/v1/system/info", "", nil)
	if code != http.StatusOK || infoAfter.Data.(map[string]any)["smtpEnabled"] != true {
		t.Fatalf("expected smtpEnabled=true after enabling SMTP, got code=%d resp=%+v", code, infoAfter)
	}

	code, relogin := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/login", "", map[string]any{
		"username": "nosmtp_renamed",
		"password": "Password123!",
	})
	if code != http.StatusOK || !relogin.Success {
		t.Fatalf("existing no-email user login after enabling SMTP failed: code=%d resp=%+v", code, relogin)
	}
	reloginToken := relogin.Data.(map[string]any)["token"].(string)

	code, chResp := doJSONRequest(t, srv, http.MethodPost, "/api/v1/user/emailChangeChallenge", reloginToken, map[string]any{
		"email": "later@dn42.example",
	})
	if code != http.StatusOK || !chResp.Success {
		t.Fatalf("emailChangeChallenge after enabling SMTP failed: code=%d resp=%+v", code, chResp)
	}
	vCode := extractCodeFromHTML(t, mailCap.last().HTMLBody)
	code, bindEmailResp := doJSONRequest(t, srv, http.MethodPut, "/api/v1/user/edit", reloginToken, map[string]any{
		"email":     "later@dn42.example",
		"emailCode": vCode,
	})
	if code != http.StatusOK || !bindEmailResp.Success {
		t.Fatalf("binding email after enabling SMTP failed: code=%d resp=%+v", code, bindEmailResp)
	}
}

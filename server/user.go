// 本文件实现用户与鉴权模块的全部 HTTP 接口处理函数, 包括本地注册登录、多源 OAuth2 回调与原子多 ASN 同步、资料编辑、多 ASN 绑定/解绑与账号注销.
package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"autopeer/auth"
	"autopeer/database"
	"autopeer/email"
	"autopeer/postLog"
	"autopeer/security"
)

// userASNView 返回给前端的标准化用户 ASN 绑定视图.
type userASNView struct {
	ASN        int64  `json:"asn"`
	Mntner     string `json:"mntner"`
	VerifiedBy string `json:"verifiedBy"`
	CreatedAt  string `json:"createdAt"`
}

// buildUserASNViews 将数据库层的 UserASN 切片转换为接口响应视图切片.
func buildUserASNViews(items []database.UserASN) []userASNView {
	views := make([]userASNView, 0, len(items))
	for _, item := range items {
		views = append(views, userASNView{
			ASN:        item.ASN,
			Mntner:     item.Mntner,
			VerifiedBy: item.VerifiedBy,
			CreatedAt:  item.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	return views
}

// handleUserRegister 处理 POST /api/v1/user/register 本地注册请求, 首用户自动成为 admin 且 creator 为 system.
func (s *Server) handleUserRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Email    string `json:"email"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)

	smtpEnabled := s.mailer.IsEnabled()
	if err := security.ValidateUsername(req.Username); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.ValidatePassword(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if smtpEnabled {
		if err := security.ValidateEmail(req.Email); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		if req.Email != "" {
			writeError(w, http.StatusForbidden, "email cannot be configured when SMTP is disabled")
			return
		}
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to hash password during registration: %v", err))
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}

	created, err := s.db.CreateLocalUser(&database.User{
		Username:      req.Username,
		PasswordHash:  hash,
		Email:         req.Email,
		EmailVerified: false,
	})
	if err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "username already exists")
			return
		}
		if errors.Is(err, database.ErrEmailAlreadyExists) {
			writeError(w, http.StatusConflict, "email is already registered")
			return
		}
		postLog.Error(fmt.Sprintf("failed to create local user (username=%s): %v", req.Username, err))
		writeError(w, http.StatusInternalServerError, "registration failed")
		return
	}

	if !smtpEnabled {
		s.recordAudit(created.ID, "user.register", "user", created.ID, true, fmt.Sprintf("role=%s creator=%s smtpEnabled=false", created.Role, created.Creator))
		postLog.Info(fmt.Sprintf("user registered (SMTP disabled): id=%d username=%s role=%s", created.ID, created.Username, created.Role))
		writeSuccess(w, "registration successful; you can now sign in", map[string]any{
			"userId":               created.ID,
			"username":             created.Username,
			"role":                 created.Role,
			"emailVerified":        false,
			"verificationRequired": false,
			"emailSent":            false,
			"smtpEnabled":          false,
		})
		return
	}

	emailSent := false
	emailError := ""
	if ch, chErr := s.challenges.CreateRegisterCode(created.ID, created.Email, false); chErr != nil {
		emailError = chErr.Error()
		postLog.Error(fmt.Sprintf("failed to create registration verification code (userId=%d): %v", created.ID, chErr))
	} else {
		sendCtx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		sendErr := s.mailer.SendRegistrationVerification(
			sendCtx, created.Email, created.Username, ch.Code,
			s.challenges.GetTTLMinutes(), s.siteName(), s.cfg.GetBaseURL(),
		)
		cancel()
		if sendErr != nil {
			emailError = sendErr.Error()
			postLog.Warning(fmt.Sprintf("registration email delivery failed (userId=%d email=%s): %v", created.ID, created.Email, sendErr))
		} else {
			emailSent = true
		}
	}

	s.recordAudit(created.ID, "user.register", "user", created.ID, true, fmt.Sprintf("role=%s creator=%s emailSent=%t", created.Role, created.Creator, emailSent))
	postLog.Info(fmt.Sprintf("user registered: id=%d username=%s role=%s emailSent=%t", created.ID, created.Username, created.Role, emailSent))

	msg := "registration successful; please verify your email using the code sent to your inbox"
	if !emailSent {
		msg = "registration successful, but the verification email could not be sent yet; check SMTP settings or request a new code"
	}
	respData := map[string]any{
		"userId":               created.ID,
		"username":             created.Username,
		"role":                 created.Role,
		"emailVerified":        false,
		"verificationRequired": true,
		"emailSent":            emailSent,
		"smtpEnabled":          true,
		"expireMinutes":        s.challenges.GetTTLMinutes(),
	}
	if emailError != "" {
		respData["emailError"] = emailError
	}
	writeSuccess(w, msg, respData)
}

// handleUserVerifyEmail 处理 POST /api/v1/user/verifyEmail 请求, 校验注册邮箱验证码并将 email_verified 标记为 true.
func (s *Server) handleUserVerifyEmail(w http.ResponseWriter, r *http.Request) {
	if !s.mailer.IsEnabled() {
		writeError(w, http.StatusForbidden, "email verification is disabled when SMTP is not enabled")
		return
	}
	var req struct {
		Username string `json:"username"`
		Email    string `json:"email"`
		Code     string `json:"code"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)
	req.Code = strings.TrimSpace(req.Code)
	if (req.Username == "" && req.Email == "") || req.Code == "" {
		writeError(w, http.StatusBadRequest, "username (or email) and verification code are required")
		return
	}

	user, statusCode, errMsg := s.resolveUserByIdentifier(req.Username, req.Email)
	if statusCode != http.StatusOK {
		writeError(w, statusCode, errMsg)
		return
	}
	if user.EmailVerified {
		writeSuccess(w, "email is already verified", map[string]any{"emailVerified": true})
		return
	}

	if err := s.challenges.VerifyRegisterCode(user.ID, req.Code); err != nil {
		s.recordAudit(user.ID, "user.verify_email", "user", user.ID, false, err.Error())
		switch {
		case errors.Is(err, auth.ErrChallengeLocked):
			writeError(w, http.StatusTooManyRequests, err.Error())
		case errors.Is(err, auth.ErrChallengeNotFound), errors.Is(err, auth.ErrChallengeMismatch):
			writeError(w, http.StatusBadRequest, err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "failed to verify email code")
		}
		return
	}

	if err := s.db.SetUserEmailVerified(user.ID, true); err != nil {
		postLog.Error(fmt.Sprintf("failed to set email_verified=true (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "failed to update email verification status")
		return
	}

	s.recordAudit(user.ID, "user.verify_email", "user", user.ID, true, fmt.Sprintf("email=%s", user.Email))
	postLog.Info(fmt.Sprintf("user email verified: id=%d username=%s", user.ID, user.Username))
	writeSuccess(w, "email verified successfully", map[string]any{"emailVerified": true})
}

// handleUserResendVerifyEmail 处理 POST /api/v1/user/resendVerifyEmail 请求, 为未验证邮箱的用户重发注册验证码.
func (s *Server) handleUserResendVerifyEmail(w http.ResponseWriter, r *http.Request) {
	if !s.mailer.IsEnabled() {
		writeError(w, http.StatusForbidden, "email verification is disabled when SMTP is not enabled")
		return
	}
	var req struct {
		Username string `json:"username"`
		Email    string `json:"email"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)
	if req.Username == "" && req.Email == "" {
		writeError(w, http.StatusBadRequest, "username or email is required")
		return
	}

	user, statusCode, errMsg := s.resolveUserByIdentifier(req.Username, req.Email)
	if statusCode != http.StatusOK {
		writeError(w, statusCode, errMsg)
		return
	}
	if user.EmailVerified {
		writeError(w, http.StatusBadRequest, "email address is already verified")
		return
	}
	if user.Email == "" {
		writeError(w, http.StatusBadRequest, "user account has no email address configured")
		return
	}

	ch, err := s.challenges.CreateRegisterCode(user.ID, user.Email, true)
	if err != nil {
		if errors.Is(err, auth.ErrResendTooFrequent) {
			writeError(w, http.StatusTooManyRequests, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to generate verification code")
		return
	}

	sendCtx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	sendErr := s.mailer.SendRegistrationVerification(
		sendCtx, user.Email, user.Username, ch.Code,
		s.challenges.GetTTLMinutes(), s.siteName(), s.cfg.GetBaseURL(),
	)
	cancel()
	if sendErr != nil {
		status := http.StatusBadGateway
		if errors.Is(sendErr, email.ErrSMTPDisabled) {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, fmt.Sprintf("failed to send verification email: %v", sendErr))
		return
	}

	s.recordAudit(user.ID, "user.resend_verify_email", "user", user.ID, true, fmt.Sprintf("email=%s", user.Email))
	writeSuccess(w, "verification code sent", map[string]any{
		"email":         maskEmail(user.Email),
		"expireMinutes": s.challenges.GetTTLMinutes(),
	})
}

// resolveUserByIdentifier 根据用户名或邮箱安全解析目标用户记录.
func (s *Server) resolveUserByIdentifier(username, emailAddr string) (*database.User, int, string) {
	if username != "" {
		if err := security.CheckSafeInput("username", username); err != nil {
			return nil, http.StatusBadRequest, err.Error()
		}
		u, err := s.db.GetUserByUsername(username)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return nil, http.StatusNotFound, "user account not found"
			}
			return nil, http.StatusInternalServerError, "failed to query user"
		}
		return u, http.StatusOK, ""
	}
	if err := security.ValidateEmail(emailAddr); err != nil {
		return nil, http.StatusBadRequest, err.Error()
	}
	u, err := s.db.GetUserByEmail(emailAddr)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, http.StatusNotFound, "user account not found"
		}
		return nil, http.StatusInternalServerError, "failed to query user"
	}
	return u, http.StatusOK, ""
}

// siteName 返回配置中的站点名称 (优先 siteName, 空值回退 server.name / DN42-AutoPeer).
func (s *Server) siteName() string {
	return s.cfg.GetEffectiveSiteName()
}

// maskEmail 对邮箱本地部分执行轻量脱敏以便在登录提示中安全展示.
func maskEmail(addr string) string {
	parts := strings.Split(addr, "@")
	if len(parts) != 2 || parts[0] == "" {
		return addr
	}
	local := parts[0]
	if len(local) <= 2 {
		return local[:1] + "***@" + parts[1]
	}
	return local[:2] + "***@" + parts[1]
}

// handleUserLogin 处理 POST /api/v1/user/login 本地账号登录请求并签发 Bearer Token, 对未知用户执行等时防枚举校验.
func (s *Server) handleUserLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "username and password are required")
		return
	}
	if err := security.CheckSafeInput("username", req.Username); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	user, err := s.db.GetUserByUsername(req.Username)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			// 执行虚拟 bcrypt 校验以消除用户名存在性时序差异.
			_ = auth.VerifyPassword("", req.Password)
			writeError(w, http.StatusUnauthorized, "invalid username or password")
			return
		}
		postLog.Error(fmt.Sprintf("failed to query user during login (username=%s): %v", req.Username, err))
		writeError(w, http.StatusInternalServerError, "login service error")
		return
	}

	if !auth.VerifyPassword(user.PasswordHash, req.Password) {
		s.recordAudit(user.ID, "user.login", "user", user.ID, false, "invalid password")
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	if s.mailer.IsEnabled() && strings.TrimSpace(user.Email) != "" && !user.EmailVerified {
		s.recordAudit(user.ID, "user.login", "user", user.ID, false, "email not verified")
		writeErrorData(
			w,
			http.StatusForbidden,
			"email address is not verified; please verify your email before signing in",
			map[string]any{
				"emailVerified":             false,
				"requiresEmailVerification": true,
				"username":                  user.Username,
				"email":                     maskEmail(user.Email),
			},
		)
		return
	}

	token, expireAt, err := s.tokens.GenerateToken(user.ID, user.Username, auth.Role(user.Role))
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to generate login token (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	s.recordAudit(user.ID, "user.login", "user", user.ID, true, "local login")
	postLog.Info(fmt.Sprintf("user logged in: id=%d username=%s", user.ID, user.Username))

	writeSuccess(w, "login successful", map[string]any{
		"token":    token,
		"expireAt": expireAt.UTC().Format(time.RFC3339),
		"role":     user.Role,
	})
}

// handleUserLogout 处理 POST /api/v1/user/logout 注销当前 Bearer Token.
func (s *Server) handleUserLogout(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	claims := currentClaims(r)
	s.tokens.RevokeToken(claims.JTI, claims.ExpireAt)

	s.recordAudit(user.ID, "user.logout", "user", user.ID, true, "token revoked")
	postLog.Info(fmt.Sprintf("user logged out: id=%d username=%s", user.ID, user.Username))

	writeSuccess(w, "logout successful", nil)
}

// handleUserOAuthLogin 处理 POST /api/v1/user/oauthLogin 多源 OAuth2 (默认 Kioubit DN42) 回调登录并原子同步名下全部有效 ASN.
func (s *Server) handleUserOAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code     string `json:"code"`
		State    string `json:"state"`
		Provider string `json:"provider"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.Code = strings.TrimSpace(req.Code)
	req.State = strings.TrimSpace(req.State)
	req.Provider = strings.TrimSpace(req.Provider)
	if err := security.ValidateOAuthParam("code", req.Code); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.ValidateOAuthParam("state", req.State); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Provider != "" {
		if err := security.CheckSafeInput("provider", req.Provider); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	provider, err := s.oauthRegistry.Get(req.Provider)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.oauthRegistry.ConsumeCode(provider.GetName(), req.Code); err != nil {
		postLog.Warning(fmt.Sprintf("rejected replayed oauth code (provider=%s): %v", provider.GetName(), err))
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	oauthCtx := auth.WithOAuthRedirectURL(r.Context(), s.requestOAuthCallbackURL(r))
	oauthInfo, err := provider.ExchangeAndFetch(oauthCtx, req.Code)
	if err != nil {
		postLog.Warning(fmt.Sprintf("oauth2 login verification failed (provider=%s): %v", provider.GetName(), err))
		writeError(w, http.StatusUnauthorized, fmt.Sprintf("oauth2 verification failed: %v", err))
		return
	}

	providerName := provider.GetName()
	normalizedASNs := auth.NormalizeDN42ASNs(oauthInfo.ASNs)
	user, err := s.db.GetUserByOAuth(providerName, oauthInfo.Sub)
	if err != nil {
		if !errors.Is(err, database.ErrNotFound) {
			postLog.Error(fmt.Sprintf("failed to query oauth user (provider=%s sub=%s): %v", providerName, oauthInfo.Sub, err))
			writeError(w, http.StatusInternalServerError, "failed to query user")
			return
		}

		// 若该外部 OAuth 身份尚未直连账号, 先检查是否已有唯一的本地账号持有本次验证的 DN42 ASN;
		// 若唯一匹配则直接关联 oauth_provider/oauth_sub 并登录到该既有账号, 避免重复建号导致 ASN 冲突.
		matchedUser, matched, matchErr := s.findAndLinkUserByOAuthASNs(providerName, oauthInfo.Sub, normalizedASNs)
		if matchErr != nil {
			postLog.Error(fmt.Sprintf("failed to match existing user by oauth ASNs (provider=%s sub=%s): %v", providerName, oauthInfo.Sub, matchErr))
			writeError(w, http.StatusInternalServerError, "failed to query user")
			return
		}
		if matched && matchedUser != nil {
			user = matchedUser
		}
	} else if user != nil && len(normalizedASNs) > 0 {
		// 若命中的是历史重复创建的空 OAuth 壳账号 (无 ASN、无 Peer、非管理员、creator=oauth),
		// 且本次 OAuth 权威 ASN 唯一归属于另一个已有账号, 则自动回收该空壳并直连登录原账号.
		if recovered, ok, recErr := s.recoverExistingOwnerFromEmptyOAuthShell(user, providerName, oauthInfo.Sub, normalizedASNs); recErr != nil {
			postLog.Warning(fmt.Sprintf("failed to recover existing ASN owner from empty oauth shell (shellUserId=%d): %v", user.ID, recErr))
		} else if ok && recovered != nil {
			user = recovered
		}
	}
	if user == nil {
		placeholderHash, hashErr := auth.GenerateRandomPlaceholderHash()
		if hashErr != nil {
			postLog.Error(fmt.Sprintf("failed to generate oauth placeholder password: %v", hashErr))
			writeError(w, http.StatusInternalServerError, "failed to initialize user")
			return
		}

		// 清洗外部用户名以符合本地用户名规范, 冲突时追加数字后缀.
		var cleanBuf strings.Builder
		for _, ch := range oauthInfo.Username {
			if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.' {
				cleanBuf.WriteRune(ch)
			}
		}
		baseName := strings.TrimLeft(cleanBuf.String(), "_-.")
		if len(baseName) < 3 {
			baseName = "dn42user"
		}
		if len(baseName) > 48 {
			baseName = baseName[:48]
		}

		emailAddr := ""
		if s.mailer.IsEnabled() {
			emailAddr = strings.TrimSpace(oauthInfo.Email)
			if emailAddr != "" && security.ValidateEmail(emailAddr) != nil {
				emailAddr = ""
			}
		}

		var createErr error
		candidate := baseName
		for i := 0; i < 5; i++ {
			if i > 0 {
				candidate = fmt.Sprintf("%s_%d", baseName, time.Now().UTC().UnixNano()%100000+int64(i))
			}
			user, createErr = s.db.CreateOAuthUser(&database.User{
				Username:      candidate,
				PasswordHash:  placeholderHash,
				Email:         emailAddr,
				Role:          string(auth.RoleUser),
				OAuthProvider: providerName,
				OAuthSub:      oauthInfo.Sub,
				Creator:       "oauth",
			})
			if createErr == nil {
				break
			}
			if !errors.Is(createErr, database.ErrAlreadyExists) {
				break
			}
			// 若因并发回调已由另一请求创建同一外部账号, 直接回查复用.
			if existingUser, fetchErr := s.db.GetUserByOAuth(providerName, oauthInfo.Sub); fetchErr == nil {
				user = existingUser
				createErr = nil
				break
			}
		}
		if createErr != nil {
			postLog.Error(fmt.Sprintf("failed to create oauth user (provider=%s sub=%s): %v", providerName, oauthInfo.Sub, createErr))
			writeError(w, http.StatusInternalServerError, "failed to create oauth user")
			return
		}
	}

	mntner := oauthInfo.Mntner
	if security.ValidateMntner(mntner) != nil {
		mntner = ""
	}
	verifiedBy := providerName + "_oauth"

	syncRes, err := s.db.SyncOAuthASNs(user.ID, mntner, verifiedBy, normalizedASNs)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to sync oauth ASNs (userId=%d provider=%s): %v", user.ID, providerName, err))
		writeError(w, http.StatusInternalServerError, "failed to sync ASN list")
		return
	}
	if len(syncRes.Conflicts) > 0 {
		postLog.Warning(fmt.Sprintf("oauth ASN sync skipped conflicting ASNs already owned by other users (userId=%d conflicts=%v)", user.ID, syncRes.Conflicts))
	}

	asns, err := s.db.ListUserASNs(user.ID)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to list oauth user ASNs (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "failed to load ASN list")
		return
	}

	token, expireAt, err := s.tokens.GenerateToken(user.ID, user.Username, auth.Role(user.Role))
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to generate oauth login token (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "failed to generate token")
		return
	}

	s.recordAudit(user.ID, "user.oauth_login", "user", user.ID, true,
		fmt.Sprintf("provider=%s added=%d updated=%d removed=%d conflicts=%d",
			providerName, len(syncRes.Added), len(syncRes.Updated), len(syncRes.Removed), len(syncRes.Conflicts)))
	postLog.Info(fmt.Sprintf("oauth user logged in and synced ASNs: id=%d username=%s provider=%s totalAsns=%d",
		user.ID, user.Username, providerName, len(asns)))

	writeSuccess(w, "oauth login successful", map[string]any{
		"token":         token,
		"expireAt":      expireAt.UTC().Format(time.RFC3339),
		"oauthProvider": user.OAuthProvider,
		"asns":          buildUserASNViews(asns),
	})
}

// handleUserGetInfo 处理 GET /api/v1/user/getInfo 请求, 返回当前用户基础信息与已绑定 ASN 列表.
func (s *Server) handleUserGetInfo(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	asns, err := s.db.ListUserASNs(user.ID)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to list user ASNs (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "failed to get user info")
		return
	}

	writeSuccess(w, "", map[string]any{
		"userId":        user.ID,
		"username":      user.Username,
		"email":         user.Email,
		"emailVerified": user.EmailVerified,
		"role":          user.Role,
		"oauthProvider": user.OAuthProvider,
		"asns":          buildUserASNViews(asns),
	})
}

// handleUserList 处理 GET /api/v1/user/list 请求 (仅管理员), 返回全部用户及其已绑定的 DN42 ASN/Maintainer/验证来源信息.
func (s *Server) handleUserList(w http.ResponseWriter, _ *http.Request) {
	users, err := s.db.ListUsers()
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to list users: %v", err))
		writeError(w, http.StatusInternalServerError, "failed to load users")
		return
	}

	allASNs, err := s.db.ListAllUserASNs()
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to list all user ASNs: %v", err))
		writeError(w, http.StatusInternalServerError, "failed to load user ASNs")
		return
	}

	asnByUser := make(map[int64][]database.UserASN)
	for _, item := range allASNs {
		asnByUser[item.UserID] = append(asnByUser[item.UserID], item)
	}

	items := make([]map[string]any, 0, len(users))
	for _, u := range users {
		asnViews := buildUserASNViews(asnByUser[u.ID])
		var (
			primaryASN        int64
			primaryMntner     string
			primaryVerifiedBy string
		)
		if len(asnViews) > 0 {
			primaryASN = asnViews[0].ASN
			primaryMntner = asnViews[0].Mntner
			primaryVerifiedBy = asnViews[0].VerifiedBy
		}
		items = append(items, map[string]any{
			"id":            u.ID,
			"username":      u.Username,
			"email":         u.Email,
			"emailVerified": u.EmailVerified,
			"role":          u.Role,
			"oauthProvider": u.OAuthProvider,
			"creator":       u.Creator,
			"createdAt":     u.CreatedAt.UTC().Format(time.RFC3339),
			"asn":           primaryASN,
			"mntner":        primaryMntner,
			"verifiedBy":    primaryVerifiedBy,
			"asns":          asnViews,
		})
	}

	writeSuccess(w, "", map[string]any{
		"users": items,
	})
}

// handleUserEmailChangeChallenge 处理 POST /api/v1/user/emailChangeChallenge 请求, 校验新邮箱唯一性并向新邮箱发送 6 位验证码.
func (s *Server) handleUserEmailChangeChallenge(w http.ResponseWriter, r *http.Request) {
	if !s.mailer.IsEnabled() {
		writeError(w, http.StatusForbidden, "email configuration is disabled when SMTP is not enabled")
		return
	}
	user := currentUser(r)
	var req struct {
		Email string `json:"email"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.Email = strings.TrimSpace(req.Email)
	if err := security.ValidateEmail(req.Email); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.EqualFold(req.Email, strings.TrimSpace(user.Email)) {
		writeError(w, http.StatusBadRequest, "new email must be different from current email")
		return
	}

	if existing, err := s.db.GetUserByEmail(req.Email); err == nil && existing.ID != user.ID {
		writeError(w, http.StatusConflict, "email is already registered")
		return
	} else if err != nil && !errors.Is(err, database.ErrNotFound) {
		postLog.Error(fmt.Sprintf("failed to check email availability (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "failed to check email availability")
		return
	}

	ch, err := s.challenges.CreateEmailChangeCode(user.ID, req.Email, true)
	if err != nil {
		if errors.Is(err, auth.ErrResendTooFrequent) {
			writeError(w, http.StatusTooManyRequests, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to generate verification code")
		return
	}

	sendCtx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	sendErr := s.mailer.SendEmailChangeVerification(
		sendCtx, req.Email, user.Username, ch.Code,
		s.challenges.GetTTLMinutes(), s.siteName(), s.cfg.GetBaseURL(),
	)
	cancel()
	if sendErr != nil {
		s.challenges.CancelEmailChangeCode(user.ID)
		s.recordAudit(user.ID, "user.email_change_challenge", "user", user.ID, false, sendErr.Error())
		status := http.StatusBadGateway
		if errors.Is(sendErr, email.ErrSMTPDisabled) {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, fmt.Sprintf("failed to send verification email: %v", sendErr))
		return
	}

	s.recordAudit(user.ID, "user.email_change_challenge", "user", user.ID, true, fmt.Sprintf("newEmail=%s", req.Email))
	writeSuccess(w, "verification code sent to new email", map[string]any{
		"email":         req.Email,
		"expireMinutes": s.challenges.GetTTLMinutes(),
	})
}

// handleUserEdit 处理 PUT /api/v1/user/edit 请求, 支持普通用户与管理员修改自身用户名、邮箱或密码, 也支持管理员按 userId 修改任意用户的用户名、邮箱、密码、角色与邮箱认证状态.
func (s *Server) handleUserEdit(w http.ResponseWriter, r *http.Request) {
	operator := currentUser(r)
	var req struct {
		UserID        int64  `json:"userId"`
		Username      string `json:"username"`
		Email         string `json:"email"`
		EmailCode     string `json:"emailCode"`
		OldPassword   string `json:"oldPassword"`
		NewPassword   string `json:"newPassword"`
		Role          string `json:"role"`
		EmailVerified *bool  `json:"emailVerified"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	isAdmin := auth.Role(operator.Role) == auth.RoleAdmin
	targetUser := operator
	isAdminOther := false
	if req.UserID > 0 && req.UserID != operator.ID {
		if !isAdmin {
			writeError(w, http.StatusForbidden, "only administrators can edit other users")
			return
		}
		loaded, err := s.db.GetUserByID(req.UserID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusNotFound, "target user not found")
				return
			}
			postLog.Error(fmt.Sprintf("failed to load target user for edit (userId=%d): %v", req.UserID, err))
			writeError(w, http.StatusInternalServerError, "failed to load target user")
			return
		}
		targetUser = loaded
		isAdminOther = true
	}

	req.Username = strings.TrimSpace(req.Username)
	req.Email = strings.TrimSpace(req.Email)
	req.EmailCode = strings.TrimSpace(req.EmailCode)
	req.Role = strings.ToLower(strings.TrimSpace(req.Role))

	if !isAdmin && (req.Role != "" || req.EmailVerified != nil) {
		writeError(w, http.StatusForbidden, "only administrators can change role or email verification status")
		return
	}
	if !s.mailer.IsEnabled() {
		if req.Email != "" {
			writeError(w, http.StatusForbidden, "email cannot be configured when SMTP is disabled")
			return
		}
		if req.EmailVerified != nil {
			writeError(w, http.StatusForbidden, "email verification status cannot be changed when SMTP is disabled")
			return
		}
	}
	if req.Username == "" && req.Email == "" && req.NewPassword == "" && req.Role == "" && req.EmailVerified == nil {
		writeError(w, http.StatusBadRequest, "at least one updatable field must be provided")
		return
	}

	// 校验角色变更 (仅允许 user / admin, 且禁止降级系统内最后一名管理员).
	roleToUpdate := ""
	if req.Role != "" {
		if req.Role != string(auth.RoleUser) && req.Role != string(auth.RoleAdmin) {
			writeError(w, http.StatusBadRequest, "invalid role (allowed: user, admin)")
			return
		}
		if req.Role != targetUser.Role {
			if targetUser.Role == string(auth.RoleAdmin) && req.Role != string(auth.RoleAdmin) {
				allUsers, listErr := s.db.ListUsers()
				if listErr != nil {
					writeError(w, http.StatusInternalServerError, "failed to verify remaining administrators")
					return
				}
				otherAdmins := 0
				for _, u := range allUsers {
					if u.ID != targetUser.ID && u.Role == string(auth.RoleAdmin) {
						otherAdmins++
					}
				}
				if otherAdmins == 0 {
					writeError(w, http.StatusBadRequest, "cannot demote the last remaining administrator")
					return
				}
			}
			roleToUpdate = req.Role
		}
	}

	// 校验用户名变更 (普通用户与管理员均可修改自身用户名, 管理员亦可修改任意用户用户名;
	// 更改用户名时禁止以 AS 开头, 并在数据库层执行大小写不敏感的查重校验).
	usernameToUpdate := ""
	if req.Username != "" {
		if req.Username != targetUser.Username {
			if err := security.ValidateUsernameChange(req.Username); err != nil {
				s.recordAudit(operator.ID, "user.edit", "user", targetUser.ID, false, fmt.Sprintf("rejected username change: %v", err))
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			exists, err := s.db.IsUsernameExists(req.Username, targetUser.ID)
			if err != nil {
				postLog.Error(fmt.Sprintf("failed to check username availability (userId=%d): %v", targetUser.ID, err))
				writeError(w, http.StatusInternalServerError, "failed to check username availability")
				return
			}
			if exists {
				s.recordAudit(operator.ID, "user.edit", "user", targetUser.ID, false, fmt.Sprintf("duplicate username rejected: %s", req.Username))
				writeError(w, http.StatusConflict, "username already exists")
				return
			}
			usernameToUpdate = req.Username
		}
	}

	emailToUpdate := ""
	if req.Email != "" {
		if err := security.ValidateEmail(req.Email); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if !strings.EqualFold(req.Email, strings.TrimSpace(targetUser.Email)) {
			if !isAdminOther && req.EmailCode == "" {
				writeError(w, http.StatusBadRequest, "email verification code is required when changing email")
				return
			}
			if existing, err := s.db.GetUserByEmail(req.Email); err == nil && existing.ID != targetUser.ID {
				writeError(w, http.StatusConflict, "email is already registered")
				return
			} else if err != nil && !errors.Is(err, database.ErrNotFound) {
				postLog.Error(fmt.Sprintf("failed to check email availability (userId=%d): %v", targetUser.ID, err))
				writeError(w, http.StatusInternalServerError, "failed to check email availability")
				return
			}
			emailToUpdate = req.Email
		}
	}

	if usernameToUpdate == "" && emailToUpdate == "" && req.NewPassword == "" && roleToUpdate == "" && req.EmailVerified == nil {
		switch {
		case req.Username != "" && req.Email == "":
			writeError(w, http.StatusBadRequest, "new username must be different from current username")
		case req.Email != "":
			writeError(w, http.StatusBadRequest, "new email must be different from current email")
		default:
			writeError(w, http.StatusBadRequest, "no changes detected")
		}
		return
	}

	var newHash string
	if req.NewPassword != "" {
		if !isAdminOther {
			if req.OldPassword == "" {
				writeError(w, http.StatusBadRequest, "oldPassword is required when changing password")
				return
			}
			if !auth.VerifyPassword(targetUser.PasswordHash, req.OldPassword) {
				s.recordAudit(operator.ID, "user.edit", "user", targetUser.ID, false, "old password mismatch")
				writeError(w, http.StatusUnauthorized, "old password is incorrect")
				return
			}
		}
		if err := security.ValidatePassword(req.NewPassword); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		hashed, err := auth.HashPassword(req.NewPassword)
		if err != nil {
			postLog.Error(fmt.Sprintf("failed to hash new password (userId=%d): %v", targetUser.ID, err))
			writeError(w, http.StatusInternalServerError, "failed to hash password")
			return
		}
		newHash = hashed
	}

	if emailToUpdate != "" && !isAdminOther {
		if err := s.challenges.VerifyEmailChangeCode(targetUser.ID, emailToUpdate, req.EmailCode); err != nil {
			s.recordAudit(operator.ID, "user.edit", "user", targetUser.ID, false, fmt.Sprintf("email verification failed: %v", err))
			switch {
			case errors.Is(err, auth.ErrChallengeLocked):
				writeError(w, http.StatusTooManyRequests, err.Error())
			case errors.Is(err, auth.ErrChallengeNotFound), errors.Is(err, auth.ErrChallengeMismatch):
				writeError(w, http.StatusBadRequest, err.Error())
			default:
				writeError(w, http.StatusInternalServerError, "failed to verify new email code")
			}
			return
		}
	}

	if usernameToUpdate != "" {
		if err := s.db.SetUserUsername(targetUser.ID, usernameToUpdate); err != nil {
			if errors.Is(err, database.ErrUsernameAlreadyExists) {
				writeError(w, http.StatusConflict, "username already exists")
				return
			}
			postLog.Error(fmt.Sprintf("failed to update username (userId=%d): %v", targetUser.ID, err))
			writeError(w, http.StatusInternalServerError, "failed to update username")
			return
		}
	}

	if emailToUpdate != "" || newHash != "" {
		if err := s.db.UpdateUser(targetUser.ID, emailToUpdate, newHash); err != nil {
			if errors.Is(err, database.ErrEmailAlreadyExists) {
				writeError(w, http.StatusConflict, "email is already registered")
				return
			}
			postLog.Error(fmt.Sprintf("failed to update user profile (userId=%d): %v", targetUser.ID, err))
			writeError(w, http.StatusInternalServerError, "failed to update user profile")
			return
		}
	}

	if roleToUpdate != "" {
		if err := s.db.SetUserRole(targetUser.ID, roleToUpdate); err != nil {
			postLog.Error(fmt.Sprintf("failed to update user role (userId=%d role=%s): %v", targetUser.ID, roleToUpdate, err))
			writeError(w, http.StatusInternalServerError, "failed to update user role")
			return
		}
	}

	if req.EmailVerified != nil {
		if err := s.db.SetUserEmailVerified(targetUser.ID, *req.EmailVerified); err != nil {
			postLog.Error(fmt.Sprintf("failed to update user email_verified (userId=%d): %v", targetUser.ID, err))
			writeError(w, http.StatusInternalServerError, "failed to update email verification status")
			return
		}
	}

	if newHash != "" || roleToUpdate != "" {
		s.tokens.RevokeAllForUser(targetUser.ID)
	}

	finalUsername := targetUser.Username
	if usernameToUpdate != "" {
		finalUsername = usernameToUpdate
	}
	s.recordAudit(operator.ID, "user.edit", "user", targetUser.ID, true,
		fmt.Sprintf("usernameUpdated=%t emailUpdated=%t passwordUpdated=%t roleUpdated=%t emailVerifiedSet=%t",
			usernameToUpdate != "", emailToUpdate != "", newHash != "", roleToUpdate != "", req.EmailVerified != nil))
	postLog.Info(fmt.Sprintf("user profile updated: operator=%d targetId=%d username=%s", operator.ID, targetUser.ID, finalUsername))

	writeSuccess(w, "profile updated", nil)
}

// handleUserASNMethods 处理 GET /api/v1/user/asnMethods?asn=... 请求, 查询指定 ASN 可用的验证方式 (Kioubit OAuth / E-Mail / PGP).
func (s *Server) handleUserASNMethods(w http.ResponseWriter, r *http.Request) {
	rawASN := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("asn"))), "AS")
	asn, err := strconv.ParseInt(rawASN, 10, 64)
	if err != nil || security.ValidateDN42ASN(asn) != nil {
		writeError(w, http.StatusBadRequest, "valid DN42 ASN query parameter is required")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	info, lookupErr := s.registry.LookupASN(ctx, asn)
	cancel()

	resp := map[string]any{
		"asn":             asn,
		"mntners":         []string{},
		"emails":          []string{},
		"pgpFingerprints": []string{},
		"smtpEnabled":     s.mailer.IsEnabled(),
		"methods": map[string]bool{
			"oauth": true,
			"email": false,
			"pgp":   false,
		},
	}
	if lookupErr != nil {
		resp["registryError"] = lookupErr.Error()
		writeSuccess(w, "", resp)
		return
	}

	resp["mntners"] = info.Mntners
	resp["emails"] = info.Emails
	resp["pgpFingerprints"] = info.PGPFingerprints
	resp["methods"] = map[string]bool{
		"oauth": true,
		"email": len(info.Emails) > 0 && s.mailer.IsEnabled(),
		"pgp":   len(info.PGPFingerprints) > 0,
	}
	writeSuccess(w, "", resp)
}

// handleUserASNChallenge 处理 POST /api/v1/user/asnChallenge 请求, 为 E-Mail 或 PGP 验证方式签发一次性 ASN 归属挑战.
func (s *Server) handleUserASNChallenge(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		ASN    auth.FlexASN `json:"asn"`
		Method string       `json:"method"`
		Email  string       `json:"email"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	asn := req.ASN.Int64()
	if err := security.ValidateDN42ASN(asn); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method != "email" && method != "pgp" {
		writeError(w, http.StatusBadRequest, "method must be either 'email' or 'pgp'")
		return
	}
	if method == "email" && !s.mailer.IsEnabled() {
		writeError(w, http.StatusForbidden, "email ASN verification is disabled when SMTP is not enabled")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	info, err := s.registry.LookupASN(ctx, asn)
	cancel()
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("failed to lookup ASN in DN42 Registry: %v", err))
		return
	}

	if method == "email" {
		if len(info.Emails) == 0 {
			writeError(w, http.StatusBadRequest, "no contact email found for this ASN in DN42 Registry")
			return
		}
		targetEmail := info.Emails[0]
		if chosen := strings.ToLower(strings.TrimSpace(req.Email)); chosen != "" {
			matched := false
			for _, candidate := range info.Emails {
				if strings.EqualFold(candidate, chosen) {
					targetEmail = candidate
					matched = true
					break
				}
			}
			if !matched {
				writeError(w, http.StatusForbidden, "selected email is not registered as a contact for this ASN in DN42 Registry")
				return
			}
		}

		ch, chErr := s.challenges.CreateASNEmailChallenge(user.ID, asn, info.GetPrimaryMntner(), targetEmail)
		if chErr != nil {
			writeError(w, http.StatusInternalServerError, "failed to create ASN email challenge")
			return
		}

		sendCtx, sendCancel := context.WithTimeout(r.Context(), 20*time.Second)
		sendErr := s.mailer.SendBindASNVerification(
			sendCtx, targetEmail, user.Username, asn, info.GetPrimaryMntner(),
			ch.Code, s.challenges.GetTTLMinutes(), s.siteName(), s.cfg.GetBaseURL(),
		)
		sendCancel()
		if sendErr != nil {
			s.challenges.ConsumeASNChallenge(ch.ID)
			status := http.StatusBadGateway
			if errors.Is(sendErr, email.ErrSMTPDisabled) {
				status = http.StatusServiceUnavailable
			}
			writeError(w, status, fmt.Sprintf("failed to send ASN verification email: %v", sendErr))
			return
		}

		s.recordAudit(user.ID, "user.asn_challenge", "user", user.ID, true, fmt.Sprintf("asn=%d method=email sentTo=%s", asn, targetEmail))
		writeSuccess(w, "ASN verification code sent", map[string]any{
			"challengeId":   ch.ID,
			"method":        "email",
			"asn":           asn,
			"mntner":        ch.Mntner,
			"sentTo":        targetEmail,
			"expireAt":      ch.ExpiresAt.UTC().Format(time.RFC3339),
			"expireMinutes": s.challenges.GetTTLMinutes(),
		})
		return
	}

	// method == "pgp"
	if len(info.PGPFingerprints) == 0 {
		writeError(w, http.StatusBadRequest, "no pgp-fingerprint found for this ASN's maintainer in DN42 Registry")
		return
	}
	ch, chErr := s.challenges.CreateASNPGPChallenge(user.ID, asn, user.Username, info.GetPrimaryMntner(), info.PGPFingerprints, info.PGPPublicKeys)
	if chErr != nil {
		writeError(w, http.StatusInternalServerError, "failed to create ASN PGP challenge")
		return
	}

	s.recordAudit(user.ID, "user.asn_challenge", "user", user.ID, true, fmt.Sprintf("asn=%d method=pgp fingerprints=%d", asn, len(info.PGPFingerprints)))
	writeSuccess(w, "PGP challenge generated", map[string]any{
		"challengeId":   ch.ID,
		"method":        "pgp",
		"asn":           asn,
		"mntner":        ch.Mntner,
		"challengeText": ch.ChallengeText,
		"fingerprints":  ch.PGPFingerprints,
		"expireAt":      ch.ExpiresAt.UTC().Format(time.RFC3339),
		"expireMinutes": s.challenges.GetTTLMinutes(),
	})
}

// requestOAuthCallbackURL 优先返回配置推导的 OAuth 回调地址, 未配置 domain 时回退至当前 HTTP 请求来源.
func (s *Server) requestOAuthCallbackURL(r *http.Request) string {
	if s.cfg != nil {
		if cb := strings.TrimSpace(s.cfg.GetOAuthCallbackURL()); cb != "" {
			return cb
		}
	}
	if r == nil {
		return ""
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" {
		return ""
	}
	if comma := strings.IndexByte(host, ','); comma > 0 {
		host = strings.TrimSpace(host[:comma])
	}
	scheme := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if comma := strings.IndexByte(scheme, ','); comma > 0 {
		scheme = strings.TrimSpace(scheme[:comma])
	}
	if scheme != "http" && scheme != "https" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	return scheme + "://" + host + "/oauth/callback"
}

// resolveOAuthBindInfo 在 ASN 绑定流程中通过 OAuth2 授权码 (优先) 或 Access Token (向后兼容) 拉取权威 DN42 身份与 ASN 列表.
func (s *Server) resolveOAuthBindInfo(r *http.Request, providerName, code, state, accessToken string) (*auth.OAuthUserInfo, string, int, string) {
	provider, pErr := s.oauthRegistry.Get(providerName)
	if pErr != nil {
		return nil, "", http.StatusBadRequest, pErr.Error()
	}

	if code != "" {
		if err := security.ValidateOAuthParam("code", code); err != nil {
			return nil, "", http.StatusBadRequest, err.Error()
		}
		if state != "" {
			if err := security.ValidateOAuthParam("state", state); err != nil {
				return nil, "", http.StatusBadRequest, err.Error()
			}
		}
		if err := s.oauthRegistry.ConsumeCode(provider.GetName(), code); err != nil {
			postLog.Warning(fmt.Sprintf("rejected replayed oauth code during ASN bind (provider=%s): %v", provider.GetName(), err))
			return nil, "", http.StatusUnauthorized, err.Error()
		}
		oauthCtx := auth.WithOAuthRedirectURL(r.Context(), s.requestOAuthCallbackURL(r))
		oauthInfo, err := provider.ExchangeAndFetch(oauthCtx, code)
		if err != nil {
			return nil, "", http.StatusUnauthorized, fmt.Sprintf("oauth ASN verification failed: %v", err)
		}
		return oauthInfo, provider.GetName(), http.StatusOK, ""
	}

	if accessToken != "" {
		if err := security.ValidateOAuthParam("oauthAccessToken", accessToken); err != nil {
			return nil, "", http.StatusBadRequest, err.Error()
		}
		oauthInfo, err := provider.FetchUserInfo(r.Context(), accessToken)
		if err != nil {
			return nil, "", http.StatusUnauthorized, fmt.Sprintf("oauth ASN verification failed: %v", err)
		}
		return oauthInfo, provider.GetName(), http.StatusOK, ""
	}

	return nil, "", http.StatusBadRequest, "oauth authorization code (or oauthAccessToken) is required for OAuth ASN verification"
}

// isEmptyOAuthShell 检查目标账号是否为无任何数据残留的自动创建空 OAuth 壳账号 (creator=oauth、非管理员、0 ASN、0 Peer).
func (s *Server) isEmptyOAuthShell(u *database.User) (bool, error) {
	if u == nil || u.Creator != "oauth" || auth.Role(u.Role) == auth.RoleAdmin {
		return false, nil
	}
	asns, err := s.db.ListUserASNs(u.ID)
	if err != nil {
		return false, err
	}
	if len(asns) > 0 {
		return false, nil
	}
	peers, err := s.db.ListPeers(u.ID, false, 0, 0)
	if err != nil {
		return false, err
	}
	return len(peers) == 0, nil
}

// findUniqueVerifiedASNOwner 根据 OAuth 返回的权威 DN42 ASN 列表检索是否唯一归属于同一个已有本地账号.
func (s *Server) findUniqueVerifiedASNOwner(normalizedASNs []int64) (*database.User, error) {
	if len(normalizedASNs) == 0 {
		return nil, nil
	}
	var matchedOwnerID int64
	for _, asn := range normalizedASNs {
		binding, err := s.db.GetUserASNByASN(asn)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				continue
			}
			return nil, err
		}
		if strings.TrimSpace(binding.VerifiedBy) == "" {
			continue
		}
		if matchedOwnerID == 0 {
			matchedOwnerID = binding.UserID
		} else if matchedOwnerID != binding.UserID {
			// 多个 ASN 分属不同本地账号时存在归属歧义, 不自动关联.
			return nil, nil
		}
	}
	if matchedOwnerID == 0 {
		return nil, nil
	}
	existing, err := s.db.GetUserByID(matchedOwnerID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	return existing, nil
}

// reclaimEmptyOAuthShell 若外部 (provider, sub) 仅被一个无 ASN/无 Peer 的历史自动建号空壳占用, 则安全回收该空壳以解除唯一性冲突.
func (s *Server) reclaimEmptyOAuthShell(providerName, sub string, targetUserID int64) (bool, error) {
	holder, err := s.db.GetUserByOAuth(providerName, sub)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if holder.ID == targetUserID {
		return false, nil
	}
	isShell, err := s.isEmptyOAuthShell(holder)
	if err != nil || !isShell {
		return false, err
	}
	if _, err := s.db.DeleteUserAndRelatedData(holder.ID); err != nil {
		return false, err
	}
	postLog.Info(fmt.Sprintf("reclaimed empty duplicate oauth shell account: shellUserId=%d shellUsername=%s targetUserId=%d provider=%s",
		holder.ID, holder.Username, targetUserID, providerName))
	return true, nil
}

// recoverExistingOwnerFromEmptyOAuthShell 在 OAuth 登录命中历史空壳账号时, 检查本次权威 ASN 是否唯一归属其他已有账号;
// 若符合条件则回收空壳并将该 OAuth 身份关联至原账号后直接返回原账号.
func (s *Server) recoverExistingOwnerFromEmptyOAuthShell(shellUser *database.User, providerName, sub string, normalizedASNs []int64) (*database.User, bool, error) {
	isShell, err := s.isEmptyOAuthShell(shellUser)
	if err != nil || !isShell {
		return nil, false, err
	}
	owner, err := s.findUniqueVerifiedASNOwner(normalizedASNs)
	if err != nil || owner == nil || owner.ID == shellUser.ID {
		return nil, false, err
	}
	if owner.OAuthProvider != "" && owner.OAuthProvider != providerName {
		return nil, false, nil
	}
	if _, err := s.db.DeleteUserAndRelatedData(shellUser.ID); err != nil {
		return nil, false, err
	}
	if err := s.db.SetUserOAuth(owner.ID, providerName, sub); err != nil {
		return nil, false, err
	}
	owner.OAuthProvider = providerName
	owner.OAuthSub = sub
	postLog.Info(fmt.Sprintf("migrated oauth identity from empty shell account (id=%d) to existing ASN owner (id=%d username=%s provider=%s)",
		shellUser.ID, owner.ID, owner.Username, providerName))
	return owner, true, nil
}

// findAndLinkUserByOAuthASNs 在外部 OAuth 身份尚未绑定任何账号时, 检索本次 OAuth 返回的 DN42 ASN 是否已唯一归属于某个既有本地账号;
// 若唯一匹配且未绑定其他 OAuth 提供商, 则自动关联/更新 (oauth_provider, oauth_sub) 并返回该账号, 避免重复建号.
func (s *Server) findAndLinkUserByOAuthASNs(providerName, sub string, normalizedASNs []int64) (*database.User, bool, error) {
	providerName = strings.TrimSpace(providerName)
	sub = strings.TrimSpace(sub)
	if providerName == "" || sub == "" || len(normalizedASNs) == 0 {
		return nil, false, nil
	}

	existing, err := s.findUniqueVerifiedASNOwner(normalizedASNs)
	if err != nil || existing == nil {
		return nil, false, err
	}
	// 仅对尚未关联 OAuth 或已关联同一 OAuth 提供商的账号执行自动关联/sub 同步, 不覆盖其他外部身份提供商.
	if existing.OAuthProvider != "" && existing.OAuthProvider != providerName {
		return nil, false, nil
	}
	if err := s.db.SetUserOAuth(existing.ID, providerName, sub); err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			reclaimed, recErr := s.reclaimEmptyOAuthShell(providerName, sub, existing.ID)
			if recErr != nil || !reclaimed {
				return nil, false, recErr
			}
			if retryErr := s.db.SetUserOAuth(existing.ID, providerName, sub); retryErr != nil {
				return nil, false, retryErr
			}
		} else {
			return nil, false, err
		}
	}
	existing.OAuthProvider = providerName
	existing.OAuthSub = sub
	postLog.Info(fmt.Sprintf("linked oauth identity to existing account via verified ASN ownership: userId=%d username=%s provider=%s",
		existing.ID, existing.Username, providerName))
	return existing, true, nil
}

// tryLinkUserOAuth 在目标账号尚未绑定第三方 OAuth 身份且外部 sub 未被其他有效账号占用时, 自动关联 oauth_provider 与 oauth_sub.
// 返回值 linked 表示目标账号当前已与该外部 OAuth 身份完成关联, warning 为冲突或失败时的可读提示.
func (s *Server) tryLinkUserOAuth(targetUser *database.User, providerName, sub string) (bool, string) {
	if targetUser == nil {
		return false, ""
	}
	providerName = strings.TrimSpace(providerName)
	sub = strings.TrimSpace(sub)
	if providerName == "" || sub == "" {
		return false, ""
	}
	if targetUser.OAuthProvider == providerName && targetUser.OAuthSub == sub {
		return true, ""
	}
	if targetUser.OAuthProvider != "" && targetUser.OAuthProvider != providerName {
		return false, "account is already linked to a different OAuth provider"
	}
	if err := s.db.SetUserOAuth(targetUser.ID, providerName, sub); err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			if reclaimed, recErr := s.reclaimEmptyOAuthShell(providerName, sub, targetUser.ID); recErr == nil && reclaimed {
				if retryErr := s.db.SetUserOAuth(targetUser.ID, providerName, sub); retryErr == nil {
					targetUser.OAuthProvider = providerName
					targetUser.OAuthSub = sub
					postLog.Info(fmt.Sprintf("linked oauth identity to existing account after reclaiming empty shell: userId=%d username=%s provider=%s", targetUser.ID, targetUser.Username, providerName))
					return true, ""
				}
			}
			postLog.Warning(fmt.Sprintf("skipped linking oauth identity (provider=%s sub=%s) to userId=%d: already linked to another account", providerName, sub, targetUser.ID))
			return false, "this OAuth identity is already linked to another account"
		}
		postLog.Warning(fmt.Sprintf("failed to link oauth identity (provider=%s) to userId=%d: %v", providerName, targetUser.ID, err))
		return false, "failed to link OAuth identity to your account"
	}
	targetUser.OAuthProvider = providerName
	targetUser.OAuthSub = sub
	postLog.Info(fmt.Sprintf("linked oauth identity to existing account: userId=%d username=%s provider=%s", targetUser.ID, targetUser.Username, providerName))
	return true, ""
}

// handleUserBindASN 处理 POST /api/v1/user/bindAsn 请求, 无论管理员还是普通用户, 绑定 ASN 均强制要求通过 Kioubit OAuth、DN42 Registry E-Mail 或 PGP 签名验证.
func (s *Server) handleUserBindASN(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		ASN              auth.FlexASN `json:"asn"`
		Action           string       `json:"action"`
		Method           string       `json:"method"`
		Mntner           string       `json:"mntner"`
		Provider         string       `json:"provider"`
		Code             string       `json:"code"`
		OAuthCode        string       `json:"oauthCode"`
		State            string       `json:"state"`
		OAuthAccessToken string       `json:"oauthAccessToken"`
		ChallengeID      string       `json:"challengeId"`
		VerificationCode string       `json:"verificationCode"`
		PGPSignature     string       `json:"pgpSignature"`
		PGPPublicKey     string       `json:"pgpPublicKey"`
		UserID           int64        `json:"userId"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "bind"
	}
	if action != "bind" && action != "unbind" {
		writeError(w, http.StatusBadRequest, "action must be either 'bind' or 'unbind'")
		return
	}

	req.Mntner = strings.TrimSpace(req.Mntner)
	if err := security.ValidateMntner(req.Mntner); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Provider = strings.TrimSpace(req.Provider)
	if req.Provider != "" {
		if err := security.CheckSafeInput("provider", req.Provider); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	isAdmin := auth.Role(user.Role) == auth.RoleAdmin
	targetUser := user
	targetUserID := user.ID
	if isAdmin && req.UserID > 0 && req.UserID != user.ID {
		loaded, err := s.db.GetUserByID(req.UserID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusNotFound, "target user not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "failed to query target user")
			return
		}
		targetUser = loaded
		targetUserID = loaded.ID
	}

	asn := req.ASN.Int64()

	// 支持安全解绑无活跃 Peer 占用的 ASN.
	if action == "unbind" {
		if err := security.ValidateDN42ASN(asn); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := s.db.DeleteUserASN(targetUserID, asn); err != nil {
			if errors.Is(err, database.ErrASNInUse) {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusNotFound, "ASN binding not found")
				return
			}
			postLog.Error(fmt.Sprintf("failed to unbind user ASN (userId=%d asn=%d): %v", targetUserID, asn, err))
			writeError(w, http.StatusInternalServerError, "failed to unbind ASN")
			return
		}

		asns, err := s.db.ListUserASNs(targetUserID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load ASN list")
			return
		}
		s.recordAudit(user.ID, "user.unbind_asn", "user", targetUserID, true, fmt.Sprintf("asn=%d", asn))
		postLog.Info(fmt.Sprintf("ASN unbound: operator=%d targetUser=%d asn=%d", user.ID, targetUserID, asn))
		writeSuccess(w, "ASN unbound successfully", map[string]any{
			"asns": buildUserASNViews(asns),
		})
		return
	}

	method := strings.ToLower(strings.TrimSpace(req.Method))
	oauthCode := strings.TrimSpace(req.Code)
	if oauthCode == "" {
		oauthCode = strings.TrimSpace(req.OAuthCode)
	}
	req.State = strings.TrimSpace(req.State)
	req.OAuthAccessToken = strings.TrimSpace(req.OAuthAccessToken)
	if method == "" {
		switch {
		case oauthCode != "" || req.OAuthAccessToken != "":
			method = "oauth"
		case strings.TrimSpace(req.VerificationCode) != "":
			method = "email"
		case strings.TrimSpace(req.PGPSignature) != "":
			method = "pgp"
		}
	}

	// OAuth 模式且未指定单个 ASN 时, 执行全量多 ASN 原子刷新.
	if method == "oauth" && asn == 0 {
		oauthInfo, providerName, statusCode, errMsg := s.resolveOAuthBindInfo(r, req.Provider, oauthCode, req.State, req.OAuthAccessToken)
		if statusCode != http.StatusOK {
			writeError(w, statusCode, errMsg)
			return
		}
		mntner := req.Mntner
		if mntner == "" && security.ValidateMntner(oauthInfo.Mntner) == nil {
			mntner = oauthInfo.Mntner
		}
		syncRes, err := s.db.SyncOAuthASNs(targetUserID, mntner, providerName+"_oauth", auth.NormalizeDN42ASNs(oauthInfo.ASNs))
		if err != nil {
			postLog.Error(fmt.Sprintf("failed to refresh user ASNs via oauth (userId=%d): %v", targetUserID, err))
			writeError(w, http.StatusInternalServerError, "failed to refresh ASN list")
			return
		}
		oauthLinked, oauthLinkWarning := s.tryLinkUserOAuth(targetUser, providerName, oauthInfo.Sub)
		asns, err := s.db.ListUserASNs(targetUserID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load ASN list")
			return
		}
		s.recordAudit(user.ID, "user.refresh_asns", "user", targetUserID, true,
			fmt.Sprintf("provider=%s added=%d updated=%d removed=%d oauthLinked=%t", providerName, len(syncRes.Added), len(syncRes.Updated), len(syncRes.Removed), oauthLinked))
		respData := map[string]any{
			"asns":          buildUserASNViews(asns),
			"oauthLinked":   oauthLinked,
			"oauthProvider": targetUser.OAuthProvider,
		}
		if oauthLinkWarning != "" {
			respData["oauthLinkWarning"] = oauthLinkWarning
		}
		writeSuccess(w, "ASN list refreshed successfully", respData)
		return
	}

	if err := security.ValidateDN42ASN(asn); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// 无论 admin 还是普通用户, 绑定 ASN 均强制要求完成 OAuth / E-Mail / PGP 之一的所有权验证.
	var (
		verifiedBy       string
		mntner           = req.Mntner
		linkProviderName string
		linkOAuthSub     string
	)
	switch method {
	case "oauth":
		oauthInfo, providerName, statusCode, errMsg := s.resolveOAuthBindInfo(r, req.Provider, oauthCode, req.State, req.OAuthAccessToken)
		if statusCode != http.StatusOK {
			writeError(w, statusCode, errMsg)
			return
		}
		matched := false
		for _, a := range oauthInfo.ASNs {
			if a == asn {
				matched = true
				break
			}
		}
		if !matched {
			writeError(w, http.StatusForbidden, "ASN is not owned by the authenticated OAuth maintainer")
			return
		}
		verifiedBy = providerName + "_oauth"
		linkProviderName = providerName
		linkOAuthSub = oauthInfo.Sub
		if mntner == "" && security.ValidateMntner(oauthInfo.Mntner) == nil {
			mntner = oauthInfo.Mntner
		}

	case "email":
		if !s.mailer.IsEnabled() {
			writeError(w, http.StatusForbidden, "email ASN verification is disabled when SMTP is not enabled")
			return
		}
		if strings.TrimSpace(req.ChallengeID) == "" || strings.TrimSpace(req.VerificationCode) == "" {
			writeError(w, http.StatusBadRequest, "challengeId and verificationCode are required for email ASN verification")
			return
		}
		ch, err := s.challenges.VerifyASNEmailChallenge(req.ChallengeID, user.ID, asn, req.VerificationCode)
		if err != nil {
			s.recordAudit(user.ID, "user.bind_asn", "user", targetUserID, false, fmt.Sprintf("asn=%d method=email err=%v", asn, err))
			if errors.Is(err, auth.ErrChallengeLocked) {
				writeError(w, http.StatusTooManyRequests, err.Error())
				return
			}
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		verifiedBy = "email"
		if mntner == "" && security.ValidateMntner(ch.Mntner) == nil {
			mntner = ch.Mntner
		}

	case "pgp":
		if strings.TrimSpace(req.ChallengeID) == "" || strings.TrimSpace(req.PGPSignature) == "" {
			writeError(w, http.StatusBadRequest, "challengeId and pgpSignature are required for PGP ASN verification")
			return
		}
		ch, err := s.challenges.GetASNPGPChallenge(req.ChallengeID, user.ID, asn)
		if err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		verifyCtx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		matchedFP, verifyErr := auth.VerifyPGPSignature(
			verifyCtx, ch.ChallengeText, req.PGPSignature, req.PGPPublicKey,
			ch.PGPFingerprints, ch.PGPPublicKeys,
		)
		cancel()
		if verifyErr != nil {
			s.recordAudit(user.ID, "user.bind_asn", "user", targetUserID, false, fmt.Sprintf("asn=%d method=pgp err=%v", asn, verifyErr))
			if lockErr := s.challenges.RecordASNChallengeFailure(ch.ID); errors.Is(lockErr, auth.ErrChallengeLocked) {
				writeError(w, http.StatusTooManyRequests, lockErr.Error())
				return
			}
			writeError(w, http.StatusForbidden, verifyErr.Error())
			return
		}
		s.challenges.ConsumeASNChallenge(ch.ID)
		verifiedBy = "pgp"
		if mntner == "" && security.ValidateMntner(ch.Mntner) == nil {
			mntner = ch.Mntner
		}
		postLog.Info(fmt.Sprintf("PGP ASN verification passed: userId=%d asn=%d fingerprint=%s", user.ID, asn, matchedFP))

	default:
		writeError(w, http.StatusForbidden, "binding an ASN requires verification via Kioubit OAuth, DN42 Registry email, or PGP signature")
		return
	}

	if err := s.db.UpsertUserASN(&database.UserASN{
		UserID:     targetUserID,
		ASN:        asn,
		Mntner:     mntner,
		VerifiedBy: verifiedBy,
	}); err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "ASN is already bound to another user")
			return
		}
		postLog.Error(fmt.Sprintf("failed to bind user ASN (userId=%d asn=%d): %v", targetUserID, asn, err))
		writeError(w, http.StatusInternalServerError, "failed to bind ASN")
		return
	}

	oauthLinked := false
	oauthLinkWarning := ""
	if linkProviderName != "" && linkOAuthSub != "" {
		oauthLinked, oauthLinkWarning = s.tryLinkUserOAuth(targetUser, linkProviderName, linkOAuthSub)
	}

	asns, err := s.db.ListUserASNs(targetUserID)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to list bound ASNs (userId=%d): %v", targetUserID, err))
		writeError(w, http.StatusInternalServerError, "failed to load ASN list")
		return
	}

	s.recordAudit(user.ID, "user.bind_asn", "user", targetUserID, true, fmt.Sprintf("asn=%d verifiedBy=%s oauthLinked=%t", asn, verifiedBy, oauthLinked))
	postLog.Info(fmt.Sprintf("ASN bound: operator=%d targetUser=%d asn=%d verifiedBy=%s oauthLinked=%t", user.ID, targetUserID, asn, verifiedBy, oauthLinked))

	respData := map[string]any{
		"asns":          buildUserASNViews(asns),
		"oauthLinked":   oauthLinked,
		"oauthProvider": targetUser.OAuthProvider,
	}
	if oauthLinkWarning != "" {
		respData["oauthLinkWarning"] = oauthLinkWarning
	}
	writeSuccess(w, "ASN bound successfully", respData)
}

// handleUserDestroy 处理 DELETE /api/v1/user/destroy 请求, 支持用户校验密码注销自身账号, 以及管理员按 userId 注销任意账号并清理其名下所有 Peer 与 ASN 数据.
func (s *Server) handleUserDestroy(w http.ResponseWriter, r *http.Request) {
	operator := currentUser(r)
	var req struct {
		UserID   int64  `json:"userId"`
		Password string `json:"password"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	isAdmin := auth.Role(operator.Role) == auth.RoleAdmin
	targetUser := operator
	isAdminOther := false
	if req.UserID > 0 && req.UserID != operator.ID {
		if !isAdmin {
			writeError(w, http.StatusForbidden, "only administrators can delete other users")
			return
		}
		loaded, err := s.db.GetUserByID(req.UserID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusNotFound, "target user not found")
				return
			}
			postLog.Error(fmt.Sprintf("failed to load target user for destroy (userId=%d): %v", req.UserID, err))
			writeError(w, http.StatusInternalServerError, "failed to load target user")
			return
		}
		targetUser = loaded
		isAdminOther = true
	}

	if !isAdminOther {
		if req.Password == "" || !auth.VerifyPassword(operator.PasswordHash, req.Password) {
			s.recordAudit(operator.ID, "user.destroy", "user", targetUser.ID, false, "invalid password")
			writeError(w, http.StatusUnauthorized, "invalid password")
			return
		}
	}

	deletedPeers, err := s.db.DeleteUserAndRelatedData(targetUser.ID)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to destroy user account (userId=%d): %v", targetUser.ID, err))
		writeError(w, http.StatusInternalServerError, "failed to destroy account")
		return
	}

	if s.peerCleanup != nil && len(deletedPeers) > 0 {
		if hookErr := s.peerCleanup(r.Context(), deletedPeers); hookErr != nil {
			postLog.Warning(fmt.Sprintf("remote peer cleanup hook failed after user deletion (userId=%d): %v", targetUser.ID, hookErr))
		}
	}

	s.tokens.RevokeAllForUser(targetUser.ID)
	s.recordAudit(operator.ID, "user.destroy", "user", targetUser.ID, true, fmt.Sprintf("username=%s removed_peers=%d", targetUser.Username, len(deletedPeers)))
	postLog.Info(fmt.Sprintf("user account destroyed: operator=%d targetId=%d username=%s removedPeers=%d", operator.ID, targetUser.ID, targetUser.Username, len(deletedPeers)))

	writeSuccess(w, "account destroyed", nil)
}

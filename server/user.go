// 本文件实现用户与鉴权模块的全部 HTTP 接口处理函数, 包括本地注册登录、多源 OAuth2 回调与原子多 ASN 同步、资料编辑、多 ASN 绑定/解绑与账号注销.
package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"autopeer/auth"
	"autopeer/database"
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
// items: 数据库查询出的 UserASN 列表.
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
// w: HTTP 响应写入器; r: HTTP 请求对象.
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

	if err := security.ValidateUsername(req.Username); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.ValidatePassword(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.ValidateEmail(req.Email); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to hash password during registration: %v", err))
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}

	created, err := s.db.CreateLocalUser(&database.User{
		Username:     req.Username,
		PasswordHash: hash,
		Email:        req.Email,
	})
	if err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "username already exists")
			return
		}
		postLog.Error(fmt.Sprintf("failed to create local user (username=%s): %v", req.Username, err))
		writeError(w, http.StatusInternalServerError, "registration failed")
		return
	}

	s.recordAudit(created.ID, "user.register", "user", created.ID, true, fmt.Sprintf("role=%s creator=%s", created.Role, created.Creator))
	postLog.Info(fmt.Sprintf("user registered: id=%d username=%s role=%s", created.ID, created.Username, created.Role))

	writeSuccess(w, "registration successful", map[string]any{
		"userId": created.ID,
		"role":   created.Role,
	})
}

// handleUserLogin 处理 POST /api/v1/user/login 本地账号登录请求并签发 Bearer Token, 对未知用户执行等时防枚举校验.
// w: HTTP 响应写入器; r: HTTP 请求对象.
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
// w: HTTP 响应写入器; r: HTTP 请求对象.
func (s *Server) handleUserLogout(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	claims := currentClaims(r)
	s.tokens.RevokeToken(claims.JTI, claims.ExpireAt)

	s.recordAudit(user.ID, "user.logout", "user", user.ID, true, "token revoked")
	postLog.Info(fmt.Sprintf("user logged out: id=%d username=%s", user.ID, user.Username))

	writeSuccess(w, "logout successful", nil)
}

// handleUserOAuthLogin 处理 POST /api/v1/user/oauthLogin 多源 OAuth2 (默认 Kioubit DN42) 回调登录并原子同步名下全部有效 ASN.
// w: HTTP 响应写入器; r: HTTP 请求对象.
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

	if err := s.oauthRegistry.ConsumeCode(provider.Name(), req.Code); err != nil {
		postLog.Warning(fmt.Sprintf("rejected replayed oauth code (provider=%s): %v", provider.Name(), err))
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	oauthInfo, err := provider.ExchangeAndFetch(r.Context(), req.Code)
	if err != nil {
		postLog.Warning(fmt.Sprintf("oauth2 login verification failed (provider=%s): %v", provider.Name(), err))
		writeError(w, http.StatusUnauthorized, fmt.Sprintf("oauth2 verification failed: %v", err))
		return
	}

	providerName := provider.Name()
	user, err := s.db.GetUserByOAuth(providerName, oauthInfo.Sub)
	if err != nil {
		if !errors.Is(err, database.ErrNotFound) {
			postLog.Error(fmt.Sprintf("failed to query oauth user (provider=%s sub=%s): %v", providerName, oauthInfo.Sub, err))
			writeError(w, http.StatusInternalServerError, "failed to query user")
			return
		}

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

		email := strings.TrimSpace(oauthInfo.Email)
		if email != "" && security.ValidateEmail(email) != nil {
			email = ""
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
				Email:         email,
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
	normalizedASNs := auth.NormalizeDN42ASNs(oauthInfo.ASNs)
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
		"token":    token,
		"expireAt": expireAt.UTC().Format(time.RFC3339),
		"asns":     buildUserASNViews(asns),
	})
}

// handleUserGetInfo 处理 GET /api/v1/user/getInfo 请求, 返回当前用户基础信息与已绑定 ASN 列表.
// w: HTTP 响应写入器; r: HTTP 请求对象.
func (s *Server) handleUserGetInfo(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	asns, err := s.db.ListUserASNs(user.ID)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to list user ASNs (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "failed to get user info")
		return
	}

	writeSuccess(w, "", map[string]any{
		"userId":   user.ID,
		"username": user.Username,
		"email":    user.Email,
		"role":     user.Role,
		"asns":     buildUserASNViews(asns),
	})
}

// handleUserEdit 处理 PUT /api/v1/user/edit 请求, 修改当前用户邮箱或密码; 修改密码后自动吊销旧令牌.
// w: HTTP 响应写入器; r: HTTP 请求对象.
func (s *Server) handleUserEdit(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		Email       string `json:"email"`
		OldPassword string `json:"oldPassword"`
		NewPassword string `json:"newPassword"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.Email = strings.TrimSpace(req.Email)
	if req.Email == "" && req.NewPassword == "" {
		writeError(w, http.StatusBadRequest, "at least one of email or newPassword must be provided")
		return
	}

	if req.Email != "" {
		if err := security.ValidateEmail(req.Email); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	var newHash string
	if req.NewPassword != "" {
		if req.OldPassword == "" {
			writeError(w, http.StatusBadRequest, "oldPassword is required when changing password")
			return
		}
		if !auth.VerifyPassword(user.PasswordHash, req.OldPassword) {
			s.recordAudit(user.ID, "user.edit", "user", user.ID, false, "old password mismatch")
			writeError(w, http.StatusUnauthorized, "old password is incorrect")
			return
		}
		if err := security.ValidatePassword(req.NewPassword); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		hashed, err := auth.HashPassword(req.NewPassword)
		if err != nil {
			postLog.Error(fmt.Sprintf("failed to hash new password (userId=%d): %v", user.ID, err))
			writeError(w, http.StatusInternalServerError, "failed to hash password")
			return
		}
		newHash = hashed
	}

	if err := s.db.UpdateUser(user.ID, req.Email, newHash); err != nil {
		postLog.Error(fmt.Sprintf("failed to update user profile (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "failed to update user profile")
		return
	}

	if newHash != "" {
		s.tokens.RevokeAllForUser(user.ID)
	}

	s.recordAudit(user.ID, "user.edit", "user", user.ID, true, fmt.Sprintf("emailUpdated=%t passwordUpdated=%t", req.Email != "", newHash != ""))
	postLog.Info(fmt.Sprintf("user profile updated: id=%d username=%s", user.ID, user.Username))

	writeSuccess(w, "profile updated", nil)
}

// handleUserBindASN 处理 POST /api/v1/user/bindAsn 请求, 支持管理员免校验绑定/解绑, 普通用户通过 OAuth 验证绑定或全量刷新名下 ASN.
// w: HTTP 响应写入器; r: HTTP 请求对象.
func (s *Server) handleUserBindASN(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		ASN              auth.FlexASN `json:"asn"`
		Action           string       `json:"action"`
		Mntner           string       `json:"mntner"`
		Provider         string       `json:"provider"`
		OAuthAccessToken string       `json:"oauthAccessToken"`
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
	targetUserID := user.ID
	if isAdmin && req.UserID > 0 && req.UserID != user.ID {
		if _, err := s.db.GetUserByID(req.UserID); err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeError(w, http.StatusNotFound, "target user not found")
				return
			}
			writeError(w, http.StatusInternalServerError, "failed to query target user")
			return
		}
		targetUserID = req.UserID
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

	// 普通用户若未指定单个 ASN 但提供了 OAuth AccessToken, 执行全量多 ASN 原子刷新.
	req.OAuthAccessToken = strings.TrimSpace(req.OAuthAccessToken)
	if asn == 0 && req.OAuthAccessToken != "" {
		if err := security.ValidateOAuthParam("oauthAccessToken", req.OAuthAccessToken); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		provider, pErr := s.oauthRegistry.Get(req.Provider)
		if pErr != nil {
			writeError(w, http.StatusBadRequest, pErr.Error())
			return
		}
		oauthInfo, err := provider.FetchUserInfo(r.Context(), req.OAuthAccessToken)
		if err != nil {
			writeError(w, http.StatusUnauthorized, fmt.Sprintf("oauth ASN refresh failed: %v", err))
			return
		}
		mntner := req.Mntner
		if mntner == "" && security.ValidateMntner(oauthInfo.Mntner) == nil {
			mntner = oauthInfo.Mntner
		}
		syncRes, err := s.db.SyncOAuthASNs(targetUserID, mntner, provider.Name()+"_oauth", auth.NormalizeDN42ASNs(oauthInfo.ASNs))
		if err != nil {
			postLog.Error(fmt.Sprintf("failed to refresh user ASNs via oauth (userId=%d): %v", targetUserID, err))
			writeError(w, http.StatusInternalServerError, "failed to refresh ASN list")
			return
		}
		asns, err := s.db.ListUserASNs(targetUserID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to load ASN list")
			return
		}
		s.recordAudit(user.ID, "user.refresh_asns", "user", targetUserID, true,
			fmt.Sprintf("provider=%s added=%d updated=%d removed=%d", provider.Name(), len(syncRes.Added), len(syncRes.Updated), len(syncRes.Removed)))
		writeSuccess(w, "ASN list refreshed successfully", map[string]any{
			"asns": buildUserASNViews(asns),
		})
		return
	}

	if err := security.ValidateDN42ASN(asn); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	verifiedBy := "kioubit_oauth"
	mntner := req.Mntner

	if isAdmin {
		verifiedBy = "admin"
	} else {
		// 普通用户不可绕过所有权校验直接声明未认证 ASN.
		if req.OAuthAccessToken != "" {
			if err := security.ValidateOAuthParam("oauthAccessToken", req.OAuthAccessToken); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			provider, pErr := s.oauthRegistry.Get(req.Provider)
			if pErr != nil {
				writeError(w, http.StatusBadRequest, pErr.Error())
				return
			}
			oauthInfo, err := provider.FetchUserInfo(r.Context(), req.OAuthAccessToken)
			if err != nil {
				writeError(w, http.StatusUnauthorized, fmt.Sprintf("oauth ASN verification failed: %v", err))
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
			verifiedBy = provider.Name() + "_oauth"
			if mntner == "" && security.ValidateMntner(oauthInfo.Mntner) == nil {
				mntner = oauthInfo.Mntner
			}
		} else {
			existing, err := s.db.GetUserASNByASN(asn)
			if err != nil {
				if errors.Is(err, database.ErrNotFound) {
					writeError(w, http.StatusForbidden, "binding a new ASN requires Kioubit OAuth verification or admin privileges")
					return
				}
				writeError(w, http.StatusInternalServerError, "failed to query ASN binding status")
				return
			}
			if existing.UserID != user.ID {
				writeError(w, http.StatusConflict, "ASN is already bound to another user")
				return
			}
			if mntner == "" {
				mntner = existing.Mntner
			}
			verifiedBy = existing.VerifiedBy
		}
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

	asns, err := s.db.ListUserASNs(targetUserID)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to list bound ASNs (userId=%d): %v", targetUserID, err))
		writeError(w, http.StatusInternalServerError, "failed to load ASN list")
		return
	}

	s.recordAudit(user.ID, "user.bind_asn", "user", targetUserID, true, fmt.Sprintf("asn=%d verifiedBy=%s", asn, verifiedBy))
	postLog.Info(fmt.Sprintf("ASN bound: operator=%d targetUser=%d asn=%d verifiedBy=%s", user.ID, targetUserID, asn, verifiedBy))

	writeSuccess(w, "ASN bound successfully", map[string]any{
		"asns": buildUserASNViews(asns),
	})
}

// handleUserDestroy 处理 DELETE /api/v1/user/destroy 请求, 校验密码后注销账号并清理名下所有 Peer 与 ASN 数据.
// w: HTTP 响应写入器; r: HTTP 请求对象.
func (s *Server) handleUserDestroy(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Password == "" || !auth.VerifyPassword(user.PasswordHash, req.Password) {
		s.recordAudit(user.ID, "user.destroy", "user", user.ID, false, "invalid password")
		writeError(w, http.StatusUnauthorized, "invalid password")
		return
	}

	deletedPeers, err := s.db.DeleteUserAndRelatedData(user.ID)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to destroy user account (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "failed to destroy account")
		return
	}

	if s.peerCleanup != nil && len(deletedPeers) > 0 {
		if hookErr := s.peerCleanup(r.Context(), deletedPeers); hookErr != nil {
			postLog.Warning(fmt.Sprintf("remote peer cleanup hook failed after user deletion (userId=%d): %v", user.ID, hookErr))
		}
	}

	s.tokens.RevokeAllForUser(user.ID)
	s.recordAudit(user.ID, "user.destroy", "user", user.ID, true, fmt.Sprintf("removed_peers=%d", len(deletedPeers)))
	postLog.Info(fmt.Sprintf("user account destroyed: id=%d username=%s removedPeers=%d", user.ID, user.Username, len(deletedPeers)))

	writeSuccess(w, "account destroyed", nil)
}

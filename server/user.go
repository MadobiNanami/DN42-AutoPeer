// 本文件实现用户与鉴权模块的全部 HTTP 接口处理函数, 包括本地注册登录、OAuth2 回调、资料编辑、ASN 绑定与账号注销.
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
		postLog.Error(fmt.Sprintf("注册密码加密失败: %v", err))
		writeError(w, http.StatusInternalServerError, "密码加密失败")
		return
	}

	created, err := s.db.CreateLocalUser(&database.User{
		Username:     req.Username,
		PasswordHash: hash,
		Email:        req.Email,
	})
	if err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "用户名已存在")
			return
		}
		postLog.Error(fmt.Sprintf("创建本地用户失败 (username=%s): %v", req.Username, err))
		writeError(w, http.StatusInternalServerError, "注册失败")
		return
	}

	s.recordAudit(created.ID, "user.register", "user", created.ID, true, fmt.Sprintf("role=%s creator=%s", created.Role, created.Creator))
	postLog.Info(fmt.Sprintf("用户注册成功: id=%d username=%s role=%s", created.ID, created.Username, created.Role))

	writeSuccess(w, "注册成功", map[string]any{
		"userId": created.ID,
		"role":   created.Role,
	})
}

// handleUserLogin 处理 POST /api/v1/user/login 本地账号登录请求并签发 Bearer Token.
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
		writeError(w, http.StatusBadRequest, "用户名和密码不能为空")
		return
	}
	if err := security.CheckSafeInput("username", req.Username); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	user, err := s.db.GetUserByUsername(req.Username)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "用户名或密码错误")
			return
		}
		postLog.Error(fmt.Sprintf("登录查询用户失败 (username=%s): %v", req.Username, err))
		writeError(w, http.StatusInternalServerError, "登录服务异常")
		return
	}

	if !auth.VerifyPassword(user.PasswordHash, req.Password) {
		s.recordAudit(user.ID, "user.login", "user", user.ID, false, "invalid password")
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}

	token, expireAt, err := s.tokens.GenerateToken(user.ID, user.Username, auth.Role(user.Role))
	if err != nil {
		postLog.Error(fmt.Sprintf("签发登录令牌失败 (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "签发令牌失败")
		return
	}

	s.recordAudit(user.ID, "user.login", "user", user.ID, true, "local login")
	postLog.Info(fmt.Sprintf("用户登录成功: id=%d username=%s", user.ID, user.Username))

	writeSuccess(w, "登录成功", map[string]any{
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
	postLog.Info(fmt.Sprintf("用户已注销当前令牌: id=%d username=%s", user.ID, user.Username))

	writeSuccess(w, "已退出登录", nil)
}

// handleUserOAuthLogin 处理 POST /api/v1/user/oauthLogin Kioubit DN42 OAuth2 回调登录并自动同步 ASN 列表.
// w: HTTP 响应写入器; r: HTTP 请求对象.
func (s *Server) handleUserOAuthLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code  string `json:"code"`
		State string `json:"state"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	req.Code = strings.TrimSpace(req.Code)
	req.State = strings.TrimSpace(req.State)
	if err := security.ValidateOAuthParam("code", req.Code); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.ValidateOAuthParam("state", req.State); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	oauthInfo, err := s.oauth.ExchangeAndFetch(r.Context(), req.Code)
	if err != nil {
		postLog.Warning(fmt.Sprintf("Kioubit OAuth2 登录校验失败: %v", err))
		writeError(w, http.StatusUnauthorized, fmt.Sprintf("OAuth2 校验失败: %v", err))
		return
	}

	user, err := s.db.GetUserByOAuth("kioubit", oauthInfo.Sub)
	if err != nil {
		if !errors.Is(err, database.ErrNotFound) {
			postLog.Error(fmt.Sprintf("查询 OAuth 用户失败 (sub=%s): %v", oauthInfo.Sub, err))
			writeError(w, http.StatusInternalServerError, "查询用户失败")
			return
		}

		placeholderHash, hashErr := auth.GenerateRandomPlaceholderHash()
		if hashErr != nil {
			postLog.Error(fmt.Sprintf("生成 OAuth 占位密码失败: %v", hashErr))
			writeError(w, http.StatusInternalServerError, "初始化用户失败")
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
				OAuthProvider: "kioubit",
				OAuthSub:      oauthInfo.Sub,
				Creator:       "oauth",
			})
			if createErr == nil {
				break
			}
			if !errors.Is(createErr, database.ErrAlreadyExists) {
				break
			}
		}
		if createErr != nil {
			postLog.Error(fmt.Sprintf("创建 OAuth 用户失败 (sub=%s): %v", oauthInfo.Sub, createErr))
			writeError(w, http.StatusInternalServerError, "创建 OAuth 用户失败")
			return
		}
	}

	mntner := oauthInfo.Mntner
	if security.ValidateMntner(mntner) != nil {
		mntner = ""
	}
	for _, asn := range oauthInfo.ASNs {
		if syncErr := s.db.UpsertUserASN(&database.UserASN{
			UserID:     user.ID,
			ASN:        asn,
			Mntner:     mntner,
			VerifiedBy: "kioubit_oauth",
		}); syncErr != nil {
			postLog.Warning(fmt.Sprintf("同步 OAuth ASN 跳过 (userId=%d asn=%d): %v", user.ID, asn, syncErr))
		}
	}

	asns, err := s.db.ListUserASNs(user.ID)
	if err != nil {
		postLog.Error(fmt.Sprintf("查询 OAuth 用户 ASN 列表失败 (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "读取 ASN 列表失败")
		return
	}

	token, expireAt, err := s.tokens.GenerateToken(user.ID, user.Username, auth.Role(user.Role))
	if err != nil {
		postLog.Error(fmt.Sprintf("签发 OAuth 登录令牌失败 (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "签发令牌失败")
		return
	}

	s.recordAudit(user.ID, "user.oauth_login", "user", user.ID, true, fmt.Sprintf("provider=kioubit synced_asns=%d", len(oauthInfo.ASNs)))
	postLog.Info(fmt.Sprintf("OAuth 用户登录并同步 ASN 完成: id=%d username=%s asns=%d", user.ID, user.Username, len(asns)))

	writeSuccess(w, "OAuth 登录成功", map[string]any{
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
		postLog.Error(fmt.Sprintf("获取用户 ASN 列表失败 (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "获取用户信息失败")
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
		writeError(w, http.StatusBadRequest, "请至少提供需要修改的 email 或 newPassword")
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
			writeError(w, http.StatusBadRequest, "修改密码时必须提供原密码 oldPassword")
			return
		}
		if !auth.VerifyPassword(user.PasswordHash, req.OldPassword) {
			s.recordAudit(user.ID, "user.edit", "user", user.ID, false, "old password mismatch")
			writeError(w, http.StatusUnauthorized, "原密码校验失败")
			return
		}
		if err := security.ValidatePassword(req.NewPassword); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		hashed, err := auth.HashPassword(req.NewPassword)
		if err != nil {
			postLog.Error(fmt.Sprintf("加密新密码失败 (userId=%d): %v", user.ID, err))
			writeError(w, http.StatusInternalServerError, "密码加密失败")
			return
		}
		newHash = hashed
	}

	if err := s.db.UpdateUser(user.ID, req.Email, newHash); err != nil {
		postLog.Error(fmt.Sprintf("更新用户资料失败 (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "更新用户信息失败")
		return
	}

	if newHash != "" {
		s.tokens.RevokeAllForUser(user.ID)
	}

	s.recordAudit(user.ID, "user.edit", "user", user.ID, true, fmt.Sprintf("emailUpdated=%t passwordUpdated=%t", req.Email != "", newHash != ""))
	postLog.Info(fmt.Sprintf("用户资料已更新: id=%d username=%s", user.ID, user.Username))

	writeSuccess(w, "修改成功", nil)
}

// handleUserBindASN 处理 POST /api/v1/user/bindAsn 请求, 支持管理员免校验绑定以及普通用户通过 OAuth 校验或刷新名下 ASN.
// w: HTTP 响应写入器; r: HTTP 请求对象.
func (s *Server) handleUserBindASN(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		ASN              int64  `json:"asn"`
		Mntner           string `json:"mntner"`
		OAuthAccessToken string `json:"oauthAccessToken"`
		UserID           int64  `json:"userId"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := security.ValidateDN42ASN(req.ASN); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Mntner = strings.TrimSpace(req.Mntner)
	if err := security.ValidateMntner(req.Mntner); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	targetUserID := user.ID
	verifiedBy := "kioubit_oauth"
	mntner := req.Mntner

	if auth.Role(user.Role) == auth.RoleAdmin {
		verifiedBy = "admin"
		if req.UserID > 0 && req.UserID != user.ID {
			if _, err := s.db.GetUserByID(req.UserID); err != nil {
				if errors.Is(err, database.ErrNotFound) {
					writeError(w, http.StatusNotFound, "指定的目标用户不存在")
					return
				}
				writeError(w, http.StatusInternalServerError, "查询目标用户失败")
				return
			}
			targetUserID = req.UserID
		}
	} else {
		// 普通用户不可绕过所有权校验直接声明未认证 ASN.
		req.OAuthAccessToken = strings.TrimSpace(req.OAuthAccessToken)
		if req.OAuthAccessToken != "" {
			if err := security.ValidateOAuthParam("oauthAccessToken", req.OAuthAccessToken); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			oauthInfo, err := s.oauth.FetchUserInfo(r.Context(), req.OAuthAccessToken)
			if err != nil {
				writeError(w, http.StatusUnauthorized, fmt.Sprintf("Kioubit OAuth ASN 校验失败: %v", err))
				return
			}
			matched := false
			for _, a := range oauthInfo.ASNs {
				if a == req.ASN {
					matched = true
					break
				}
			}
			if !matched {
				writeError(w, http.StatusForbidden, "该 ASN 不在当前 Kioubit OAuth Maintainer 名下")
				return
			}
			if mntner == "" && security.ValidateMntner(oauthInfo.Mntner) == nil {
				mntner = oauthInfo.Mntner
			}
		} else {
			existing, err := s.db.GetUserASNByASN(req.ASN)
			if err != nil {
				if errors.Is(err, database.ErrNotFound) {
					writeError(w, http.StatusForbidden, "普通用户绑定新 ASN 需通过 Kioubit OAuth 验证或由管理员操作")
					return
				}
				writeError(w, http.StatusInternalServerError, "查询 ASN 绑定状态失败")
				return
			}
			if existing.UserID != user.ID {
				writeError(w, http.StatusConflict, "该 ASN 已被其他用户绑定")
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
		ASN:        req.ASN,
		Mntner:     mntner,
		VerifiedBy: verifiedBy,
	}); err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "该 ASN 已被其他用户绑定")
			return
		}
		postLog.Error(fmt.Sprintf("绑定用户 ASN 失败 (userId=%d asn=%d): %v", targetUserID, req.ASN, err))
		writeError(w, http.StatusInternalServerError, "绑定 ASN 失败")
		return
	}

	asns, err := s.db.ListUserASNs(targetUserID)
	if err != nil {
		postLog.Error(fmt.Sprintf("查询绑定后 ASN 列表失败 (userId=%d): %v", targetUserID, err))
		writeError(w, http.StatusInternalServerError, "读取 ASN 列表失败")
		return
	}

	s.recordAudit(user.ID, "user.bind_asn", "user", targetUserID, true, fmt.Sprintf("asn=%d verifiedBy=%s", req.ASN, verifiedBy))
	postLog.Info(fmt.Sprintf("ASN 绑定成功: operator=%d targetUser=%d asn=%d verifiedBy=%s", user.ID, targetUserID, req.ASN, verifiedBy))

	writeSuccess(w, "ASN 绑定成功", map[string]any{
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
		writeError(w, http.StatusUnauthorized, "密码校验失败")
		return
	}

	deletedPeers, err := s.db.DeleteUserAndRelatedData(user.ID)
	if err != nil {
		postLog.Error(fmt.Sprintf("注销账号及清理数据失败 (userId=%d): %v", user.ID, err))
		writeError(w, http.StatusInternalServerError, "注销账号失败")
		return
	}

	if s.peerCleanup != nil && len(deletedPeers) > 0 {
		if hookErr := s.peerCleanup(r.Context(), deletedPeers); hookErr != nil {
			postLog.Warning(fmt.Sprintf("注销账号后远端 Peer 清理钩子返回异常 (userId=%d): %v", user.ID, hookErr))
		}
	}

	s.tokens.RevokeAllForUser(user.ID)
	s.recordAudit(user.ID, "user.destroy", "user", user.ID, true, fmt.Sprintf("removed_peers=%d", len(deletedPeers)))
	postLog.Info(fmt.Sprintf("用户已注销账号: id=%d username=%s removedPeers=%d", user.ID, user.Username, len(deletedPeers)))

	writeSuccess(w, "账号已注销", nil)
}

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

// 本文件实现 /api/v1/system/* 全部 3 个系统运维接口: 全局配置读写、审计日志分页查询与僵尸 Peer 手动清理.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"autopeer/auth"
	"autopeer/global"
	"autopeer/postLog"
	"autopeer/security"
)

// handleSystemSettings 处理 GET 与 PUT /api/v1/system/settings 请求, 读取或动态更新系统全局配置并回写 config.json.
func (s *Server) handleSystemSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeSuccess(w, "", map[string]any{
			"settings": s.buildSettingsView(),
		})
		return
	}

	user := currentUser(r)
	var req struct {
		Domain              *string   `json:"domain"`
		ZombieDays          *int      `json:"zombieDays"`
		KioubitClientID     *string   `json:"kioubitClientId"`
		KioubitClientSecret *string   `json:"kioubitClientSecret"`
		KioubitAuthURL      *string   `json:"kioubitAuthUrl"`
		KioubitTokenURL     *string   `json:"kioubitTokenUrl"`
		KioubitUserInfoURL  *string   `json:"kioubitUserInfoUrl"`
		DefaultRPKIServers  *[]string `json:"defaultRpkiServers"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Domain != nil {
		d := strings.TrimRight(strings.TrimSpace(*req.Domain), "/")
		if d != "" {
			if err := security.CheckSafeInput("domain", d); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			raw := d
			if !strings.Contains(raw, "://") {
				raw = "https://" + raw
			}
			u, err := url.Parse(raw)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				writeError(w, http.StatusBadRequest, "invalid domain format")
				return
			}
		}
		s.cfg.Domain = d
	}
	if req.ZombieDays != nil {
		if *req.ZombieDays < 1 || *req.ZombieDays > 365 {
			writeError(w, http.StatusBadRequest, "zombieDays must be between 1 and 365")
			return
		}
		s.cfg.DN42.ZombieDays = *req.ZombieDays
	}
	if req.DefaultRPKIServers != nil {
		validated, err := security.ValidateRPKIServers(*req.DefaultRPKIServers)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.cfg.DN42.DefaultRPKIServers = validated
	}
	if req.KioubitClientID != nil {
		v := strings.TrimSpace(*req.KioubitClientID)
		if err := security.CheckSafeInput("kioubitClientId", v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.cfg.OAuth.Kioubit.ClientID = v
	}
	if req.KioubitClientSecret != nil {
		v := strings.TrimSpace(*req.KioubitClientSecret)
		if v != "" {
			if err := security.CheckSafeInput("kioubitClientSecret", v); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			s.cfg.OAuth.Kioubit.ClientSecret = v
		}
	}
	if req.KioubitAuthURL != nil && strings.TrimSpace(*req.KioubitAuthURL) != "" {
		s.cfg.OAuth.Kioubit.AuthURL = strings.TrimSpace(*req.KioubitAuthURL)
	}
	if req.KioubitTokenURL != nil && strings.TrimSpace(*req.KioubitTokenURL) != "" {
		s.cfg.OAuth.Kioubit.TokenURL = strings.TrimSpace(*req.KioubitTokenURL)
	}
	if req.KioubitUserInfoURL != nil && strings.TrimSpace(*req.KioubitUserInfoURL) != "" {
		s.cfg.OAuth.Kioubit.UserInfoURL = strings.TrimSpace(*req.KioubitUserInfoURL)
	}

	// 热更新 OAuth 客户端与全局配置快照.
	s.oauthRegistry.Register(auth.NewKioubitClient(s.cfg.OAuth.Kioubit, s.cfg.OAuthCallbackURL(), nil))
	if global.CurrentConfig != nil {
		global.CurrentConfig = s.cfg
	}

	// 若配置文件路径存在且可写, 持久化更新至磁盘 config.json.
	if global.ConfigPath != "" {
		if _, statErr := os.Stat(global.ConfigPath); statErr == nil {
			if raw, mErr := json.MarshalIndent(s.cfg, "", "  "); mErr == nil {
				if wErr := os.WriteFile(global.ConfigPath, append(raw, '\n'), 0640); wErr != nil {
					postLog.Warning(fmt.Sprintf("settings updated in memory but failed to persist to %s: %v", global.ConfigPath, wErr))
				}
			}
		}
	}

	s.recordAudit(user.ID, "system.settings", "system", 0, true, fmt.Sprintf("zombieDays=%d domain=%s", s.cfg.DN42.ZombieDays, s.cfg.Domain))
	writeSuccess(w, "settings updated", map[string]any{
		"settings": s.buildSettingsView(),
	})
}

// buildSettingsView 构造不含明文敏感密钥的全局设置视图.
func (s *Server) buildSettingsView() map[string]any {
	return map[string]any{
		"domain":                        s.cfg.Domain,
		"oauthCallbackUrl":              s.cfg.OAuthCallbackURL(),
		"zombieDays":                    s.cfg.DN42.ZombieDays,
		"defaultRpkiServers":            s.cfg.DN42.DefaultRPKIServers,
		"kioubitClientId":               s.cfg.OAuth.Kioubit.ClientID,
		"kioubitClientSecretConfigured": s.cfg.OAuth.Kioubit.ClientSecret != "",
		"kioubitAuthUrl":                s.cfg.OAuth.Kioubit.AuthURL,
		"kioubitTokenUrl":               s.cfg.OAuth.Kioubit.TokenURL,
		"kioubitUserInfoUrl":            s.cfg.OAuth.Kioubit.UserInfoURL,
		"tokenExpireHours":              s.cfg.Auth.TokenExpireHours,
	}
}

// handleSystemAuditLog 处理 GET /api/v1/system/auditLog 请求, 按页和目标类型查询系统操作审计日志.
func (s *Server) handleSystemAuditLog(w http.ResponseWriter, r *http.Request) {
	page := 1
	pageSize := 20
	if raw := strings.TrimSpace(r.URL.Query().Get("page")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			page = v
		}
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("pageSize")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 && v <= 100 {
			pageSize = v
		}
	}
	targetType := strings.TrimSpace(r.URL.Query().Get("targetType"))
	if targetType != "" {
		if err := security.CheckSafeInput("targetType", targetType); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	total, logs, err := s.db.ListAuditLogs(page, pageSize, targetType)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load audit logs")
		return
	}

	items := make([]map[string]any, 0, len(logs))
	for _, l := range logs {
		items = append(items, map[string]any{
			"id":         l.ID,
			"userId":     l.UserID,
			"action":     l.Action,
			"targetType": l.TargetType,
			"targetId":   l.TargetID,
			"success":    l.Success,
			"detail":     l.Detail,
			"createdAt":  l.CreatedAt.UTC().Format(time.RFC3339),
		})
	}

	writeSuccess(w, "", map[string]any{
		"total":    total,
		"page":     page,
		"pageSize": pageSize,
		"logs":     items,
	})
}

// handleSystemCleanupZombies 处理 POST /api/v1/system/cleanupZombies 请求, 支持 dryRun 预览或立即执行僵尸 Peer 清理.
func (s *Server) handleSystemCleanupZombies(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		DryRun bool `json:"dryRun"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeJSONBody(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	res, err := s.monitor.RunZombieCleanup(ctx, req.DryRun, user.ID)
	cancel()
	if err != nil {
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("zombie cleanup failed: %v", err))
		return
	}

	writeSuccess(w, "zombie cleanup completed", res)
}

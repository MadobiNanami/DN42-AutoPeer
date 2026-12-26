// 本文件实现 /api/v1/system/* 全部 3 个系统运维接口: 全局配置读写、审计日志分页查询与僵尸 Peer 手动清理.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"autopeer/auth"
	"autopeer/config"
	"autopeer/email"
	"autopeer/global"
	"autopeer/postLog"
	"autopeer/security"
)

// handleHealth 处理公开请求 GET /api/v1/health, 返回服务端托管元数据与当前软件版本构建信息.
func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	sw := global.GetSoftwareInfo()
	serverName := s.siteName()
	serverHoster := ""
	serverNotes := ""
	if s.cfg != nil {
		if v := strings.TrimSpace(s.cfg.Server.Name); v != "" {
			serverName = v
		}
		serverHoster = strings.TrimSpace(s.cfg.Server.Hoster)
		serverNotes = strings.TrimSpace(s.cfg.Server.Notes)
	}
	if serverHoster == "" {
		serverHoster = sw.ServerHoster
	}

	writeSuccess(w, "", map[string]any{
		"status": "ok",
		"server": map[string]any{
			"name":   serverName,
			"hoster": serverHoster,
			"notes":  serverNotes,
		},
		"softwareInfo": map[string]any{
			"name":      sw.Name,
			"version":   sw.Version,
			"developer": sw.Developer,
			"buildVer":  sw.BuildVer,
			"notes":     sw.Notes,
		},
	})
}

// handleSystemInfo 处理公开请求 GET /api/v1/system/info, 返回站点名称、公开域名及非敏感 OAuth 跳转配置供前端展示.
func (s *Server) handleSystemInfo(w http.ResponseWriter, _ *http.Request) {
	clientID := strings.TrimSpace(s.cfg.OAuth.Kioubit.ClientID)
	clientSecret := strings.TrimSpace(s.cfg.OAuth.Kioubit.ClientSecret)
	authURL := strings.TrimSpace(s.cfg.OAuth.Kioubit.AuthURL)
	if authURL == "" {
		authURL = "https://auth.kioubit.dn42/oauth/authorize"
	}
	writeSuccess(w, "", map[string]any{
		"siteName":    s.siteName(),
		"domain":      s.cfg.Domain,
		"smtpEnabled": s.mailer.IsEnabled(),
		"oauth": map[string]any{
			"kioubit": map[string]any{
				"enabled":     clientID != "" && clientSecret != "",
				"clientId":    clientID,
				"authUrl":     authURL,
				"redirectUri": s.cfg.GetOAuthCallbackURL(),
			},
		},
	})
}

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
		SiteName            *string   `json:"siteName"`
		Domain              *string   `json:"domain"`
		ZombieDays          *int      `json:"zombieDays"`
		WhoisServer         *string   `json:"whoisServer"`
		KioubitClientID     *string   `json:"kioubitClientId"`
		KioubitClientSecret *string   `json:"kioubitClientSecret"`
		KioubitAuthURL      *string   `json:"kioubitAuthUrl"`
		KioubitTokenURL     *string   `json:"kioubitTokenUrl"`
		KioubitUserInfoURL  *string   `json:"kioubitUserInfoUrl"`
		DefaultRPKIServers  *[]string `json:"defaultRpkiServers"`
		SMTP *struct {
			Enabled              *bool   `json:"enabled"`
			Host                 *string `json:"host"`
			Port                 *int    `json:"port"`
			Username             *string `json:"username"`
			Password             *string `json:"password"`
			FromAddress          *string `json:"fromAddress"`
			Encryption           *string `json:"encryption"`
			SkipTLSVerify        *bool   `json:"skipTlsVerify"`
			NotifyNewPeerRequest *bool   `json:"notifyNewPeerRequest"`
			NotifyNewPeerEmail   *string `json:"notifyNewPeerEmail"`
		} `json:"smtp"`
		WireGuard *struct {
			AllowedIPs *string   `json:"allowedIps"`
			PostUp     *[]string `json:"postUp"`
			PostDown   *[]string `json:"postDown"`
		} `json:"wireguard"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.SiteName != nil {
		name := strings.TrimSpace(*req.SiteName)
		if name == "" {
			writeError(w, http.StatusBadRequest, "siteName must not be empty")
			return
		}
		if len(name) > 64 {
			writeError(w, http.StatusBadRequest, "siteName must be at most 64 characters")
			return
		}
		if err := security.CheckSafeInput("siteName", name); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.cfg.SiteName = name
		s.cfg.Server.Name = name
		global.ApplyServerMetadata(name, s.cfg.Server.Hoster, s.cfg.Server.Notes)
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
	if req.WhoisServer != nil {
		normalized, err := security.ValidateWhoisServer(*req.WhoisServer)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if normalized == "" {
			normalized = config.DefaultWhoisServer
		}
		s.cfg.DN42.WhoisServer = normalized
		if resolver, ok := s.registry.(*auth.DN42RegistryResolver); ok {
			resolver.SetWhoisServer(normalized)
		}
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
	if req.SMTP != nil {
		nextSMTP := s.cfg.SMTP
		if req.SMTP.Enabled != nil {
			nextSMTP.Enabled = *req.SMTP.Enabled
		}
		if req.SMTP.Host != nil {
			v := strings.TrimSpace(*req.SMTP.Host)
			if err := security.CheckSafeInput("smtp.host", v); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			nextSMTP.Host = v
		}
		if req.SMTP.Port != nil {
			if *req.SMTP.Port < 1 || *req.SMTP.Port > 65535 {
				writeError(w, http.StatusBadRequest, "smtp.port must be between 1 and 65535")
				return
			}
			nextSMTP.Port = *req.SMTP.Port
		}
		if req.SMTP.Username != nil {
			v := strings.TrimSpace(*req.SMTP.Username)
			if err := security.CheckSafeInput("smtp.username", v); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			nextSMTP.Username = v
		}
		if req.SMTP.Password != nil && *req.SMTP.Password != "" {
			nextSMTP.Password = *req.SMTP.Password
		}
		if req.SMTP.FromAddress != nil {
			v := strings.TrimSpace(*req.SMTP.FromAddress)
			if v != "" {
				if err := security.ValidateEmail(v); err != nil {
					writeError(w, http.StatusBadRequest, "invalid smtp.fromAddress")
					return
				}
			}
			nextSMTP.FromAddress = v
		}
		if req.SMTP.Encryption != nil {
			enc := strings.ToLower(strings.TrimSpace(*req.SMTP.Encryption))
			if enc != "starttls" && enc != "tls" && enc != "none" {
				writeError(w, http.StatusBadRequest, "smtp.encryption must be starttls, tls, or none")
				return
			}
			nextSMTP.Encryption = enc
		}
		if req.SMTP.SkipTLSVerify != nil {
			nextSMTP.SkipTLSVerify = *req.SMTP.SkipTLSVerify
		}
		if req.SMTP.NotifyNewPeerEmail != nil {
			v := strings.TrimSpace(*req.SMTP.NotifyNewPeerEmail)
			if v != "" {
				if err := security.ValidateEmail(v); err != nil {
					writeError(w, http.StatusBadRequest, "invalid smtp.notifyNewPeerEmail")
					return
				}
			}
			nextSMTP.NotifyNewPeerEmail = v
		}
		if nextSMTP.Enabled && !nextSMTP.IsEnabled() {
			writeError(w, http.StatusBadRequest, "smtp.host and smtp.fromAddress are required when SMTP is enabled")
			return
		}

		// 统一通过 nextSMTP.IsEnabled() 判断基础 SMTP 是否启用; 未启用时禁止开启任何 SMTP 扩展功能.
		smtpFeatureEnabled := nextSMTP.IsEnabled()
		if req.SMTP.NotifyNewPeerRequest != nil {
			if *req.SMTP.NotifyNewPeerRequest && !smtpFeatureEnabled {
				writeError(w, http.StatusBadRequest, "SMTP must be enabled before enabling new peer request email notifications")
				return
			}
			nextSMTP.NotifyNewPeerRequest = *req.SMTP.NotifyNewPeerRequest
		}
		if !smtpFeatureEnabled {
			nextSMTP.NotifyNewPeerRequest = false
		}
		if nextSMTP.NotifyNewPeerRequest && nextSMTP.NotifyNewPeerEmail == "" {
			writeError(w, http.StatusBadRequest, "smtp.notifyNewPeerEmail is required when new peer request notification is enabled")
			return
		}
		s.cfg.SMTP = nextSMTP
	}
	if req.WireGuard != nil {
		nextWG := s.cfg.WireGuard
		if req.WireGuard.AllowedIPs != nil {
			cleaned, err := validateWireGuardAllowedIPs(*req.WireGuard.AllowedIPs)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			nextWG.AllowedIPs = cleaned
		}
		if req.WireGuard.PostUp != nil {
			cmds, err := sanitizeWireGuardHookCommands("wireguard.postUp", *req.WireGuard.PostUp)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			nextWG.PostUp = cmds
		}
		if req.WireGuard.PostDown != nil {
			cmds, err := sanitizeWireGuardHookCommands("wireguard.postDown", *req.WireGuard.PostDown)
			if err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			nextWG.PostDown = cmds
		}
		s.cfg.WireGuard = nextWG
	}

	// 热更新 OAuth 客户端与全局配置快照.
	s.oauthRegistry.Register(auth.NewKioubitClient(s.cfg.OAuth.Kioubit, s.cfg.GetOAuthCallbackURL(), nil))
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
		"siteName":                      s.siteName(),
		"domain":                        s.cfg.Domain,
		"oauthCallbackUrl":              s.cfg.GetOAuthCallbackURL(),
		"zombieDays":                    s.cfg.DN42.ZombieDays,
		"whoisServer":                   s.cfg.GetEffectiveWhoisServer(),
		"defaultRpkiServers":            s.cfg.DN42.DefaultRPKIServers,
		"kioubitClientId":               s.cfg.OAuth.Kioubit.ClientID,
		"kioubitClientSecretConfigured": s.cfg.OAuth.Kioubit.ClientSecret != "",
		"kioubitAuthUrl":                s.cfg.OAuth.Kioubit.AuthURL,
		"kioubitTokenUrl":               s.cfg.OAuth.Kioubit.TokenURL,
		"kioubitUserInfoUrl":            s.cfg.OAuth.Kioubit.UserInfoURL,
		"tokenExpireHours":              s.cfg.Auth.TokenExpireHours,
		"smtp": map[string]any{
			"enabled":              s.cfg.SMTP.Enabled,
			"host":                 s.cfg.SMTP.Host,
			"port":                 s.cfg.SMTP.Port,
			"username":             s.cfg.SMTP.Username,
			"passwordConfigured":   s.cfg.SMTP.Password != "",
			"fromAddress":          s.cfg.SMTP.FromAddress,
			"encryption":           s.cfg.SMTP.Encryption,
			"skipTlsVerify":        s.cfg.SMTP.SkipTLSVerify,
			"notifyNewPeerRequest": s.cfg.SMTP.NotifyNewPeerRequest,
			"notifyNewPeerEmail":   s.cfg.SMTP.NotifyNewPeerEmail,
		},
		"wireguard": map[string]any{
			"allowedIps": effectiveAllowedIPs(s.cfg.WireGuard.AllowedIPs),
			"postUp":     nonNilSlice(s.cfg.WireGuard.PostUp),
			"postDown":   nonNilSlice(s.cfg.WireGuard.PostDown),
		},
	}
}

func effectiveAllowedIPs(raw string) string {
	if s := strings.TrimSpace(raw); s != "" {
		return s
	}
	return config.DefaultWireGuardAllowedIPs
}

func nonNilSlice(items []string) []string {
	if items == nil {
		return []string{}
	}
	return items
}

// validateWireGuardAllowedIPs 校验逗号分隔的 WireGuard AllowedIPs 是否均为合法 IPv4/IPv6 CIDR.
func validateWireGuardAllowedIPs(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return config.DefaultWireGuardAllowedIPs, nil
	}
	if strings.ContainsAny(raw, "\r\n") {
		return "", errors.New("wireguard.allowedIps must not contain newlines")
	}
	parts := strings.Split(raw, ",")
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		cidr := strings.TrimSpace(p)
		if cidr == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return "", fmt.Errorf("invalid CIDR in wireguard.allowedIps: %s", cidr)
		}
		cleaned = append(cleaned, cidr)
	}
	if len(cleaned) == 0 {
		return "", errors.New("wireguard.allowedIps must contain at least one valid CIDR")
	}
	return strings.Join(cleaned, ", "), nil
}

// sanitizeWireGuardHookCommands 清洗管理员配置的全局 WireGuard PostUp / PostDown 命令列表并防止多行注入.
func sanitizeWireGuardHookCommands(field string, cmds []string) ([]string, error) {
	out := make([]string, 0, len(cmds))
	for _, c := range cmds {
		if strings.ContainsAny(c, "\r\n") {
			return nil, fmt.Errorf("%s entries must not contain embedded newlines", field)
		}
		trimmed := strings.TrimSpace(c)
		if trimmed == "" {
			continue
		}
		if len(trimmed) > 512 {
			return nil, fmt.Errorf("%s command is too long (max 512 characters)", field)
		}
		out = append(out, trimmed)
	}
	return out, nil
}

// handleSystemTestSMTP 处理 POST /api/v1/system/testSmtp 管理员请求, 校验当前表单或已保存的 SMTP 连接与认证是否有效.
func (s *Server) handleSystemTestSMTP(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	testCfg := s.cfg.SMTP

	if r.Body != nil && r.ContentLength != 0 {
		var req struct {
			Host          *string `json:"host"`
			Port          *int    `json:"port"`
			Username      *string `json:"username"`
			Password      *string `json:"password"`
			FromAddress   *string `json:"fromAddress"`
			Encryption    *string `json:"encryption"`
			SkipTLSVerify *bool   `json:"skipTlsVerify"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if req.Host != nil {
			v := strings.TrimSpace(*req.Host)
			if err := security.CheckSafeInput("smtp.host", v); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			testCfg.Host = v
		}
		if req.Port != nil {
			if *req.Port < 1 || *req.Port > 65535 {
				writeError(w, http.StatusBadRequest, "smtp.port must be between 1 and 65535")
				return
			}
			testCfg.Port = *req.Port
		}
		if req.Username != nil {
			v := strings.TrimSpace(*req.Username)
			if err := security.CheckSafeInput("smtp.username", v); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			testCfg.Username = v
		}
		if req.Password != nil && *req.Password != "" {
			testCfg.Password = *req.Password
		}
		if req.FromAddress != nil {
			v := strings.TrimSpace(*req.FromAddress)
			if v != "" {
				if err := security.ValidateEmail(v); err != nil {
					writeError(w, http.StatusBadRequest, "invalid smtp.fromAddress")
					return
				}
			}
			testCfg.FromAddress = v
		}
		if req.Encryption != nil {
			enc := strings.ToLower(strings.TrimSpace(*req.Encryption))
			if enc != "starttls" && enc != "tls" && enc != "none" {
				writeError(w, http.StatusBadRequest, "smtp.encryption must be starttls, tls, or none")
				return
			}
			testCfg.Encryption = enc
		}
		if req.SkipTLSVerify != nil {
			testCfg.SkipTLSVerify = *req.SkipTLSVerify
		}
	}

	if testCfg.Host == "" {
		writeError(w, http.StatusBadRequest, "smtp.host is required to test SMTP connection")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	err := s.mailer.TestConnection(ctx, &testCfg)
	cancel()
	if err != nil {
		s.recordAudit(user.ID, "system.test_smtp", "system", 0, false, err.Error())
		writeError(w, http.StatusBadGateway, fmt.Sprintf("SMTP connection test failed: %v", err))
		return
	}

	s.recordAudit(user.ID, "system.test_smtp", "system", 0, true, fmt.Sprintf("host=%s port=%d enc=%s", testCfg.Host, testCfg.Port, testCfg.Encryption))
	writeSuccess(w, "SMTP connection verified", map[string]any{
		"host":       testCfg.Host,
		"port":       testCfg.Port,
		"encryption": testCfg.Encryption,
	})
}

// handleSystemTestEmail 处理 POST /api/v1/system/testEmail 管理员请求, 发送测试邮件验证当前 SMTP 发信配置.
func (s *Server) handleSystemTestEmail(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		To string `json:"to"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	req.To = strings.TrimSpace(req.To)
	if err := security.ValidateEmail(req.To); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	err := s.mailer.SendRegistrationVerification(ctx, req.To, user.Username, "000000", s.challenges.GetTTLMinutes(), s.siteName(), s.cfg.GetBaseURL())
	cancel()
	if err != nil {
		s.recordAudit(user.ID, "system.test_email", "system", 0, false, err.Error())
		status := http.StatusBadGateway
		if errors.Is(err, email.ErrSMTPDisabled) {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, fmt.Sprintf("test email delivery failed: %v", err))
		return
	}

	s.recordAudit(user.ID, "system.test_email", "system", 0, true, fmt.Sprintf("to=%s", req.To))
	writeSuccess(w, "test email sent", map[string]any{"to": req.To})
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

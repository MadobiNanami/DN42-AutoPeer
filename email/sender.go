// 本文件实现基于标准库 net/smtp 的 SMTP 发信客户端, 支持 STARTTLS、隐式 TLS 与明文中继及 HTML 模板发送.
package email

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"time"

	"autopeer/config"
)

// ErrSMTPDisabled 表示 SMTP 发信服务尚未启用或未完成基本配置.
var ErrSMTPDisabled = errors.New("SMTP email delivery is not enabled")

// SendHook 允许测试环境替换真实 SMTP 网络发信行为.
type SendHook func(ctx context.Context, cfg config.SMTPConfig, to, subject, htmlBody string) error

// Sender 封装 SMTP 发信配置读取与可选测试拦截钩子.
type Sender struct {
	mu       sync.RWMutex
	cfg      *config.Config
	sendHook SendHook
}

// NewSender 创建与全局配置绑定的 SMTP 邮件发送器实例 (配置热更新时自动读取最新 SMTP 参数).
func NewSender(cfg *config.Config) *Sender {
	return &Sender{
		cfg: cfg,
	}
}

// SetSendHook 注入自定义发信拦截函数 (供单元测试与集成测试捕获邮件内容).
func (s *Sender) SetSendHook(hook SendHook) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sendHook = hook
}

// IsEnabled 统一判断当前 SMTP 发信服务是否已启用且具备发信条件; 后续所有 SMTP 扩展功能均通过此方法判定前置条件.
func (s *Sender) IsEnabled() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.sendHook != nil {
		return true
	}
	if s.cfg == nil {
		return false
	}
	return s.cfg.SMTP.IsEnabled()
}

// NewPeerRequestNotification 封装发送给管理员的新 Peer 申请通知邮件所需的业务信息.
type NewPeerRequestNotification struct {
	PeerID              int64
	Username            string
	ASN                 int64
	NodeName            string
	NodeRegion          string
	IfName              string
	LocalWGPort         int
	WGEndpoint          string
	WGPubKey            string
	PeerIPv4            string
	PeerIPv6            string
	PeerLinkLocal       string
	MTU                 int
	PersistentKeepalive int
	MPBGP               bool
	ExtendedNextHop     bool
	CreatedAt           time.Time
}

// CanNotifyNewPeerRequest 判断新 Peer 申请管理员邮件通知是否可用 (依赖统一的 IsEnabled 判断).
func (s *Sender) CanNotifyNewPeerRequest() (string, bool) {
	if !s.IsEnabled() {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cfg == nil || !s.cfg.SMTP.NotifyNewPeerRequest {
		return "", false
	}
	target := strings.TrimSpace(s.cfg.SMTP.NotifyNewPeerEmail)
	if target == "" {
		return "", false
	}
	return target, true
}

// SendHTML 使用当前 SMTP 配置向目标收件人发送 HTML 格式邮件.
func (s *Sender) SendHTML(ctx context.Context, to, subject, htmlBody string) error {
	to = strings.TrimSpace(to)
	subject = strings.TrimSpace(subject)
	if to == "" || strings.ContainsAny(to, "\r\n") {
		return errors.New("invalid recipient email address")
	}
	if subject == "" || strings.ContainsAny(subject, "\r\n") {
		return errors.New("invalid email subject")
	}

	s.mu.RLock()
	hook := s.sendHook
	var (
		smtpCfg  config.SMTPConfig
		siteName = "DN42-AutoPeer"
	)
	if s.cfg != nil {
		smtpCfg = s.cfg.SMTP
		siteName = s.cfg.GetEffectiveSiteName()
	}
	s.mu.RUnlock()

	if hook != nil {
		return hook(ctx, smtpCfg, to, subject, htmlBody)
	}

	if !smtpCfg.Enabled {
		return ErrSMTPDisabled
	}
	if strings.TrimSpace(smtpCfg.Host) == "" || strings.TrimSpace(smtpCfg.FromAddress) == "" {
		return errors.New("incomplete SMTP configuration: host and fromAddress are required")
	}
	if strings.ContainsAny(smtpCfg.FromAddress, "\r\n") || strings.ContainsAny(siteName, "\r\n") {
		return errors.New("invalid SMTP sender header")
	}

	return deliverViaSMTP(ctx, smtpCfg, siteName, to, subject, htmlBody)
}

// TestConnection 使用指定 SMTP 参数 (为 nil 时使用当前已保存配置) 校验连接、TLS 握手与账号认证是否可用.
func (s *Sender) TestConnection(ctx context.Context, override *config.SMTPConfig) error {
	s.mu.RLock()
	hook := s.sendHook
	var smtpCfg config.SMTPConfig
	if s.cfg != nil {
		smtpCfg = s.cfg.SMTP
	}
	s.mu.RUnlock()

	if override != nil {
		smtpCfg = *override
	}
	if strings.TrimSpace(smtpCfg.Host) == "" {
		return errors.New("SMTP host is required")
	}
	if smtpCfg.Port <= 0 || smtpCfg.Port > 65535 {
		return errors.New("SMTP port must be between 1 and 65535")
	}
	if hook != nil {
		return nil
	}

	client, err := dialAndAuthSMTP(ctx, smtpCfg)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()

	if err := client.Noop(); err != nil {
		return fmt.Errorf("SMTP NOOP check failed: %w", err)
	}
	_ = client.Quit()
	return nil
}

// SendTemplate 渲染内嵌的 email/template/*.html 模板并通过 SMTP 发送.
func (s *Sender) SendTemplate(ctx context.Context, to, subject, templateName string, vars map[string]string) error {
	htmlBody, err := RenderTemplate(templateName, vars)
	if err != nil {
		return err
	}
	return s.SendHTML(ctx, to, subject, htmlBody)
}

// SendRegistrationVerification 使用 email/template/register.html 发送注册邮箱验证码邮件.
func (s *Sender) SendRegistrationVerification(ctx context.Context, to, username, code string, expireMinutes int, siteName, domain string) error {
	if siteName == "" {
		siteName = "DN42-AutoPeer"
	}
	subject := fmt.Sprintf("[%s] Verify your email address", siteName)
	return s.SendTemplate(ctx, to, subject, "register.html", map[string]string{
		"site_name":         siteName,
		"username":          username,
		"email":             to,
		"verivacation_code": code,
		"verification_code": code,
		"expire_minutes":    strconv.Itoa(expireMinutes),
		"domain":            domain,
		"year":              strconv.Itoa(time.Now().UTC().Year()),
	})
}

// SendEmailChangeVerification 使用 email/template/changeemail.html 发送修改联系邮箱验证码邮件.
func (s *Sender) SendEmailChangeVerification(ctx context.Context, to, username, code string, expireMinutes int, siteName, domain string) error {
	if siteName == "" {
		siteName = "DN42-AutoPeer"
	}
	subject := fmt.Sprintf("[%s] Confirm your new email address", siteName)
	return s.SendTemplate(ctx, to, subject, "changeemail.html", map[string]string{
		"site_name":         siteName,
		"username":          username,
		"email":             to,
		"verivacation_code": code,
		"verification_code": code,
		"expire_minutes":    strconv.Itoa(expireMinutes),
		"domain":            domain,
		"year":              strconv.Itoa(time.Now().UTC().Year()),
	})
}

// SendBindASNVerification 使用 email/template/bindasn.html 发送 DN42 ASN 归属邮箱验证码邮件.
func (s *Sender) SendBindASNVerification(ctx context.Context, to, username string, asn int64, mntner, code string, expireMinutes int, siteName, domain string) error {
	if siteName == "" {
		siteName = "DN42-AutoPeer"
	}
	if mntner == "" {
		mntner = "Registry Maintainer"
	}
	subject := fmt.Sprintf("[%s] Verify ownership of AS%d", siteName, asn)
	return s.SendTemplate(ctx, to, subject, "bindasn.html", map[string]string{
		"site_name":         siteName,
		"username":          username,
		"email":             to,
		"asn":               strconv.FormatInt(asn, 10),
		"mntner":            mntner,
		"verivacation_code": code,
		"verification_code": code,
		"expire_minutes":    strconv.Itoa(expireMinutes),
		"domain":            domain,
		"year":              strconv.Itoa(time.Now().UTC().Year()),
	})
}

// SendNewPeerRequestNotification 使用 email/template/newpeer.html 向管理员发送新 Peer 申请通知邮件.
func (s *Sender) SendNewPeerRequestNotification(ctx context.Context, to string, info NewPeerRequestNotification, siteName, domain string) error {
	if siteName == "" {
		siteName = "DN42-AutoPeer"
	}
	endpoint := strings.TrimSpace(info.WGEndpoint)
	if endpoint == "" {
		endpoint = "Passive / Not specified"
	}
	ipv4 := strings.TrimSpace(info.PeerIPv4)
	if ipv4 == "" {
		ipv4 = "-"
	}
	ipv6 := strings.TrimSpace(info.PeerIPv6)
	if ipv6 == "" {
		ipv6 = "-"
	}
	linkLocal := strings.TrimSpace(info.PeerLinkLocal)
	if linkLocal == "" {
		linkLocal = "-"
	}
	mtuStr := "Auto"
	if info.MTU > 0 {
		mtuStr = strconv.Itoa(info.MTU)
	}
	keepaliveStr := "Disabled"
	if info.PersistentKeepalive > 0 {
		keepaliveStr = fmt.Sprintf("%ds", info.PersistentKeepalive)
	}
	boolLabel := func(v bool) string {
		if v {
			return "Enabled"
		}
		return "Disabled"
	}
	createdAt := info.CreatedAt
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}

	subject := fmt.Sprintf("[%s] New peer request: AS%d on %s", siteName, info.ASN, info.NodeName)
	return s.SendTemplate(ctx, to, subject, "newpeer.html", map[string]string{
		"site_name":            siteName,
		"domain":               domain,
		"peer_id":              strconv.FormatInt(info.PeerID, 10),
		"username":             info.Username,
		"asn":                  strconv.FormatInt(info.ASN, 10),
		"node_name":            info.NodeName,
		"node_region":          info.NodeRegion,
		"if_name":              info.IfName,
		"local_wg_port":        strconv.Itoa(info.LocalWGPort),
		"wg_endpoint":          endpoint,
		"wg_pubkey":            strings.TrimSpace(info.WGPubKey),
		"peer_ipv4":            ipv4,
		"peer_ipv6":            ipv6,
		"peer_link_local":      linkLocal,
		"mtu":                  mtuStr,
		"persistent_keepalive": keepaliveStr,
		"mp_bgp":               boolLabel(info.MPBGP),
		"extended_next_hop":    boolLabel(info.ExtendedNextHop),
		"created_at":           createdAt.UTC().Format("2006-01-02 15:04:05 UTC"),
		"year":                 strconv.Itoa(time.Now().UTC().Year()),
	})
}

// dialAndAuthSMTP 建立底层 SMTP 连接 (支持 starttls / tls / none) 并按需完成 STARTTLS 升级与 PLAIN 认证.
func dialAndAuthSMTP(ctx context.Context, cfg config.SMTPConfig) (*smtp.Client, error) {
	port := cfg.Port
	if port <= 0 {
		port = 587
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(port))
	encryption := strings.ToLower(strings.TrimSpace(cfg.Encryption))
	if encryption == "" {
		encryption = "starttls"
	}

	tlsCfg := &tls.Config{
		ServerName:         cfg.Host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.SkipTLSVerify,
	}

	dialer := &net.Dialer{Timeout: 15 * time.Second}
	var (
		conn net.Conn
		err  error
	)
	if encryption == "tls" {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to connect to SMTP server %s: %w", addr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	}

	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("failed to initialize SMTP client: %w", err)
	}

	if encryption == "starttls" {
		ok, _ := client.Extension("STARTTLS")
		if !ok {
			_ = client.Close()
			return nil, errors.New("SMTP server does not advertise STARTTLS support")
		}
		if err := client.StartTLS(tlsCfg); err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("SMTP STARTTLS handshake failed: %w", err)
		}
	}

	if cfg.Username != "" {
		auth := smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
		if err := client.Auth(auth); err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("SMTP authentication failed: %w", err)
		}
	}
	return client, nil
}

// deliverViaSMTP 建立底层 SMTP 连接并投递 RFC 5322 HTML MIME 报文 (使用站点名称作为发件人显示名).
func deliverViaSMTP(ctx context.Context, cfg config.SMTPConfig, siteName, to, subject, htmlBody string) error {
	client, err := dialAndAuthSMTP(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()

	if err := client.Mail(cfg.FromAddress); err != nil {
		return fmt.Errorf("SMTP MAIL FROM failed: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("SMTP RCPT TO failed: %w", err)
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA command failed: %w", err)
	}

	rawMsg := buildHTMLMessage(siteName, cfg.FromAddress, to, subject, htmlBody)
	if _, err := wc.Write([]byte(rawMsg)); err != nil {
		_ = wc.Close()
		return fmt.Errorf("failed to write SMTP message body: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("failed to finalize SMTP message: %w", err)
	}

	_ = client.Quit()
	return nil
}

// buildHTMLMessage 组装标准 RFC 5322 HTML MIME 邮件原始报文 (Base64 编码正文以保证 UTF-8 安全传输).
func buildHTMLMessage(fromName, fromAddr, to, subject, htmlBody string) string {
	fromHeader := fmt.Sprintf("<%s>", fromAddr)
	if strings.TrimSpace(fromName) != "" {
		fromHeader = fmt.Sprintf("%s <%s>", mime.QEncoding.Encode("UTF-8", fromName), fromAddr)
	}

	randBytes := make([]byte, 8)
	_, _ = rand.Read(randBytes)
	domain := "autopeer.local"
	if parts := strings.Split(fromAddr, "@"); len(parts) == 2 && parts[1] != "" {
		domain = parts[1]
	}
	msgID := fmt.Sprintf("<%d.%s@%s>", time.Now().UTC().UnixNano(), hex.EncodeToString(randBytes), domain)

	encoded := base64.StdEncoding.EncodeToString([]byte(htmlBody))
	var wrapped strings.Builder
	for i := 0; i < len(encoded); i += 76 {
		end := i + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		wrapped.WriteString(encoded[i:end])
		wrapped.WriteString("\r\n")
	}

	var b strings.Builder
	b.WriteString("From: " + fromHeader + "\r\n")
	b.WriteString("To: <" + to + ">\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("UTF-8", subject) + "\r\n")
	b.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("Message-ID: " + msgID + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/html; charset=\"UTF-8\"\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	b.WriteString("\r\n")
	b.WriteString(wrapped.String())
	return b.String()
}

// 本文件实现服务端配置文件 config.json 的加载、校验以及 userdataDir 目录初始化.
package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// ServerConfig HTTP 服务监听及站点展示信息配置.
type ServerConfig struct {
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Name   string `json:"name"`
	Hoster string `json:"hoster"`
	Notes  string `json:"notes"`
}

// MySQLConfig MySQL 数据库连接配置.
type MySQLConfig struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	DBName   string `json:"dbName"`
	Params   string `json:"params"`
}

// DatabaseConfig 数据库类型与连接参数配置.
type DatabaseConfig struct {
	Type       string      `json:"type"`
	SQLiteFile string      `json:"sqliteFile"`
	MySQL      MySQLConfig `json:"mysql"`
}

// AuthConfig JWT 签名密钥与会话有效期配置.
type AuthConfig struct {
	JWTSecret        string `json:"jwtSecret"`
	TokenExpireHours int    `json:"tokenExpireHours"`
}

// KioubitOAuthConfig Kioubit DN42 OAuth2 接入配置.
type KioubitOAuthConfig struct {
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	AuthURL      string `json:"authUrl"`
	TokenURL     string `json:"tokenUrl"`
	UserInfoURL  string `json:"userInfoUrl"`
}

// OAuthConfig 第三方 OAuth2 提供商集合配置.
type OAuthConfig struct {
	Kioubit KioubitOAuthConfig `json:"kioubit"`
}

// DefaultWhoisServer 默认 DN42 WHOIS 服务器地址 (host:port).
const DefaultWhoisServer = "whois.dn42.dev:43"

// DN42Config DN42 业务默认参数配置.
type DN42Config struct {
	ZombieDays         int      `json:"zombieDays"`
	WhoisServer        string   `json:"whoisServer"`
	DefaultRPKIServers []string `json:"defaultRpkiServers"`
}

// SMTPConfig SMTP 邮件发送服务配置.
type SMTPConfig struct {
	Enabled              bool   `json:"enabled"`
	Host                 string `json:"host"`
	Port                 int    `json:"port"`
	Username             string `json:"username"`
	Password             string `json:"password"`
	FromAddress          string `json:"fromAddress"`
	Encryption           string `json:"encryption"`
	SkipTLSVerify        bool   `json:"skipTlsVerify"`
	NotifyNewPeerRequest bool   `json:"notifyNewPeerRequest"`
	NotifyNewPeerEmail   string `json:"notifyNewPeerEmail"`
}

// IsEnabled 统一判断基础 SMTP 发信功能是否已启用且具备必要配置 (host 与 fromAddress);
// 后续所有依赖 SMTP 的扩展功能均应调用此方法作为前置判断条件.
func (s SMTPConfig) IsEnabled() bool {
	return s.Enabled && strings.TrimSpace(s.Host) != "" && strings.TrimSpace(s.FromAddress) != ""
}

// DefaultWireGuardAllowedIPs 默认允许通过 DN42 Peer WireGuard 隧道的网段列表.
const DefaultWireGuardAllowedIPs = "10.0.0.0/8, 172.20.0.0/14, 172.31.0.0/16, fd00::/8, fe80::/64"

// WireGuardConfig 全局 WireGuard Peer 隧道默认参数 (AllowedIPs 与自定义 PostUp/PostDown 命令).
type WireGuardConfig struct {
	AllowedIPs string   `json:"allowedIps"`
	PostUp     []string `json:"postUp"`
	PostDown   []string `json:"postDown"`
}

// Config 服务端完整配置结构.
type Config struct {
	SiteName    string          `json:"siteName"`
	Domain      string          `json:"domain"`
	Server      ServerConfig    `json:"server"`
	UserdataDir string          `json:"userdataDir"`
	Debug       bool            `json:"debug"`
	Database    DatabaseConfig  `json:"database"`
	Auth        AuthConfig      `json:"auth"`
	OAuth       OAuthConfig     `json:"oauth"`
	SMTP        SMTPConfig      `json:"smtp"`
	WireGuard   WireGuardConfig `json:"wireguard"`
	DN42        DN42Config      `json:"dn42"`
}

// GetEffectiveSiteName 返回生效的站点名称 (优先 siteName, 其次 server.name, 默认 DN42-AutoPeer).
func (c *Config) GetEffectiveSiteName() string {
	if c != nil {
		if s := strings.TrimSpace(c.SiteName); s != "" {
			return s
		}
		if s := strings.TrimSpace(c.Server.Name); s != "" {
			return s
		}
	}
	return "DN42-AutoPeer"
}

// Load 从指定路径读取并解析 config.json 配置文件, 同时填充默认值并校验关键配置项.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	if cfg.Server.Host == "" {
		cfg.Server.Host = "0.0.0.0"
	}
	if cfg.Server.Port <= 0 || cfg.Server.Port > 65535 {
		return nil, fmt.Errorf("invalid server port: %d", cfg.Server.Port)
	}

	cfg.SiteName = strings.TrimSpace(cfg.SiteName)
	if cfg.SiteName == "" {
		cfg.SiteName = strings.TrimSpace(cfg.Server.Name)
	}
	if cfg.SiteName == "" {
		cfg.SiteName = "DN42-AutoPeer"
	}

	cfg.Domain = strings.TrimRight(strings.TrimSpace(cfg.Domain), "/")
	if cfg.Domain != "" {
		if strings.ContainsAny(cfg.Domain, " \t\r\n") {
			return nil, fmt.Errorf("invalid domain: must not contain whitespace")
		}
		rawURL := cfg.Domain
		if !strings.Contains(rawURL, "://") {
			rawURL = "https://" + rawURL
		}
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("invalid domain: %s", cfg.Domain)
		}
	}

	cfg.UserdataDir = strings.TrimSpace(cfg.UserdataDir)
	if cfg.UserdataDir == "" {
		cfg.UserdataDir = "./userdata"
	}

	cfg.Database.Type = strings.ToLower(strings.TrimSpace(cfg.Database.Type))
	if cfg.Database.Type == "" {
		cfg.Database.Type = "sqlite"
	}
	if cfg.Database.Type != "sqlite" && cfg.Database.Type != "mysql" {
		return nil, fmt.Errorf("unsupported database type: %s", cfg.Database.Type)
	}
	if cfg.Database.SQLiteFile == "" {
		cfg.Database.SQLiteFile = "autopeer.db"
	}
	if cfg.Database.Type == "mysql" {
		if cfg.Database.MySQL.Port <= 0 {
			cfg.Database.MySQL.Port = 3306
		}
		if cfg.Database.MySQL.Host == "" || cfg.Database.MySQL.User == "" || cfg.Database.MySQL.DBName == "" {
			return nil, fmt.Errorf("incomplete mysql config: host, user, and dbName are required")
		}
	}

	if len(strings.TrimSpace(cfg.Auth.JWTSecret)) < 16 {
		return nil, fmt.Errorf("auth.jwtSecret must be at least 16 characters")
	}
	if cfg.Auth.TokenExpireHours <= 0 {
		cfg.Auth.TokenExpireHours = 24
	}

	if cfg.OAuth.Kioubit.AuthURL == "" {
		cfg.OAuth.Kioubit.AuthURL = "https://auth.kioubit.dn42/oauth/authorize"
	}
	if cfg.OAuth.Kioubit.TokenURL == "" {
		cfg.OAuth.Kioubit.TokenURL = "https://auth.kioubit.dn42/oauth/token"
	}
	if cfg.OAuth.Kioubit.UserInfoURL == "" {
		cfg.OAuth.Kioubit.UserInfoURL = "https://auth.kioubit.dn42/oauth/userinfo"
	}

	if cfg.DN42.ZombieDays <= 0 {
		cfg.DN42.ZombieDays = 30
	}
	cfg.DN42.WhoisServer = strings.TrimSpace(cfg.DN42.WhoisServer)
	if cfg.DN42.WhoisServer == "" {
		cfg.DN42.WhoisServer = DefaultWhoisServer
	}

	cfg.WireGuard.AllowedIPs = strings.TrimSpace(cfg.WireGuard.AllowedIPs)
	if cfg.WireGuard.AllowedIPs == "" {
		cfg.WireGuard.AllowedIPs = DefaultWireGuardAllowedIPs
	}
	if cfg.WireGuard.PostUp == nil {
		cfg.WireGuard.PostUp = []string{}
	}
	if cfg.WireGuard.PostDown == nil {
		cfg.WireGuard.PostDown = []string{}
	}

	cfg.SMTP.Host = strings.TrimSpace(cfg.SMTP.Host)
	cfg.SMTP.Username = strings.TrimSpace(cfg.SMTP.Username)
	cfg.SMTP.FromAddress = strings.TrimSpace(cfg.SMTP.FromAddress)
	cfg.SMTP.NotifyNewPeerEmail = strings.TrimSpace(cfg.SMTP.NotifyNewPeerEmail)
	cfg.SMTP.Encryption = strings.ToLower(strings.TrimSpace(cfg.SMTP.Encryption))
	if cfg.SMTP.Encryption == "" {
		cfg.SMTP.Encryption = "starttls"
	}
	if cfg.SMTP.Encryption != "starttls" && cfg.SMTP.Encryption != "tls" && cfg.SMTP.Encryption != "none" {
		return nil, fmt.Errorf("unsupported smtp.encryption: %s (expected starttls, tls, or none)", cfg.SMTP.Encryption)
	}
	if cfg.SMTP.Port <= 0 {
		switch cfg.SMTP.Encryption {
		case "tls":
			cfg.SMTP.Port = 465
		case "none":
			cfg.SMTP.Port = 25
		default:
			cfg.SMTP.Port = 587
		}
	}
	if cfg.SMTP.Port > 65535 {
		return nil, fmt.Errorf("invalid smtp port: %d", cfg.SMTP.Port)
	}
	if cfg.SMTP.Enabled && !cfg.SMTP.IsEnabled() {
		return nil, fmt.Errorf("incomplete smtp config: host and fromAddress are required when smtp.enabled is true")
	}
	if cfg.SMTP.NotifyNewPeerRequest {
		if !cfg.SMTP.IsEnabled() {
			return nil, fmt.Errorf("smtp.notifyNewPeerRequest cannot be enabled when SMTP is disabled")
		}
		if cfg.SMTP.NotifyNewPeerEmail == "" {
			return nil, fmt.Errorf("smtp.notifyNewPeerEmail is required when smtp.notifyNewPeerRequest is true")
		}
	}

	return &cfg, nil
}

// EnsureUserdataDir 检查并初始化本机用户数据目录及其标准子目录, 确认目录存在且可写.
func EnsureUserdataDir(cfg *Config) error {
	absDir, err := filepath.Abs(cfg.UserdataDir)
	if err != nil {
		return fmt.Errorf("failed to resolve absolute path for userdataDir: %w", err)
	}
	cfg.UserdataDir = absDir

	info, err := os.Stat(absDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("failed to access userdataDir: %w", err)
		}
		if mkErr := os.MkdirAll(absDir, 0750); mkErr != nil {
			return fmt.Errorf("failed to create userdataDir: %w", mkErr)
		}
	} else if !info.IsDir() {
		return fmt.Errorf("userdataDir path is not a directory: %s", absDir)
	}

	// 通过创建并删除探针文件验证目录实际可写.
	probeFile, err := os.CreateTemp(absDir, ".write_test_*")
	if err != nil {
		return fmt.Errorf("userdataDir is not writable: %w", err)
	}
	probeName := probeFile.Name()
	_ = probeFile.Close()
	if rmErr := os.Remove(probeName); rmErr != nil {
		return fmt.Errorf("failed to remove write probe file in userdataDir: %w", rmErr)
	}

	// 初始化标准子目录: SSH 私钥目录强制 0700 权限, 其余子目录 0750 权限.
	subDirs := []struct {
		name string
		perm os.FileMode
	}{
		{"ssh_keys", 0700},
		{"cache", 0750},
		{"registry", 0750},
		{"logs", 0750},
	}
	for _, sub := range subDirs {
		target := filepath.Join(absDir, sub.name)
		if err := os.MkdirAll(target, sub.perm); err != nil {
			return fmt.Errorf("failed to create subdirectory %s: %w", sub.name, err)
		}
		if sub.name == "ssh_keys" {
			if err := os.Chmod(target, 0700); err != nil {
				return fmt.Errorf("failed to set permissions on ssh_keys directory: %w", err)
			}
		}
	}

	return nil
}

// GetEffectiveWhoisServer 返回生效的 DN42 WHOIS 服务器地址 (空值回退 whois.dn42.dev:43).
func (c *Config) GetEffectiveWhoisServer() string {
	if c != nil {
		if s := strings.TrimSpace(c.DN42.WhoisServer); s != "" {
			return s
		}
	}
	return DefaultWhoisServer
}

// GetListenAddr 返回 HTTP 服务的监听地址字符串.
func (c *Config) GetListenAddr() string {
	return fmt.Sprintf("%s:%d", c.Server.Host, c.Server.Port)
}

// GetBaseURL 根据统一的 domain 配置返回标准化基础访问地址 (无协议前缀时默认补全 https://).
func (c *Config) GetBaseURL() string {
	d := strings.TrimRight(strings.TrimSpace(c.Domain), "/")
	if d == "" {
		return ""
	}
	if strings.HasPrefix(d, "http://") || strings.HasPrefix(d, "https://") {
		return d
	}
	return "https://" + d
}

// GetOAuthCallbackURL 根据统一的 domain 配置构造 OAuth2 回调地址.
func (c *Config) GetOAuthCallbackURL() string {
	base := c.GetBaseURL()
	if base == "" {
		return ""
	}
	return base + "/oauth/callback"
}

// GetSQLitePath 返回位于 userdataDir 内的本地 SQLite 数据库完整路径.
func (c *Config) GetSQLitePath() string {
	base := filepath.Base(c.Database.SQLiteFile)
	return filepath.Join(c.UserdataDir, base)
}

// GetLogsDBPath 返回位于 userdataDir 内的日志数据库完整路径.
func (c *Config) GetLogsDBPath() string {
	return filepath.Join(c.UserdataDir, "logs", "logs.db")
}

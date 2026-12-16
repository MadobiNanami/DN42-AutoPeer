// 本文件实现服务端配置文件 config.json 的加载、校验以及 userdataDir 目录初始化.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ServerConfig HTTP 服务监听配置.
type ServerConfig struct {
	Host string `json:"host"`
	Port int    `json:"port"`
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
	RedirectURI  string `json:"redirectUri"`
	TokenURL     string `json:"tokenUrl"`
	UserInfoURL  string `json:"userInfoUrl"`
}

// OAuthConfig 第三方 OAuth2 提供商集合配置.
type OAuthConfig struct {
	Kioubit KioubitOAuthConfig `json:"kioubit"`
}

// DN42Config DN42 业务默认参数配置.
type DN42Config struct {
	ZombieDays         int      `json:"zombieDays"`
	DefaultRPKIServers []string `json:"defaultRpkiServers"`
}

// Config 服务端完整配置结构.
type Config struct {
	Server      ServerConfig   `json:"server"`
	UserdataDir string         `json:"userdataDir"`
	Debug       bool           `json:"debug"`
	Database    DatabaseConfig `json:"database"`
	Auth        AuthConfig     `json:"auth"`
	OAuth       OAuthConfig    `json:"oauth"`
	DN42        DN42Config     `json:"dn42"`
}

// Load 从指定路径读取并解析 config.json 配置文件, 同时填充默认值并校验关键配置项.
// path: 配置文件路径.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件失败: %w", err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("解析配置文件失败: %w", err)
	}

	if cfg.Server.Host == "" {
		cfg.Server.Host = "0.0.0.0"
	}
	if cfg.Server.Port <= 0 || cfg.Server.Port > 65535 {
		return nil, fmt.Errorf("无效的服务端口: %d", cfg.Server.Port)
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
		return nil, fmt.Errorf("不支持的数据库类型: %s", cfg.Database.Type)
	}
	if cfg.Database.SQLiteFile == "" {
		cfg.Database.SQLiteFile = "autopeer.db"
	}
	if cfg.Database.Type == "mysql" {
		if cfg.Database.MySQL.Port <= 0 {
			cfg.Database.MySQL.Port = 3306
		}
		if cfg.Database.MySQL.Host == "" || cfg.Database.MySQL.User == "" || cfg.Database.MySQL.DBName == "" {
			return nil, fmt.Errorf("MySQL 配置不完整, 需要提供 host、user 和 dbName")
		}
	}

	if len(strings.TrimSpace(cfg.Auth.JWTSecret)) < 16 {
		return nil, fmt.Errorf("auth.jwtSecret 长度不能少于 16 个字符")
	}
	if cfg.Auth.TokenExpireHours <= 0 {
		cfg.Auth.TokenExpireHours = 24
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

	return &cfg, nil
}

// EnsureUserdataDir 检查并初始化本机用户数据目录及其标准子目录, 确认目录存在且可写.
// cfg: 当前服务端配置对象.
func EnsureUserdataDir(cfg *Config) error {
	absDir, err := filepath.Abs(cfg.UserdataDir)
	if err != nil {
		return fmt.Errorf("解析 userdataDir 绝对路径失败: %w", err)
	}
	cfg.UserdataDir = absDir

	info, err := os.Stat(absDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("访问 userdataDir 失败: %w", err)
		}
		if mkErr := os.MkdirAll(absDir, 0750); mkErr != nil {
			return fmt.Errorf("创建 userdataDir 失败: %w", mkErr)
		}
	} else if !info.IsDir() {
		return fmt.Errorf("userdataDir 路径不是目录: %s", absDir)
	}

	// 通过创建并删除探针文件验证目录实际可写.
	probeFile, err := os.CreateTemp(absDir, ".write_test_*")
	if err != nil {
		return fmt.Errorf("userdataDir 不可写: %w", err)
	}
	probeName := probeFile.Name()
	_ = probeFile.Close()
	if rmErr := os.Remove(probeName); rmErr != nil {
		return fmt.Errorf("清理 userdataDir 写测试文件失败: %w", rmErr)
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
			return fmt.Errorf("创建子目录 %s 失败: %w", sub.name, err)
		}
		if sub.name == "ssh_keys" {
			if err := os.Chmod(target, 0700); err != nil {
				return fmt.Errorf("设置 ssh_keys 目录权限失败: %w", err)
			}
		}
	}

	return nil
}

// ListenAddr 返回 HTTP 服务的监听地址字符串.
func (c *Config) ListenAddr() string {
	return fmt.Sprintf("%s:%d", c.Server.Host, c.Server.Port)
}

// SQLitePath 返回位于 userdataDir 内的本地 SQLite 数据库完整路径.
func (c *Config) SQLitePath() string {
	base := filepath.Base(c.Database.SQLiteFile)
	return filepath.Join(c.UserdataDir, base)
}

// LogsDBPath 返回位于 userdataDir 内的日志数据库完整路径.
func (c *Config) LogsDBPath() string {
	return filepath.Join(c.UserdataDir, "logs", "logs.db")
}

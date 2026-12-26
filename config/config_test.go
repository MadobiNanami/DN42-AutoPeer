// 本文件包含配置文件加载与 userdataDir 初始化的单元测试.
package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLoadAndEnsureUserdataDir 验证正常配置文件的解析、默认值填充以及 userdataDir 创建与可写检查.
func TestLoadAndEnsureUserdataDir(t *testing.T) {
	tmpDir := t.TempDir()
	userdataDir := filepath.Join(tmpDir, "userdata")
	cfgPath := filepath.Join(tmpDir, "config.json")

	content := `{
		"domain": "autopeer.dn42.example/",
		"server": { "host": "127.0.0.1", "port": 8080 },
		"userdataDir": "` + userdataDir + `",
		"debug": true,
		"database": { "type": "sqlite" },
		"auth": { "jwtSecret": "super-secret-jwt-key-for-testing" }
	}`
	if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
		t.Fatalf("写入测试配置失败: %v", err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("加载配置失败: %v", err)
	}
	if cfg.GetListenAddr() != "127.0.0.1:8080" {
		t.Fatalf("监听地址不符合预期: %s", cfg.GetListenAddr())
	}
	if cfg.GetBaseURL() != "https://autopeer.dn42.example" {
		t.Fatalf("unexpected base URL: %s", cfg.GetBaseURL())
	}
	if cfg.GetOAuthCallbackURL() != "https://autopeer.dn42.example/oauth/callback" {
		t.Fatalf("unexpected OAuth callback URL: %s", cfg.GetOAuthCallbackURL())
	}
	if cfg.Auth.TokenExpireHours != 24 {
		t.Fatalf("默认过期时间不符合预期: %d", cfg.Auth.TokenExpireHours)
	}
	if cfg.DN42.ZombieDays != 30 {
		t.Fatalf("默认僵尸清理天数不符合预期: %d", cfg.DN42.ZombieDays)
	}

	if err := EnsureUserdataDir(cfg); err != nil {
		t.Fatalf("初始化 userdataDir 失败: %v", err)
	}

	sshKeysInfo, err := os.Stat(filepath.Join(cfg.UserdataDir, "ssh_keys"))
	if err != nil {
		t.Fatalf("ssh_keys 目录未创建: %v", err)
	}
	if sshKeysInfo.Mode().Perm() != 0700 {
		t.Fatalf("ssh_keys 权限应为 0700, 实际为 %o", sshKeysInfo.Mode().Perm())
	}
}

// TestLoadInvalidConfig 验证非法端口、不支持的数据库类型以及过短 JWT 密钥会被拦截.
func TestLoadInvalidConfig(t *testing.T) {
	tmpDir := t.TempDir()
	cases := []struct {
		name string
		body string
	}{
		{"invalid_port", `{"server":{"port":0},"auth":{"jwtSecret":"1234567890123456"}}`},
		{"invalid_db_type", `{"server":{"port":8080},"database":{"type":"postgres"},"auth":{"jwtSecret":"1234567890123456"}}`},
		{"short_secret", `{"server":{"port":8080},"auth":{"jwtSecret":"short"}}`},
		{"incomplete_mysql", `{"server":{"port":8080},"database":{"type":"mysql"},"auth":{"jwtSecret":"1234567890123456"}}`},
		{"invalid_domain", `{"domain":"ftp://bad.example","server":{"port":8080},"auth":{"jwtSecret":"1234567890123456"}}`},
		{"notify_peer_with_smtp_disabled", `{"server":{"port":8080},"auth":{"jwtSecret":"1234567890123456"},"smtp":{"enabled":false,"notifyNewPeerRequest":true,"notifyNewPeerEmail":"admin@example.com"}}`},
		{"notify_peer_missing_email", `{"server":{"port":8080},"auth":{"jwtSecret":"1234567890123456"},"smtp":{"enabled":true,"host":"smtp.example.com","fromAddress":"noreply@example.com","notifyNewPeerRequest":true,"notifyNewPeerEmail":""}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(tmpDir, tc.name+".json")
			if err := os.WriteFile(p, []byte(tc.body), 0644); err != nil {
				t.Fatalf("写入测试配置失败: %v", err)
			}
			if _, err := Load(p); err == nil {
				t.Fatalf("用例 %s 预期返回错误, 实际成功", tc.name)
			}
		})
	}
}

// TestEnsureUserdataDirNotWritable 验证当 userdataDir 路径为普通文件时返回错误.
func TestEnsureUserdataDirNotWritable(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "not_a_dir")
	if err := os.WriteFile(filePath, []byte("x"), 0644); err != nil {
		t.Fatalf("创建测试文件失败: %v", err)
	}

	cfg := &Config{UserdataDir: filePath}
	if err := EnsureUserdataDir(cfg); err == nil {
		t.Fatalf("预期 userdataDir 为文件时报错, 实际成功")
	}
}

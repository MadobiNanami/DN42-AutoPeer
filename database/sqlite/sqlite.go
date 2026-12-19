// 本文件实现基于 modernc.org/sqlite 的 SQLite 3 数据库驱动与表结构初始化逻辑.
package sqlite

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"autopeer/config"
	"autopeer/database"

	_ "modernc.org/sqlite"
)

// Driver SQLite 3 数据库后端实现, 复用 database.BaseSQL 的标准 SQL 操作.
type Driver struct {
	database.BaseSQL
	dbPath string
}

// init 在包加载时自动向数据库控制器注册 sqlite 驱动.
func init() {
	database.RegisterDriver("sqlite", func(cfg *config.Config) database.Database {
		return New(cfg.GetSQLitePath())
	})
}

// New 创建指向指定本地文件路径的 SQLite 驱动实例.
func New(dbPath string) *Driver {
	d := &Driver{dbPath: dbPath}
	d.IsDuplicateErr = func(err error) bool {
		if err == nil {
			return false
		}
		msg := strings.ToLower(err.Error())
		return strings.Contains(msg, "unique constraint failed") || strings.Contains(msg, "constraint failed")
	}
	return d
}

// Connect 打开本地 SQLite 数据库文件并配置连接池与 PRAGMA 参数.
func (d *Driver) Connect() error {
	dir := filepath.Dir(d.dbPath)
	if dir != "." {
		if err := os.MkdirAll(dir, 0750); err != nil {
			return fmt.Errorf("failed to create sqlite directory: %w", err)
		}
	}

	db, err := sql.Open("sqlite", d.dbPath)
	if err != nil {
		return fmt.Errorf("failed to open sqlite database: %w", err)
	}

	// SQLite 串行写入, 限制单连接以避免 SQLITE_BUSY 锁冲突.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(5 * time.Minute)

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return fmt.Errorf("sqlite ping failed: %w", err)
	}

	pragmas := []string{
		"PRAGMA journal_mode=DELETE",
		"PRAGMA busy_timeout=5000",
		"PRAGMA foreign_keys=ON",
	}
	for _, stmt := range pragmas {
		if _, err := db.Exec(stmt); err != nil {
			_ = db.Close()
			return fmt.Errorf("failed to execute sqlite pragma (%s): %w", stmt, err)
		}
	}

	d.DB = db
	return nil
}

// InitSchema 初始化 SQLite 中的全部系统数据表及索引.
func (d *Driver) InitSchema() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username VARCHAR(64) UNIQUE NOT NULL,
			password_hash VARCHAR(255) NOT NULL,
			email VARCHAR(128) NOT NULL,
			email_verified BOOLEAN NOT NULL DEFAULT FALSE,
			role VARCHAR(16) NOT NULL DEFAULT 'user',
			oauth_provider VARCHAR(32) NOT NULL DEFAULT '',
			oauth_sub VARCHAR(128) NOT NULL DEFAULT '',
			creator VARCHAR(64) NOT NULL,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_users_oauth ON users (oauth_provider, oauth_sub)`,
		`CREATE TABLE IF NOT EXISTS user_asns (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			asn BIGINT UNIQUE NOT NULL,
			mntner VARCHAR(64) NOT NULL DEFAULT '',
			verified_by VARCHAR(32) NOT NULL,
			created_at DATETIME NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_asns_user_id ON user_asns (user_id)`,
		`CREATE TABLE IF NOT EXISTS nodes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name VARCHAR(64) UNIQUE NOT NULL,
			region VARCHAR(32) NOT NULL,
			ssh_host VARCHAR(128) NOT NULL,
			ssh_port INT NOT NULL DEFAULT 22,
			ssh_user VARCHAR(64) NOT NULL,
			ssh_key_path VARCHAR(255) NOT NULL,
			ssh_key_algo VARCHAR(32) NOT NULL,
			ssh_public_key TEXT NOT NULL,
			router_id VARCHAR(45) NOT NULL,
			dn42_asn BIGINT NOT NULL,
			public_ipv4 VARCHAR(128) NOT NULL DEFAULT '',
			public_ipv6 VARCHAR(128) NOT NULL DEFAULT '',
			default_public_address VARCHAR(128) NOT NULL DEFAULT '',
			local_dn42_ipv4 VARCHAR(45) NOT NULL,
			local_dn42_ipv6 VARCHAR(64) NOT NULL,
			local_link_local VARCHAR(64) NOT NULL,
			dn42_own_nets_v4 TEXT NOT NULL DEFAULT '[]',
			dn42_own_nets_v6 TEXT NOT NULL DEFAULT '[]',
			intra_nets_v4 TEXT NOT NULL DEFAULT '[]',
			intra_nets_v6 TEXT NOT NULL DEFAULT '[]',
			rpki_servers TEXT NOT NULL DEFAULT '[]',
			wg_public_key VARCHAR(64) NOT NULL,
			wg_private_key VARCHAR(64) NOT NULL,
			port_range_start INT NOT NULL DEFAULT 20000,
			port_range_end INT NOT NULL DEFAULT 29999,
			max_peers INT NOT NULL DEFAULT 100,
			bird_initialized BOOLEAN NOT NULL DEFAULT FALSE,
			status VARCHAR(16) NOT NULL DEFAULT 'online',
			system_info TEXT NOT NULL DEFAULT '{}',
			created_at DATETIME NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS peers (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			node_id INTEGER NOT NULL,
			asn BIGINT NOT NULL,
			if_name VARCHAR(32) NOT NULL,
			local_wg_port INT NOT NULL,
			peer_wg_endpoint VARCHAR(128) NOT NULL DEFAULT '',
			peer_wg_pubkey VARCHAR(64) NOT NULL,
			peer_ipv4 VARCHAR(45) NOT NULL DEFAULT '',
			peer_ipv6 VARCHAR(64) NOT NULL DEFAULT '',
			peer_link_local VARCHAR(64) NOT NULL DEFAULT '',
			persistent_keepalive INT NOT NULL DEFAULT 25,
			mtu INT NOT NULL DEFAULT 1420,
			mp_bgp BOOLEAN NOT NULL DEFAULT TRUE,
			extended_next_hop BOOLEAN NOT NULL DEFAULT TRUE,
			is_passed BOOLEAN NOT NULL DEFAULT FALSE,
			status VARCHAR(16) NOT NULL DEFAULT 'pending',
			last_active_at DATETIME NOT NULL,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_peers_user_id ON peers (user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_peers_node_id ON peers (node_id)`,
		`CREATE INDEX IF NOT EXISTS idx_peers_asn ON peers (asn)`,
		`CREATE TABLE IF NOT EXISTS probe_snapshots (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			target_type VARCHAR(16) NOT NULL,
			target_id INTEGER NOT NULL,
			is_up BOOLEAN NOT NULL,
			latency_ms INT NOT NULL DEFAULT 0,
			bgp_state VARCHAR(32) NOT NULL DEFAULT '',
			bgp_imported INT NOT NULL DEFAULT 0,
			bgp_exported INT NOT NULL DEFAULT 0,
			wg_handshake_at DATETIME NULL,
			wg_rx_bytes BIGINT NOT NULL DEFAULT 0,
			wg_tx_bytes BIGINT NOT NULL DEFAULT 0,
			raw_detail TEXT NOT NULL DEFAULT '',
			updated_at DATETIME NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_probe_target ON probe_snapshots (target_type, target_id)`,
		`CREATE TABLE IF NOT EXISTS audit_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			action VARCHAR(64) NOT NULL,
			target_type VARCHAR(32) NOT NULL,
			target_id INTEGER NOT NULL,
			success BOOLEAN NOT NULL,
			detail TEXT NOT NULL DEFAULT '',
			created_at DATETIME NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_logs_user_id ON audit_logs (user_id)`,
		`CREATE TABLE IF NOT EXISTS ssh_keys (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			key_id VARCHAR(64) UNIQUE NOT NULL,
			algorithm VARCHAR(32) NOT NULL,
			fingerprint VARCHAR(128) NOT NULL,
			public_key TEXT NOT NULL,
			private_key_path VARCHAR(255) NOT NULL,
			comment VARCHAR(128) NOT NULL DEFAULT '',
			node_id INTEGER NULL,
			created_at DATETIME NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ssh_keys_node_id ON ssh_keys (node_id)`,
	}

	for _, stmt := range stmts {
		if _, err := d.DB.Exec(stmt); err != nil {
			return fmt.Errorf("failed to execute sqlite schema statement: %w", err)
		}
	}
	return d.ensureColumnMigrations()
}

// ensureColumnMigrations 为历史数据库平滑补齐新增列 (如 users.email_verified).
func (d *Driver) ensureColumnMigrations() error {
	rows, err := d.DB.Query(`PRAGMA table_info(users)`)
	if err != nil {
		return fmt.Errorf("failed to inspect sqlite users columns: %w", err)
	}
	hasEmailVerified := false
	for rows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if scanErr := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); scanErr == nil {
			if strings.EqualFold(name, "email_verified") {
				hasEmailVerified = true
			}
		}
	}
	_ = rows.Close()

	if !hasEmailVerified {
		if _, err := d.DB.Exec(`ALTER TABLE users ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
			return fmt.Errorf("failed to migrate users.email_verified column in sqlite: %w", err)
		}
	}

	nodeRows, err := d.DB.Query(`PRAGMA table_info(nodes)`)
	if err != nil {
		return fmt.Errorf("failed to inspect sqlite nodes columns: %w", err)
	}
	hasSystemInfo := false
	hasDefaultPublicAddr := false
	for nodeRows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if scanErr := nodeRows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); scanErr == nil {
			if strings.EqualFold(name, "system_info") {
				hasSystemInfo = true
			}
			if strings.EqualFold(name, "default_public_address") {
				hasDefaultPublicAddr = true
			}
		}
	}
	_ = nodeRows.Close()

	if !hasSystemInfo {
		if _, err := d.DB.Exec(`ALTER TABLE nodes ADD COLUMN system_info TEXT NOT NULL DEFAULT '{}'`); err != nil {
			return fmt.Errorf("failed to migrate nodes.system_info column in sqlite: %w", err)
		}
	}
	if !hasDefaultPublicAddr {
		if _, err := d.DB.Exec(`ALTER TABLE nodes ADD COLUMN default_public_address VARCHAR(128) NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("failed to migrate nodes.default_public_address column in sqlite: %w", err)
		}
	}

	peerRows, err := d.DB.Query(`PRAGMA table_info(peers)`)
	if err != nil {
		return fmt.Errorf("failed to inspect sqlite peers columns: %w", err)
	}
	hasKeepalive := false
	hasMTU := false
	hasIsPassed := false
	for peerRows.Next() {
		var (
			cid       int
			name      string
			colType   string
			notNull   int
			dfltValue sql.NullString
			pk        int
		)
		if scanErr := peerRows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &pk); scanErr == nil {
			if strings.EqualFold(name, "persistent_keepalive") {
				hasKeepalive = true
			}
			if strings.EqualFold(name, "mtu") {
				hasMTU = true
			}
			if strings.EqualFold(name, "is_passed") {
				hasIsPassed = true
			}
		}
	}
	_ = peerRows.Close()

	if !hasKeepalive {
		if _, err := d.DB.Exec(`ALTER TABLE peers ADD COLUMN persistent_keepalive INT NOT NULL DEFAULT 25`); err != nil {
			return fmt.Errorf("failed to migrate peers.persistent_keepalive column in sqlite: %w", err)
		}
	}
	if !hasMTU {
		if _, err := d.DB.Exec(`ALTER TABLE peers ADD COLUMN mtu INT NOT NULL DEFAULT 1420`); err != nil {
			return fmt.Errorf("failed to migrate peers.mtu column in sqlite: %w", err)
		}
	}
	if !hasIsPassed {
		if _, err := d.DB.Exec(`ALTER TABLE peers ADD COLUMN is_passed BOOLEAN NOT NULL DEFAULT TRUE`); err != nil {
			return fmt.Errorf("failed to migrate peers.is_passed column in sqlite: %w", err)
		}
	}
	return nil
}

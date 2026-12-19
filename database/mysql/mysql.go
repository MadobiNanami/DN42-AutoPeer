// 本文件实现基于 go-sql-driver/mysql 的 MySQL 8.0+ 数据库驱动与表结构初始化逻辑.
package mysql

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"autopeer/config"
	"autopeer/database"

	mysqldriver "github.com/go-sql-driver/mysql"
)

// Driver MySQL 8.0+ 数据库后端实现, 复用 database.BaseSQL 的标准 SQL 操作.
type Driver struct {
	database.BaseSQL
	cfg config.MySQLConfig
}

// init 在包加载时自动向数据库控制器注册 mysql 驱动.
func init() {
	database.RegisterDriver("mysql", func(cfg *config.Config) database.Database {
		return New(cfg.Database.MySQL)
	})
}

// New 创建 MySQL 驱动实例.
func New(cfg config.MySQLConfig) *Driver {
	d := &Driver{cfg: cfg}
	d.IsDuplicateErr = func(err error) bool {
		var mysqlErr *mysqldriver.MySQLError
		if errors.As(err, &mysqlErr) {
			return mysqlErr.Number == 1062
		}
		return strings.Contains(strings.ToLower(err.Error()), "duplicate entry")
	}
	return d
}

// Connect 根据配置构造 DSN 并建立 MySQL 数据库连接池.
func (d *Driver) Connect() error {
	params := strings.TrimSpace(d.cfg.Params)
	if params == "" {
		params = "charset=utf8mb4&parseTime=true&loc=UTC"
	} else {
		if !strings.Contains(params, "parseTime=") {
			params += "&parseTime=true"
		}
		if !strings.Contains(params, "loc=") {
			params += "&loc=UTC"
		}
	}

	dsn := fmt.Sprintf("%s:%s@tcp(%s:%d)/%s?%s",
		d.cfg.User, d.cfg.Password, d.cfg.Host, d.cfg.Port, d.cfg.DBName, params,
	)

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return fmt.Errorf("failed to open mysql connection: %w", err)
	}

	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)

	if err := db.Ping(); err != nil {
		_ = db.Close()
		return fmt.Errorf("mysql ping failed: %w", err)
	}

	d.DB = db
	return nil
}

// InitSchema 初始化 MySQL 8.0+ 中的全部系统数据表及索引.
func (d *Driver) InitSchema() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id INT PRIMARY KEY AUTO_INCREMENT,
			username VARCHAR(64) NOT NULL,
			password_hash VARCHAR(255) NOT NULL,
			email VARCHAR(128) NOT NULL,
			email_verified BOOLEAN NOT NULL DEFAULT FALSE,
			role VARCHAR(16) NOT NULL DEFAULT 'user',
			oauth_provider VARCHAR(32) NOT NULL DEFAULT '',
			oauth_sub VARCHAR(128) NOT NULL DEFAULT '',
			creator VARCHAR(64) NOT NULL,
			created_at DATETIME NOT NULL,
			updated_at DATETIME NOT NULL,
			UNIQUE KEY uk_users_username (username),
			KEY idx_users_oauth (oauth_provider, oauth_sub)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS user_asns (
			id INT PRIMARY KEY AUTO_INCREMENT,
			user_id INT NOT NULL,
			asn BIGINT NOT NULL,
			mntner VARCHAR(64) NOT NULL DEFAULT '',
			verified_by VARCHAR(32) NOT NULL,
			created_at DATETIME NOT NULL,
			UNIQUE KEY uk_user_asns_asn (asn),
			KEY idx_user_asns_user_id (user_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS nodes (
			id INT PRIMARY KEY AUTO_INCREMENT,
			name VARCHAR(64) NOT NULL,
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
			dn42_own_nets_v4 TEXT NOT NULL,
			dn42_own_nets_v6 TEXT NOT NULL,
			intra_nets_v4 TEXT NOT NULL,
			intra_nets_v6 TEXT NOT NULL,
			rpki_servers TEXT NOT NULL,
			wg_public_key VARCHAR(64) NOT NULL,
			wg_private_key VARCHAR(64) NOT NULL,
			port_range_start INT NOT NULL DEFAULT 20000,
			port_range_end INT NOT NULL DEFAULT 29999,
			max_peers INT NOT NULL DEFAULT 100,
			bird_initialized BOOLEAN NOT NULL DEFAULT FALSE,
			status VARCHAR(16) NOT NULL DEFAULT 'online',
			system_info TEXT NOT NULL,
			created_at DATETIME NOT NULL,
			UNIQUE KEY uk_nodes_name (name)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS peers (
			id INT PRIMARY KEY AUTO_INCREMENT,
			user_id INT NOT NULL,
			node_id INT NOT NULL,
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
			updated_at DATETIME NOT NULL,
			KEY idx_peers_user_id (user_id),
			KEY idx_peers_node_id (node_id),
			KEY idx_peers_asn (asn)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS probe_snapshots (
			id INT PRIMARY KEY AUTO_INCREMENT,
			target_type VARCHAR(16) NOT NULL,
			target_id INT NOT NULL,
			is_up BOOLEAN NOT NULL,
			latency_ms INT NOT NULL DEFAULT 0,
			bgp_state VARCHAR(32) NOT NULL DEFAULT '',
			bgp_imported INT NOT NULL DEFAULT 0,
			bgp_exported INT NOT NULL DEFAULT 0,
			wg_handshake_at DATETIME NULL,
			wg_rx_bytes BIGINT NOT NULL DEFAULT 0,
			wg_tx_bytes BIGINT NOT NULL DEFAULT 0,
			raw_detail TEXT NOT NULL,
			updated_at DATETIME NOT NULL,
			KEY idx_probe_target (target_type, target_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS audit_logs (
			id INT PRIMARY KEY AUTO_INCREMENT,
			user_id INT NOT NULL,
			action VARCHAR(64) NOT NULL,
			target_type VARCHAR(32) NOT NULL,
			target_id INT NOT NULL,
			success BOOLEAN NOT NULL,
			detail TEXT NOT NULL,
			created_at DATETIME NOT NULL,
			KEY idx_audit_logs_user_id (user_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		`CREATE TABLE IF NOT EXISTS ssh_keys (
			id INT PRIMARY KEY AUTO_INCREMENT,
			key_id VARCHAR(64) NOT NULL,
			algorithm VARCHAR(32) NOT NULL,
			fingerprint VARCHAR(128) NOT NULL,
			public_key TEXT NOT NULL,
			private_key_path VARCHAR(255) NOT NULL,
			comment VARCHAR(128) NOT NULL DEFAULT '',
			node_id INT NULL,
			created_at DATETIME NOT NULL,
			UNIQUE KEY uk_ssh_keys_key_id (key_id),
			KEY idx_ssh_keys_node_id (node_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
	}

	for _, stmt := range stmts {
		if _, err := d.DB.Exec(stmt); err != nil {
			return fmt.Errorf("failed to execute mysql schema statement: %w", err)
		}
	}
	return d.ensureColumnMigrations()
}

// ensureColumnMigrations 为历史 MySQL 数据库平滑补齐新增列 (如 users.email_verified).
func (d *Driver) ensureColumnMigrations() error {
	var count int
	err := d.DB.QueryRow(
		`SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
		 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'users' AND COLUMN_NAME = 'email_verified'`,
	).Scan(&count)
	if err != nil {
		return fmt.Errorf("failed to inspect mysql users columns: %w", err)
	}
	if count == 0 {
		if _, err := d.DB.Exec(`ALTER TABLE users ADD COLUMN email_verified BOOLEAN NOT NULL DEFAULT FALSE AFTER email`); err != nil {
			return fmt.Errorf("failed to migrate users.email_verified column in mysql: %w", err)
		}
	}

	var sysInfoCount int
	err = d.DB.QueryRow(
		`SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
		 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'nodes' AND COLUMN_NAME = 'system_info'`,
	).Scan(&sysInfoCount)
	if err != nil {
		return fmt.Errorf("failed to inspect mysql nodes columns: %w", err)
	}
	if sysInfoCount == 0 {
		if _, err := d.DB.Exec(`ALTER TABLE nodes ADD COLUMN system_info TEXT NULL AFTER status`); err != nil {
			return fmt.Errorf("failed to migrate nodes.system_info column in mysql: %w", err)
		}
		if _, err := d.DB.Exec(`UPDATE nodes SET system_info = '{}' WHERE system_info IS NULL`); err != nil {
			return fmt.Errorf("failed to initialize nodes.system_info values in mysql: %w", err)
		}
	}

	var defaultPubAddrCount int
	err = d.DB.QueryRow(
		`SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
		 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'nodes' AND COLUMN_NAME = 'default_public_address'`,
	).Scan(&defaultPubAddrCount)
	if err != nil {
		return fmt.Errorf("failed to inspect mysql nodes default_public_address column: %w", err)
	}
	if defaultPubAddrCount == 0 {
		if _, err := d.DB.Exec(`ALTER TABLE nodes MODIFY COLUMN public_ipv4 VARCHAR(128) NOT NULL DEFAULT '', MODIFY COLUMN public_ipv6 VARCHAR(128) NOT NULL DEFAULT '', ADD COLUMN default_public_address VARCHAR(128) NOT NULL DEFAULT '' AFTER public_ipv6`); err != nil {
			return fmt.Errorf("failed to migrate nodes.default_public_address column in mysql: %w", err)
		}
	}

	var keepaliveCount int
	err = d.DB.QueryRow(
		`SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
		 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'peers' AND COLUMN_NAME = 'persistent_keepalive'`,
	).Scan(&keepaliveCount)
	if err != nil {
		return fmt.Errorf("failed to inspect mysql peers columns: %w", err)
	}
	if keepaliveCount == 0 {
		if _, err := d.DB.Exec(`ALTER TABLE peers ADD COLUMN persistent_keepalive INT NOT NULL DEFAULT 25 AFTER peer_link_local`); err != nil {
			return fmt.Errorf("failed to migrate peers.persistent_keepalive column in mysql: %w", err)
		}
	}

	var mtuCount int
	err = d.DB.QueryRow(
		`SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
		 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'peers' AND COLUMN_NAME = 'mtu'`,
	).Scan(&mtuCount)
	if err != nil {
		return fmt.Errorf("failed to inspect mysql peers mtu column: %w", err)
	}
	if mtuCount == 0 {
		if _, err := d.DB.Exec(`ALTER TABLE peers ADD COLUMN mtu INT NOT NULL DEFAULT 1420 AFTER persistent_keepalive`); err != nil {
			return fmt.Errorf("failed to migrate peers.mtu column in mysql: %w", err)
		}
	}

	var isPassedCount int
	err = d.DB.QueryRow(
		`SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS
		 WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'peers' AND COLUMN_NAME = 'is_passed'`,
	).Scan(&isPassedCount)
	if err != nil {
		return fmt.Errorf("failed to inspect mysql peers is_passed column: %w", err)
	}
	if isPassedCount == 0 {
		if _, err := d.DB.Exec(`ALTER TABLE peers ADD COLUMN is_passed BOOLEAN NOT NULL DEFAULT TRUE AFTER extended_next_hop`); err != nil {
			return fmt.Errorf("failed to migrate peers.is_passed column in mysql: %w", err)
		}
	}
	return nil
}

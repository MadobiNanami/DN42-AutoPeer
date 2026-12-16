// 本文件封装兼容 MySQL 与 SQLite 的通用参数化 SQL 操作实现, 供各具体驱动复用.
package database

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// BaseSQL 封装标准 ANSI SQL CRUD 逻辑, 消除 MySQL 与 SQLite 之间的重复代码.
type BaseSQL struct {
	DB             *sql.DB
	IsDuplicateErr func(err error) bool
}

// Close 关闭底层数据库连接池.
func (b *BaseSQL) Close() error {
	if b.DB == nil {
		return nil
	}
	return b.DB.Close()
}

// SelfCheck 执行数据库连通性及建表/删表权限自检: 尝试创建 test 表, 成功后立即删除.
func (b *BaseSQL) SelfCheck() error {
	if b.DB == nil {
		return errors.New("database connection is not initialized")
	}
	if err := b.DB.Ping(); err != nil {
		return fmt.Errorf("database ping failed: %w", err)
	}
	if _, err := b.DB.Exec(`DROP TABLE IF EXISTS test`); err != nil {
		return fmt.Errorf("failed to drop leftover test table: %w", err)
	}
	if _, err := b.DB.Exec(`CREATE TABLE test (id INT PRIMARY KEY)`); err != nil {
		return fmt.Errorf("failed to create test table: %w", err)
	}
	if _, err := b.DB.Exec(`DROP TABLE test`); err != nil {
		return fmt.Errorf("failed to drop test table: %w", err)
	}
	return nil
}

// CreateLocalUser 在事务中创建本地注册用户; 当数据库尚无用户时自动赋予 admin 角色且 creator 为 system.
// user: 待写入的用户实体 (需已填充 Username、PasswordHash、Email).
func (b *BaseSQL) CreateLocalUser(user *User) (*User, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var count int64
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return nil, fmt.Errorf("failed to count users: %w", err)
	}

	now := time.Now().UTC()
	role := "user"
	creator := "register"
	if count == 0 {
		role = "admin"
		creator = "system"
	}

	res, err := tx.Exec(
		`INSERT INTO users (username, password_hash, email, role, oauth_provider, oauth_sub, creator, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		user.Username, user.PasswordHash, user.Email, role, "", "", creator, now, now,
	)
	if err != nil {
		if b.IsDuplicateErr != nil && b.IsDuplicateErr(err) {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("failed to insert local user: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch inserted user id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit transaction: %w", err)
	}

	created := *user
	created.ID = id
	created.Role = role
	created.Creator = creator
	created.OAuthProvider = ""
	created.OAuthSub = ""
	created.CreatedAt = now
	created.UpdatedAt = now
	return &created, nil
}

// CreateOAuthUser 创建通过第三方 OAuth 登录自动生成的用户记录.
// user: 待写入的 OAuth 用户实体.
func (b *BaseSQL) CreateOAuthUser(user *User) (*User, error) {
	now := time.Now().UTC()
	role := user.Role
	if role == "" {
		role = "user"
	}
	creator := user.Creator
	if creator == "" {
		creator = "oauth"
	}

	res, err := b.DB.Exec(
		`INSERT INTO users (username, password_hash, email, role, oauth_provider, oauth_sub, creator, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		user.Username, user.PasswordHash, user.Email, role, user.OAuthProvider, user.OAuthSub, creator, now, now,
	)
	if err != nil {
		if b.IsDuplicateErr != nil && b.IsDuplicateErr(err) {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("failed to insert oauth user: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch inserted oauth user id: %w", err)
	}

	created := *user
	created.ID = id
	created.Role = role
	created.Creator = creator
	created.CreatedAt = now
	created.UpdatedAt = now
	return &created, nil
}

// scanUserRow 从单行查询结果中扫描并构造 User 对象.
// row: 数据库单行查询结果集.
func scanUserRow(row *sql.Row) (*User, error) {
	var u User
	err := row.Scan(
		&u.ID, &u.Username, &u.PasswordHash, &u.Email,
		&u.Role, &u.OAuthProvider, &u.OAuthSub, &u.Creator,
		&u.CreatedAt, &u.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to scan user row: %w", err)
	}
	return &u, nil
}

// GetUserByID 根据用户 ID 查询用户信息.
// id: 目标用户唯一 ID.
func (b *BaseSQL) GetUserByID(id int64) (*User, error) {
	row := b.DB.QueryRow(
		`SELECT id, username, password_hash, email, role, oauth_provider, oauth_sub, creator, created_at, updated_at
		 FROM users WHERE id = ?`,
		id,
	)
	return scanUserRow(row)
}

// GetUserByUsername 根据用户名查询用户信息.
// username: 目标用户名.
func (b *BaseSQL) GetUserByUsername(username string) (*User, error) {
	row := b.DB.QueryRow(
		`SELECT id, username, password_hash, email, role, oauth_provider, oauth_sub, creator, created_at, updated_at
		 FROM users WHERE username = ?`,
		username,
	)
	return scanUserRow(row)
}

// GetUserByOAuth 根据 OAuth 提供商与外部唯一标识查询用户信息.
// provider: OAuth 提供商名称 (如 kioubit); sub: OAuth 外部唯一标识.
func (b *BaseSQL) GetUserByOAuth(provider, sub string) (*User, error) {
	row := b.DB.QueryRow(
		`SELECT id, username, password_hash, email, role, oauth_provider, oauth_sub, creator, created_at, updated_at
		 FROM users WHERE oauth_provider = ? AND oauth_sub = ?`,
		provider, sub,
	)
	return scanUserRow(row)
}

// UpdateUser 更新用户的邮箱和/或密码哈希.
// id: 目标用户 ID; email: 新邮箱 (为空则不修改); passwordHash: 新密码哈希 (为空则不修改).
func (b *BaseSQL) UpdateUser(id int64, email, passwordHash string) error {
	now := time.Now().UTC()
	var (
		res sql.Result
		err error
	)
	switch {
	case email != "" && passwordHash != "":
		res, err = b.DB.Exec(
			`UPDATE users SET email = ?, password_hash = ?, updated_at = ? WHERE id = ?`,
			email, passwordHash, now, id,
		)
	case email != "":
		res, err = b.DB.Exec(
			`UPDATE users SET email = ?, updated_at = ? WHERE id = ?`,
			email, now, id,
		)
	case passwordHash != "":
		res, err = b.DB.Exec(
			`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`,
			passwordHash, now, id,
		)
	default:
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to update user: %w", err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteUserAndRelatedData 在事务中删除用户及其名下所有 Peer 与 ASN 绑定记录, 并返回被删除的 Peer 列表.
// userID: 待注销的用户 ID.
func (b *BaseSQL) DeleteUserAndRelatedData(userID int64) ([]Peer, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.Query(
		`SELECT id, user_id, node_id, asn, if_name, local_wg_port, peer_wg_endpoint, peer_wg_pubkey,
		        peer_ipv4, peer_ipv6, peer_link_local, mp_bgp, extended_next_hop, status,
		        last_active_at, created_at, updated_at
		 FROM peers WHERE user_id = ?`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query user peers: %w", err)
	}
	var peers []Peer
	for rows.Next() {
		var p Peer
		if scanErr := rows.Scan(
			&p.ID, &p.UserID, &p.NodeID, &p.ASN, &p.IfName, &p.LocalWGPort,
			&p.PeerWGEndpoint, &p.PeerWGPubKey, &p.PeerIPv4, &p.PeerIPv6,
			&p.PeerLinkLocal, &p.MPBGP, &p.ExtendedNextHop, &p.Status,
			&p.LastActiveAt, &p.CreatedAt, &p.UpdatedAt,
		); scanErr != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("failed to scan peer row: %w", scanErr)
		}
		peers = append(peers, p)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("failed to close peer rows: %w", err)
	}

	if _, err := tx.Exec(`DELETE FROM peers WHERE user_id = ?`, userID); err != nil {
		return nil, fmt.Errorf("failed to delete user peers: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM user_asns WHERE user_id = ?`, userID); err != nil {
		return nil, fmt.Errorf("failed to delete user ASNs: %w", err)
	}
	res, err := tx.Exec(`DELETE FROM users WHERE id = ?`, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to delete user: %w", err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return nil, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit user deletion transaction: %w", err)
	}

	return peers, nil
}

// ListUserASNs 查询指定用户名下已绑定的所有 DN42 ASN 列表.
// userID: 目标用户 ID.
func (b *BaseSQL) ListUserASNs(userID int64) ([]UserASN, error) {
	rows, err := b.DB.Query(
		`SELECT id, user_id, asn, mntner, verified_by, created_at
		 FROM user_asns WHERE user_id = ? ORDER BY asn ASC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list user ASNs: %w", err)
	}
	defer rows.Close()

	result := make([]UserASN, 0)
	for rows.Next() {
		var item UserASN
		if err := rows.Scan(&item.ID, &item.UserID, &item.ASN, &item.Mntner, &item.VerifiedBy, &item.CreatedAt); err != nil {
			return nil, fmt.Errorf("failed to scan user ASN row: %w", err)
		}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate user ASN rows: %w", err)
	}
	return result, nil
}

// GetUserASNByASN 根据 ASN 查询已存在的归属绑定记录.
// asn: 目标 DN42 ASN.
func (b *BaseSQL) GetUserASNByASN(asn int64) (*UserASN, error) {
	var item UserASN
	err := b.DB.QueryRow(
		`SELECT id, user_id, asn, mntner, verified_by, created_at
		 FROM user_asns WHERE asn = ?`,
		asn,
	).Scan(&item.ID, &item.UserID, &item.ASN, &item.Mntner, &item.VerifiedBy, &item.CreatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to query user ASN binding: %w", err)
	}
	return &item, nil
}

// UpsertUserASN 在事务中绑定或刷新用户的 DN42 ASN; 若该 ASN 已被其他用户占有则返回 ErrAlreadyExists.
// item: 待绑定或更新的 UserASN 记录.
func (b *BaseSQL) UpsertUserASN(item *UserASN) error {
	tx, err := b.DB.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var existingID, existingUserID int64
	err = tx.QueryRow(`SELECT id, user_id FROM user_asns WHERE asn = ?`, item.ASN).Scan(&existingID, &existingUserID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		now := time.Now().UTC()
		res, insErr := tx.Exec(
			`INSERT INTO user_asns (user_id, asn, mntner, verified_by, created_at) VALUES (?, ?, ?, ?, ?)`,
			item.UserID, item.ASN, item.Mntner, item.VerifiedBy, now,
		)
		if insErr != nil {
			if b.IsDuplicateErr != nil && b.IsDuplicateErr(insErr) {
				return ErrAlreadyExists
			}
			return fmt.Errorf("failed to insert user ASN binding: %w", insErr)
		}
		id, _ := res.LastInsertId()
		item.ID = id
		item.CreatedAt = now
	case err != nil:
		return fmt.Errorf("failed to query existing ASN binding: %w", err)
	default:
		if existingUserID != item.UserID {
			return ErrAlreadyExists
		}
		if _, updErr := tx.Exec(
			`UPDATE user_asns SET mntner = ?, verified_by = ? WHERE id = ?`,
			item.Mntner, item.VerifiedBy, existingID,
		); updErr != nil {
			return fmt.Errorf("failed to update user ASN binding: %w", updErr)
		}
		item.ID = existingID
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit ASN binding transaction: %w", err)
	}
	return nil
}

// CreateAuditLog 写入一条系统操作审计日志记录.
// entry: 待写入的审计日志对象.
func (b *BaseSQL) CreateAuditLog(entry *AuditLog) error {
	now := time.Now().UTC()
	res, err := b.DB.Exec(
		`INSERT INTO audit_logs (user_id, action, target_type, target_id, success, detail, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		entry.UserID, entry.Action, entry.TargetType, entry.TargetID, entry.Success, entry.Detail, now,
	)
	if err != nil {
		return fmt.Errorf("failed to insert audit log: %w", err)
	}
	id, _ := res.LastInsertId()
	entry.ID = id
	entry.CreatedAt = now
	return nil
}

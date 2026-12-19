// 本文件封装兼容 MySQL 与 SQLite 的通用参数化 SQL 操作实现, 供各具体驱动复用.
package database

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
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

	var existingUserCount int64
	if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE username = ?`, user.Username).Scan(&existingUserCount); err != nil {
		return nil, fmt.Errorf("failed to check existing username: %w", err)
	}
	if existingUserCount > 0 {
		return nil, ErrAlreadyExists
	}

	if trimmedEmail := strings.TrimSpace(user.Email); trimmedEmail != "" {
		var existingEmailCount int64
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM users WHERE LOWER(email) = LOWER(?) AND email != ''`,
			trimmedEmail,
		).Scan(&existingEmailCount); err != nil {
			return nil, fmt.Errorf("failed to check existing email: %w", err)
		}
		if existingEmailCount > 0 {
			return nil, ErrEmailAlreadyExists
		}
	}

	now := time.Now().UTC()
	role := "user"
	creator := "register"
	if count == 0 {
		role = "admin"
		creator = "system"
	}

	res, err := tx.Exec(
		`INSERT INTO users (username, password_hash, email, email_verified, role, oauth_provider, oauth_sub, creator, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		user.Username, user.PasswordHash, user.Email, user.EmailVerified, role, "", "", creator, now, now,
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
	created.EmailVerified = user.EmailVerified
	created.Role = role
	created.Creator = creator
	created.OAuthProvider = ""
	created.OAuthSub = ""
	created.CreatedAt = now
	created.UpdatedAt = now
	return &created, nil
}

// CreateOAuthUser 在事务中创建通过第三方 OAuth 登录自动生成的用户记录, 并防止同一外部标识重复建号.
func (b *BaseSQL) CreateOAuthUser(user *User) (*User, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if user.OAuthProvider != "" && user.OAuthSub != "" {
		var existing int64
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM users WHERE oauth_provider = ? AND oauth_sub = ?`,
			user.OAuthProvider, user.OAuthSub,
		).Scan(&existing); err != nil {
			return nil, fmt.Errorf("failed to check existing oauth user: %w", err)
		}
		if existing > 0 {
			return nil, ErrAlreadyExists
		}
	}

	now := time.Now().UTC()
	role := user.Role
	if role == "" {
		role = "user"
	}
	creator := user.Creator
	if creator == "" {
		creator = "oauth"
	}

	res, err := tx.Exec(
		`INSERT INTO users (username, password_hash, email, email_verified, role, oauth_provider, oauth_sub, creator, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		user.Username, user.PasswordHash, user.Email, true, role, user.OAuthProvider, user.OAuthSub, creator, now, now,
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
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit oauth user transaction: %w", err)
	}

	created := *user
	created.ID = id
	created.EmailVerified = user.EmailVerified
	created.Role = role
	created.Creator = creator
	created.CreatedAt = now
	created.UpdatedAt = now
	return &created, nil
}

// scanUserRow 从单行查询结果中扫描并构造 User 对象.
func scanUserRow(row *sql.Row) (*User, error) {
	var u User
	err := row.Scan(
		&u.ID, &u.Username, &u.PasswordHash, &u.Email, &u.EmailVerified,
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
func (b *BaseSQL) GetUserByID(id int64) (*User, error) {
	row := b.DB.QueryRow(
		`SELECT id, username, password_hash, email, email_verified, role, oauth_provider, oauth_sub, creator, created_at, updated_at
		 FROM users WHERE id = ?`,
		id,
	)
	return scanUserRow(row)
}

// GetUserByUsername 根据用户名查询用户信息.
func (b *BaseSQL) GetUserByUsername(username string) (*User, error) {
	row := b.DB.QueryRow(
		`SELECT id, username, password_hash, email, email_verified, role, oauth_provider, oauth_sub, creator, created_at, updated_at
		 FROM users WHERE username = ?`,
		username,
	)
	return scanUserRow(row)
}

// IsUsernameExists 检查数据库中是否已存在同名用户 (大小写不敏感, 可排除指定用户 ID).
func (b *BaseSQL) IsUsernameExists(username string, excludeUserID int64) (bool, error) {
	var count int64
	if err := b.DB.QueryRow(
		`SELECT COUNT(*) FROM users WHERE LOWER(username) = LOWER(?) AND id != ?`,
		strings.TrimSpace(username), excludeUserID,
	).Scan(&count); err != nil {
		return false, fmt.Errorf("failed to check existing username: %w", err)
	}
	return count > 0, nil
}

// GetUserByEmail 根据邮箱查询用户信息 (大小写不敏感, 匹配最新一条记录).
func (b *BaseSQL) GetUserByEmail(email string) (*User, error) {
	row := b.DB.QueryRow(
		`SELECT id, username, password_hash, email, email_verified, role, oauth_provider, oauth_sub, creator, created_at, updated_at
		 FROM users WHERE LOWER(email) = LOWER(?) AND email != '' ORDER BY id DESC LIMIT 1`,
		strings.TrimSpace(email),
	)
	return scanUserRow(row)
}

// GetUserByOAuth 根据 OAuth 提供商与外部唯一标识查询用户信息.
func (b *BaseSQL) GetUserByOAuth(provider, sub string) (*User, error) {
	row := b.DB.QueryRow(
		`SELECT id, username, password_hash, email, email_verified, role, oauth_provider, oauth_sub, creator, created_at, updated_at
		 FROM users WHERE oauth_provider = ? AND oauth_sub = ?`,
		provider, sub,
	)
	return scanUserRow(row)
}

// ListUsers 按 ID 升序查询全部系统用户记录.
func (b *BaseSQL) ListUsers() ([]User, error) {
	rows, err := b.DB.Query(
		`SELECT id, username, password_hash, email, email_verified, role, oauth_provider, oauth_sub, creator, created_at, updated_at
		 FROM users ORDER BY id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list users: %w", err)
	}
	defer rows.Close()

	users := make([]User, 0)
	for rows.Next() {
		var u User
		if err := rows.Scan(
			&u.ID, &u.Username, &u.PasswordHash, &u.Email, &u.EmailVerified,
			&u.Role, &u.OAuthProvider, &u.OAuthSub, &u.Creator,
			&u.CreatedAt, &u.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan user row: %w", err)
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate user rows: %w", err)
	}
	return users, nil
}

// SetUserEmailVerified 更新指定用户的 email_verified 状态字段.
func (b *BaseSQL) SetUserEmailVerified(id int64, verified bool) error {
	now := time.Now().UTC()
	res, err := b.DB.Exec(
		`UPDATE users SET email_verified = ?, updated_at = ? WHERE id = ?`,
		verified, now, id,
	)
	if err != nil {
		return fmt.Errorf("failed to update user email_verified: %w", err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetUserRole 更新指定用户的角色字段 (user / admin).
func (b *BaseSQL) SetUserRole(id int64, role string) error {
	now := time.Now().UTC()
	res, err := b.DB.Exec(
		`UPDATE users SET role = ?, updated_at = ? WHERE id = ?`,
		strings.TrimSpace(role), now, id,
	)
	if err != nil {
		return fmt.Errorf("failed to update user role: %w", err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// SetUserUsername 在事务中校验唯一性 (大小写不敏感) 并更新指定用户的用户名.
func (b *BaseSQL) SetUserUsername(id int64, username string) error {
	username = strings.TrimSpace(username)
	if username == "" {
		return fmt.Errorf("username must not be empty")
	}

	tx, err := b.DB.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var existingCount int64
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM users WHERE LOWER(username) = LOWER(?) AND id != ?`,
		username, id,
	).Scan(&existingCount); err != nil {
		return fmt.Errorf("failed to check existing username: %w", err)
	}
	if existingCount > 0 {
		return ErrUsernameAlreadyExists
	}

	now := time.Now().UTC()
	res, err := tx.Exec(
		`UPDATE users SET username = ?, updated_at = ? WHERE id = ?`,
		username, now, id,
	)
	if err != nil {
		if b.IsDuplicateErr != nil && b.IsDuplicateErr(err) {
			return ErrUsernameAlreadyExists
		}
		return fmt.Errorf("failed to update username: %w", err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit username update transaction: %w", err)
	}
	return nil
}

// SetUserOAuth 在事务中校验外部身份未被其他账号占用后, 为指定用户绑定 oauth_provider 与 oauth_sub.
func (b *BaseSQL) SetUserOAuth(id int64, provider, sub string) error {
	provider = strings.TrimSpace(provider)
	sub = strings.TrimSpace(sub)
	if provider == "" || sub == "" {
		return fmt.Errorf("oauth provider and sub must not be empty")
	}

	tx, err := b.DB.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var existingCount int64
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM users WHERE oauth_provider = ? AND oauth_sub = ? AND id != ?`,
		provider, sub, id,
	).Scan(&existingCount); err != nil {
		return fmt.Errorf("failed to check existing oauth identity: %w", err)
	}
	if existingCount > 0 {
		return ErrAlreadyExists
	}

	now := time.Now().UTC()
	res, err := tx.Exec(
		`UPDATE users SET oauth_provider = ?, oauth_sub = ?, updated_at = ? WHERE id = ?`,
		provider, sub, now, id,
	)
	if err != nil {
		return fmt.Errorf("failed to update user oauth identity: %w", err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit user oauth update transaction: %w", err)
	}
	return nil
}

// UpdateUser 更新用户的邮箱和/或密码哈希 (为空的字段不修改; 更新邮箱时在事务中校验未被其他账号占用).
func (b *BaseSQL) UpdateUser(id int64, email, passwordHash string) error {
	email = strings.TrimSpace(email)
	if email == "" && passwordHash == "" {
		return nil
	}

	tx, err := b.DB.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if email != "" {
		var existingEmailCount int64
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM users WHERE LOWER(email) = LOWER(?) AND email != '' AND id != ?`,
			email, id,
		).Scan(&existingEmailCount); err != nil {
			return fmt.Errorf("failed to check existing email: %w", err)
		}
		if existingEmailCount > 0 {
			return ErrEmailAlreadyExists
		}
	}

	now := time.Now().UTC()
	var res sql.Result
	switch {
	case email != "" && passwordHash != "":
		res, err = tx.Exec(
			`UPDATE users SET email = ?, email_verified = ?, password_hash = ?, updated_at = ? WHERE id = ?`,
			email, true, passwordHash, now, id,
		)
	case email != "":
		res, err = tx.Exec(
			`UPDATE users SET email = ?, email_verified = ?, updated_at = ? WHERE id = ?`,
			email, true, now, id,
		)
	case passwordHash != "":
		res, err = tx.Exec(
			`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`,
			passwordHash, now, id,
		)
	}
	if err != nil {
		return fmt.Errorf("failed to update user: %w", err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit user update transaction: %w", err)
	}
	return nil
}

// DeleteUserAndRelatedData 在事务中删除用户及其名下所有 Peer 与 ASN 绑定记录, 并返回被删除的 Peer 列表.
func (b *BaseSQL) DeleteUserAndRelatedData(userID int64) ([]Peer, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.Query(
		`SELECT id, user_id, node_id, asn, if_name, local_wg_port, peer_wg_endpoint, peer_wg_pubkey,
		        peer_ipv4, peer_ipv6, peer_link_local, persistent_keepalive, mtu, mp_bgp, extended_next_hop, is_passed, status,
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
			&p.PeerLinkLocal, &p.PersistentKeepalive, &p.MTU, &p.MPBGP, &p.ExtendedNextHop, &p.IsPassed, &p.Status,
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

// ListAllUserASNs 按用户 ID 与 ASN 升序查询全表所有 ASN 绑定记录.
func (b *BaseSQL) ListAllUserASNs() ([]UserASN, error) {
	rows, err := b.DB.Query(
		`SELECT id, user_id, asn, mntner, verified_by, created_at
		 FROM user_asns ORDER BY user_id ASC, asn ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list all user ASNs: %w", err)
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
		return nil, fmt.Errorf("failed to iterate all user ASN rows: %w", err)
	}
	return result, nil
}

// GetUserASNByASN 根据 ASN 查询已存在的归属绑定记录.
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

	// 若为已验证的 ASN 绑定, 同步将历史上由管理员代建/导入的同 ASN Peer 归属迁移至当前 ASN 持有者.
	if strings.TrimSpace(item.VerifiedBy) != "" {
		if _, ownErr := tx.Exec(
			`UPDATE peers SET user_id = ?, updated_at = ? WHERE asn = ? AND user_id != ?`,
			item.UserID, time.Now().UTC(), item.ASN, item.UserID,
		); ownErr != nil {
			return fmt.Errorf("failed to sync peer ownership for ASN %d: %w", item.ASN, ownErr)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit ASN binding transaction: %w", err)
	}
	return nil
}

// HasUserASN 检查指定用户是否已绑定并验证目标 DN42 ASN (要求 verified_by 非空).
func (b *BaseSQL) HasUserASN(userID, asn int64) (bool, error) {
	var count int64
	if err := b.DB.QueryRow(
		`SELECT COUNT(*) FROM user_asns WHERE user_id = ? AND asn = ? AND verified_by != ''`,
		userID, asn,
	).Scan(&count); err != nil {
		return false, fmt.Errorf("failed to check user ASN ownership: %w", err)
	}
	return count > 0, nil
}

// DeleteUserASN 在事务中解绑指定用户的 DN42 ASN; 若名下仍有使用该 ASN 的 Peer 记录则返回 ErrASNInUse.
func (b *BaseSQL) DeleteUserASN(userID, asn int64) error {
	tx, err := b.DB.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var peerCount int64
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM peers WHERE user_id = ? AND asn = ?`,
		userID, asn,
	).Scan(&peerCount); err != nil {
		return fmt.Errorf("failed to count peers using ASN: %w", err)
	}
	if peerCount > 0 {
		return ErrASNInUse
	}

	res, err := tx.Exec(`DELETE FROM user_asns WHERE user_id = ? AND asn = ?`, userID, asn)
	if err != nil {
		return fmt.Errorf("failed to delete user ASN binding: %w", err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit ASN deletion transaction: %w", err)
	}
	return nil
}

// SyncOAuthASNs 在单个事务中将 OAuth 返回的权威 ASN 列表同步至指定用户: 新增/更新有效项, 跳过他人冲突项, 清理无关联 Peer 的过期 OAuth 绑定且保留 admin 绑定.
// verifiedBy: 验证来源标识 (如 kioubit_oauth).
func (b *BaseSQL) SyncOAuthASNs(userID int64, mntner, verifiedBy string, asns []int64) (*ASNSyncResult, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	result := &ASNSyncResult{
		Added:     make([]int64, 0),
		Updated:   make([]int64, 0),
		Removed:   make([]int64, 0),
		Conflicts: make([]int64, 0),
	}

	incomingSet := make(map[int64]struct{}, len(asns))
	now := time.Now().UTC()

	for _, asn := range asns {
		if _, dup := incomingSet[asn]; dup {
			continue
		}
		incomingSet[asn] = struct{}{}

		var existingID, existingUserID int64
		var existingVerifiedBy string
		qErr := tx.QueryRow(
			`SELECT id, user_id, verified_by FROM user_asns WHERE asn = ?`,
			asn,
		).Scan(&existingID, &existingUserID, &existingVerifiedBy)

		switch {
		case errors.Is(qErr, sql.ErrNoRows):
			if _, insErr := tx.Exec(
				`INSERT INTO user_asns (user_id, asn, mntner, verified_by, created_at) VALUES (?, ?, ?, ?, ?)`,
				userID, asn, mntner, verifiedBy, now,
			); insErr != nil {
				if b.IsDuplicateErr != nil && b.IsDuplicateErr(insErr) {
					result.Conflicts = append(result.Conflicts, asn)
					continue
				}
				return nil, fmt.Errorf("failed to insert synced ASN %d: %w", asn, insErr)
			}
			result.Added = append(result.Added, asn)
			if strings.TrimSpace(verifiedBy) != "" {
				if _, ownErr := tx.Exec(
					`UPDATE peers SET user_id = ?, updated_at = ? WHERE asn = ? AND user_id != ?`,
					userID, now, asn, userID,
				); ownErr != nil {
					return nil, fmt.Errorf("failed to sync peer ownership for ASN %d: %w", asn, ownErr)
				}
			}
		case qErr != nil:
			return nil, fmt.Errorf("failed to query ASN %d during sync: %w", asn, qErr)
		default:
			if existingUserID != userID {
				result.Conflicts = append(result.Conflicts, asn)
				continue
			}
			// 保留管理员手动绑定标记, 仅刷新 Maintainer 与普通 OAuth 绑定记录.
			nextVerifiedBy := verifiedBy
			if existingVerifiedBy == "admin" {
				nextVerifiedBy = "admin"
			}
			if _, updErr := tx.Exec(
				`UPDATE user_asns SET mntner = ?, verified_by = ? WHERE id = ?`,
				mntner, nextVerifiedBy, existingID,
			); updErr != nil {
				return nil, fmt.Errorf("failed to update synced ASN %d: %w", asn, updErr)
			}
			result.Updated = append(result.Updated, asn)
			if strings.TrimSpace(nextVerifiedBy) != "" {
				if _, ownErr := tx.Exec(
					`UPDATE peers SET user_id = ?, updated_at = ? WHERE asn = ? AND user_id != ?`,
					userID, now, asn, userID,
				); ownErr != nil {
					return nil, fmt.Errorf("failed to sync peer ownership for ASN %d: %w", asn, ownErr)
				}
			}
		}
	}

	// 清理该用户下不再由当前 OAuth 返回且无活跃 Peer 依赖的旧 OAuth 绑定.
	rows, err := tx.Query(
		`SELECT id, asn FROM user_asns WHERE user_id = ? AND verified_by = ?`,
		userID, verifiedBy,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query existing oauth ASNs for reconciliation: %w", err)
	}
	type staleBinding struct {
		id  int64
		asn int64
	}
	var staleList []staleBinding
	for rows.Next() {
		var sb staleBinding
		if scanErr := rows.Scan(&sb.id, &sb.asn); scanErr != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("failed to scan existing oauth ASN: %w", scanErr)
		}
		if _, stillPresent := incomingSet[sb.asn]; !stillPresent {
			staleList = append(staleList, sb)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("failed to close existing oauth ASN rows: %w", err)
	}

	for _, sb := range staleList {
		var peerCount int64
		if cntErr := tx.QueryRow(
			`SELECT COUNT(*) FROM peers WHERE user_id = ? AND asn = ?`,
			userID, sb.asn,
		).Scan(&peerCount); cntErr != nil {
			return nil, fmt.Errorf("failed to check active peers before pruning ASN %d: %w", sb.asn, cntErr)
		}
		if peerCount > 0 {
			continue
		}
		if _, delErr := tx.Exec(`DELETE FROM user_asns WHERE id = ?`, sb.id); delErr != nil {
			return nil, fmt.Errorf("failed to prune stale oauth ASN %d: %w", sb.asn, delErr)
		}
		result.Removed = append(result.Removed, sb.asn)
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit oauth ASN sync transaction: %w", err)
	}
	return result, nil
}

// CreateAuditLog 写入一条系统操作审计日志记录.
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

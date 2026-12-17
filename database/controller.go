// 本文件实现统一的数据库控制器, 负责初始化多态数据库后端并在执行数据库操作前进行注入安全检查.
package database

import (
	"fmt"

	"autopeer/config"
	"autopeer/postLog"
	"autopeer/security"
)

// Controller 数据库统一访问控制器, 对外屏蔽具体数据库宿主实现细节.
type Controller struct {
	db     Database
	dbType string
}

// NewController 根据配置初始化对应数据库驱动, 并依次执行连接、test 表自检和建表初始化.
// cfg: 服务端全局配置对象.
func NewController(cfg *config.Config) (*Controller, error) {
	factory, err := getDriverFactory(cfg.Database.Type)
	if err != nil {
		return nil, err
	}

	db := factory(cfg)
	if err := db.Connect(); err != nil {
		return nil, fmt.Errorf("failed to connect to %s database: %w", cfg.Database.Type, err)
	}

	if err := db.SelfCheck(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("database self-check failed: %w", err)
	}

	if err := db.InitSchema(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to initialize database schema: %w", err)
	}

	postLog.Info(fmt.Sprintf("database initialized and self-check passed (driver=%s)", cfg.Database.Type))
	return &Controller{
		db:     db,
		dbType: cfg.Database.Type,
	}, nil
}

// Close 关闭当前数据库连接.
func (c *Controller) Close() error {
	if c == nil || c.db == nil {
		return nil
	}
	return c.db.Close()
}

// CreateLocalUser 校验字段安全性后创建本地用户 (首用户自动设为 admin).
// user: 待创建的本地用户对象.
func (c *Controller) CreateLocalUser(user *User) (*User, error) {
	if user == nil {
		return nil, fmt.Errorf("user must not be nil")
	}
	if err := security.CheckSQLInjection("username", user.Username); err != nil {
		return nil, err
	}
	if err := security.CheckSQLInjection("email", user.Email); err != nil {
		return nil, err
	}
	return c.db.CreateLocalUser(user)
}

// CreateOAuthUser 校验字段安全性后创建 OAuth 用户.
// user: 待创建的 OAuth 用户对象.
func (c *Controller) CreateOAuthUser(user *User) (*User, error) {
	if user == nil {
		return nil, fmt.Errorf("user must not be nil")
	}
	if err := security.CheckSQLInjection("username", user.Username); err != nil {
		return nil, err
	}
	if err := security.CheckSQLInjection("email", user.Email); err != nil {
		return nil, err
	}
	if err := security.CheckSQLInjection("oauth_provider", user.OAuthProvider); err != nil {
		return nil, err
	}
	if err := security.CheckSQLInjection("oauth_sub", user.OAuthSub); err != nil {
		return nil, err
	}
	return c.db.CreateOAuthUser(user)
}

// GetUserByID 根据用户 ID 查询用户记录.
// id: 目标用户 ID.
func (c *Controller) GetUserByID(id int64) (*User, error) {
	if id <= 0 {
		return nil, ErrNotFound
	}
	return c.db.GetUserByID(id)
}

// GetUserByUsername 校验用户名安全性后查询用户记录.
// username: 目标用户名.
func (c *Controller) GetUserByUsername(username string) (*User, error) {
	if err := security.CheckSQLInjection("username", username); err != nil {
		return nil, err
	}
	return c.db.GetUserByUsername(username)
}

// GetUserByOAuth 校验 OAuth 标识安全性后查询用户记录.
// provider: OAuth 提供商名称; sub: OAuth 外部唯一标识.
func (c *Controller) GetUserByOAuth(provider, sub string) (*User, error) {
	if err := security.CheckSQLInjection("oauth_provider", provider); err != nil {
		return nil, err
	}
	if err := security.CheckSQLInjection("oauth_sub", sub); err != nil {
		return nil, err
	}
	return c.db.GetUserByOAuth(provider, sub)
}

// UpdateUser 校验输入安全性后更新用户邮箱或密码哈希.
// id: 目标用户 ID; email: 新邮箱 (可选); passwordHash: 新密码哈希 (可选).
func (c *Controller) UpdateUser(id int64, email, passwordHash string) error {
	if id <= 0 {
		return ErrNotFound
	}
	if email != "" {
		if err := security.CheckSQLInjection("email", email); err != nil {
			return err
		}
	}
	return c.db.UpdateUser(id, email, passwordHash)
}

// DeleteUserAndRelatedData 删除用户及其所有关联 Peer 和 ASN 绑定记录.
// userID: 待注销的用户 ID.
func (c *Controller) DeleteUserAndRelatedData(userID int64) ([]Peer, error) {
	if userID <= 0 {
		return nil, ErrNotFound
	}
	return c.db.DeleteUserAndRelatedData(userID)
}

// ListUserASNs 查询用户已绑定的 DN42 ASN 列表.
// userID: 目标用户 ID.
func (c *Controller) ListUserASNs(userID int64) ([]UserASN, error) {
	if userID <= 0 {
		return nil, ErrNotFound
	}
	return c.db.ListUserASNs(userID)
}

// GetUserASNByASN 根据 DN42 ASN 查询归属绑定信息.
// asn: 目标 DN42 ASN.
func (c *Controller) GetUserASNByASN(asn int64) (*UserASN, error) {
	if err := security.ValidateDN42ASN(asn); err != nil {
		return nil, err
	}
	return c.db.GetUserASNByASN(asn)
}

// UpsertUserASN 校验 ASN 与 Maintainer 安全性后绑定或刷新用户 ASN.
// item: 待绑定或刷新的 UserASN 对象.
func (c *Controller) UpsertUserASN(item *UserASN) error {
	if item == nil {
		return fmt.Errorf("user ASN record must not be nil")
	}
	if err := security.ValidateDN42ASN(item.ASN); err != nil {
		return err
	}
	if err := security.CheckSQLInjection("mntner", item.Mntner); err != nil {
		return err
	}
	if err := security.CheckSQLInjection("verified_by", item.VerifiedBy); err != nil {
		return err
	}
	return c.db.UpsertUserASN(item)
}

// HasUserASN 校验参数后检查指定用户是否已持有目标 DN42 ASN.
// userID: 目标用户 ID; asn: 目标 DN42 ASN.
func (c *Controller) HasUserASN(userID, asn int64) (bool, error) {
	if userID <= 0 {
		return false, nil
	}
	if err := security.ValidateDN42ASN(asn); err != nil {
		return false, err
	}
	return c.db.HasUserASN(userID, asn)
}

// DeleteUserASN 校验参数后安全解绑用户的 DN42 ASN (若仍有活跃 Peer 使用则拒绝).
// userID: 目标用户 ID; asn: 待解绑的 DN42 ASN.
func (c *Controller) DeleteUserASN(userID, asn int64) error {
	if userID <= 0 {
		return ErrNotFound
	}
	if err := security.ValidateDN42ASN(asn); err != nil {
		return err
	}
	return c.db.DeleteUserASN(userID, asn)
}

// SyncOAuthASNs 校验全部输入字段后, 原子同步 OAuth 返回的权威 DN42 ASN 列表.
// userID: 目标用户 ID; mntner: Maintainer 名称; verifiedBy: 验证方式标识; asns: 待同步的 DN42 ASN 列表.
func (c *Controller) SyncOAuthASNs(userID int64, mntner, verifiedBy string, asns []int64) (*ASNSyncResult, error) {
	if userID <= 0 {
		return nil, ErrNotFound
	}
	if err := security.CheckSQLInjection("mntner", mntner); err != nil {
		return nil, err
	}
	if err := security.CheckSQLInjection("verified_by", verifiedBy); err != nil {
		return nil, err
	}
	for _, asn := range asns {
		if err := security.ValidateDN42ASN(asn); err != nil {
			return nil, err
		}
	}
	return c.db.SyncOAuthASNs(userID, mntner, verifiedBy, asns)
}

// CreateAuditLog 校验输入安全性后写入操作审计日志.
// entry: 待写入的审计日志对象.
func (c *Controller) CreateAuditLog(entry *AuditLog) error {
	if entry == nil {
		return fmt.Errorf("audit log entry must not be nil")
	}
	if err := security.CheckSQLInjection("action", entry.Action); err != nil {
		return err
	}
	if err := security.CheckSQLInjection("target_type", entry.TargetType); err != nil {
		return err
	}
	if err := security.CheckSQLInjection("detail", entry.Detail); err != nil {
		return err
	}
	return c.db.CreateAuditLog(entry)
}

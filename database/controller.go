// 本文件实现统一的数据库控制器, 负责初始化多态数据库后端并在执行数据库操作前进行注入安全检查.
package database

import (
	"fmt"
	"time"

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

	if synced, syncErr := db.SyncPeerOwnersByBoundASNs(); syncErr != nil {
		postLog.Warning(fmt.Sprintf("failed to reconcile peer owners with bound ASNs on startup: %v", syncErr))
	} else if synced > 0 {
		postLog.Info(fmt.Sprintf("reconciled peer ownership with bound ASNs on startup: updated=%d", synced))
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
	if user.OAuthSub != "" {
		if err := security.ValidateOAuthSubject("oauth_sub", user.OAuthSub); err != nil {
			return nil, err
		}
	}
	return c.db.CreateOAuthUser(user)
}

// GetUserByID 根据用户 ID 查询用户记录.
func (c *Controller) GetUserByID(id int64) (*User, error) {
	if id <= 0 {
		return nil, ErrNotFound
	}
	return c.db.GetUserByID(id)
}

// GetUserByUsername 校验用户名安全性后查询用户记录.
func (c *Controller) GetUserByUsername(username string) (*User, error) {
	if err := security.CheckSQLInjection("username", username); err != nil {
		return nil, err
	}
	return c.db.GetUserByUsername(username)
}

// IsUsernameExists 校验输入安全性后检查数据库中是否已有重复用户名 (大小写不敏感).
func (c *Controller) IsUsernameExists(username string, excludeUserID int64) (bool, error) {
	if err := security.CheckSQLInjection("username", username); err != nil {
		return false, err
	}
	return c.db.IsUsernameExists(username, excludeUserID)
}

// GetUserByEmail 校验邮箱安全性后查询用户记录.
func (c *Controller) GetUserByEmail(email string) (*User, error) {
	if err := security.CheckSQLInjection("email", email); err != nil {
		return nil, err
	}
	return c.db.GetUserByEmail(email)
}

// GetUserByOAuth 校验 OAuth 标识安全性后查询用户记录.
func (c *Controller) GetUserByOAuth(provider, sub string) (*User, error) {
	if err := security.CheckSQLInjection("oauth_provider", provider); err != nil {
		return nil, err
	}
	if err := security.ValidateOAuthSubject("oauth_sub", sub); err != nil {
		return nil, err
	}
	return c.db.GetUserByOAuth(provider, sub)
}

// ListUsers 按 ID 升序查询全部系统用户列表.
func (c *Controller) ListUsers() ([]User, error) {
	return c.db.ListUsers()
}

// UpdateUser 校验输入安全性后更新用户邮箱或密码哈希 (为空的字段保持不变).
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

// SetUserEmailVerified 更新指定用户的邮箱验证状态 (email_verified).
func (c *Controller) SetUserEmailVerified(id int64, verified bool) error {
	if id <= 0 {
		return ErrNotFound
	}
	return c.db.SetUserEmailVerified(id, verified)
}

// SetUserUsername 校验输入安全性后更新指定用户的用户名.
func (c *Controller) SetUserUsername(id int64, username string) error {
	if id <= 0 {
		return ErrNotFound
	}
	if err := security.CheckSQLInjection("username", username); err != nil {
		return err
	}
	return c.db.SetUserUsername(id, username)
}

// SetUserOAuth 校验输入安全性后为指定用户绑定第三方 OAuth 身份标识 (provider + sub).
func (c *Controller) SetUserOAuth(id int64, provider, sub string) error {
	if id <= 0 {
		return ErrNotFound
	}
	if err := security.CheckSQLInjection("oauth_provider", provider); err != nil {
		return err
	}
	if err := security.ValidateOAuthSubject("oauth_sub", sub); err != nil {
		return err
	}
	return c.db.SetUserOAuth(id, provider, sub)
}

// SetUserRole 更新指定用户的系统权限角色 (user / admin).
func (c *Controller) SetUserRole(id int64, role string) error {
	if id <= 0 {
		return ErrNotFound
	}
	if err := security.CheckSQLInjection("role", role); err != nil {
		return err
	}
	return c.db.SetUserRole(id, role)
}

// DeleteUserAndRelatedData 删除用户及其所有关联 Peer 和 ASN 绑定记录.
func (c *Controller) DeleteUserAndRelatedData(userID int64) ([]Peer, error) {
	if userID <= 0 {
		return nil, ErrNotFound
	}
	return c.db.DeleteUserAndRelatedData(userID)
}

// ListUserASNs 查询用户已绑定的 DN42 ASN 列表.
func (c *Controller) ListUserASNs(userID int64) ([]UserASN, error) {
	if userID <= 0 {
		return nil, ErrNotFound
	}
	return c.db.ListUserASNs(userID)
}

// ListAllUserASNs 查询全部用户的 DN42 ASN 绑定记录.
func (c *Controller) ListAllUserASNs() ([]UserASN, error) {
	return c.db.ListAllUserASNs()
}

// GetUserASNByASN 根据 DN42 ASN 查询归属绑定信息.
func (c *Controller) GetUserASNByASN(asn int64) (*UserASN, error) {
	if err := security.ValidateDN42ASN(asn); err != nil {
		return nil, err
	}
	return c.db.GetUserASNByASN(asn)
}

// UpsertUserASN 校验 ASN 与 Maintainer 安全性后绑定或刷新用户 ASN.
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
// verifiedBy: 验证来源标识 (如 kioubit_oauth).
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

// CreateSSHKey 校验字段安全性后保存托管 SSH 密钥元数据.
func (c *Controller) CreateSSHKey(key *SSHKey) (*SSHKey, error) {
	if key == nil {
		return nil, fmt.Errorf("ssh key metadata must not be nil")
	}
	fields := map[string]string{
		"key_id":           key.KeyID,
		"algorithm":        key.Algorithm,
		"fingerprint":      key.Fingerprint,
		"public_key":       key.PublicKey,
		"private_key_path": key.PrivateKeyPath,
		"comment":          key.Comment,
	}
	for name, val := range fields {
		if err := security.CheckSQLInjection(name, val); err != nil {
			return nil, err
		}
	}
	return c.db.CreateSSHKey(key)
}

// GetSSHKeyByKeyID 校验 keyID 安全性后查询托管 SSH 密钥元数据.
func (c *Controller) GetSSHKeyByKeyID(keyID string) (*SSHKey, error) {
	if err := security.CheckSQLInjection("key_id", keyID); err != nil {
		return nil, err
	}
	return c.db.GetSSHKeyByKeyID(keyID)
}

// ListSSHKeys 查询全部托管 SSH 密钥列表.
func (c *Controller) ListSSHKeys() ([]SSHKey, error) {
	return c.db.ListSSHKeys()
}

// DeleteSSHKeyByKeyID 校验 keyID 安全性后删除托管 SSH 密钥, 将引用它的节点 SSH Key 配置置空并返回私钥路径与解绑节点数.
func (c *Controller) DeleteSSHKeyByKeyID(keyID string) (string, int64, error) {
	if err := security.CheckSQLInjection("key_id", keyID); err != nil {
		return "", 0, err
	}
	return c.db.DeleteSSHKeyByKeyID(keyID)
}

// checkNodeSQLSafety 在写入数据库前对节点所有文本与列表字段执行 SQL 注入安全检查.
func checkNodeSQLSafety(node *Node) error {
	if node == nil {
		return fmt.Errorf("node must not be nil")
	}
	textFields := map[string]string{
		"name":             node.Name,
		"region":           node.Region,
		"ssh_host":         node.SSHHost,
		"ssh_user":         node.SSHUser,
		"ssh_key_path":     node.SSHKeyPath,
		"ssh_key_algo":     node.SSHKeyAlgo,
		"ssh_public_key":   node.SSHPublicKey,
		"router_id":              node.RouterID,
		"public_ipv4":            node.PublicIPv4,
		"public_ipv6":            node.PublicIPv6,
		"default_public_address": node.DefaultPublicAddress,
		"local_dn42_ipv4":        node.LocalDN42IPv4,
		"local_dn42_ipv6":  node.LocalDN42IPv6,
		"local_link_local": node.LocalLinkLocal,
		"wg_public_key":    node.WGPublicKey,
		"wg_private_key":   node.WGPrivateKey,
		"status":           node.Status,
	}
	for name, val := range textFields {
		if err := security.CheckSQLInjection(name, val); err != nil {
			return err
		}
	}
	sliceFields := map[string][]string{
		"dn42_own_nets_v4": node.DN42OwnNetsV4,
		"dn42_own_nets_v6": node.DN42OwnNetsV6,
		"intra_nets_v4":    node.IntraNetsV4,
		"intra_nets_v6":    node.IntraNetsV6,
		"rpki_servers":     node.RPKIServers,
	}
	for name, list := range sliceFields {
		for _, item := range list {
			if err := security.CheckSQLInjection(name, item); err != nil {
				return err
			}
		}
	}
	return nil
}

// CreateNode 校验节点输入安全性后创建边缘路由节点记录.
func (c *Controller) CreateNode(node *Node, managedKeyID string) (*Node, error) {
	if err := checkNodeSQLSafety(node); err != nil {
		return nil, err
	}
	if managedKeyID != "" {
		if err := security.CheckSQLInjection("ssh_key_id", managedKeyID); err != nil {
			return nil, err
		}
	}
	return c.db.CreateNode(node, managedKeyID)
}

// GetNodeByID 根据节点 ID 查询节点详情.
func (c *Controller) GetNodeByID(id int64) (*Node, error) {
	if id <= 0 {
		return nil, ErrNotFound
	}
	return c.db.GetNodeByID(id)
}

// ListNodes 查询全部边缘节点基础与运行状态信息.
func (c *Controller) ListNodes() ([]Node, error) {
	return c.db.ListNodes()
}

// UpdateNode 校验节点字段安全性后更新节点配置与可选 SSH Key 轮换.
func (c *Controller) UpdateNode(node *Node, newManagedKeyID string) (string, error) {
	if err := checkNodeSQLSafety(node); err != nil {
		return "", err
	}
	if node.ID <= 0 {
		return "", ErrNotFound
	}
	if newManagedKeyID != "" {
		if err := security.CheckSQLInjection("ssh_key_id", newManagedKeyID); err != nil {
			return "", err
		}
	}
	return c.db.UpdateNode(node, newManagedKeyID)
}

// UpdateNodeBirdInitialized 更新节点的 BIRD 2 初始化状态标志.
func (c *Controller) UpdateNodeBirdInitialized(nodeID int64, initialized bool) error {
	if nodeID <= 0 {
		return ErrNotFound
	}
	return c.db.UpdateNodeBirdInitialized(nodeID, initialized)
}

// UpdateNodeSystemInfo 校验并持久化节点的发行版、内核、Init System 与硬件系统信息.
func (c *Controller) UpdateNodeSystemInfo(nodeID int64, info *NodeSystemInfo) error {
	if nodeID <= 0 {
		return ErrNotFound
	}
	if info == nil {
		return fmt.Errorf("node system info must not be nil")
	}
	return c.db.UpdateNodeSystemInfo(nodeID, info)
}

// DeleteNode 删除指定节点及其关联元数据并返回需清理的私钥相对路径.
func (c *Controller) DeleteNode(nodeID int64) (string, error) {
	if nodeID <= 0 {
		return "", ErrNotFound
	}
	return c.db.DeleteNode(nodeID)
}

// checkPeerSQLSafety 在写入数据库前检查 Peer 字段的 SQL 注入风险.
func checkPeerSQLSafety(peer *Peer) error {
	if peer == nil {
		return fmt.Errorf("peer must not be nil")
	}
	fields := map[string]string{
		"peer_wg_endpoint": peer.PeerWGEndpoint,
		"peer_wg_pubkey":   peer.PeerWGPubKey,
		"peer_ipv4":        peer.PeerIPv4,
		"peer_ipv6":        peer.PeerIPv6,
		"peer_link_local":  peer.PeerLinkLocal,
	}
	for name, val := range fields {
		if err := security.CheckSQLInjection(name, val); err != nil {
			return err
		}
	}
	return nil
}

// CreatePeer 校验输入安全性后创建 Peer 并自动分配空闲 WG 端口与接口名.
func (c *Controller) CreatePeer(peer *Peer) (*Peer, error) {
	if err := checkPeerSQLSafety(peer); err != nil {
		return nil, err
	}
	if err := security.ValidateDN42ASN(peer.ASN); err != nil {
		return nil, err
	}
	return c.db.CreatePeer(peer)
}

// ImportPeer 校验输入安全性后导入节点已有 Peer 记录 (保留原接口名与监听端口).
func (c *Controller) ImportPeer(peer *Peer) (*Peer, error) {
	if err := checkPeerSQLSafety(peer); err != nil {
		return nil, err
	}
	if err := security.ValidateDN42ASN(peer.ASN); err != nil {
		return nil, err
	}
	return c.db.ImportPeer(peer)
}

// GetPeerByID 根据 Peer ID 查询记录.
func (c *Controller) GetPeerByID(id int64) (*Peer, error) {
	if id <= 0 {
		return nil, ErrNotFound
	}
	return c.db.GetPeerByID(id)
}

// ListPeers 查询符合权限与过滤条件的 Peer 列表.
func (c *Controller) ListPeers(userID int64, isAdmin bool, nodeID, asn int64) ([]Peer, error) {
	if asn > 0 {
		if err := security.ValidateDN42ASN(asn); err != nil {
			return nil, err
		}
	}
	return c.db.ListPeers(userID, isAdmin, nodeID, asn)
}

// UpdatePeer 校验字段安全性后更新已有 Peer 的对端配置参数.
func (c *Controller) UpdatePeer(peer *Peer) error {
	if err := checkPeerSQLSafety(peer); err != nil {
		return err
	}
	if peer.ID <= 0 {
		return ErrNotFound
	}
	return c.db.UpdatePeer(peer)
}

// UpdatePeerStatus 切换 Peer 状态 (挂起释放端口, 恢复自动重新分配端口).
func (c *Controller) UpdatePeerStatus(id int64, status string) (int, error) {
	if id <= 0 {
		return 0, ErrNotFound
	}
	if err := security.ValidatePeerStatus(status); err != nil {
		return 0, err
	}
	return c.db.UpdatePeerStatus(id, status)
}

// UpdatePeerPortByNodeAndIfName 根据节点 ID 与 WireGuard 接口名同步更新关联 Peer 的本地监听端口 (无对应 Peer 时返回 false, nil).
func (c *Controller) UpdatePeerPortByNodeAndIfName(nodeID int64, ifName string, listenPort int) (bool, error) {
	if nodeID <= 0 || listenPort < 1 || listenPort > 65535 {
		return false, fmt.Errorf("invalid nodeId or listenPort")
	}
	if err := security.CheckSQLInjection("if_name", ifName); err != nil {
		return false, err
	}
	return c.db.UpdatePeerPortByNodeAndIfName(nodeID, ifName, listenPort)
}

// UpdatePeerMTUByNodeAndIfName 根据节点 ID 与 WireGuard 接口名同步更新关联 Peer 的 MTU (无对应 Peer 时返回 false, nil).
func (c *Controller) UpdatePeerMTUByNodeAndIfName(nodeID int64, ifName string, mtu int) (bool, error) {
	if nodeID <= 0 {
		return false, ErrNotFound
	}
	if err := security.CheckSQLInjection("if_name", ifName); err != nil {
		return false, err
	}
	if err := security.ValidateWGMTU(mtu); err != nil {
		return false, err
	}
	return c.db.UpdatePeerMTUByNodeAndIfName(nodeID, ifName, mtu)
}

// SetPeerPassed 更新 Peer 的管理员审核状态 (is_passed); 通过时激活并确保已分配 WG 端口.
func (c *Controller) SetPeerPassed(id int64, passed bool) (int, error) {
	if id <= 0 {
		return 0, ErrNotFound
	}
	return c.db.SetPeerPassed(id, passed)
}

// SyncPeerOwnersByBoundASNs 将已有 Peer 的归属用户 (user_id) 与对应 ASN 的已验证绑定用户对齐.
func (c *Controller) SyncPeerOwnersByBoundASNs() (int64, error) {
	return c.db.SyncPeerOwnersByBoundASNs()
}

// TouchPeerLastActive 更新 Peer 最近活跃时间戳.
func (c *Controller) TouchPeerLastActive(id int64, at time.Time) error {
	if id <= 0 {
		return nil
	}
	return c.db.TouchPeerLastActive(id, at)
}

// DeletePeer 删除 Peer 及其探针快照并返回被删除的记录.
func (c *Controller) DeletePeer(id int64) (*Peer, error) {
	if id <= 0 {
		return nil, ErrNotFound
	}
	return c.db.DeletePeer(id)
}

// ListStaleActivePeers 查询超过截止时间仍处于失联状态的活跃 Peer.
func (c *Controller) ListStaleActivePeers(cutoff time.Time) ([]Peer, error) {
	return c.db.ListStaleActivePeers(cutoff)
}

// UpsertProbeSnapshot 校验安全性后更新探针快照.
func (c *Controller) UpsertProbeSnapshot(snap *ProbeSnapshot) error {
	if snap == nil {
		return fmt.Errorf("probe snapshot must not be nil")
	}
	if err := security.CheckSQLInjection("target_type", snap.TargetType); err != nil {
		return err
	}
	if err := security.CheckSQLInjection("bgp_state", snap.BGPState); err != nil {
		return err
	}
	return c.db.UpsertProbeSnapshot(snap)
}

// ListProbeSnapshots 查询指定类型的最新探针快照列表.
func (c *Controller) ListProbeSnapshots(targetType string) ([]ProbeSnapshot, error) {
	if err := security.CheckSQLInjection("target_type", targetType); err != nil {
		return nil, err
	}
	return c.db.ListProbeSnapshots(targetType)
}

// ListAuditLogs 校验过滤参数安全性后分页查询系统审计日志.
func (c *Controller) ListAuditLogs(page, pageSize int, targetType string) (int64, []AuditLog, error) {
	if targetType != "" {
		if err := security.CheckSQLInjection("target_type", targetType); err != nil {
			return 0, nil, err
		}
	}
	return c.db.ListAuditLogs(page, pageSize, targetType)
}

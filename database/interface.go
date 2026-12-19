// 本文件定义数据库多态接口与驱动注册机制, 供 sqlite 与 mysql 实现包挂载.
package database

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"autopeer/config"
)

// Database 定义所有数据库后端必须实现的多态操作接口.
type Database interface {
	Connect() error
	Close() error
	SelfCheck() error
	InitSchema() error

	CreateLocalUser(user *User) (*User, error)
	CreateOAuthUser(user *User) (*User, error)
	GetUserByID(id int64) (*User, error)
	GetUserByUsername(username string) (*User, error)
	IsUsernameExists(username string, excludeUserID int64) (bool, error)
	GetUserByEmail(email string) (*User, error)
	GetUserByOAuth(provider, sub string) (*User, error)
	ListUsers() ([]User, error)
	UpdateUser(id int64, email, passwordHash string) error
	SetUserUsername(id int64, username string) error
	SetUserOAuth(id int64, provider, sub string) error
	SetUserEmailVerified(id int64, verified bool) error
	SetUserRole(id int64, role string) error
	DeleteUserAndRelatedData(userID int64) ([]Peer, error)

	ListUserASNs(userID int64) ([]UserASN, error)
	ListAllUserASNs() ([]UserASN, error)
	GetUserASNByASN(asn int64) (*UserASN, error)
	HasUserASN(userID, asn int64) (bool, error)
	UpsertUserASN(item *UserASN) error
	DeleteUserASN(userID, asn int64) error
	SyncOAuthASNs(userID int64, mntner, verifiedBy string, asns []int64) (*ASNSyncResult, error)

	CreateAuditLog(entry *AuditLog) error
	ListAuditLogs(page, pageSize int, targetType string) (int64, []AuditLog, error)

	CreateSSHKey(key *SSHKey) (*SSHKey, error)
	GetSSHKeyByKeyID(keyID string) (*SSHKey, error)
	ListSSHKeys() ([]SSHKey, error)
	DeleteSSHKeyByKeyID(keyID string) (string, int64, error)

	CreateNode(node *Node, managedKeyID string) (*Node, error)
	GetNodeByID(id int64) (*Node, error)
	ListNodes() ([]Node, error)
	UpdateNode(node *Node, newManagedKeyID string) (string, error)
	UpdateNodeBirdInitialized(nodeID int64, initialized bool) error
	UpdateNodeSystemInfo(nodeID int64, info *NodeSystemInfo) error
	DeleteNode(nodeID int64) (string, error)

	CreatePeer(peer *Peer) (*Peer, error)
	ImportPeer(peer *Peer) (*Peer, error)
	GetPeerByID(id int64) (*Peer, error)
	ListPeers(userID int64, isAdmin bool, nodeID, asn int64) ([]Peer, error)
	UpdatePeer(peer *Peer) error
	UpdatePeerStatus(id int64, status string) (int, error)
	UpdatePeerPortByNodeAndIfName(nodeID int64, ifName string, listenPort int) (bool, error)
	UpdatePeerMTUByNodeAndIfName(nodeID int64, ifName string, mtu int) (bool, error)
	SetPeerPassed(id int64, passed bool) (int, error)
	SyncPeerOwnersByBoundASNs() (int64, error)
	TouchPeerLastActive(id int64, at time.Time) error
	DeletePeer(id int64) (*Peer, error)
	ListStaleActivePeers(cutoff time.Time) ([]Peer, error)

	UpsertProbeSnapshot(snap *ProbeSnapshot) error
	ListProbeSnapshots(targetType string) ([]ProbeSnapshot, error)
}

// DriverFactory 根据配置创建具体数据库后端实例的工厂函数类型.
type DriverFactory func(cfg *config.Config) Database

var (
	driversMu sync.RWMutex
	drivers   = make(map[string]DriverFactory)
)

// RegisterDriver 向控制器注册指定名称的数据库驱动工厂 (如 sqlite、mysql).
func RegisterDriver(name string, factory DriverFactory) {
	driversMu.Lock()
	defer driversMu.Unlock()
	drivers[strings.ToLower(strings.TrimSpace(name))] = factory
}

// getDriverFactory 根据数据库类型名称查找已注册的驱动工厂.
func getDriverFactory(name string) (DriverFactory, error) {
	driversMu.RLock()
	defer driversMu.RUnlock()
	factory, ok := drivers[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, fmt.Errorf("unregistered database driver: %s", name)
	}
	return factory, nil
}

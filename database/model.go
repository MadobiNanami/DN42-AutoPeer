// 本文件定义数据库核心实体模型及通用错误常量, 与 MySQL 和 SQLite 表结构保持一致.
package database

import (
	"errors"
	"time"
)

var (
	// ErrNotFound 表示目标记录不存在.
	ErrNotFound = errors.New("record not found")
	// ErrAlreadyExists 表示违反唯一约束导致记录冲突.
	ErrAlreadyExists = errors.New("record already exists")
	// ErrASNInUse 表示目标 ASN 仍关联有活跃 Peer, 禁止解绑.
	ErrASNInUse = errors.New("ASN is currently in use by peers")
)

// ASNSyncResult 记录一次 OAuth 多 ASN 事务同步的变更摘要.
type ASNSyncResult struct {
	Added     []int64
	Updated   []int64
	Removed   []int64
	Conflicts []int64
}

// User 对应 users 表中的系统用户记录.
type User struct {
	ID            int64
	Username      string
	PasswordHash  string
	Email         string
	Role          string
	OAuthProvider string
	OAuthSub      string
	Creator       string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// UserASN 对应 user_asns 表中的用户与 DN42 ASN 绑定记录.
type UserASN struct {
	ID         int64
	UserID     int64
	ASN        int64
	Mntner     string
	VerifiedBy string
	CreatedAt  time.Time
}

// Peer 对应 peers 表中的 BGP 与 WireGuard 会话记录.
type Peer struct {
	ID              int64
	UserID          int64
	NodeID          int64
	ASN             int64
	IfName          string
	LocalWGPort     int
	PeerWGEndpoint  string
	PeerWGPubKey    string
	PeerIPv4        string
	PeerIPv6        string
	PeerLinkLocal   string
	MPBGP           bool
	ExtendedNextHop bool
	Status          string
	LastActiveAt    time.Time
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// AuditLog 对应 audit_logs 表中的操作审计日志记录.
type AuditLog struct {
	ID         int64
	UserID     int64
	Action     string
	TargetType string
	TargetID   int64
	Success    bool
	Detail     string
	CreatedAt  time.Time
}

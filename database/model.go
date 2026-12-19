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
	// ErrUsernameAlreadyExists 表示用户名已被其他账号占用.
	ErrUsernameAlreadyExists = errors.New("username already exists")
	// ErrEmailAlreadyExists 表示邮箱已被其他账号注册或占用.
	ErrEmailAlreadyExists = errors.New("email address is already registered")
	// ErrASNInUse 表示目标 ASN 仍关联有活跃 Peer, 禁止解绑.
	ErrASNInUse = errors.New("ASN is currently in use by peers")
	// ErrNodeInUse 表示目标节点仍关联有 Peer 记录, 禁止直接删除.
	ErrNodeInUse = errors.New("node still has active peer records")
	// ErrSSHKeyInUse 表示托管 SSH 密钥已绑定到其他节点.
	ErrSSHKeyInUse = errors.New("managed ssh key is already bound to another node")
	// ErrNodeUnavailable 表示目标节点处于维护或离线状态, 暂停新建 Peer.
	ErrNodeUnavailable = errors.New("target node is not online")
	// ErrNodeFull 表示目标节点已达到最大承载 Peer 上限.
	ErrNodeFull = errors.New("target node has reached maximum peer capacity")
	// ErrPortExhausted 表示目标节点可用 WireGuard 端口池已耗尽.
	ErrPortExhausted = errors.New("no available WireGuard port in node port range")
	// ErrPortInUse 表示指定的 WireGuard 监听端口已被该节点上的其他 Peer 占用.
	ErrPortInUse = errors.New("WireGuard listen port is already in use on this node")
	// ErrPeerConflict 表示对端 Tunnel IP 或 Link-Local 地址与节点或同节点其他 Peer 冲突.
	ErrPeerConflict = errors.New("peer tunnel address conflicts with node or another peer on the same node")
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
	EmailVerified bool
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
	ID                  int64
	UserID              int64
	NodeID              int64
	ASN                 int64
	IfName              string
	LocalWGPort         int
	PeerWGEndpoint      string
	PeerWGPubKey        string
	PeerIPv4            string
	PeerIPv6            string
	PeerLinkLocal       string
	PersistentKeepalive int
	MTU                 int
	MPBGP               bool
	ExtendedNextHop     bool
	IsPassed            bool
	Status              string
	LastActiveAt        time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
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

// NodeSystemInfo 记录从边缘路由节点探测得到的操作系统发行版、内核、Init System 与硬件规格信息.
type NodeSystemInfo struct {
	OSDistro      string `json:"osDistro"`
	KernelVersion string `json:"kernelVersion"`
	Architecture  string `json:"architecture"`
	InitSystem    string `json:"initSystem"`
	BirdService   string `json:"birdService"`
	CPUModel      string `json:"cpuModel"`
	CPUCores      int    `json:"cpuCores"`
	MemoryTotalMB int64  `json:"memoryTotalMb"`
	DiskTotalGB   int64  `json:"diskTotalGb"`
	BirdVersion   string `json:"birdVersion"`
	WGVersion     string `json:"wgVersion"`
	CollectedAt   string `json:"collectedAt"`
}

// Node 对应 nodes 表中的边缘路由节点记录 (严禁包含任何 SSH 密码字段).
type Node struct {
	ID              int64
	Name            string
	Region          string
	SSHHost         string
	SSHPort         int
	SSHUser         string
	SSHKeyPath      string
	SSHKeyAlgo      string
	SSHPublicKey    string
	RouterID        string
	DN42ASN              int64
	PublicIPv4           string
	PublicIPv6           string
	DefaultPublicAddress string
	LocalDN42IPv4        string
	LocalDN42IPv6   string
	LocalLinkLocal  string
	DN42OwnNetsV4   []string
	DN42OwnNetsV6   []string
	IntraNetsV4     []string
	IntraNetsV6     []string
	RPKIServers     []string
	WGPublicKey     string
	WGPrivateKey    string
	PortRangeStart  int
	PortRangeEnd    int
	MaxPeers        int
	BirdInitialized bool
	Status          string
	SystemInfo      NodeSystemInfo
	PeerCount       int
	CreatedAt       time.Time
}

// SSHKey 对应 ssh_keys 表中的托管 SSH 密钥元数据 (仅存相对路径与公钥, 严禁存明文私钥).
type SSHKey struct {
	ID             int64
	KeyID          string
	Algorithm      string
	Fingerprint    string
	PublicKey      string
	PrivateKeyPath string
	Comment        string
	NodeID         *int64
	NodeName       string
	NodeNames      []string
	CreatedAt      time.Time
}

// ProbeSnapshot 对应 probe_snapshots 表中的节点/Peer/WireGuard 探针状态快照.
type ProbeSnapshot struct {
	ID            int64
	TargetType    string
	TargetID      int64
	IsUp          bool
	LatencyMs     int
	BGPState      string
	BGPImported   int
	BGPExported   int
	WGHandshakeAt *time.Time
	WGRXBytes     int64
	WGTXBytes     int64
	RawDetail     string
	UpdatedAt     time.Time
}

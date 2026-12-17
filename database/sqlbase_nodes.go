// 本文件实现 nodes 与 ssh_keys 表兼容 MySQL 与 SQLite 的通用参数化 SQL 操作.
package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// encodeStringSlice 将字符串切片序列化为紧凑 JSON 数组文本 (空切片编码为 "[]").
func encodeStringSlice(items []string) string {
	if len(items) == 0 {
		return "[]"
	}
	b, err := json.Marshal(items)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// decodeStringSlice 将数据库 JSON 数组文本反序列化为字符串切片.
func decodeStringSlice(raw string) []string {
	if raw == "" {
		return []string{}
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return []string{}
	}
	return out
}

// CreateSSHKey 写入一条托管 SSH 密钥元数据记录.
func (b *BaseSQL) CreateSSHKey(key *SSHKey) (*SSHKey, error) {
	now := time.Now().UTC()
	var nodeID sql.NullInt64
	if key.NodeID != nil && *key.NodeID > 0 {
		nodeID = sql.NullInt64{Int64: *key.NodeID, Valid: true}
	}

	res, err := b.DB.Exec(
		`INSERT INTO ssh_keys (key_id, algorithm, fingerprint, public_key, private_key_path, comment, node_id, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		key.KeyID, key.Algorithm, key.Fingerprint, key.PublicKey, key.PrivateKeyPath, key.Comment, nodeID, now,
	)
	if err != nil {
		if b.IsDuplicateErr != nil && b.IsDuplicateErr(err) {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("failed to insert ssh key metadata: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch inserted ssh key id: %w", err)
	}

	created := *key
	created.ID = id
	created.CreatedAt = now
	return &created, nil
}

// GetSSHKeyByKeyID 根据对外唯一标识 key_id 查询托管 SSH 密钥元数据.
func (b *BaseSQL) GetSSHKeyByKeyID(keyID string) (*SSHKey, error) {
	var item SSHKey
	var nodeID sql.NullInt64
	err := b.DB.QueryRow(
		`SELECT id, key_id, algorithm, fingerprint, public_key, private_key_path, comment, node_id, created_at
		 FROM ssh_keys WHERE key_id = ?`,
		keyID,
	).Scan(
		&item.ID, &item.KeyID, &item.Algorithm, &item.Fingerprint,
		&item.PublicKey, &item.PrivateKeyPath, &item.Comment, &nodeID, &item.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to query ssh key metadata: %w", err)
	}
	if nodeID.Valid {
		v := nodeID.Int64
		item.NodeID = &v
	}
	return &item, nil
}

// ListSSHKeys 查询全部托管 SSH 密钥元数据及其关联节点名称 (不涉及私钥内容).
func (b *BaseSQL) ListSSHKeys() ([]SSHKey, error) {
	rows, err := b.DB.Query(
		`SELECT k.id, k.key_id, k.algorithm, k.fingerprint, k.public_key, k.private_key_path,
		        k.comment, k.node_id, COALESCE(n.name, ''), k.created_at
		 FROM ssh_keys k
		 LEFT JOIN nodes n ON n.id = k.node_id
		 ORDER BY k.id DESC`,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list managed ssh keys: %w", err)
	}
	defer rows.Close()

	result := make([]SSHKey, 0)
	for rows.Next() {
		var item SSHKey
		var nodeID sql.NullInt64
		if err := rows.Scan(
			&item.ID, &item.KeyID, &item.Algorithm, &item.Fingerprint,
			&item.PublicKey, &item.PrivateKeyPath, &item.Comment,
			&nodeID, &item.NodeName, &item.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan ssh key row: %w", err)
		}
		if nodeID.Valid {
			v := nodeID.Int64
			item.NodeID = &v
		}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate ssh key rows: %w", err)
	}
	return result, nil
}

// DeleteSSHKeyByKeyID 在事务中删除未绑定节点的托管 SSH 密钥记录并返回待清理的私钥相对路径; 若仍被节点绑定则返回 ErrSSHKeyInUse.
func (b *BaseSQL) DeleteSSHKeyByKeyID(keyID string) (string, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return "", fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var keyPath string
	var nodeID sql.NullInt64
	if err := tx.QueryRow(
		`SELECT private_key_path, node_id FROM ssh_keys WHERE key_id = ?`,
		keyID,
	).Scan(&keyPath, &nodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("failed to query managed ssh key before deletion: %w", err)
	}
	if nodeID.Valid && nodeID.Int64 > 0 {
		return "", ErrSSHKeyInUse
	}

	if _, err := tx.Exec(`DELETE FROM ssh_keys WHERE key_id = ?`, keyID); err != nil {
		return "", fmt.Errorf("failed to delete managed ssh key metadata: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("failed to commit ssh key deletion transaction: %w", err)
	}
	return keyPath, nil
}

// encodeNodeSystemInfo 将节点系统探测结构序列化为 JSON 字符串存储.
func encodeNodeSystemInfo(info NodeSystemInfo) string {
	raw, err := json.Marshal(info)
	if err != nil {
		return "{}"
	}
	return string(raw)
}

// decodeNodeSystemInfo 将数据库中的 system_info JSON 文本反序列化为 NodeSystemInfo.
func decodeNodeSystemInfo(raw string) NodeSystemInfo {
	var info NodeSystemInfo
	if raw == "" || raw == "{}" {
		return info
	}
	_ = json.Unmarshal([]byte(raw), &info)
	return info
}

// CreateNode 在事务中创建边缘节点记录; 若引用了托管密钥 managedKeyID, 同步校验其未被其他节点占用并完成绑定.
func (b *BaseSQL) CreateNode(node *Node, managedKeyID string) (*Node, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if managedKeyID != "" {
		var boundNodeID sql.NullInt64
		if err := tx.QueryRow(`SELECT node_id FROM ssh_keys WHERE key_id = ?`, managedKeyID).Scan(&boundNodeID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, ErrNotFound
			}
			return nil, fmt.Errorf("failed to verify managed ssh key: %w", err)
		}
		if boundNodeID.Valid && boundNodeID.Int64 > 0 {
			return nil, ErrSSHKeyInUse
		}
	}

	now := time.Now().UTC()
	status := node.Status
	if status == "" {
		status = "online"
	}

	res, err := tx.Exec(
		`INSERT INTO nodes (
			name, region, ssh_host, ssh_port, ssh_user, ssh_key_path, ssh_key_algo, ssh_public_key,
			router_id, dn42_asn, public_ipv4, public_ipv6, local_dn42_ipv4, local_dn42_ipv6, local_link_local,
			dn42_own_nets_v4, dn42_own_nets_v6, intra_nets_v4, intra_nets_v6, rpki_servers,
			wg_public_key, wg_private_key, port_range_start, port_range_end, max_peers,
			bird_initialized, status, system_info, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		node.Name, node.Region, node.SSHHost, node.SSHPort, node.SSHUser, node.SSHKeyPath, node.SSHKeyAlgo, node.SSHPublicKey,
		node.RouterID, node.DN42ASN, node.PublicIPv4, node.PublicIPv6, node.LocalDN42IPv4, node.LocalDN42IPv6, node.LocalLinkLocal,
		encodeStringSlice(node.DN42OwnNetsV4), encodeStringSlice(node.DN42OwnNetsV6),
		encodeStringSlice(node.IntraNetsV4), encodeStringSlice(node.IntraNetsV6),
		encodeStringSlice(node.RPKIServers),
		node.WGPublicKey, node.WGPrivateKey, node.PortRangeStart, node.PortRangeEnd, node.MaxPeers,
		node.BirdInitialized, status, encodeNodeSystemInfo(node.SystemInfo), now,
	)
	if err != nil {
		if b.IsDuplicateErr != nil && b.IsDuplicateErr(err) {
			return nil, ErrAlreadyExists
		}
		return nil, fmt.Errorf("failed to insert node: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch inserted node id: %w", err)
	}

	if managedKeyID != "" {
		if _, err := tx.Exec(`UPDATE ssh_keys SET node_id = ? WHERE key_id = ?`, id, managedKeyID); err != nil {
			return nil, fmt.Errorf("failed to bind managed ssh key to node: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit create node transaction: %w", err)
	}

	created := *node
	created.ID = id
	created.Status = status
	created.CreatedAt = now
	return &created, nil
}

// nodeScanner 抽象 sql.Row 与 sql.Rows 公共 Scan 方法以复用节点扫描逻辑.
type nodeScanner interface {
	Scan(dest ...any) error
}

// scanNode 从查询结果行扫描构造完整 Node 实体 (含系统信息与实时 Peer 数量).
func scanNode(scanner nodeScanner) (*Node, error) {
	var (
		n           Node
		ownV4JSON   string
		ownV6JSON   string
		intV4JSON   string
		intV6JSON   string
		rpkiJSON    string
		sysInfoJSON sql.NullString
	)
	err := scanner.Scan(
		&n.ID, &n.Name, &n.Region, &n.SSHHost, &n.SSHPort, &n.SSHUser, &n.SSHKeyPath, &n.SSHKeyAlgo, &n.SSHPublicKey,
		&n.RouterID, &n.DN42ASN, &n.PublicIPv4, &n.PublicIPv6, &n.LocalDN42IPv4, &n.LocalDN42IPv6, &n.LocalLinkLocal,
		&ownV4JSON, &ownV6JSON, &intV4JSON, &intV6JSON, &rpkiJSON,
		&n.WGPublicKey, &n.WGPrivateKey, &n.PortRangeStart, &n.PortRangeEnd, &n.MaxPeers,
		&n.BirdInitialized, &n.Status, &sysInfoJSON, &n.CreatedAt, &n.PeerCount,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to scan node row: %w", err)
	}
	n.DN42OwnNetsV4 = decodeStringSlice(ownV4JSON)
	n.DN42OwnNetsV6 = decodeStringSlice(ownV6JSON)
	n.IntraNetsV4 = decodeStringSlice(intV4JSON)
	n.IntraNetsV6 = decodeStringSlice(intV6JSON)
	n.RPKIServers = decodeStringSlice(rpkiJSON)
	n.SystemInfo = decodeNodeSystemInfo(sysInfoJSON.String)
	return &n, nil
}

const nodeSelectColumns = `
	n.id, n.name, n.region, n.ssh_host, n.ssh_port, n.ssh_user, n.ssh_key_path, n.ssh_key_algo, n.ssh_public_key,
	n.router_id, n.dn42_asn, n.public_ipv4, n.public_ipv6, n.local_dn42_ipv4, n.local_dn42_ipv6, n.local_link_local,
	n.dn42_own_nets_v4, n.dn42_own_nets_v6, n.intra_nets_v4, n.intra_nets_v6, n.rpki_servers,
	n.wg_public_key, n.wg_private_key, n.port_range_start, n.port_range_end, n.max_peers,
	n.bird_initialized, n.status, n.system_info, n.created_at,
	(SELECT COUNT(*) FROM peers p WHERE p.node_id = n.id) AS peer_count`

// GetNodeByID 根据节点 ID 查询完整节点记录及当前承载 Peer 数量.
func (b *BaseSQL) GetNodeByID(id int64) (*Node, error) {
	row := b.DB.QueryRow(`SELECT `+nodeSelectColumns+` FROM nodes n WHERE n.id = ?`, id)
	return scanNode(row)
}

// ListNodes 查询全部节点列表及各自当前承载的 Peer 数量.
func (b *BaseSQL) ListNodes() ([]Node, error) {
	rows, err := b.DB.Query(`SELECT ` + nodeSelectColumns + ` FROM nodes n ORDER BY n.id ASC`)
	if err != nil {
		return nil, fmt.Errorf("failed to list nodes: %w", err)
	}
	defer rows.Close()

	result := make([]Node, 0)
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, *n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate node rows: %w", err)
	}
	return result, nil
}

// UpdateNode 在事务中更新节点配置与可选 SSH Key 轮换; 若发生了密钥替换则返回旧的相对私钥路径以便清理磁盘文件.
func (b *BaseSQL) UpdateNode(node *Node, newManagedKeyID string) (string, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return "", fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var oldKeyPath string
	if err := tx.QueryRow(`SELECT ssh_key_path FROM nodes WHERE id = ?`, node.ID).Scan(&oldKeyPath); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("failed to load existing node key path: %w", err)
	}

	if newManagedKeyID != "" {
		var boundNodeID sql.NullInt64
		if err := tx.QueryRow(`SELECT node_id FROM ssh_keys WHERE key_id = ?`, newManagedKeyID).Scan(&boundNodeID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return "", ErrNotFound
			}
			return "", fmt.Errorf("failed to verify managed ssh key: %w", err)
		}
		if boundNodeID.Valid && boundNodeID.Int64 != node.ID {
			return "", ErrSSHKeyInUse
		}
	}

	_, err = tx.Exec(
		`UPDATE nodes SET
			name = ?, region = ?, ssh_host = ?, ssh_port = ?, ssh_user = ?,
			ssh_key_path = ?, ssh_key_algo = ?, ssh_public_key = ?,
			router_id = ?, dn42_asn = ?, public_ipv4 = ?, public_ipv6 = ?,
			local_dn42_ipv4 = ?, local_dn42_ipv6 = ?, local_link_local = ?,
			dn42_own_nets_v4 = ?, dn42_own_nets_v6 = ?, intra_nets_v4 = ?, intra_nets_v6 = ?, rpki_servers = ?,
			wg_public_key = ?, wg_private_key = ?, port_range_start = ?, port_range_end = ?, max_peers = ?, status = ?
		 WHERE id = ?`,
		node.Name, node.Region, node.SSHHost, node.SSHPort, node.SSHUser,
		node.SSHKeyPath, node.SSHKeyAlgo, node.SSHPublicKey,
		node.RouterID, node.DN42ASN, node.PublicIPv4, node.PublicIPv6,
		node.LocalDN42IPv4, node.LocalDN42IPv6, node.LocalLinkLocal,
		encodeStringSlice(node.DN42OwnNetsV4), encodeStringSlice(node.DN42OwnNetsV6),
		encodeStringSlice(node.IntraNetsV4), encodeStringSlice(node.IntraNetsV6),
		encodeStringSlice(node.RPKIServers),
		node.WGPublicKey, node.WGPrivateKey, node.PortRangeStart, node.PortRangeEnd, node.MaxPeers, node.Status,
		node.ID,
	)
	if err != nil {
		if b.IsDuplicateErr != nil && b.IsDuplicateErr(err) {
			return "", ErrAlreadyExists
		}
		return "", fmt.Errorf("failed to update node: %w", err)
	}

	rotatedOldPath := ""
	if node.SSHKeyPath != oldKeyPath {
		rotatedOldPath = oldKeyPath
		if _, err := tx.Exec(`DELETE FROM ssh_keys WHERE node_id = ? AND private_key_path = ?`, node.ID, oldKeyPath); err != nil {
			return "", fmt.Errorf("failed to remove old managed ssh key metadata: %w", err)
		}
		if newManagedKeyID != "" {
			if _, err := tx.Exec(`UPDATE ssh_keys SET node_id = ? WHERE key_id = ?`, node.ID, newManagedKeyID); err != nil {
				return "", fmt.Errorf("failed to bind rotated managed ssh key: %w", err)
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("failed to commit update node transaction: %w", err)
	}
	return rotatedOldPath, nil
}

// UpdateNodeBirdInitialized 更新节点的 BIRD 2 初始化部署状态标记.
func (b *BaseSQL) UpdateNodeBirdInitialized(nodeID int64, initialized bool) error {
	res, err := b.DB.Exec(`UPDATE nodes SET bird_initialized = ? WHERE id = ?`, initialized, nodeID)
	if err != nil {
		return fmt.Errorf("failed to update node bird_initialized flag: %w", err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateNodeSystemInfo 更新节点的发行版、内核、Init System 与硬件系统信息 JSON 字段.
func (b *BaseSQL) UpdateNodeSystemInfo(nodeID int64, info *NodeSystemInfo) error {
	if info == nil {
		return fmt.Errorf("node system info must not be nil")
	}
	res, err := b.DB.Exec(`UPDATE nodes SET system_info = ? WHERE id = ?`, encodeNodeSystemInfo(*info), nodeID)
	if err != nil {
		return fmt.Errorf("failed to update node system_info: %w", err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteNode 在事务中删除节点记录及关联密钥元数据与探针快照, 返回私钥相对路径以便调用方删除本地文件; 若存在活跃 Peer 则拒绝删除.
func (b *BaseSQL) DeleteNode(nodeID int64) (string, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return "", fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var keyPath string
	if err := tx.QueryRow(`SELECT ssh_key_path FROM nodes WHERE id = ?`, nodeID).Scan(&keyPath); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("failed to query node before deletion: %w", err)
	}

	var peerCount int64
	if err := tx.QueryRow(`SELECT COUNT(*) FROM peers WHERE node_id = ?`, nodeID).Scan(&peerCount); err != nil {
		return "", fmt.Errorf("failed to count peers on node: %w", err)
	}
	if peerCount > 0 {
		return "", ErrNodeInUse
	}

	if _, err := tx.Exec(`DELETE FROM ssh_keys WHERE node_id = ?`, nodeID); err != nil {
		return "", fmt.Errorf("failed to delete node ssh key metadata: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM probe_snapshots WHERE target_type = 'node' AND target_id = ?`, nodeID); err != nil {
		return "", fmt.Errorf("failed to delete node probe snapshots: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM nodes WHERE id = ?`, nodeID); err != nil {
		return "", fmt.Errorf("failed to delete node: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("failed to commit delete node transaction: %w", err)
	}
	return keyPath, nil
}

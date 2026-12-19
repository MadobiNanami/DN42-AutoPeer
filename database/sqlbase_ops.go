// 本文件实现 peers、probe_snapshots 与 audit_logs 分页查询的通用参数化 SQL 操作 (兼容 MySQL 与 SQLite).
package database

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// scanPeer 从查询行中扫描构造 Peer 实体.
func scanPeer(scanner nodeScanner) (*Peer, error) {
	var p Peer
	err := scanner.Scan(
		&p.ID, &p.UserID, &p.NodeID, &p.ASN, &p.IfName, &p.LocalWGPort,
		&p.PeerWGEndpoint, &p.PeerWGPubKey, &p.PeerIPv4, &p.PeerIPv6,
		&p.PeerLinkLocal, &p.PersistentKeepalive, &p.MTU, &p.MPBGP, &p.ExtendedNextHop, &p.IsPassed, &p.Status,
		&p.LastActiveAt, &p.CreatedAt, &p.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to scan peer row: %w", err)
	}
	return &p, nil
}

const peerSelectColumns = `
	id, user_id, node_id, asn, if_name, local_wg_port, peer_wg_endpoint, peer_wg_pubkey,
	peer_ipv4, peer_ipv6, peer_link_local, persistent_keepalive, mtu, mp_bgp, extended_next_hop, is_passed, status,
	last_active_at, created_at, updated_at`

// allocateFreePort 在指定事务与节点端口区间内查找最小未占用端口.
func allocateFreePort(tx *sql.Tx, nodeID int64, portStart, portEnd int) (int, error) {
	rows, err := tx.Query(
		`SELECT local_wg_port FROM peers WHERE node_id = ? AND local_wg_port > 0`,
		nodeID,
	)
	if err != nil {
		return 0, fmt.Errorf("failed to query allocated ports: %w", err)
	}
	defer rows.Close()

	used := make(map[int]struct{})
	for rows.Next() {
		var port int
		if err := rows.Scan(&port); err != nil {
			return 0, fmt.Errorf("failed to scan allocated port: %w", err)
		}
		used[port] = struct{}{}
	}
	for p := portStart; p <= portEnd; p++ {
		if _, taken := used[p]; !taken {
			return p, nil
		}
	}
	return 0, ErrPortExhausted
}

// checkPeerAddressConflict 检查对端 IPv4/IPv6/Link-Local 地址是否与节点本端或同节点其他 Peer 冲突.
func checkPeerAddressConflict(tx *sql.Tx, nodeID, excludePeerID int64, peerV4, peerV6, peerLL string) error {
	var localV4, localV6, localLL string
	if err := tx.QueryRow(
		`SELECT local_dn42_ipv4, local_dn42_ipv6, local_link_local FROM nodes WHERE id = ?`,
		nodeID,
	).Scan(&localV4, &localV6, &localLL); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("failed to load node addresses: %w", err)
	}
	if (peerV4 != "" && peerV4 == localV4) || (peerV6 != "" && peerV6 == localV6) || (peerLL != "" && peerLL == localLL) {
		return ErrPeerConflict
	}

	rows, err := tx.Query(
		`SELECT id, peer_ipv4, peer_ipv6, peer_link_local FROM peers WHERE node_id = ?`,
		nodeID,
	)
	if err != nil {
		return fmt.Errorf("failed to check peer address conflicts: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var pid int64
		var v4, v6, ll string
		if err := rows.Scan(&pid, &v4, &v6, &ll); err != nil {
			return fmt.Errorf("failed to scan peer addresses: %w", err)
		}
		if pid == excludePeerID {
			continue
		}
		if (peerV4 != "" && peerV4 == v4) || (peerV6 != "" && peerV6 == v6) || (peerLL != "" && peerLL == ll) {
			return ErrPeerConflict
		}
	}
	return nil
}

// CreatePeer 在事务中校验节点状态、承载上限、地址冲突并自动分配空闲 WG 端口与接口名, 写入新 Peer 记录.
func (b *BaseSQL) CreatePeer(peer *Peer) (*Peer, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		nodeStatus string
		maxPeers   int
		portStart  int
		portEnd    int
	)
	if err := tx.QueryRow(
		`SELECT status, max_peers, port_range_start, port_range_end FROM nodes WHERE id = ?`,
		peer.NodeID,
	).Scan(&nodeStatus, &maxPeers, &portStart, &portEnd); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to load node for peer creation: %w", err)
	}
	if nodeStatus != "online" {
		return nil, ErrNodeUnavailable
	}

	var activeCount int
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM peers WHERE node_id = ? AND status != 'suspended'`,
		peer.NodeID,
	).Scan(&activeCount); err != nil {
		return nil, fmt.Errorf("failed to count node peers: %w", err)
	}
	if activeCount >= maxPeers {
		return nil, ErrNodeFull
	}

	var dupASNCount int
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM peers WHERE node_id = ? AND asn = ?`,
		peer.NodeID, peer.ASN,
	).Scan(&dupASNCount); err != nil {
		return nil, fmt.Errorf("failed to check duplicate peer ASN on node: %w", err)
	}
	if dupASNCount > 0 {
		return nil, ErrAlreadyExists
	}

	if err := checkPeerAddressConflict(tx, peer.NodeID, 0, peer.PeerIPv4, peer.PeerIPv6, peer.PeerLinkLocal); err != nil {
		return nil, err
	}

	var port int
	if peer.LocalWGPort > 0 {
		var portUsed int
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM peers WHERE node_id = ? AND local_wg_port = ? AND status != 'suspended'`,
			peer.NodeID, peer.LocalWGPort,
		).Scan(&portUsed); err != nil {
			return nil, fmt.Errorf("failed to check WireGuard port conflict: %w", err)
		}
		if portUsed > 0 {
			return nil, ErrPortInUse
		}
		port = peer.LocalWGPort
	} else {
		allocated, allocErr := allocateFreePort(tx, peer.NodeID, portStart, portEnd)
		if allocErr != nil {
			return nil, allocErr
		}
		port = allocated
	}

	// 构造唯一且不超过 15 字符的 Linux WireGuard 接口名.
	ifName := fmt.Sprintf("dn42_%04d", peer.ASN%10000)
	var dupIf int
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM peers WHERE node_id = ? AND if_name = ?`,
		peer.NodeID, ifName,
	).Scan(&dupIf); err == nil && dupIf > 0 {
		ifName = fmt.Sprintf("dn42_p%d", port)
	}

	initialStatus := "pending"
	if peer.IsPassed {
		initialStatus = "active"
	}

	now := time.Now().UTC()
	res, err := tx.Exec(
		`INSERT INTO peers (
			user_id, node_id, asn, if_name, local_wg_port, peer_wg_endpoint, peer_wg_pubkey,
			peer_ipv4, peer_ipv6, peer_link_local, persistent_keepalive, mtu, mp_bgp, extended_next_hop, is_passed, status,
			last_active_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		peer.UserID, peer.NodeID, peer.ASN, ifName, port, peer.PeerWGEndpoint, peer.PeerWGPubKey,
		peer.PeerIPv4, peer.PeerIPv6, peer.PeerLinkLocal, peer.PersistentKeepalive, peer.MTU, peer.MPBGP, peer.ExtendedNextHop, peer.IsPassed, initialStatus,
		now, now, now,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to insert peer: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch inserted peer id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit peer creation: %w", err)
	}

	created := *peer
	created.ID = id
	created.IfName = ifName
	created.LocalWGPort = port
	created.Status = initialStatus
	created.LastActiveAt = now
	created.CreatedAt = now
	created.UpdatedAt = now
	return &created, nil
}

// ImportPeer 在事务中导入节点上已有的 DN42 Peer 记录, 优先保留原有的接口名与 WireGuard 监听端口.
func (b *BaseSQL) ImportPeer(peer *Peer) (*Peer, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		portStart int
		portEnd   int
	)
	if err := tx.QueryRow(
		`SELECT port_range_start, port_range_end FROM nodes WHERE id = ?`,
		peer.NodeID,
	).Scan(&portStart, &portEnd); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to load node for peer import: %w", err)
	}

	var dupASNCount int
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM peers WHERE node_id = ? AND asn = ?`,
		peer.NodeID, peer.ASN,
	).Scan(&dupASNCount); err != nil {
		return nil, fmt.Errorf("failed to check duplicate peer ASN on node: %w", err)
	}
	if dupASNCount > 0 {
		return nil, ErrAlreadyExists
	}

	if err := checkPeerAddressConflict(tx, peer.NodeID, 0, peer.PeerIPv4, peer.PeerIPv6, peer.PeerLinkLocal); err != nil {
		return nil, err
	}

	port := peer.LocalWGPort
	if port > 0 {
		var portUsed int
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM peers WHERE node_id = ? AND local_wg_port = ? AND status != 'suspended'`,
			peer.NodeID, port,
		).Scan(&portUsed); err == nil && portUsed > 0 {
			port = 0
		}
	}
	if port <= 0 {
		if allocated, allocErr := allocateFreePort(tx, peer.NodeID, portStart, portEnd); allocErr == nil {
			port = allocated
		}
	}

	ifName := strings.TrimSpace(peer.IfName)
	if ifName == "" {
		ifName = fmt.Sprintf("dn42_%04d", peer.ASN%10000)
	}
	var dupIf int
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM peers WHERE node_id = ? AND if_name = ?`,
		peer.NodeID, ifName,
	).Scan(&dupIf); err == nil && dupIf > 0 {
		return nil, ErrAlreadyExists
	}

	now := time.Now().UTC()
	res, err := tx.Exec(
		`INSERT INTO peers (
			user_id, node_id, asn, if_name, local_wg_port, peer_wg_endpoint, peer_wg_pubkey,
			peer_ipv4, peer_ipv6, peer_link_local, persistent_keepalive, mtu, mp_bgp, extended_next_hop, is_passed, status,
			last_active_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		peer.UserID, peer.NodeID, peer.ASN, ifName, port, peer.PeerWGEndpoint, peer.PeerWGPubKey,
		peer.PeerIPv4, peer.PeerIPv6, peer.PeerLinkLocal, peer.PersistentKeepalive, peer.MTU, peer.MPBGP, peer.ExtendedNextHop, true, "active",
		now, now, now,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to import peer: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("failed to fetch imported peer id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit peer import: %w", err)
	}

	imported := *peer
	imported.ID = id
	imported.IfName = ifName
	imported.LocalWGPort = port
	imported.IsPassed = true
	imported.Status = "active"
	imported.LastActiveAt = now
	imported.CreatedAt = now
	imported.UpdatedAt = now
	return &imported, nil
}

// GetPeerByID 根据 Peer ID 查询单条会话详情.
func (b *BaseSQL) GetPeerByID(id int64) (*Peer, error) {
	row := b.DB.QueryRow(`SELECT `+peerSelectColumns+` FROM peers WHERE id = ?`, id)
	return scanPeer(row)
}

// ListPeers 按权限及可选节点/ASN 条件查询 Peer 列表.
// isAdmin: 为 false 时强制仅返回属于 userID 的记录.
func (b *BaseSQL) ListPeers(userID int64, isAdmin bool, nodeID, asn int64) ([]Peer, error) {
	clauses := make([]string, 0, 3)
	args := make([]any, 0, 3)
	if !isAdmin {
		clauses = append(clauses, "user_id = ?")
		args = append(args, userID)
	}
	if nodeID > 0 {
		clauses = append(clauses, "node_id = ?")
		args = append(args, nodeID)
	}
	if asn > 0 {
		clauses = append(clauses, "asn = ?")
		args = append(args, asn)
	}

	query := `SELECT ` + peerSelectColumns + ` FROM peers`
	if len(clauses) > 0 {
		query += ` WHERE ` + strings.Join(clauses, " AND ")
	}
	query += ` ORDER BY id DESC`

	rows, err := b.DB.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to list peers: %w", err)
	}
	defer rows.Close()

	result := make([]Peer, 0)
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, *p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate peer rows: %w", err)
	}
	return result, nil
}

// UpdatePeer 在事务中检查地址与端口冲突并更新 Peer 的连接参数.
func (b *BaseSQL) UpdatePeer(peer *Peer) error {
	tx, err := b.DB.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := checkPeerAddressConflict(tx, peer.NodeID, peer.ID, peer.PeerIPv4, peer.PeerIPv6, peer.PeerLinkLocal); err != nil {
		return err
	}

	if peer.LocalWGPort > 0 {
		var portUsed int
		if err := tx.QueryRow(
			`SELECT COUNT(*) FROM peers WHERE node_id = ? AND local_wg_port = ? AND id != ? AND status != 'suspended'`,
			peer.NodeID, peer.LocalWGPort, peer.ID,
		).Scan(&portUsed); err != nil {
			return fmt.Errorf("failed to check WireGuard port conflict: %w", err)
		}
		if portUsed > 0 {
			return ErrPortInUse
		}
	}

	now := time.Now().UTC()
	res, err := tx.Exec(
		`UPDATE peers SET
			local_wg_port = ?, peer_wg_endpoint = ?, peer_wg_pubkey = ?, peer_ipv4 = ?, peer_ipv6 = ?,
			peer_link_local = ?, persistent_keepalive = ?, mtu = ?, mp_bgp = ?, extended_next_hop = ?, updated_at = ?
		 WHERE id = ?`,
		peer.LocalWGPort, peer.PeerWGEndpoint, peer.PeerWGPubKey, peer.PeerIPv4, peer.PeerIPv6,
		peer.PeerLinkLocal, peer.PersistentKeepalive, peer.MTU, peer.MPBGP, peer.ExtendedNextHop, now, peer.ID,
	)
	if err != nil {
		return fmt.Errorf("failed to update peer: %w", err)
	}
	affected, err := res.RowsAffected()
	if err == nil && affected == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit peer update: %w", err)
	}
	return nil
}

// UpdatePeerStatus 在事务中切换 Peer 状态: 挂起时释放 WG 端口 (置 0), 重新激活且端口为 0 时自动重新分配端口.
func (b *BaseSQL) UpdatePeerStatus(id int64, status string) (int, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var nodeID int64
	var curPort int
	if err := tx.QueryRow(`SELECT node_id, local_wg_port FROM peers WHERE id = ?`, id).Scan(&nodeID, &curPort); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, fmt.Errorf("failed to load peer for status update: %w", err)
	}

	nextPort := curPort
	now := time.Now().UTC()

	if status == "suspended" {
		nextPort = 0
	} else if status == "active" && curPort == 0 {
		var portStart, portEnd int
		if err := tx.QueryRow(`SELECT port_range_start, port_range_end FROM nodes WHERE id = ?`, nodeID).Scan(&portStart, &portEnd); err != nil {
			return 0, fmt.Errorf("failed to load node port range: %w", err)
		}
		allocated, allocErr := allocateFreePort(tx, nodeID, portStart, portEnd)
		if allocErr != nil {
			return 0, allocErr
		}
		nextPort = allocated
	}

	if status == "active" {
		_, err = tx.Exec(
			`UPDATE peers SET status = ?, local_wg_port = ?, last_active_at = ?, updated_at = ? WHERE id = ?`,
			status, nextPort, now, now, id,
		)
	} else {
		_, err = tx.Exec(
			`UPDATE peers SET status = ?, local_wg_port = ?, updated_at = ? WHERE id = ?`,
			status, nextPort, now, id,
		)
	}
	if err != nil {
		return 0, fmt.Errorf("failed to update peer status: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("failed to commit peer status update: %w", err)
	}
	return nextPort, nil
}

// UpdatePeerPortByNodeAndIfName 在事务中按 (node_id, if_name) 查找关联 Peer, 校验同节点端口无冲突后更新 local_wg_port.
func (b *BaseSQL) UpdatePeerPortByNodeAndIfName(nodeID int64, ifName string, listenPort int) (bool, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return false, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var peerID int64
	if err := tx.QueryRow(
		`SELECT id FROM peers WHERE node_id = ? AND if_name = ? LIMIT 1`,
		nodeID, strings.TrimSpace(ifName),
	).Scan(&peerID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("failed to lookup peer by interface: %w", err)
	}

	var portUsed int
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM peers WHERE node_id = ? AND local_wg_port = ? AND id != ? AND status != 'suspended'`,
		nodeID, listenPort, peerID,
	).Scan(&portUsed); err != nil {
		return false, fmt.Errorf("failed to check peer port conflict: %w", err)
	}
	if portUsed > 0 {
		return false, ErrPortInUse
	}

	now := time.Now().UTC()
	if _, err := tx.Exec(
		`UPDATE peers SET local_wg_port = ?, updated_at = ? WHERE id = ?`,
		listenPort, now, peerID,
	); err != nil {
		return false, fmt.Errorf("failed to update peer local_wg_port: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("failed to commit peer port sync: %w", err)
	}
	return true, nil
}

// UpdatePeerMTUByNodeAndIfName 按 (node_id, if_name) 同步更新关联 Peer 的 mtu 字段.
func (b *BaseSQL) UpdatePeerMTUByNodeAndIfName(nodeID int64, ifName string, mtu int) (bool, error) {
	now := time.Now().UTC()
	res, err := b.DB.Exec(
		`UPDATE peers SET mtu = ?, updated_at = ? WHERE node_id = ? AND if_name = ?`,
		mtu, now, nodeID, strings.TrimSpace(ifName),
	)
	if err != nil {
		return false, fmt.Errorf("failed to update peer mtu: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, nil
	}
	return affected > 0, nil
}

// SetPeerPassed 在事务中更新 Peer 的 is_passed 审核状态; 审核通过时同步激活并确保已分配空闲 WG 端口.
func (b *BaseSQL) SetPeerPassed(id int64, passed bool) (int, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return 0, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var nodeID int64
	var curPort int
	if err := tx.QueryRow(`SELECT node_id, local_wg_port FROM peers WHERE id = ?`, id).Scan(&nodeID, &curPort); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, fmt.Errorf("failed to load peer for pass update: %w", err)
	}

	nextPort := curPort
	nextStatus := "pending"
	now := time.Now().UTC()
	if passed {
		nextStatus = "active"
		if curPort == 0 {
			var portStart, portEnd int
			if err := tx.QueryRow(`SELECT port_range_start, port_range_end FROM nodes WHERE id = ?`, nodeID).Scan(&portStart, &portEnd); err != nil {
				return 0, fmt.Errorf("failed to load node port range: %w", err)
			}
			allocated, allocErr := allocateFreePort(tx, nodeID, portStart, portEnd)
			if allocErr != nil {
				return 0, allocErr
			}
			nextPort = allocated
		}
		_, err = tx.Exec(
			`UPDATE peers SET is_passed = ?, status = ?, local_wg_port = ?, last_active_at = ?, updated_at = ? WHERE id = ?`,
			true, nextStatus, nextPort, now, now, id,
		)
	} else {
		_, err = tx.Exec(
			`UPDATE peers SET is_passed = ?, status = ?, updated_at = ? WHERE id = ?`,
			false, nextStatus, now, id,
		)
	}
	if err != nil {
		return 0, fmt.Errorf("failed to update peer is_passed: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("failed to commit peer pass update: %w", err)
	}
	return nextPort, nil
}

// SyncPeerOwnersByBoundASNs 将已有 Peer 的归属用户 (user_id) 同步对齐至 user_asns 中对应 ASN 的已验证持有者.
func (b *BaseSQL) SyncPeerOwnersByBoundASNs() (int64, error) {
	now := time.Now().UTC()
	res, err := b.DB.Exec(
		`UPDATE peers
		 SET user_id = (
			SELECT ua.user_id FROM user_asns ua
			WHERE ua.asn = peers.asn AND ua.verified_by != ''
			LIMIT 1
		 ),
		 updated_at = ?
		 WHERE EXISTS (
			SELECT 1 FROM user_asns ua
			WHERE ua.asn = peers.asn AND ua.verified_by != '' AND ua.user_id != peers.user_id
		 )`,
		now,
	)
	if err != nil {
		return 0, fmt.Errorf("failed to sync peer owners by bound ASNs: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, nil
	}
	return affected, nil
}

// TouchPeerLastActive 更新 Peer 最近一次活跃握手或 BGP Established 的时间戳.
func (b *BaseSQL) TouchPeerLastActive(id int64, at time.Time) error {
	_, err := b.DB.Exec(`UPDATE peers SET last_active_at = ? WHERE id = ?`, at.UTC(), id)
	if err != nil {
		return fmt.Errorf("failed to update peer last_active_at: %w", err)
	}
	return nil
}

// DeletePeer 在事务中删除指定 Peer 及其探针快照并返回被删除的 Peer 信息.
func (b *BaseSQL) DeletePeer(id int64) (*Peer, error) {
	tx, err := b.DB.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRow(`SELECT `+peerSelectColumns+` FROM peers WHERE id = ?`, id)
	peer, err := scanPeer(row)
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(`DELETE FROM probe_snapshots WHERE target_type IN ('peer', 'wg') AND target_id = ?`, id); err != nil {
		return nil, fmt.Errorf("failed to delete peer probe snapshots: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM peers WHERE id = ?`, id); err != nil {
		return nil, fmt.Errorf("failed to delete peer: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit peer deletion: %w", err)
	}
	return peer, nil
}

// ListStaleActivePeers 查询超过指定截止时间仍无活跃记录的已审核通过 active 状态僵尸 Peer 列表.
func (b *BaseSQL) ListStaleActivePeers(cutoff time.Time) ([]Peer, error) {
	rows, err := b.DB.Query(
		`SELECT `+peerSelectColumns+` FROM peers WHERE is_passed = TRUE AND status = 'active' AND last_active_at < ? ORDER BY id ASC`,
		cutoff.UTC(),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list stale peers: %w", err)
	}
	defer rows.Close()

	result := make([]Peer, 0)
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, *p)
	}
	return result, nil
}

// UpsertProbeSnapshot 在事务中写入或覆盖指定目标 (target_type, target_id) 的最新探针快照.
func (b *BaseSQL) UpsertProbeSnapshot(snap *ProbeSnapshot) error {
	tx, err := b.DB.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	now := time.Now().UTC()
	var wgHS sql.NullTime
	if snap.WGHandshakeAt != nil && !snap.WGHandshakeAt.IsZero() {
		wgHS = sql.NullTime{Time: snap.WGHandshakeAt.UTC(), Valid: true}
	}

	var existingID int64
	qErr := tx.QueryRow(
		`SELECT id FROM probe_snapshots WHERE target_type = ? AND target_id = ?`,
		snap.TargetType, snap.TargetID,
	).Scan(&existingID)

	switch {
	case errors.Is(qErr, sql.ErrNoRows):
		res, insErr := tx.Exec(
			`INSERT INTO probe_snapshots (
				target_type, target_id, is_up, latency_ms, bgp_state, bgp_imported, bgp_exported,
				wg_handshake_at, wg_rx_bytes, wg_tx_bytes, raw_detail, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			snap.TargetType, snap.TargetID, snap.IsUp, snap.LatencyMs, snap.BGPState,
			snap.BGPImported, snap.BGPExported, wgHS, snap.WGRXBytes, snap.WGTXBytes, snap.RawDetail, now,
		)
		if insErr != nil {
			return fmt.Errorf("failed to insert probe snapshot: %w", insErr)
		}
		id, _ := res.LastInsertId()
		snap.ID = id
	case qErr != nil:
		return fmt.Errorf("failed to query existing probe snapshot: %w", qErr)
	default:
		if _, updErr := tx.Exec(
			`UPDATE probe_snapshots SET
				is_up = ?, latency_ms = ?, bgp_state = ?, bgp_imported = ?, bgp_exported = ?,
				wg_handshake_at = ?, wg_rx_bytes = ?, wg_tx_bytes = ?, raw_detail = ?, updated_at = ?
			 WHERE id = ?`,
			snap.IsUp, snap.LatencyMs, snap.BGPState, snap.BGPImported, snap.BGPExported,
			wgHS, snap.WGRXBytes, snap.WGTXBytes, snap.RawDetail, now, existingID,
		); updErr != nil {
			return fmt.Errorf("failed to update probe snapshot: %w", updErr)
		}
		snap.ID = existingID
	}

	snap.UpdatedAt = now
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit probe snapshot upsert: %w", err)
	}
	return nil
}

// ListProbeSnapshots 查询指定目标类型 (node / peer / wg) 的最新探针快照列表.
func (b *BaseSQL) ListProbeSnapshots(targetType string) ([]ProbeSnapshot, error) {
	rows, err := b.DB.Query(
		`SELECT id, target_type, target_id, is_up, latency_ms, bgp_state, bgp_imported, bgp_exported,
		        wg_handshake_at, wg_rx_bytes, wg_tx_bytes, raw_detail, updated_at
		 FROM probe_snapshots WHERE target_type = ? ORDER BY target_id ASC`,
		targetType,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to list probe snapshots: %w", err)
	}
	defer rows.Close()

	result := make([]ProbeSnapshot, 0)
	for rows.Next() {
		var s ProbeSnapshot
		var wgHS sql.NullTime
		if err := rows.Scan(
			&s.ID, &s.TargetType, &s.TargetID, &s.IsUp, &s.LatencyMs, &s.BGPState,
			&s.BGPImported, &s.BGPExported, &wgHS, &s.WGRXBytes, &s.WGTXBytes,
			&s.RawDetail, &s.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan probe snapshot row: %w", err)
		}
		if wgHS.Valid {
			t := wgHS.Time.UTC()
			s.WGHandshakeAt = &t
		}
		result = append(result, s)
	}
	return result, nil
}

// ListAuditLogs 按页与可选目标类型分页查询操作审计日志并返回总条数.
func (b *BaseSQL) ListAuditLogs(page, pageSize int, targetType string) (int64, []AuditLog, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 || pageSize > 100 {
		pageSize = 20
	}
	offset := (page - 1) * pageSize

	var (
		total int64
		err   error
	)
	if targetType != "" {
		err = b.DB.QueryRow(`SELECT COUNT(*) FROM audit_logs WHERE target_type = ?`, targetType).Scan(&total)
	} else {
		err = b.DB.QueryRow(`SELECT COUNT(*) FROM audit_logs`).Scan(&total)
	}
	if err != nil {
		return 0, nil, fmt.Errorf("failed to count audit logs: %w", err)
	}

	var rows *sql.Rows
	if targetType != "" {
		rows, err = b.DB.Query(
			`SELECT id, user_id, action, target_type, target_id, success, detail, created_at
			 FROM audit_logs WHERE target_type = ? ORDER BY id DESC LIMIT ? OFFSET ?`,
			targetType, pageSize, offset,
		)
	} else {
		rows, err = b.DB.Query(
			`SELECT id, user_id, action, target_type, target_id, success, detail, created_at
			 FROM audit_logs ORDER BY id DESC LIMIT ? OFFSET ?`,
			pageSize, offset,
		)
	}
	if err != nil {
		return 0, nil, fmt.Errorf("failed to list audit logs: %w", err)
	}
	defer rows.Close()

	logs := make([]AuditLog, 0)
	for rows.Next() {
		var l AuditLog
		if err := rows.Scan(&l.ID, &l.UserID, &l.Action, &l.TargetType, &l.TargetID, &l.Success, &l.Detail, &l.CreatedAt); err != nil {
			return 0, nil, fmt.Errorf("failed to scan audit log row: %w", err)
		}
		logs = append(logs, l)
	}
	return total, logs, nil
}

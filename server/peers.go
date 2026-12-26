// 本文件实现 /api/v1/peers/* 全部 8 个 Peer 管理接口及账号注销时的远端 Peer 自动清理钩子.
package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"autopeer/auth"
	"autopeer/database"
	"autopeer/deployer"
	"autopeer/email"
	"autopeer/postLog"
	"autopeer/security"
)

// peerView 返回给前端的标准化 Peer 详情视图.
func peerView(p database.Peer, node *database.Node, username string) map[string]any {
	view := map[string]any{
		"id":                  p.ID,
		"userId":              p.UserID,
		"nodeId":              p.NodeID,
		"asn":                 p.ASN,
		"ifName":              p.IfName,
		"localWgPort":         p.LocalWGPort,
		"wgEndpoint":          p.PeerWGEndpoint,
		"wgPubKey":            p.PeerWGPubKey,
		"ipv4":                p.PeerIPv4,
		"ipv6":                p.PeerIPv6,
		"linkLocalIpv6":       p.PeerLinkLocal,
		"persistentKeepalive": p.PersistentKeepalive,
		"mtu":                 p.MTU,
		"mpBgp":               p.MPBGP,
		"extendedNextHop":     p.ExtendedNextHop,
		"isPassed":            p.IsPassed,
		"status":              p.Status,
		"lastActiveAt":        p.LastActiveAt.UTC().Format(time.RFC3339),
		"createdAt":           p.CreatedAt.UTC().Format(time.RFC3339),
		"updatedAt":           p.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if username != "" {
		view["username"] = username
	}
	if node != nil {
		view["nodeName"] = node.Name
		view["nodeRegion"] = node.Region
		view["localTunnelIp"] = map[string]string{
			"ipv4":      node.LocalDN42IPv4,
			"ipv6":      node.LocalDN42IPv6,
			"linkLocal": node.LocalLinkLocal,
		}
	}
	return view
}

// resolvePeerOwnerID 根据 DN42 ASN 查找已验证的绑定归属用户 ID; 若尚未有用户绑定该 ASN 则回退至 fallbackUserID.
func (s *Server) resolvePeerOwnerID(asn, fallbackUserID int64) int64 {
	binding, err := s.db.GetUserASNByASN(asn)
	if err != nil {
		if !errors.Is(err, database.ErrNotFound) {
			postLog.Warning(fmt.Sprintf("failed to resolve ASN owner for AS%d: %v", asn, err))
		}
		return fallbackUserID
	}
	if binding != nil && binding.UserID > 0 && strings.TrimSpace(binding.VerifiedBy) != "" {
		return binding.UserID
	}
	return fallbackUserID
}

// loadAuthorizedPeer 查询指定 Peer 并校验当前用户是否为归属者或管理员.
func (s *Server) loadAuthorizedPeer(r *http.Request, peerID int64) (*database.Peer, int, string) {
	if peerID <= 0 {
		return nil, http.StatusBadRequest, "valid peerId is required"
	}
	peer, err := s.db.GetPeerByID(peerID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, http.StatusNotFound, "peer not found"
		}
		return nil, http.StatusInternalServerError, "failed to load peer"
	}
	user := currentUser(r)
	if auth.Role(user.Role) != auth.RoleAdmin && peer.UserID != user.ID {
		return nil, http.StatusForbidden, "permission denied for this peer"
	}
	return peer, http.StatusOK, ""
}

// cleanupUserPeers 作为账号注销默认钩子, 逐个清理被注销用户名下已通过审核的 Peer 在远端节点上的 WG 与 BIRD 配置.
func (s *Server) cleanupUserPeers(ctx context.Context, peers []database.Peer) error {
	for _, p := range peers {
		if !p.IsPassed {
			continue
		}
		node, err := s.db.GetNodeByID(p.NodeID)
		if err != nil {
			continue
		}
		sshCfg, err := s.buildNodeSSHConfig(node)
		if err != nil {
			continue
		}
		if rmErr := s.deployer.RemovePeer(ctx, sshCfg, p.IfName, node.SystemInfo.InitSystem); rmErr != nil {
			postLog.Warning(fmt.Sprintf("failed to remove remote peer during user destroy (peerId=%d if=%s): %v", p.ID, p.IfName, rmErr))
		}
	}
	return nil
}

// handlePeersList 处理 GET /api/v1/peers/list 请求, 普通用户仅可见名下 Peer, 管理员可按节点/ASN/审核状态筛选全局 Peer.
func (s *Server) handlePeersList(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	isAdmin := auth.Role(user.Role) == auth.RoleAdmin

	var nodeID, asn int64
	if raw := strings.TrimSpace(r.URL.Query().Get("nodeId")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "invalid nodeId query parameter")
			return
		}
		nodeID = v
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("asn")); raw != "" {
		cleaned := strings.TrimPrefix(strings.ToUpper(raw), "AS")
		v, err := strconv.ParseInt(cleaned, 10, 64)
		if err != nil || security.ValidateDN42ASN(v) != nil {
			writeError(w, http.StatusBadRequest, "invalid asn query parameter")
			return
		}
		asn = v
	}

	var filterPassed *bool
	if raw := strings.TrimSpace(r.URL.Query().Get("isPassed")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid isPassed query parameter (expected true or false)")
			return
		}
		filterPassed = &parsed
	}

	peers, err := s.db.ListPeers(user.ID, isAdmin, nodeID, asn)
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to list peers: %v", err))
		writeError(w, http.StatusInternalServerError, "failed to load peers")
		return
	}

	nodes, _ := s.db.ListNodes()
	nodeMap := make(map[int64]*database.Node, len(nodes))
	for i := range nodes {
		nodeMap[nodes[i].ID] = &nodes[i]
	}

	userMap := map[int64]string{user.ID: user.Username}
	if isAdmin {
		if users, uErr := s.db.ListUsers(); uErr == nil {
			for _, u := range users {
				userMap[u.ID] = u.Username
			}
		}
	}

	items := make([]map[string]any, 0, len(peers))
	for _, p := range peers {
		if filterPassed != nil && p.IsPassed != *filterPassed {
			continue
		}
		items = append(items, peerView(p, nodeMap[p.NodeID], userMap[p.UserID]))
	}
	writeSuccess(w, "", map[string]any{"peers": items})
}

// handlePeersGetInfo 处理 GET /api/v1/peers/getInfo 请求, 返回单个 Peer 详情与对端/本端隧道参数.
func (s *Server) handlePeersGetInfo(w http.ResponseWriter, r *http.Request) {
	peerID, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("peerId")), 10, 64)
	if err != nil || peerID <= 0 {
		writeError(w, http.StatusBadRequest, "valid peerId query parameter is required")
		return
	}
	peer, statusCode, msg := s.loadAuthorizedPeer(r, peerID)
	if statusCode != http.StatusOK {
		writeError(w, statusCode, msg)
		return
	}
	node, _ := s.db.GetNodeByID(peer.NodeID)
	username := ""
	if owner, uErr := s.db.GetUserByID(peer.UserID); uErr == nil && owner != nil {
		username = owner.Username
	}
	writeSuccess(w, "", map[string]any{"peerInfo": peerView(*peer, node, username)})
}

// handlePeersAdd 处理 POST /api/v1/peers/add 请求, 执行 ASN 归属/Registry/SSRF/冲突校验, 分配端口并原子下发至节点.
func (s *Server) handlePeersAdd(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		NodeID              int64        `json:"nodeId"`
		ASN                 auth.FlexASN `json:"asn"`
		WGEndpoint          string       `json:"wgEndpoint"`
		WGPubKey            string       `json:"wgPubKey"`
		LocalWGPort         *int         `json:"localWgPort"`
		IPv4                string       `json:"ipv4"`
		IPv6                string       `json:"ipv6"`
		LinkLocalIPv6       string       `json:"linkLocalIpv6"`
		PersistentKeepalive *int         `json:"persistentKeepalive"`
		MTU                 *int         `json:"mtu"`
		MPBGP               *bool        `json:"mpBgp"`
		ExtendedNextHop     *bool        `json:"extendedNextHop"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.NodeID <= 0 {
		writeError(w, http.StatusBadRequest, "valid nodeId is required")
		return
	}

	asn := req.ASN.Int64()
	if err := s.VerifyUserASN(r, asn); err != nil {
		if errors.Is(err, auth.ErrASNNotOwned) {
			writeError(w, http.StatusForbidden, "selected ASN is not verified and bound to your account; please verify an ASN first")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.CheckASNInLocalRegistry(s.cfg.UserdataDir, asn); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	node, err := s.db.GetNodeByID(req.NodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}

	req.WGEndpoint = strings.TrimSpace(req.WGEndpoint)
	req.WGPubKey = strings.TrimSpace(req.WGPubKey)
	req.IPv4 = strings.TrimSpace(req.IPv4)
	req.IPv6 = strings.TrimSpace(req.IPv6)
	req.LinkLocalIPv6 = strings.TrimSpace(req.LinkLocalIPv6)

	selfIPs := []string{node.DefaultPublicAddress, node.PublicIPv4, node.PublicIPv6, node.SSHHost, node.LocalDN42IPv4, node.LocalDN42IPv6}
	if err := security.ValidateWGEndpoint(req.WGEndpoint, selfIPs); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.ValidateWGKey("wgPubKey", req.WGPubKey); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.IPv4 == "" && req.IPv6 == "" && req.LinkLocalIPv6 == "" {
		writeError(w, http.StatusBadRequest, "at least one of ipv4, ipv6, or linkLocalIpv6 is required")
		return
	}
	if req.IPv4 != "" {
		if err := security.ValidateDN42IPv4("ipv4", req.IPv4); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.IPv6 != "" {
		if err := security.ValidateDN42IPv6("ipv6", req.IPv6); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if req.LinkLocalIPv6 != "" {
		if err := security.ValidateLinkLocalIPv6("linkLocalIpv6", req.LinkLocalIPv6); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	persistentKeepalive := 25
	if req.PersistentKeepalive != nil {
		if *req.PersistentKeepalive < 0 || *req.PersistentKeepalive > 65535 {
			writeError(w, http.StatusBadRequest, "persistentKeepalive must be between 0 and 65535")
			return
		}
		persistentKeepalive = *req.PersistentKeepalive
	}

	mtu := 1420
	if req.MTU != nil {
		if err := security.ValidateWGMTU(*req.MTU); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		mtu = *req.MTU
	}

	mpBGP := true
	if req.MPBGP != nil {
		mpBGP = *req.MPBGP
	}
	extNextHop := true
	if req.ExtendedNextHop != nil {
		extNextHop = *req.ExtendedNextHop
	}

	isAdmin := auth.Role(user.Role) == auth.RoleAdmin
	customPort := 0
	if req.LocalWGPort != nil && *req.LocalWGPort != 0 {
		if !isAdmin {
			writeError(w, http.StatusForbidden, "only administrators can specify a custom WireGuard listen port")
			return
		}
		if *req.LocalWGPort < 1 || *req.LocalWGPort > 65535 {
			writeError(w, http.StatusBadRequest, "localWgPort must be between 1 and 65535")
			return
		}
		customPort = *req.LocalWGPort
	}

	peerOwnerID := user.ID
	if isAdmin {
		peerOwnerID = s.resolvePeerOwnerID(asn, user.ID)
	}

	created, err := s.db.CreatePeer(&database.Peer{
		UserID:              peerOwnerID,
		NodeID:              node.ID,
		ASN:                 asn,
		LocalWGPort:         customPort,
		PeerWGEndpoint:      req.WGEndpoint,
		PeerWGPubKey:        req.WGPubKey,
		PeerIPv4:            req.IPv4,
		PeerIPv6:            req.IPv6,
		PeerLinkLocal:       req.LinkLocalIPv6,
		PersistentKeepalive: persistentKeepalive,
		MTU:                 mtu,
		MPBGP:               mpBGP,
		ExtendedNextHop:     extNextHop,
		IsPassed:            isAdmin,
	})
	if err != nil {
		switch {
		case errors.Is(err, database.ErrAlreadyExists):
			writeError(w, http.StatusConflict, "peer for this ASN already exists on the selected node")
		case errors.Is(err, database.ErrPeerConflict):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, database.ErrNodeUnavailable), errors.Is(err, database.ErrNodeFull), errors.Is(err, database.ErrPortExhausted), errors.Is(err, database.ErrPortInUse):
			writeError(w, http.StatusConflict, err.Error())
		default:
			postLog.Error(fmt.Sprintf("failed to create peer record: %v", err))
			writeError(w, http.StatusInternalServerError, "failed to create peer")
		}
		return
	}

	// 普通用户的外部 Peer 申请仅写入数据库等待管理员审核, 禁止立即下发至节点配置文件.
	if !created.IsPassed {
		s.recordAudit(user.ID, "peer.create", "peer", created.ID, true,
			fmt.Sprintf("node=%s asn=%d port=%d deployStatus=awaiting_pass", node.Name, created.ASN, created.LocalWGPort))
		postLog.Info(fmt.Sprintf("peer request submitted (awaiting pass): id=%d node=%s asn=%d port=%d", created.ID, node.Name, created.ASN, created.LocalWGPort))
		s.notifyAdminNewPeerRequest(user, node, created)

		writeSuccess(w, "peer request submitted, awaiting administrator approval", map[string]any{
			"peerId":        created.ID,
			"ifName":        created.IfName,
			"allocatedPort": created.LocalWGPort,
			"isPassed":      false,
			"status":        created.Status,
			"localTunnelIp": map[string]string{
				"ipv4":      node.LocalDN42IPv4,
				"ipv6":      node.LocalDN42IPv6,
				"linkLocal": node.LocalLinkLocal,
			},
			"deployStatus":    "awaiting_pass",
			"birdCheckOutput": "",
		})
		return
	}

	sshCfg, cfgErr := s.buildNodeSSHConfig(node)
	if cfgErr != nil {
		if _, delErr := s.db.DeletePeer(created.ID); delErr != nil {
			postLog.Error(fmt.Sprintf("failed to rollback peer %d after SSH config error: %v", created.ID, delErr))
		}
		s.recordAudit(user.ID, "peer.create", "peer", created.ID, false,
			fmt.Sprintf("node=%s asn=%d port=%d err=%v", node.Name, created.ASN, created.LocalWGPort, cfgErr))
		postLog.Error(fmt.Sprintf("peer creation rolled back (ssh config error): id=%d node=%s asn=%d port=%d err=%v",
			created.ID, node.Name, created.ASN, created.LocalWGPort, cfgErr))
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("failed to prepare node SSH config: %v", cfgErr))
		return
	}

	deployCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	depRes, depErr := s.deployer.DeployPeer(deployCtx, sshCfg, node, created)
	cancel()
	deployStatus := "deployed"
	birdOutput := ""
	if depRes != nil {
		deployStatus = depRes.DeployStatus
		birdOutput = depRes.BirdCheckOutput
	}
	if depErr != nil {
		if _, delErr := s.db.DeletePeer(created.ID); delErr != nil {
			postLog.Error(fmt.Sprintf("failed to rollback peer %d after remote deploy failure: %v", created.ID, delErr))
		}
		errDetail := depErr.Error()
		if birdOutput != "" && !strings.Contains(errDetail, birdOutput) {
			errDetail = fmt.Sprintf("%s (%s)", errDetail, birdOutput)
		}
		s.recordAudit(user.ID, "peer.create", "peer", created.ID, false,
			fmt.Sprintf("node=%s asn=%d port=%d err=%s", node.Name, created.ASN, created.LocalWGPort, errDetail))
		postLog.Error(fmt.Sprintf("peer creation rolled back after remote deploy failure: id=%d node=%s asn=%d port=%d err=%s",
			created.ID, node.Name, created.ASN, created.LocalWGPort, errDetail))
		writeErrorData(w, http.StatusBadGateway, fmt.Sprintf("failed to deploy peer to node %s: %s", node.Name, errDetail), map[string]any{
			"deployStatus":    "error",
			"birdCheckOutput": birdOutput,
		})
		return
	}

	s.recordAudit(user.ID, "peer.create", "peer", created.ID, true,
		fmt.Sprintf("node=%s asn=%d owner=%d port=%d deployStatus=%s", node.Name, created.ASN, created.UserID, created.LocalWGPort, deployStatus))
	postLog.Info(fmt.Sprintf("peer created: id=%d node=%s asn=%d owner=%d port=%d status=%s", created.ID, node.Name, created.ASN, created.UserID, created.LocalWGPort, deployStatus))

	writeSuccess(w, "peer created", map[string]any{
		"peerId":        created.ID,
		"userId":        created.UserID,
		"ifName":        created.IfName,
		"allocatedPort": created.LocalWGPort,
		"isPassed":      true,
		"status":        created.Status,
		"localTunnelIp": map[string]string{
			"ipv4":      node.LocalDN42IPv4,
			"ipv6":      node.LocalDN42IPv6,
			"linkLocal": node.LocalLinkLocal,
		},
		"deployStatus":    deployStatus,
		"birdCheckOutput": birdOutput,
	})
}

// handlePeersEdit 处理 PUT /api/v1/peers/edit 请求, 校验更新参数并热重载远程节点配置.
func (s *Server) handlePeersEdit(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		PeerID              int64   `json:"peerId"`
		LocalWGPort         *int    `json:"localWgPort"`
		WGEndpoint          *string `json:"wgEndpoint"`
		WGPubKey            *string `json:"wgPubKey"`
		IPv4                *string `json:"ipv4"`
		IPv6                *string `json:"ipv6"`
		LinkLocalIPv6       *string `json:"linkLocalIpv6"`
		PersistentKeepalive *int    `json:"persistentKeepalive"`
		MTU                 *int    `json:"mtu"`
		MPBGP               *bool   `json:"mpBgp"`
		ExtendedNextHop     *bool   `json:"extendedNextHop"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	existing, statusCode, msg := s.loadAuthorizedPeer(r, req.PeerID)
	if statusCode != http.StatusOK {
		writeError(w, statusCode, msg)
		return
	}
	node, err := s.db.GetNodeByID(existing.NodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load peer node")
		return
	}

	updated := *existing
	if req.LocalWGPort != nil && *req.LocalWGPort != existing.LocalWGPort {
		if auth.Role(user.Role) != auth.RoleAdmin {
			writeError(w, http.StatusForbidden, "only administrators can change WireGuard listen port")
			return
		}
		if *req.LocalWGPort < 1 || *req.LocalWGPort > 65535 {
			writeError(w, http.StatusBadRequest, "localWgPort must be between 1 and 65535")
			return
		}
		updated.LocalWGPort = *req.LocalWGPort
	}
	selfIPs := []string{node.DefaultPublicAddress, node.PublicIPv4, node.PublicIPv6, node.SSHHost, node.LocalDN42IPv4, node.LocalDN42IPv6}
	if req.WGEndpoint != nil {
		v := strings.TrimSpace(*req.WGEndpoint)
		if err := security.ValidateWGEndpoint(v, selfIPs); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.PeerWGEndpoint = v
	}
	if req.WGPubKey != nil {
		v := strings.TrimSpace(*req.WGPubKey)
		if err := security.ValidateWGKey("wgPubKey", v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.PeerWGPubKey = v
	}
	if req.IPv4 != nil {
		v := strings.TrimSpace(*req.IPv4)
		if v != "" {
			if err := security.ValidateDN42IPv4("ipv4", v); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		updated.PeerIPv4 = v
	}
	if req.IPv6 != nil {
		v := strings.TrimSpace(*req.IPv6)
		if v != "" {
			if err := security.ValidateDN42IPv6("ipv6", v); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		updated.PeerIPv6 = v
	}
	if req.LinkLocalIPv6 != nil {
		v := strings.TrimSpace(*req.LinkLocalIPv6)
		if v != "" {
			if err := security.ValidateLinkLocalIPv6("linkLocalIpv6", v); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		updated.PeerLinkLocal = v
	}
	if req.PersistentKeepalive != nil {
		if *req.PersistentKeepalive < 0 || *req.PersistentKeepalive > 65535 {
			writeError(w, http.StatusBadRequest, "persistentKeepalive must be between 0 and 65535")
			return
		}
		updated.PersistentKeepalive = *req.PersistentKeepalive
	}
	if req.MTU != nil {
		if err := security.ValidateWGMTU(*req.MTU); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.MTU = *req.MTU
	}
	if req.MPBGP != nil {
		updated.MPBGP = *req.MPBGP
	}
	if req.ExtendedNextHop != nil {
		updated.ExtendedNextHop = *req.ExtendedNextHop
	}
	if updated.PeerIPv4 == "" && updated.PeerIPv6 == "" && updated.PeerLinkLocal == "" {
		writeError(w, http.StatusBadRequest, "at least one of ipv4, ipv6, or linkLocalIpv6 is required")
		return
	}

	if err := s.db.UpdatePeer(&updated); err != nil {
		if errors.Is(err, database.ErrPeerConflict) || errors.Is(err, database.ErrPortInUse) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update peer")
		return
	}

	deployStatus := "awaiting_pass"
	if updated.IsPassed {
		deployStatus = "skipped_suspended"
		if updated.Status != "suspended" {
			sshCfg, cfgErr := s.buildNodeSSHConfig(node)
			if cfgErr != nil {
				deployStatus = "error"
			} else {
				ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
				depRes, depErr := s.deployer.DeployPeer(ctx, sshCfg, node, &updated)
				cancel()
				if depErr != nil {
					deployStatus = "error"
					_, _ = s.db.UpdatePeerStatus(updated.ID, "error")
				} else if depRes != nil {
					deployStatus = depRes.DeployStatus
					if updated.Status == "error" {
						_, _ = s.db.UpdatePeerStatus(updated.ID, "active")
					}
				}
			}
		}
	}

	s.recordAudit(user.ID, "peer.edit", "peer", updated.ID, deployStatus != "error", fmt.Sprintf("deployStatus=%s", deployStatus))
	writeSuccess(w, "peer updated", map[string]any{"deployStatus": deployStatus, "isPassed": updated.IsPassed})
}

// handlePeersDelete 处理 DELETE /api/v1/peers/delete 请求, 清理远程 WG/BIRD 配置并删除数据库记录.
func (s *Server) handlePeersDelete(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var peerID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("peerId")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v <= 0 {
			writeError(w, http.StatusBadRequest, "invalid peerId query parameter")
			return
		}
		peerID = v
	} else {
		var req struct {
			PeerID int64 `json:"peerId"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		peerID = req.PeerID
	}

	peer, statusCode, msg := s.loadAuthorizedPeer(r, peerID)
	if statusCode != http.StatusOK {
		writeError(w, statusCode, msg)
		return
	}

	if peer.IsPassed {
		if node, err := s.db.GetNodeByID(peer.NodeID); err == nil {
			if sshCfg, cErr := s.buildNodeSSHConfig(node); cErr == nil {
				ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
				if rmErr := s.deployer.RemovePeer(ctx, sshCfg, peer.IfName, node.SystemInfo.InitSystem); rmErr != nil {
					postLog.Warning(fmt.Sprintf("failed to remove remote peer config (peerId=%d if=%s): %v", peer.ID, peer.IfName, rmErr))
				}
				cancel()
			}
		}
	}

	if _, err := s.db.DeletePeer(peer.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete peer")
		return
	}

	s.recordAudit(user.ID, "peer.delete", "peer", peer.ID, true, fmt.Sprintf("asn=%d if=%s", peer.ASN, peer.IfName))
	postLog.Info(fmt.Sprintf("peer deleted: id=%d asn=%d if=%s", peer.ID, peer.ASN, peer.IfName))
	writeSuccess(w, "peer deleted", nil)
}

// handlePeersSync 处理 POST /api/v1/peers/sync 请求, 强制重新渲染并原子下发该 Peer 配置到远程节点.
func (s *Server) handlePeersSync(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		PeerID int64 `json:"peerId"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	peer, statusCode, msg := s.loadAuthorizedPeer(r, req.PeerID)
	if statusCode != http.StatusOK {
		writeError(w, statusCode, msg)
		return
	}
	if !peer.IsPassed {
		writeError(w, http.StatusConflict, "peer is awaiting administrator approval and cannot be synced until passed")
		return
	}
	if peer.Status == "suspended" {
		writeError(w, http.StatusConflict, "suspended peer cannot be synced until re-enabled by an administrator")
		return
	}
	node, err := s.db.GetNodeByID(peer.NodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}
	sshCfg, err := s.buildNodeSSHConfig(node)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	depRes, depErr := s.deployer.DeployPeer(ctx, sshCfg, node, peer)
	cancel()
	if depErr != nil {
		_, _ = s.db.UpdatePeerStatus(peer.ID, "error")
		s.recordAudit(user.ID, "ssh.deploy", "peer", peer.ID, false, depErr.Error())
		writeError(w, http.StatusBadGateway, fmt.Sprintf("peer sync failed: %v", depErr))
		return
	}

	if peer.Status == "error" {
		_, _ = s.db.UpdatePeerStatus(peer.ID, "active")
	}
	s.recordAudit(user.ID, "ssh.deploy", "peer", peer.ID, true, depRes.BirdCheckOutput)
	writeSuccess(w, "peer synced", depRes)
}

// handlePeersPass 处理 POST /api/v1/peers/pass 管理员请求, 手动审核通过待审 Peer 并将其写入远端节点配置.
func (s *Server) handlePeersPass(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		PeerID int64 `json:"peerId"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.PeerID <= 0 {
		writeError(w, http.StatusBadRequest, "valid peerId is required")
		return
	}

	peer, err := s.db.GetPeerByID(req.PeerID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "peer not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load peer")
		return
	}
	if peer.IsPassed {
		writeError(w, http.StatusConflict, "peer has already been passed")
		return
	}

	node, err := s.db.GetNodeByID(peer.NodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}

	newPort, err := s.db.SetPeerPassed(peer.ID, true)
	if err != nil {
		if errors.Is(err, database.ErrPortExhausted) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to approve peer")
		return
	}
	peer.IsPassed = true
	peer.Status = "active"
	peer.LocalWGPort = newPort

	sshCfg, cfgErr := s.buildNodeSSHConfig(node)
	if cfgErr != nil {
		if _, revErr := s.db.SetPeerPassed(peer.ID, false); revErr != nil {
			postLog.Error(fmt.Sprintf("failed to rollback peer %d pass status after SSH config error: %v", peer.ID, revErr))
		}
		s.recordAudit(user.ID, "peer.pass", "peer", peer.ID, false,
			fmt.Sprintf("node=%s asn=%d port=%d err=%v", node.Name, peer.ASN, peer.LocalWGPort, cfgErr))
		postLog.Error(fmt.Sprintf("peer pass rolled back (ssh config error): operator=%d peerId=%d node=%s asn=%d err=%v",
			user.ID, peer.ID, node.Name, peer.ASN, cfgErr))
		writeError(w, http.StatusInternalServerError, fmt.Sprintf("failed to prepare node SSH config: %v", cfgErr))
		return
	}

	deployCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	depRes, depErr := s.deployer.DeployPeer(deployCtx, sshCfg, node, peer)
	cancel()
	deployStatus := "deployed"
	birdOutput := ""
	if depRes != nil {
		deployStatus = depRes.DeployStatus
		birdOutput = depRes.BirdCheckOutput
	}
	if depErr != nil {
		if _, revErr := s.db.SetPeerPassed(peer.ID, false); revErr != nil {
			postLog.Error(fmt.Sprintf("failed to rollback peer %d pass status after deploy failure: %v", peer.ID, revErr))
		}
		errDetail := depErr.Error()
		if birdOutput != "" && !strings.Contains(errDetail, birdOutput) {
			errDetail = fmt.Sprintf("%s (%s)", errDetail, birdOutput)
		}
		s.recordAudit(user.ID, "peer.pass", "peer", peer.ID, false,
			fmt.Sprintf("node=%s asn=%d port=%d err=%s", node.Name, peer.ASN, peer.LocalWGPort, errDetail))
		postLog.Error(fmt.Sprintf("peer pass rolled back after remote deploy failure: operator=%d peerId=%d node=%s asn=%d port=%d err=%s",
			user.ID, peer.ID, node.Name, peer.ASN, peer.LocalWGPort, errDetail))
		writeErrorData(w, http.StatusBadGateway, fmt.Sprintf("failed to deploy peer to node %s: %s", node.Name, errDetail), map[string]any{
			"deployStatus":    "error",
			"birdCheckOutput": birdOutput,
		})
		return
	}

	s.recordAudit(user.ID, "peer.pass", "peer", peer.ID, true,
		fmt.Sprintf("node=%s asn=%d port=%d deployStatus=%s", node.Name, peer.ASN, peer.LocalWGPort, deployStatus))
	postLog.Info(fmt.Sprintf("peer passed by admin: operator=%d peerId=%d node=%s asn=%d port=%d deployStatus=%s",
		user.ID, peer.ID, node.Name, peer.ASN, peer.LocalWGPort, deployStatus))

	writeSuccess(w, "peer approved and deployed", map[string]any{
		"peerId":          peer.ID,
		"isPassed":        true,
		"status":          peer.Status,
		"allocatedPort":   peer.LocalWGPort,
		"deployStatus":    deployStatus,
		"birdCheckOutput": birdOutput,
	})
}

// handlePeersToggle 处理 POST /api/v1/peers/toggle 管理员请求, 启用 (active) 或挂起 (suspended) 指定已审核通过的 Peer.
func (s *Server) handlePeersToggle(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		PeerID int64  `json:"peerId"`
		Action string `json:"action"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.PeerID <= 0 {
		writeError(w, http.StatusBadRequest, "valid peerId is required")
		return
	}

	targetStatus := strings.ToLower(strings.TrimSpace(req.Action))
	switch targetStatus {
	case "active", "enable":
		targetStatus = "active"
	case "suspended", "suspend", "disable":
		targetStatus = "suspended"
	default:
		writeError(w, http.StatusBadRequest, "action must be active or suspended")
		return
	}

	peer, err := s.db.GetPeerByID(req.PeerID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "peer not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load peer")
		return
	}
	if !peer.IsPassed {
		writeError(w, http.StatusConflict, "peer is awaiting administrator approval and must be passed before toggling")
		return
	}
	node, err := s.db.GetNodeByID(peer.NodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}

	newPort, err := s.db.UpdatePeerStatus(peer.ID, targetStatus)
	if err != nil {
		if errors.Is(err, database.ErrPortExhausted) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to toggle peer status")
		return
	}
	peer.Status = targetStatus
	peer.LocalWGPort = newPort

	if sshCfg, cErr := s.buildNodeSSHConfig(node); cErr == nil {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		if targetStatus == "suspended" {
			_ = s.deployer.RemovePeer(ctx, sshCfg, peer.IfName, node.SystemInfo.InitSystem)
		} else {
			if _, depErr := s.deployer.DeployPeer(ctx, sshCfg, node, peer); depErr != nil {
				postLog.Warning(fmt.Sprintf("re-enabled peer %d but remote deploy failed: %v", peer.ID, depErr))
			}
		}
		cancel()
	}

	s.recordAudit(user.ID, "peer.toggle", "peer", peer.ID, true, fmt.Sprintf("status=%s port=%d", targetStatus, newPort))
	writeSuccess(w, "peer status updated", map[string]any{
		"status":        targetStatus,
		"allocatedPort": newPort,
	})
}

// notifyAdminNewPeerRequest 在启用了 SMTP 新 Peer 申请通知时异步向管理员目标邮箱发送提醒邮件.
func (s *Server) notifyAdminNewPeerRequest(applicant *database.User, node *database.Node, peer *database.Peer) {
	targetEmail, enabled := s.mailer.CanNotifyNewPeerRequest()
	if !enabled {
		return
	}
	info := email.NewPeerRequestNotification{
		PeerID:              peer.ID,
		Username:            applicant.Username,
		ASN:                 peer.ASN,
		NodeName:            node.Name,
		NodeRegion:          node.Region,
		IfName:              peer.IfName,
		LocalWGPort:         peer.LocalWGPort,
		WGEndpoint:          peer.PeerWGEndpoint,
		WGPubKey:            peer.PeerWGPubKey,
		PeerIPv4:            peer.PeerIPv4,
		PeerIPv6:            peer.PeerIPv6,
		PeerLinkLocal:       peer.PeerLinkLocal,
		MTU:                 peer.MTU,
		PersistentKeepalive: peer.PersistentKeepalive,
		MPBGP:               peer.MPBGP,
		ExtendedNextHop:     peer.ExtendedNextHop,
		CreatedAt:           peer.CreatedAt,
	}
	siteName := s.siteName()
	baseURL := s.cfg.GetBaseURL()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := s.mailer.SendNewPeerRequestNotification(ctx, targetEmail, info, siteName, baseURL); err != nil {
			postLog.Warning(fmt.Sprintf("failed to send new peer request notification email (peerId=%d to=%s): %v", info.PeerID, targetEmail, err))
			return
		}
		postLog.Info(fmt.Sprintf("sent new peer request notification email: peerId=%d asn=%d to=%s", info.PeerID, info.ASN, targetEmail))
	}()
}

// handlePeersGenerateConfig 处理 GET /api/v1/peers/generateConfig 请求, 生成对端 BIRD 2 / FRR / OpenBGPD 配置模板.
func (s *Server) handlePeersGenerateConfig(w http.ResponseWriter, r *http.Request) {
	peerID, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("peerId")), 10, 64)
	if err != nil || peerID <= 0 {
		writeError(w, http.StatusBadRequest, "valid peerId query parameter is required")
		return
	}
	routerType := strings.TrimSpace(r.URL.Query().Get("routerType"))
	if routerType == "" {
		routerType = "bird2"
	}

	peer, statusCode, msg := s.loadAuthorizedPeer(r, peerID)
	if statusCode != http.StatusOK {
		writeError(w, statusCode, msg)
		return
	}
	node, err := s.db.GetNodeByID(peer.NodeID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}

	res, err := deployer.GenerateClientConfig(node, peer, routerType)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeSuccess(w, "", res)
}

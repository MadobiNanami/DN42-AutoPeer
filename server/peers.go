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
	"autopeer/postLog"
	"autopeer/security"
)

// peerView 返回给前端的标准化 Peer 详情视图.
func peerView(p database.Peer, node *database.Node) map[string]any {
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
		"mpBgp":               p.MPBGP,
		"extendedNextHop":     p.ExtendedNextHop,
		"status":              p.Status,
		"lastActiveAt":        p.LastActiveAt.UTC().Format(time.RFC3339),
		"createdAt":           p.CreatedAt.UTC().Format(time.RFC3339),
		"updatedAt":           p.UpdatedAt.UTC().Format(time.RFC3339),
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

// cleanupUserPeers 作为账号注销默认钩子, 逐个清理被注销用户名下 Peer 在远端节点上的 WG 与 BIRD 配置.
func (s *Server) cleanupUserPeers(ctx context.Context, peers []database.Peer) error {
	for _, p := range peers {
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

// handlePeersList 处理 GET /api/v1/peers/list 请求, 普通用户仅可见名下 Peer, 管理员可按节点/ASN 筛选全局 Peer.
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

	items := make([]map[string]any, 0, len(peers))
	for _, p := range peers {
		items = append(items, peerView(p, nodeMap[p.NodeID]))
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
	writeSuccess(w, "", map[string]any{"peerInfo": peerView(*peer, node)})
}

// handlePeersAdd 处理 POST /api/v1/peers/add 请求, 执行 ASN 归属/Registry/SSRF/冲突校验, 分配端口并原子下发至节点.
func (s *Server) handlePeersAdd(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		NodeID              int64        `json:"nodeId"`
		ASN                 auth.FlexASN `json:"asn"`
		WGEndpoint          string       `json:"wgEndpoint"`
		WGPubKey            string       `json:"wgPubKey"`
		IPv4                string       `json:"ipv4"`
		IPv6                string       `json:"ipv6"`
		LinkLocalIPv6       string       `json:"linkLocalIpv6"`
		PersistentKeepalive *int         `json:"persistentKeepalive"`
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
			writeError(w, http.StatusForbidden, err.Error())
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

	selfIPs := []string{node.PublicIPv4, node.PublicIPv6, node.SSHHost, node.LocalDN42IPv4, node.LocalDN42IPv6}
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

	mpBGP := true
	if req.MPBGP != nil {
		mpBGP = *req.MPBGP
	}
	extNextHop := true
	if req.ExtendedNextHop != nil {
		extNextHop = *req.ExtendedNextHop
	}

	created, err := s.db.CreatePeer(&database.Peer{
		UserID:              user.ID,
		NodeID:              node.ID,
		ASN:                 asn,
		PeerWGEndpoint:      req.WGEndpoint,
		PeerWGPubKey:        req.WGPubKey,
		PeerIPv4:            req.IPv4,
		PeerIPv6:            req.IPv6,
		PeerLinkLocal:       req.LinkLocalIPv6,
		PersistentKeepalive: persistentKeepalive,
		MPBGP:               mpBGP,
		ExtendedNextHop:     extNextHop,
	})
	if err != nil {
		switch {
		case errors.Is(err, database.ErrAlreadyExists):
			writeError(w, http.StatusConflict, "peer for this ASN already exists on the selected node")
		case errors.Is(err, database.ErrPeerConflict):
			writeError(w, http.StatusConflict, err.Error())
		case errors.Is(err, database.ErrNodeUnavailable), errors.Is(err, database.ErrNodeFull), errors.Is(err, database.ErrPortExhausted):
			writeError(w, http.StatusConflict, err.Error())
		default:
			postLog.Error(fmt.Sprintf("failed to create peer record: %v", err))
			writeError(w, http.StatusInternalServerError, "failed to create peer")
		}
		return
	}

	deployStatus := "deployed"
	birdOutput := ""
	sshCfg, cfgErr := s.buildNodeSSHConfig(node)
	if cfgErr != nil {
		deployStatus = "error"
		birdOutput = cfgErr.Error()
		_, _ = s.db.UpdatePeerStatus(created.ID, "error")
	} else {
		deployCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		depRes, depErr := s.deployer.DeployPeer(deployCtx, sshCfg, node, created)
		cancel()
		if depRes != nil {
			deployStatus = depRes.DeployStatus
			birdOutput = depRes.BirdCheckOutput
		}
		if depErr != nil {
			deployStatus = "error"
			_, _ = s.db.UpdatePeerStatus(created.ID, "error")
			postLog.Warning(fmt.Sprintf("peer created (id=%d asn=%d) but remote deploy failed: %v", created.ID, created.ASN, depErr))
		}
	}

	s.recordAudit(user.ID, "peer.create", "peer", created.ID, deployStatus == "deployed",
		fmt.Sprintf("node=%s asn=%d port=%d deployStatus=%s", node.Name, created.ASN, created.LocalWGPort, deployStatus))
	postLog.Info(fmt.Sprintf("peer created: id=%d node=%s asn=%d port=%d status=%s", created.ID, node.Name, created.ASN, created.LocalWGPort, deployStatus))

	writeSuccess(w, "peer created", map[string]any{
		"peerId":        created.ID,
		"ifName":        created.IfName,
		"allocatedPort": created.LocalWGPort,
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
		WGEndpoint          *string `json:"wgEndpoint"`
		WGPubKey            *string `json:"wgPubKey"`
		IPv4                *string `json:"ipv4"`
		IPv6                *string `json:"ipv6"`
		LinkLocalIPv6       *string `json:"linkLocalIpv6"`
		PersistentKeepalive *int    `json:"persistentKeepalive"`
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
	selfIPs := []string{node.PublicIPv4, node.PublicIPv6, node.SSHHost, node.LocalDN42IPv4, node.LocalDN42IPv6}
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
		if errors.Is(err, database.ErrPeerConflict) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update peer")
		return
	}

	deployStatus := "skipped_suspended"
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

	s.recordAudit(user.ID, "peer.edit", "peer", updated.ID, deployStatus != "error", fmt.Sprintf("deployStatus=%s", deployStatus))
	writeSuccess(w, "peer updated", map[string]any{"deployStatus": deployStatus})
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

	if node, err := s.db.GetNodeByID(peer.NodeID); err == nil {
		if sshCfg, cErr := s.buildNodeSSHConfig(node); cErr == nil {
			ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
			if rmErr := s.deployer.RemovePeer(ctx, sshCfg, peer.IfName, node.SystemInfo.InitSystem); rmErr != nil {
				postLog.Warning(fmt.Sprintf("failed to remove remote peer config (peerId=%d if=%s): %v", peer.ID, peer.IfName, rmErr))
			}
			cancel()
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

// handlePeersToggle 处理 POST /api/v1/peers/toggle 管理员请求, 启用 (active) 或挂起 (suspended) 指定 Peer.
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

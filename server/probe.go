// 本文件实现 /api/v1/probe/* 探针指标查询 (节点、Peer BGP、WireGuard 隧道) 与受限 Looking Glass 排障端点.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"autopeer/auth"
	"autopeer/database"
	"autopeer/deployer"
)

// handleProbeNodes 处理 GET /api/v1/probe/nodes 公开请求, 返回全部节点的最新探针指标快照.
func (s *Server) handleProbeNodes(w http.ResponseWriter, _ *http.Request) {
	nodes, err := s.db.ListNodes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load nodes")
		return
	}
	snaps, err := s.db.ListProbeSnapshots("node")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load node probe snapshots")
		return
	}
	snapByID := make(map[int64]database.ProbeSnapshot, len(snaps))
	for _, sn := range snaps {
		snapByID[sn.TargetID] = sn
	}

	metrics := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		entry := map[string]any{
			"nodeId":    n.ID,
			"name":      n.Name,
			"region":    n.Region,
			"status":    n.Status,
			"peerCount": n.PeerCount,
			"maxPeers":  n.MaxPeers,
			"isUp":      false,
			"latencyMs": 0,
			"updatedAt": "",
		}
		if sn, ok := snapByID[n.ID]; ok {
			entry["isUp"] = sn.IsUp
			entry["latencyMs"] = sn.LatencyMs
			entry["updatedAt"] = sn.UpdatedAt.UTC().Format(time.RFC3339)
			var sysMetrics deployer.NodeSystemMetrics
			if json.Unmarshal([]byte(sn.RawDetail), &sysMetrics) == nil {
				entry["load1"] = sysMetrics.Load1
				entry["load5"] = sysMetrics.Load5
				entry["load15"] = sysMetrics.Load15
				entry["memTotalMb"] = sysMetrics.MemTotalMB
				entry["memUsedMb"] = sysMetrics.MemUsedMB
				entry["uptimeSec"] = sysMetrics.UptimeSec
			} else {
				entry["error"] = sn.RawDetail
			}
		}
		metrics = append(metrics, entry)
	}
	writeSuccess(w, "", map[string]any{"metrics": metrics})
}

// filterScopedPeers 根据当前用户权限及可选 peerId 查询允许查看的 Peer 列表.
func (s *Server) filterScopedPeers(r *http.Request) ([]database.Peer, int, string) {
	user := currentUser(r)
	isAdmin := auth.Role(user.Role) == auth.RoleAdmin
	if raw := strings.TrimSpace(r.URL.Query().Get("peerId")); raw != "" {
		pid, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || pid <= 0 {
			return nil, http.StatusBadRequest, "invalid peerId query parameter"
		}
		peer, code, msg := s.loadAuthorizedPeer(r, pid)
		if code != http.StatusOK {
			return nil, code, msg
		}
		return []database.Peer{*peer}, http.StatusOK, ""
	}
	peers, err := s.db.ListPeers(user.ID, isAdmin, 0, 0)
	if err != nil {
		return nil, http.StatusInternalServerError, "failed to load peers"
	}
	return peers, http.StatusOK, ""
}

// loadProbeNodeMap 查询全部节点并构建按节点 ID 索引的查找表, 用于在探针会话响应中附带节点名称与地区.
func (s *Server) loadProbeNodeMap() map[int64]database.Node {
	nodes, err := s.db.ListNodes()
	if err != nil {
		return map[int64]database.Node{}
	}
	nodeByID := make(map[int64]database.Node, len(nodes))
	for _, n := range nodes {
		nodeByID[n.ID] = n
	}
	return nodeByID
}

// handleProbePeers 处理 GET /api/v1/probe/peers 请求, 返回用户名下 Peer 的实时 BGP 会话状态与收发前缀数.
func (s *Server) handleProbePeers(w http.ResponseWriter, r *http.Request) {
	peers, code, msg := s.filterScopedPeers(r)
	if code != http.StatusOK {
		writeError(w, code, msg)
		return
	}
	snaps, err := s.db.ListProbeSnapshots("peer")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load peer probe snapshots")
		return
	}
	snapByID := make(map[int64]database.ProbeSnapshot, len(snaps))
	for _, sn := range snaps {
		snapByID[sn.TargetID] = sn
	}
	nodeByID := s.loadProbeNodeMap()

	sessions := make([]map[string]any, 0, len(peers))
	for _, p := range peers {
		if !p.IsPassed {
			continue
		}
		node := nodeByID[p.NodeID]
		item := map[string]any{
			"peerId":     p.ID,
			"nodeId":     p.NodeID,
			"nodeName":   node.Name,
			"nodeRegion": node.Region,
			"asn":        p.ASN,
			"ifName":     p.IfName,
			"isUp":       false,
			"state":      "Unknown",
			"since":      "",
			"lastError":  "",
			"imported":   0,
			"exported":   0,
			"updatedAt":  "",
		}
		if sn, ok := snapByID[p.ID]; ok {
			item["isUp"] = sn.IsUp
			if sn.BGPState != "" {
				item["state"] = sn.BGPState
			}
			item["imported"] = sn.BGPImported
			item["exported"] = sn.BGPExported
			item["updatedAt"] = sn.UpdatedAt.UTC().Format(time.RFC3339)
			var meta struct {
				Since     string `json:"since"`
				LastError string `json:"lastError"`
			}
			if json.Unmarshal([]byte(sn.RawDetail), &meta) == nil {
				item["since"] = meta.Since
				item["lastError"] = meta.LastError
			}
		}
		sessions = append(sessions, item)
	}
	writeSuccess(w, "", map[string]any{"bgpSessions": sessions})
}

// handleProbeWireGuard 处理 GET /api/v1/probe/wireguard 请求, 返回用户名下 Peer 的实时 WG 握手与流量统计.
func (s *Server) handleProbeWireGuard(w http.ResponseWriter, r *http.Request) {
	peers, code, msg := s.filterScopedPeers(r)
	if code != http.StatusOK {
		writeError(w, code, msg)
		return
	}
	snaps, err := s.db.ListProbeSnapshots("wg")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load wireguard probe snapshots")
		return
	}
	snapByID := make(map[int64]database.ProbeSnapshot, len(snaps))
	for _, sn := range snaps {
		snapByID[sn.TargetID] = sn
	}
	nodeByID := s.loadProbeNodeMap()

	tunnels := make([]map[string]any, 0, len(peers))
	for _, p := range peers {
		if !p.IsPassed {
			continue
		}
		node := nodeByID[p.NodeID]
		item := map[string]any{
			"peerId":          p.ID,
			"nodeId":          p.NodeID,
			"nodeName":        node.Name,
			"nodeRegion":      node.Region,
			"asn":             p.ASN,
			"ifName":          p.IfName,
			"isUp":            false,
			"latestHandshake": "",
			"rxBytes":         int64(0),
			"txBytes":         int64(0),
			"endpoint":        p.PeerWGEndpoint,
			"updatedAt":       "",
		}
		if sn, ok := snapByID[p.ID]; ok {
			item["isUp"] = sn.IsUp
			item["rxBytes"] = sn.WGRXBytes
			item["txBytes"] = sn.WGTXBytes
			item["updatedAt"] = sn.UpdatedAt.UTC().Format(time.RFC3339)
			if sn.WGHandshakeAt != nil {
				item["latestHandshake"] = sn.WGHandshakeAt.UTC().Format(time.RFC3339)
			}
			var meta struct {
				Endpoint string `json:"endpoint"`
			}
			if json.Unmarshal([]byte(sn.RawDetail), &meta) == nil && meta.Endpoint != "" {
				item["endpoint"] = meta.Endpoint
			}
		}
		tunnels = append(tunnels, item)
	}
	writeSuccess(w, "", map[string]any{"wgTunnels": tunnels})
}

// handleProbeInspect 处理 GET /api/v1/probe/inspect?peerId=... 请求, 在目标节点上实时查询指定 Peer 的 BIRD 2 协议与 WireGuard 接口运行态详情.
func (s *Server) handleProbeInspect(w http.ResponseWriter, r *http.Request) {
	peerID, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("peerId")), 10, 64)
	if err != nil || peerID <= 0 {
		writeError(w, http.StatusBadRequest, "valid peerId query parameter is required")
		return
	}

	peer, code, msg := s.loadAuthorizedPeer(r, peerID)
	if code != http.StatusOK {
		writeError(w, code, msg)
		return
	}
	if !peer.IsPassed {
		writeError(w, http.StatusConflict, "peer is awaiting administrator approval and has not been deployed yet")
		return
	}

	node, sshCfg, code, msg := s.loadNodeSSHByID(peer.NodeID)
	if code != http.StatusOK {
		writeError(w, code, msg)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	res, err := s.deployer.InspectPeer(ctx, sshCfg, peer.IfName, peer.MPBGP)
	cancel()
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("failed to inspect peer on node %s: %v", node.Name, err))
		return
	}

	writeSuccess(w, "", map[string]any{
		"peerId":      peer.ID,
		"nodeId":      node.ID,
		"nodeName":    node.Name,
		"nodeRegion":  node.Region,
		"asn":         peer.ASN,
		"ifName":      peer.IfName,
		"mpBgp":       peer.MPBGP,
		"status":      peer.Status,
		"birdCommand": res.BirdCommand,
		"birdOutput":  res.BirdOutput,
		"wgCommand":   res.WGCommand,
		"wgOutput":    res.WGOutput,
		"ipCommand":   res.IPCommand,
		"ipOutput":    res.IPOutput,
		"executedAt":  res.ExecutedAt.UTC().Format(time.RFC3339),
	})
}

// handleProbeLookingGlass 处理 POST /api/v1/probe/lookingGlass 请求, 在指定节点执行受限 ping / traceroute / route 查询.
func (s *Server) handleProbeLookingGlass(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NodeID  int64  `json:"nodeId"`
		Command string `json:"command"`
		Target  string `json:"target"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	_, sshCfg, code, msg := s.loadNodeSSHByID(req.NodeID)
	if code != http.StatusOK {
		writeError(w, code, msg)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	rawOut, executedAt, err := s.deployer.RunLookingGlass(ctx, sshCfg, req.Command, req.Target)
	cancel()
	if err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("looking glass failed: %v", err))
		return
	}

	writeSuccess(w, "", map[string]any{
		"rawOutput":  rawOut,
		"executedAt": executedAt.UTC().Format(time.RFC3339),
	})
}

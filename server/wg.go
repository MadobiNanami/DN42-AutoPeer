// 本文件实现 /api/v1/wg/* 全部 6 个管理员 WireGuard 接口直接运维端点.
package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"autopeer/database"
	"autopeer/deployer"
	"autopeer/postLog"
	"autopeer/security"
	"autopeer/sshclient"
)

// loadNodeSSHByID 根据节点 ID 加载节点并解析其仅公钥认证的 SSH 连接配置.
func (s *Server) loadNodeSSHByID(nodeID int64) (*database.Node, sshclient.ConnectConfig, int, string) {
	if nodeID <= 0 {
		return nil, sshclient.ConnectConfig{}, http.StatusBadRequest, "valid nodeId is required"
	}
	node, err := s.db.GetNodeByID(nodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			return nil, sshclient.ConnectConfig{}, http.StatusNotFound, "node not found"
		}
		return nil, sshclient.ConnectConfig{}, http.StatusInternalServerError, "failed to load node"
	}
	sshCfg, err := s.buildNodeSSHConfig(node)
	if err != nil {
		return nil, sshclient.ConnectConfig{}, http.StatusInternalServerError, err.Error()
	}
	return node, sshCfg, http.StatusOK, ""
}

// handleWGList 处理 GET /api/v1/wg/list 请求, 查看指定节点下全部受管 WireGuard 接口及关联 ASN.
func (s *Server) handleWGList(w http.ResponseWriter, r *http.Request) {
	nodeID, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("nodeId")), 10, 64)
	if err != nil || nodeID <= 0 {
		writeError(w, http.StatusBadRequest, "valid nodeId query parameter is required")
		return
	}
	node, sshCfg, code, msg := s.loadNodeSSHByID(nodeID)
	if code != http.StatusOK {
		writeError(w, code, msg)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	ifaces, err := s.deployer.ListWGInterfaces(ctx, sshCfg)
	cancel()
	if err != nil {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("failed to list WireGuard interfaces: %v", err))
		return
	}

	// 关联数据库 Peer 记录补充 peerAsn 字段.
	peers, _ := s.db.ListPeers(0, true, node.ID, 0)
	asnByIf := make(map[string]int64, len(peers))
	for _, p := range peers {
		asnByIf[p.IfName] = p.ASN
	}

	items := make([]map[string]any, 0, len(ifaces))
	for _, iface := range ifaces {
		items = append(items, map[string]any{
			"ifName":     iface.IfName,
			"listenPort": iface.ListenPort,
			"peerAsn":    asnByIf[iface.IfName],
			"peerPubKey": iface.PeerPubKey,
			"status":     iface.Status,
		})
	}
	writeSuccess(w, "", map[string]any{"interfaces": items})
}

// handleWGGetInfo 处理 GET /api/v1/wg/getInfo 请求, 获取指定接口配置文件与实时运行状态.
func (s *Server) handleWGGetInfo(w http.ResponseWriter, r *http.Request) {
	nodeID, err := strconv.ParseInt(strings.TrimSpace(r.URL.Query().Get("nodeId")), 10, 64)
	if err != nil || nodeID <= 0 {
		writeError(w, http.StatusBadRequest, "valid nodeId query parameter is required")
		return
	}
	ifName := strings.TrimSpace(r.URL.Query().Get("ifName"))
	if err := security.ValidateWGInterfaceName(ifName); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	_, sshCfg, code, msg := s.loadNodeSSHByID(nodeID)
	if code != http.StatusOK {
		writeError(w, code, msg)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	detail, err := s.deployer.GetWGInterface(ctx, sshCfg, ifName)
	cancel()
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeSuccess(w, "", detail)
}

// handleWGCreate 处理 POST /api/v1/wg/create 请求, 在指定节点创建自定义 WireGuard 接口.
func (s *Server) handleWGCreate(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		NodeID       int64  `json:"nodeId"`
		IfName       string `json:"ifName"`
		ListenPort   int    `json:"listenPort"`
		MTU          int    `json:"mtu"`
		PrivateKey   string `json:"privateKey"`
		Address      string `json:"address"`
		PeerPubKey   string `json:"peerPubKey"`
		PeerEndpoint string `json:"peerEndpoint"`
		AllowedIPs   string `json:"allowedIps"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	node, sshCfg, code, msg := s.loadNodeSSHByID(req.NodeID)
	if code != http.StatusOK {
		writeError(w, code, msg)
		return
	}

	req.IfName = strings.TrimSpace(req.IfName)
	req.Address = strings.TrimSpace(req.Address)
	req.AllowedIPs = strings.TrimSpace(req.AllowedIPs)
	if req.AllowedIPs == "" {
		req.AllowedIPs = effectiveAllowedIPs(s.cfg.WireGuard.AllowedIPs)
	}

	if err := security.ValidateWGInterfaceName(req.IfName); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.ValidateSSHPort(req.ListenPort); err != nil {
		writeError(w, http.StatusBadRequest, "listenPort must be between 1 and 65535")
		return
	}
	if err := security.ValidateWGMTU(req.MTU); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.ValidateWGKey("privateKey", req.PrivateKey); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.ValidateWGKey("peerPubKey", req.PeerPubKey); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	selfIPs := []string{node.DefaultPublicAddress, node.PublicIPv4, node.PublicIPv6, node.SSHHost}
	if err := security.ValidateWGEndpoint(req.PeerEndpoint, selfIPs); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.CheckSafeInput("address", req.Address); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.CheckSafeInput("allowedIps", req.AllowedIPs); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	err := s.deployer.CreateWGInterface(ctx, sshCfg, deployer.WGCreateParams{
		IfName:       req.IfName,
		ListenPort:   req.ListenPort,
		MTU:          req.MTU,
		PrivateKey:   strings.TrimSpace(req.PrivateKey),
		Address:      req.Address,
		PeerPubKey:   strings.TrimSpace(req.PeerPubKey),
		PeerEndpoint: strings.TrimSpace(req.PeerEndpoint),
		AllowedIPs:   req.AllowedIPs,
		InitSystem:   node.SystemInfo.InitSystem,
	})
	cancel()
	if err != nil {
		s.recordAudit(user.ID, "wg.create", "wg", node.ID, false, err.Error())
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	s.recordAudit(user.ID, "wg.create", "wg", node.ID, true, fmt.Sprintf("if=%s port=%d", req.IfName, req.ListenPort))
	writeSuccess(w, "WireGuard interface created", map[string]any{"ifName": req.IfName})
}

// handleWGEdit 处理 PUT /api/v1/wg/edit 请求, 修改指定接口配置并执行 wg syncconf 热重载.
func (s *Server) handleWGEdit(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		NodeID       int64  `json:"nodeId"`
		IfName       string `json:"ifName"`
		ListenPort   int    `json:"listenPort"`
		MTU          int    `json:"mtu"`
		PeerEndpoint string `json:"peerEndpoint"`
		AllowedIPs   string `json:"allowedIps"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	node, sshCfg, code, msg := s.loadNodeSSHByID(req.NodeID)
	if code != http.StatusOK {
		writeError(w, code, msg)
		return
	}
	req.IfName = strings.TrimSpace(req.IfName)
	if err := security.ValidateWGInterfaceName(req.IfName); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.ListenPort != 0 {
		if err := security.ValidateSSHPort(req.ListenPort); err != nil {
			writeError(w, http.StatusBadRequest, "listenPort must be between 1 and 65535")
			return
		}
	}
	if err := security.ValidateWGMTU(req.MTU); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	selfIPs := []string{node.DefaultPublicAddress, node.PublicIPv4, node.PublicIPv6, node.SSHHost}
	if err := security.ValidateWGEndpoint(req.PeerEndpoint, selfIPs); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := security.CheckSafeInput("allowedIps", req.AllowedIPs); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.ListenPort > 0 {
		// 下发前预检该端口是否已被同节点其他活跃 Peer 占用, 避免先改坏远端配置.
		if nodePeers, listErr := s.db.ListPeers(0, true, node.ID, 0); listErr == nil {
			for _, p := range nodePeers {
				if p.IfName != req.IfName && p.Status != "suspended" && p.LocalWGPort == req.ListenPort {
					writeError(w, http.StatusConflict, database.ErrPortInUse.Error())
					return
				}
			}
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	err := s.deployer.EditWGInterface(ctx, sshCfg, req.IfName, req.ListenPort, req.MTU, strings.TrimSpace(req.PeerEndpoint), strings.TrimSpace(req.AllowedIPs))
	cancel()
	if err != nil {
		s.recordAudit(user.ID, "wg.edit", "wg", node.ID, false, err.Error())
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	peerPortSynced := false
	if req.ListenPort > 0 {
		synced, syncErr := s.db.UpdatePeerPortByNodeAndIfName(node.ID, req.IfName, req.ListenPort)
		if syncErr != nil {
			s.recordAudit(user.ID, "wg.edit", "wg", node.ID, false, fmt.Sprintf("if=%s port=%d peer_sync_err=%v", req.IfName, req.ListenPort, syncErr))
			if errors.Is(syncErr, database.ErrPortInUse) {
				writeError(w, http.StatusConflict, syncErr.Error())
				return
			}
			postLog.Error(fmt.Sprintf("failed to sync peer port in database after wg edit (nodeId=%d if=%s port=%d): %v", node.ID, req.IfName, req.ListenPort, syncErr))
			writeError(w, http.StatusInternalServerError, "WireGuard interface updated, but failed to sync peer port in database")
			return
		}
		peerPortSynced = synced
	}
	if req.MTU > 0 {
		if _, syncErr := s.db.UpdatePeerMTUByNodeAndIfName(node.ID, req.IfName, req.MTU); syncErr != nil {
			postLog.Warning(fmt.Sprintf("failed to sync peer mtu in database after wg edit (nodeId=%d if=%s mtu=%d): %v", node.ID, req.IfName, req.MTU, syncErr))
		}
	}

	s.recordAudit(user.ID, "wg.edit", "wg", node.ID, true, fmt.Sprintf("if=%s port=%d mtu=%d peerPortSynced=%t", req.IfName, req.ListenPort, req.MTU, peerPortSynced))
	writeSuccess(w, "WireGuard interface updated", map[string]any{
		"peerPortSynced": peerPortSynced,
		"listenPort":     req.ListenPort,
		"mtu":            req.MTU,
	})
}

// handleWGDelete 处理 DELETE /api/v1/wg/delete 请求, 停用并删除节点上指定 WireGuard 接口.
func (s *Server) handleWGDelete(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		NodeID int64  `json:"nodeId"`
		IfName string `json:"ifName"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	node, sshCfg, code, msg := s.loadNodeSSHByID(req.NodeID)
	if code != http.StatusOK {
		writeError(w, code, msg)
		return
	}
	req.IfName = strings.TrimSpace(req.IfName)
	if err := security.ValidateWGInterfaceName(req.IfName); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	err := s.deployer.DeleteWGInterface(ctx, sshCfg, req.IfName, node.SystemInfo.InitSystem)
	cancel()
	if err != nil {
		s.recordAudit(user.ID, "wg.delete", "wg", node.ID, false, err.Error())
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	s.recordAudit(user.ID, "wg.delete", "wg", node.ID, true, fmt.Sprintf("if=%s", req.IfName))
	writeSuccess(w, "WireGuard interface deleted", nil)
}

// handleWGReload 处理 POST /api/v1/wg/reload 请求, 对指定接口执行 wg syncconf 热重载.
func (s *Server) handleWGReload(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		NodeID int64  `json:"nodeId"`
		IfName string `json:"ifName"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	node, sshCfg, code, msg := s.loadNodeSSHByID(req.NodeID)
	if code != http.StatusOK {
		writeError(w, code, msg)
		return
	}
	req.IfName = strings.TrimSpace(req.IfName)
	if err := security.ValidateWGInterfaceName(req.IfName); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	out, err := s.deployer.ReloadWGInterface(ctx, sshCfg, req.IfName)
	cancel()
	if err != nil {
		s.recordAudit(user.ID, "wg.reload", "wg", node.ID, false, err.Error())
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	s.recordAudit(user.ID, "wg.reload", "wg", node.ID, true, fmt.Sprintf("if=%s", req.IfName))
	writeSuccess(w, "WireGuard interface reloaded", map[string]any{"output": out})
}

// 本文件实现 /api/v1/nodes/* 全部边缘节点管理接口, 包含公开列表、接入详情、仅 SSH Key 添加/编辑/轮换、删除清理、SSH 探针测试与 BIRD 2 初始化.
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
	"autopeer/sshclient"
)

// nodeBirdParams 将数据库 Node 实体转换为 deployer 使用的 BIRD 2 渲染参数 (含已探测的 Init System、服务名与本地配置镜像目录).
func (s *Server) nodeBirdParams(n *database.Node) deployer.BirdNodeParams {
	return deployer.BirdNodeParams{
		Name:           n.Name,
		Region:         n.Region,
		RouterID:       n.RouterID,
		DN42ASN:        n.DN42ASN,
		LocalDN42IPv4:  n.LocalDN42IPv4,
		LocalDN42IPv6:  n.LocalDN42IPv6,
		OwnNetsV4:      n.DN42OwnNetsV4,
		OwnNetsV6:      n.DN42OwnNetsV6,
		IntraNetsV4:    n.IntraNetsV4,
		IntraNetsV6:    n.IntraNetsV6,
		RPKIServers:    n.RPKIServers,
		InitSystem:     n.SystemInfo.InitSystem,
		BirdService:    n.SystemInfo.BirdService,
		LocalMirrorDir: deployer.GetNodeBirdMirrorDir(s.cfg.UserdataDir, n.ID),
	}
}

// buildNodeSSHConfig 解析节点托管私钥路径并构造仅公钥认证的 SSH 连接配置.
func (s *Server) buildNodeSSHConfig(n *database.Node) (sshclient.ConnectConfig, error) {
	if strings.TrimSpace(n.SSHKeyPath) == "" {
		return sshclient.ConnectConfig{}, errors.New("node has no SSH key configured; assign a managed SSH key in node settings first")
	}
	fullKeyPath, err := sshclient.ResolveManagedKeyPath(s.cfg.UserdataDir, n.SSHKeyPath)
	if err != nil {
		return sshclient.ConnectConfig{}, err
	}
	return sshclient.ConnectConfig{
		Host:        n.SSHHost,
		Port:        n.SSHPort,
		User:        n.SSHUser,
		KeyFilePath: fullKeyPath,
		Timeout:     15 * time.Second,
	}, nil
}

// resolveNodeSSHKey 处理节点的托管密钥引用 (sshKeyId) 或自定义私钥 (sshPrivateKey) 二选一落盘逻辑.
func (s *Server) resolveNodeSSHKey(sshKeyID, sshPrivateKey string) (keyPath, algo, pubKey, managedKeyID string, newlySavedPath string, err error) {
	sshKeyID = strings.TrimSpace(sshKeyID)
	sshPrivateKey = strings.TrimSpace(sshPrivateKey)

	if sshKeyID != "" && sshPrivateKey != "" {
		return "", "", "", "", "", errors.New("provide either sshKeyId or sshPrivateKey, not both")
	}
	if sshKeyID == "" && sshPrivateKey == "" {
		return "", "", "", "", "", errors.New("either sshKeyId or sshPrivateKey is required (password login is forbidden)")
	}

	if sshKeyID != "" {
		if err := security.CheckSafeInput("sshKeyId", sshKeyID); err != nil {
			return "", "", "", "", "", err
		}
		meta, err := s.db.GetSSHKeyByKeyID(sshKeyID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return "", "", "", "", "", errors.New("managed sshKeyId not found")
			}
			return "", "", "", "", "", fmt.Errorf("failed to query managed ssh key: %w", err)
		}
		if _, err := sshclient.ResolveManagedKeyPath(s.cfg.UserdataDir, meta.PrivateKeyPath); err != nil {
			return "", "", "", "", "", err
		}
		return meta.PrivateKeyPath, meta.Algorithm, meta.PublicKey, meta.KeyID, "", nil
	}

	keyInfo, err := sshclient.ValidatePrivateKey(sshPrivateKey)
	if err != nil {
		return "", "", "", "", "", err
	}
	_, relPath, err := sshclient.SavePrivateKeyToDisk(s.cfg.UserdataDir, keyInfo.PrivateKey)
	if err != nil {
		return "", "", "", "", "", fmt.Errorf("failed to persist ssh private key: %w", err)
	}
	return relPath, keyInfo.Algorithm, keyInfo.PublicKey, "", relPath, nil
}

// isRequestFromAdmin 检查公开端点请求中是否携带有效的管理员 Bearer Token.
func (s *Server) isRequestFromAdmin(r *http.Request) bool {
	if r == nil {
		return false
	}
	rawAuth := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(rawAuth, "Bearer ") {
		return false
	}
	claims, err := s.tokens.ParseAndValidate(strings.TrimSpace(strings.TrimPrefix(rawAuth, "Bearer ")))
	if err != nil {
		return false
	}
	user, err := s.db.GetUserByID(claims.UserID)
	return err == nil && auth.Role(user.Role) == auth.RoleAdmin
}

// handleNodesList 处理 GET /api/v1/nodes/list 公开请求, 返回全部节点的基础信息与负载状态; 仅管理员额外可见节点系统信息.
func (s *Server) handleNodesList(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.db.ListNodes()
	if err != nil {
		postLog.Error(fmt.Sprintf("failed to list nodes: %v", err))
		writeError(w, http.StatusInternalServerError, "failed to load nodes")
		return
	}

	includeAdminInfo := s.isRequestFromAdmin(r)
	items := make([]map[string]any, 0, len(nodes))
	for _, n := range nodes {
		entry := map[string]any{
			"id":              n.ID,
			"name":            n.Name,
			"region":          n.Region,
			"ipv4":                 n.PublicIPv4,
			"ipv6":                 n.PublicIPv6,
			"defaultPublicAddress": n.DefaultPublicAddress,
			"wgPubKey":        n.WGPublicKey,
			"status":          n.Status,
			"peerCount":       n.PeerCount,
			"maxPeers":        n.MaxPeers,
			"dn42Asn":         n.DN42ASN,
			"birdInitialized": n.BirdInitialized,
		}
		if includeAdminInfo {
			entry["systemInfo"] = n.SystemInfo
		}
		items = append(items, entry)
	}

	writeSuccess(w, "", map[string]any{
		"nodes": items,
	})
}

// handleNodesGetInfo 处理 GET /api/v1/nodes/getInfo 请求, 返回节点详细接入参数 (绝不返回 WG/SSH 私钥).
func (s *Server) handleNodesGetInfo(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	rawID := strings.TrimSpace(r.URL.Query().Get("nodeId"))
	nodeID, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || nodeID <= 0 {
		writeError(w, http.StatusBadRequest, "valid nodeId query parameter is required")
		return
	}

	n, err := s.db.GetNodeByID(nodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		postLog.Error(fmt.Sprintf("failed to get node info (nodeId=%d): %v", nodeID, err))
		writeError(w, http.StatusInternalServerError, "failed to load node info")
		return
	}

	nodeInfo := map[string]any{
		"id":              n.ID,
		"name":            n.Name,
		"region":          n.Region,
		"dn42Asn":         n.DN42ASN,
		"routerId":        n.RouterID,
		"publicIpv4":           n.PublicIPv4,
		"publicIpv6":           n.PublicIPv6,
		"defaultPublicAddress": n.DefaultPublicAddress,
		"localDn42Ipv4":   n.LocalDN42IPv4,
		"localDn42Ipv6":   n.LocalDN42IPv6,
		"localLinkLocal":  n.LocalLinkLocal,
		"wgPubKey":        n.WGPublicKey,
		"portRangeStart":  n.PortRangeStart,
		"portRangeEnd":    n.PortRangeEnd,
		"peerCount":       n.PeerCount,
		"maxPeers":        n.MaxPeers,
		"birdInitialized": n.BirdInitialized,
		"status":          n.Status,
		"features": map[string]bool{
			"mpBgp":           true,
			"extendedNextHop": true,
			"rpkiValidation":  true,
		},
		"createdAt": n.CreatedAt.UTC().Format(time.RFC3339),
	}

	// 仅管理员额外可见 SSH 连接元数据与内网/RPKI 路由策略配置 (仍绝不包含任何私钥).
	if auth.Role(user.Role) == auth.RoleAdmin {
		nodeInfo["sshHost"] = n.SSHHost
		nodeInfo["sshPort"] = n.SSHPort
		nodeInfo["sshUser"] = n.SSHUser
		nodeInfo["sshKeyAlgo"] = n.SSHKeyAlgo
		nodeInfo["sshPublicKey"] = n.SSHPublicKey
		nodeInfo["dn42OwnNetsV4"] = n.DN42OwnNetsV4
		nodeInfo["dn42OwnNetsV6"] = n.DN42OwnNetsV6
		nodeInfo["intraNetsV4"] = n.IntraNetsV4
		nodeInfo["intraNetsV6"] = n.IntraNetsV6
		nodeInfo["rpkiServers"] = n.RPKIServers
		nodeInfo["systemInfo"] = n.SystemInfo
	}

	writeSuccess(w, "", map[string]any{
		"nodeInfo": nodeInfo,
	})
}

// handleNodesAdd 处理 POST /api/v1/nodes/add 请求, 强制仅允许 SSH Key 认证并默认执行 BIRD 2 模板初始化.
func (s *Server) handleNodesAdd(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		Name           string       `json:"name"`
		Region         string       `json:"region"`
		SSHHost        string       `json:"sshHost"`
		SSHPort        int          `json:"sshPort"`
		SSHUser        string       `json:"sshUser"`
		SSHPassword    string       `json:"sshPassword"`
		SSHKeyID       string       `json:"sshKeyId"`
		SSHPrivateKey  string       `json:"sshPrivateKey"`
		RouterID       string       `json:"routerId"`
		DN42ASN        auth.FlexASN `json:"dn42Asn"`
		PublicIPv4           string       `json:"publicIpv4"`
		PublicIPv6           string       `json:"publicIpv6"`
		DefaultPublicAddress string       `json:"defaultPublicAddress"`
		LocalDN42IPv4  string       `json:"localDn42Ipv4"`
		LocalDN42IPv6  string       `json:"localDn42Ipv6"`
		LocalLinkLocal string       `json:"localLinkLocal"`
		DN42OwnNetsV4  []string     `json:"dn42OwnNetsV4"`
		DN42OwnNetsV6  []string     `json:"dn42OwnNetsV6"`
		IntraNetsV4    []string     `json:"intraNetsV4"`
		IntraNetsV6    []string     `json:"intraNetsV6"`
		RPKIServers    []string     `json:"rpkiServers"`
		WGPubKey       string       `json:"wgPubKey"`
		WGPrivKey      string       `json:"wgPrivKey"`
		PortRangeStart int          `json:"portRangeStart"`
		PortRangeEnd   int          `json:"portRangeEnd"`
		MaxPeers       int          `json:"maxPeers"`
		AutoInitBird   *bool        `json:"autoInitBird"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.SSHPassword) != "" {
		writeError(w, http.StatusBadRequest, "ssh password authentication is strictly forbidden; use sshKeyId or sshPrivateKey")
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	req.Region = strings.TrimSpace(req.Region)
	req.SSHHost = strings.TrimSpace(req.SSHHost)
	req.SSHUser = strings.TrimSpace(req.SSHUser)
	if req.SSHPort == 0 {
		req.SSHPort = 22
	}
	if req.PortRangeStart == 0 {
		req.PortRangeStart = 20000
	}
	if req.PortRangeEnd == 0 {
		req.PortRangeEnd = 29999
	}
	if req.MaxPeers == 0 {
		req.MaxPeers = 100
	}
	req.LocalDN42IPv4 = strings.TrimSpace(req.LocalDN42IPv4)
	req.LocalDN42IPv6 = strings.TrimSpace(req.LocalDN42IPv6)
	req.LocalLinkLocal = strings.TrimSpace(req.LocalLinkLocal)
	req.PublicIPv4 = strings.TrimSpace(req.PublicIPv4)
	req.PublicIPv6 = strings.TrimSpace(req.PublicIPv6)
	req.DefaultPublicAddress = strings.TrimSpace(req.DefaultPublicAddress)
	req.RouterID = strings.TrimSpace(req.RouterID)
	if req.RouterID == "" {
		req.RouterID = req.LocalDN42IPv4
	}

	validations := []error{
		security.ValidateNodeName(req.Name),
		security.ValidateRegion(req.Region),
		security.ValidateSSHHost(req.SSHHost),
		security.ValidateSSHPort(req.SSHPort),
		security.ValidateSSHUser(req.SSHUser),
		security.ValidateDN42ASN(req.DN42ASN.Int64()),
		security.ValidateIPv4("routerId", req.RouterID, true),
		security.ValidatePublicAddress("publicIpv4", req.PublicIPv4),
		security.ValidatePublicAddress("publicIpv6", req.PublicIPv6),
		security.ValidatePublicAddress("defaultPublicAddress", req.DefaultPublicAddress),
		security.ValidateDN42IPv4("localDn42Ipv4", req.LocalDN42IPv4),
		security.ValidateDN42IPv6("localDn42Ipv6", req.LocalDN42IPv6),
		security.ValidateLinkLocalIPv6("localLinkLocal", req.LocalLinkLocal),
		security.ValidateWGKey("wgPubKey", req.WGPubKey),
		security.ValidateWGKey("wgPrivKey", req.WGPrivKey),
		security.ValidatePortRange(req.PortRangeStart, req.PortRangeEnd),
		security.ValidateMaxPeers(req.MaxPeers),
	}
	for _, vErr := range validations {
		if vErr != nil {
			writeError(w, http.StatusBadRequest, vErr.Error())
			return
		}
	}

	ownV4, err := security.ValidateCIDRList("dn42OwnNetsV4", req.DN42OwnNetsV4, false)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ownV6, err := security.ValidateCIDRList("dn42OwnNetsV6", req.DN42OwnNetsV6, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	intraV4, err := security.ValidateCIDRList("intraNetsV4", req.IntraNetsV4, false)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	intraV6, err := security.ValidateCIDRList("intraNetsV6", req.IntraNetsV6, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rpkiServers, err := security.ValidateRPKIServers(req.RPKIServers)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	keyPath, keyAlgo, sshPubKey, managedKeyID, newlySavedPath, err := s.resolveNodeSSHKey(req.SSHKeyID, req.SSHPrivateKey)
	if err != nil {
		if errors.Is(err, database.ErrSSHKeyInUse) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	created, err := s.db.CreateNode(&database.Node{
		Name:           req.Name,
		Region:         req.Region,
		SSHHost:        req.SSHHost,
		SSHPort:        req.SSHPort,
		SSHUser:        req.SSHUser,
		SSHKeyPath:     keyPath,
		SSHKeyAlgo:     keyAlgo,
		SSHPublicKey:   sshPubKey,
		RouterID:       req.RouterID,
		DN42ASN:        req.DN42ASN.Int64(),
		PublicIPv4:           req.PublicIPv4,
		PublicIPv6:           req.PublicIPv6,
		DefaultPublicAddress: req.DefaultPublicAddress,
		LocalDN42IPv4:  req.LocalDN42IPv4,
		LocalDN42IPv6:  req.LocalDN42IPv6,
		LocalLinkLocal: req.LocalLinkLocal,
		DN42OwnNetsV4:  ownV4,
		DN42OwnNetsV6:  ownV6,
		IntraNetsV4:    intraV4,
		IntraNetsV6:    intraV6,
		RPKIServers:    rpkiServers,
		WGPublicKey:    strings.TrimSpace(req.WGPubKey),
		WGPrivateKey:   strings.TrimSpace(req.WGPrivKey),
		PortRangeStart: req.PortRangeStart,
		PortRangeEnd:   req.PortRangeEnd,
		MaxPeers:       req.MaxPeers,
		Status:         "online",
	}, managedKeyID)
	if err != nil {
		if newlySavedPath != "" {
			_ = sshclient.RemovePrivateKeyFromDisk(s.cfg.UserdataDir, newlySavedPath)
		}
		if errors.Is(err, database.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "node name already exists")
			return
		}
		if errors.Is(err, database.ErrSSHKeyInUse) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		postLog.Error(fmt.Sprintf("failed to create node (name=%s): %v", req.Name, err))
		writeError(w, http.StatusInternalServerError, "failed to create node")
		return
	}

	autoInit := true
	if req.AutoInitBird != nil {
		autoInit = *req.AutoInitBird
	}

	birdInitialized := false
	birdCheckOutput := ""
	if s.deployer != nil {
		sshCfg, cfgErr := s.buildNodeSSHConfig(created)
		if cfgErr != nil {
			birdCheckOutput = cfgErr.Error()
		} else {
			// 添加节点时优先探测节点发行版、内核、硬件与 Init System 并持久化, 供后续服务控制适配使用.
			probeCtx, probeCancel := context.WithTimeout(r.Context(), 15*time.Second)
			sysInfo, probeErr := s.deployer.CollectNodeSystemInfo(probeCtx, sshCfg)
			probeCancel()
			if probeErr != nil {
				postLog.Warning(fmt.Sprintf("node added (id=%d name=%s) but system info probe failed: %v", created.ID, created.Name, probeErr))
			} else if sysInfo != nil {
				created.SystemInfo = *sysInfo
				if saveErr := s.db.UpdateNodeSystemInfo(created.ID, sysInfo); saveErr != nil {
					postLog.Warning(fmt.Sprintf("failed to persist node system info (id=%d): %v", created.ID, saveErr))
				}
			}

			if autoInit {
				initCtx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
				initRes, initErr := s.deployer.InitNodeBird(initCtx, sshCfg, s.nodeBirdParams(created), true)
				cancel()
				if initRes != nil {
					birdCheckOutput = initRes.BirdCheckOutput
				}
				if initErr != nil {
					if birdCheckOutput == "" {
						birdCheckOutput = initErr.Error()
					}
					postLog.Warning(fmt.Sprintf("node added (id=%d name=%s) but auto BIRD init failed: %v", created.ID, created.Name, initErr))
				} else if initRes != nil && initRes.BirdInitialized {
					birdInitialized = true
					_ = s.db.UpdateNodeBirdInitialized(created.ID, true)
				}
			}
		}
	}

	s.recordAudit(user.ID, "node.add", "node", created.ID, true, fmt.Sprintf("name=%s region=%s init=%s birdInitialized=%t", created.Name, created.Region, created.SystemInfo.InitSystem, birdInitialized))
	postLog.Info(fmt.Sprintf("node added: id=%d name=%s region=%s os=%q init=%s birdInitialized=%t", created.ID, created.Name, created.Region, created.SystemInfo.OSDistro, created.SystemInfo.InitSystem, birdInitialized))

	writeSuccess(w, "node created", map[string]any{
		"nodeId":          created.ID,
		"sshKeyAlgo":      created.SSHKeyAlgo,
		"sshPublicKey":    created.SSHPublicKey,
		"birdInitialized": birdInitialized,
		"birdCheckOutput": birdCheckOutput,
		"systemInfo":      created.SystemInfo,
	})
}

// handleNodesEdit 处理 PUT /api/v1/nodes/edit 请求, 支持节点配置修改、维护模式切换与 SSH Key 轮换.
func (s *Server) handleNodesEdit(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		NodeID         int64         `json:"nodeId"`
		Name           *string       `json:"name"`
		Region         *string       `json:"region"`
		Status         *string       `json:"status"`
		MaxPeers       *int          `json:"maxPeers"`
		SSHHost        *string       `json:"sshHost"`
		SSHPort        *int          `json:"sshPort"`
		SSHUser        *string       `json:"sshUser"`
		SSHPassword    string        `json:"sshPassword"`
		SSHKeyID       string        `json:"sshKeyId"`
		SSHPrivateKey  string        `json:"sshPrivateKey"`
		RouterID       *string       `json:"routerId"`
		DN42ASN        *auth.FlexASN `json:"dn42Asn"`
		PublicIPv4           *string       `json:"publicIpv4"`
		PublicIPv6           *string       `json:"publicIpv6"`
		DefaultPublicAddress *string       `json:"defaultPublicAddress"`
		LocalDN42IPv4  *string       `json:"localDn42Ipv4"`
		LocalDN42IPv6  *string       `json:"localDn42Ipv6"`
		LocalLinkLocal *string       `json:"localLinkLocal"`
		DN42OwnNetsV4  *[]string     `json:"dn42OwnNetsV4"`
		DN42OwnNetsV6  *[]string     `json:"dn42OwnNetsV6"`
		IntraNetsV4    *[]string     `json:"intraNetsV4"`
		IntraNetsV6    *[]string     `json:"intraNetsV6"`
		RPKIServers    *[]string     `json:"rpkiServers"`
		WGPubKey       *string       `json:"wgPubKey"`
		WGPrivKey      *string       `json:"wgPrivKey"`
		PortRangeStart *int          `json:"portRangeStart"`
		PortRangeEnd   *int          `json:"portRangeEnd"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.NodeID <= 0 {
		writeError(w, http.StatusBadRequest, "valid nodeId is required")
		return
	}
	if strings.TrimSpace(req.SSHPassword) != "" {
		writeError(w, http.StatusBadRequest, "ssh password authentication is strictly forbidden; use sshKeyId or sshPrivateKey")
		return
	}

	existing, err := s.db.GetNodeByID(req.NodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}

	updated := *existing
	if req.Name != nil {
		v := strings.TrimSpace(*req.Name)
		if err := security.ValidateNodeName(v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.Name = v
	}
	if req.Region != nil {
		v := strings.TrimSpace(*req.Region)
		if err := security.ValidateRegion(v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.Region = v
	}
	if req.Status != nil {
		v := strings.TrimSpace(*req.Status)
		if err := security.ValidateNodeStatus(v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.Status = v
	}
	if req.MaxPeers != nil {
		if err := security.ValidateMaxPeers(*req.MaxPeers); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.MaxPeers = *req.MaxPeers
	}
	if req.SSHHost != nil {
		v := strings.TrimSpace(*req.SSHHost)
		if err := security.ValidateSSHHost(v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.SSHHost = v
	}
	if req.SSHPort != nil {
		if err := security.ValidateSSHPort(*req.SSHPort); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.SSHPort = *req.SSHPort
	}
	if req.SSHUser != nil {
		v := strings.TrimSpace(*req.SSHUser)
		if err := security.ValidateSSHUser(v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.SSHUser = v
	}
	if req.RouterID != nil {
		v := strings.TrimSpace(*req.RouterID)
		if err := security.ValidateIPv4("routerId", v, true); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.RouterID = v
	}
	if req.DN42ASN != nil {
		if err := security.ValidateDN42ASN(req.DN42ASN.Int64()); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.DN42ASN = req.DN42ASN.Int64()
	}
	if req.PublicIPv4 != nil {
		v := strings.TrimSpace(*req.PublicIPv4)
		if err := security.ValidatePublicAddress("publicIpv4", v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.PublicIPv4 = v
	}
	if req.PublicIPv6 != nil {
		v := strings.TrimSpace(*req.PublicIPv6)
		if err := security.ValidatePublicAddress("publicIpv6", v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.PublicIPv6 = v
	}
	if req.DefaultPublicAddress != nil {
		v := strings.TrimSpace(*req.DefaultPublicAddress)
		if err := security.ValidatePublicAddress("defaultPublicAddress", v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.DefaultPublicAddress = v
	}
	if req.LocalDN42IPv4 != nil {
		v := strings.TrimSpace(*req.LocalDN42IPv4)
		if err := security.ValidateDN42IPv4("localDn42Ipv4", v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.LocalDN42IPv4 = v
	}
	if req.LocalDN42IPv6 != nil {
		v := strings.TrimSpace(*req.LocalDN42IPv6)
		if err := security.ValidateDN42IPv6("localDn42Ipv6", v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.LocalDN42IPv6 = v
	}
	if req.LocalLinkLocal != nil {
		v := strings.TrimSpace(*req.LocalLinkLocal)
		if err := security.ValidateLinkLocalIPv6("localLinkLocal", v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.LocalLinkLocal = v
	}
	if req.DN42OwnNetsV4 != nil {
		nets, err := security.ValidateCIDRList("dn42OwnNetsV4", *req.DN42OwnNetsV4, false)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.DN42OwnNetsV4 = nets
	}
	if req.DN42OwnNetsV6 != nil {
		nets, err := security.ValidateCIDRList("dn42OwnNetsV6", *req.DN42OwnNetsV6, true)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.DN42OwnNetsV6 = nets
	}
	if req.IntraNetsV4 != nil {
		nets, err := security.ValidateCIDRList("intraNetsV4", *req.IntraNetsV4, false)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.IntraNetsV4 = nets
	}
	if req.IntraNetsV6 != nil {
		nets, err := security.ValidateCIDRList("intraNetsV6", *req.IntraNetsV6, true)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.IntraNetsV6 = nets
	}
	if req.RPKIServers != nil {
		servers, err := security.ValidateRPKIServers(*req.RPKIServers)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.RPKIServers = servers
	}
	if req.WGPubKey != nil {
		v := strings.TrimSpace(*req.WGPubKey)
		if err := security.ValidateWGKey("wgPubKey", v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.WGPublicKey = v
	}
	if req.WGPrivKey != nil {
		v := strings.TrimSpace(*req.WGPrivKey)
		if err := security.ValidateWGKey("wgPrivKey", v); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		updated.WGPrivateKey = v
	}
	if req.PortRangeStart != nil {
		updated.PortRangeStart = *req.PortRangeStart
	}
	if req.PortRangeEnd != nil {
		updated.PortRangeEnd = *req.PortRangeEnd
	}
	if err := security.ValidatePortRange(updated.PortRangeStart, updated.PortRangeEnd); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var (
		newManagedKeyID string
		newlySavedPath  string
	)
	if strings.TrimSpace(req.SSHKeyID) != "" || strings.TrimSpace(req.SSHPrivateKey) != "" {
		kp, algo, pub, mkID, savedPath, kErr := s.resolveNodeSSHKey(req.SSHKeyID, req.SSHPrivateKey)
		if kErr != nil {
			if errors.Is(kErr, database.ErrSSHKeyInUse) {
				writeError(w, http.StatusConflict, kErr.Error())
				return
			}
			writeError(w, http.StatusBadRequest, kErr.Error())
			return
		}
		updated.SSHKeyPath = kp
		updated.SSHKeyAlgo = algo
		updated.SSHPublicKey = pub
		newManagedKeyID = mkID
		newlySavedPath = savedPath
	}

	oldKeyPath, err := s.db.UpdateNode(&updated, newManagedKeyID)
	if err != nil {
		if newlySavedPath != "" {
			_ = sshclient.RemovePrivateKeyFromDisk(s.cfg.UserdataDir, newlySavedPath)
		}
		if errors.Is(err, database.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "node name already exists")
			return
		}
		if errors.Is(err, database.ErrSSHKeyInUse) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		postLog.Error(fmt.Sprintf("failed to update node (id=%d): %v", updated.ID, err))
		writeError(w, http.StatusInternalServerError, "failed to update node")
		return
	}

	if oldKeyPath != "" {
		if rmErr := sshclient.RemovePrivateKeyFromDisk(s.cfg.UserdataDir, oldKeyPath); rmErr != nil {
			postLog.Warning(fmt.Sprintf("failed to remove rotated ssh key file (nodeId=%d): %v", updated.ID, rmErr))
		}
	}

	// 若本次修改涉及 BIRD 2 参数, 先在本地配置镜像中按原文区间精确替换, 再原子同步至远端并重载.
	oldBirdParams := s.nodeBirdParams(existing)
	newBirdParams := s.nodeBirdParams(&updated)
	birdSynced := false
	birdCheckOutput := ""
	birdSyncError := ""
	updatedFiles := []string{}

	if deployer.IsBirdConfigChanged(oldBirdParams, newBirdParams) && s.deployer != nil && updated.BirdInitialized {
		sshCfg, cfgErr := s.buildNodeSSHConfig(&updated)
		if cfgErr != nil {
			birdSyncError = cfgErr.Error()
		} else {
			syncCtx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
			syncRes, syncErr := s.deployer.SyncNodeBirdChanges(syncCtx, sshCfg, newBirdParams.LocalMirrorDir, oldBirdParams, newBirdParams)
			cancel()
			if syncRes != nil {
				birdSynced = syncRes.BirdSynced
				birdCheckOutput = syncRes.BirdCheckOutput
				if len(syncRes.UpdatedFiles) > 0 {
					updatedFiles = syncRes.UpdatedFiles
				}
			}
			if syncErr != nil {
				birdSyncError = syncErr.Error()
				postLog.Warning(fmt.Sprintf("node updated (id=%d name=%s) but BIRD config sync failed: %v", updated.ID, updated.Name, syncErr))
			}
		}
	}

	s.recordAudit(user.ID, "node.edit", "node", updated.ID, true, fmt.Sprintf("name=%s status=%s keyRotated=%t birdSynced=%t files=%d", updated.Name, updated.Status, oldKeyPath != "", birdSynced, len(updatedFiles)))
	postLog.Info(fmt.Sprintf("node updated: id=%d name=%s status=%s birdSynced=%t", updated.ID, updated.Name, updated.Status, birdSynced))

	respData := map[string]any{
		"nodeId":          updated.ID,
		"birdSynced":      birdSynced,
		"updatedFiles":    updatedFiles,
		"birdCheckOutput": birdCheckOutput,
	}
	if birdSyncError != "" {
		respData["birdSyncError"] = birdSyncError
	}
	writeSuccess(w, "node updated", respData)
}

// handleNodesDelete 处理 DELETE /api/v1/nodes/delete 请求, 删除节点记录并清理其本地托管私钥文件.
func (s *Server) handleNodesDelete(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var nodeID int64

	if qID := strings.TrimSpace(r.URL.Query().Get("nodeId")); qID != "" {
		parsed, err := strconv.ParseInt(qID, 10, 64)
		if err != nil || parsed <= 0 {
			writeError(w, http.StatusBadRequest, "invalid nodeId query parameter")
			return
		}
		nodeID = parsed
	} else {
		var req struct {
			NodeID int64 `json:"nodeId"`
		}
		if err := decodeJSONBody(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		nodeID = req.NodeID
	}

	if nodeID <= 0 {
		writeError(w, http.StatusBadRequest, "valid nodeId is required")
		return
	}

	keyPath, err := s.db.DeleteNode(nodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		if errors.Is(err, database.ErrNodeInUse) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		postLog.Error(fmt.Sprintf("failed to delete node (id=%d): %v", nodeID, err))
		writeError(w, http.StatusInternalServerError, "failed to delete node")
		return
	}

	if keyPath != "" {
		if rmErr := sshclient.RemovePrivateKeyFromDisk(s.cfg.UserdataDir, keyPath); rmErr != nil {
			postLog.Warning(fmt.Sprintf("node deleted (id=%d) but failed to remove orphaned ssh key file: %v", nodeID, rmErr))
		}
	}
	if rmErr := deployer.RemoveLocalBirdMirror(s.cfg.UserdataDir, nodeID); rmErr != nil {
		postLog.Warning(fmt.Sprintf("node deleted (id=%d) but failed to remove local bird mirror: %v", nodeID, rmErr))
	}

	s.recordAudit(user.ID, "node.delete", "node", nodeID, true, "node removed (managed ssh keys preserved)")
	postLog.Info(fmt.Sprintf("node deleted: id=%d", nodeID))

	writeSuccess(w, "node deleted", nil)
}

// handleNodesTestSSH 处理 POST /api/v1/nodes/testSsh 请求, 使用节点 SSH Key 检测连通性与 bird/birdc/wg 权限.
func (s *Server) handleNodesTestSSH(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		NodeID int64 `json:"nodeId"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.NodeID <= 0 {
		writeError(w, http.StatusBadRequest, "valid nodeId is required")
		return
	}

	n, err := s.db.GetNodeByID(req.NodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}

	sshCfg, err := s.buildNodeSSHConfig(n)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	exec, err := s.deployer.DialNode(ctx, sshCfg)
	if err != nil {
		s.recordAudit(user.ID, "node.test_ssh", "node", n.ID, false, err.Error())
		writeError(w, http.StatusBadGateway, fmt.Sprintf("ssh connection failed: %v", err))
		return
	}
	defer exec.Close()

	res, err := sshclient.TestNodeConnectivity(ctx, exec)
	if err != nil {
		s.recordAudit(user.ID, "node.test_ssh", "node", n.ID, false, err.Error())
		writeError(w, http.StatusBadGateway, fmt.Sprintf("ssh diagnostics failed: %v", err))
		return
	}

	// 同步刷新并持久化节点发行版、内核、硬件与 Init System 信息.
	sysInfo, probeErr := deployer.CollectNodeSystemInfo(ctx, exec)
	if probeErr == nil && sysInfo != nil {
		_ = s.db.UpdateNodeSystemInfo(n.ID, sysInfo)
	}

	s.recordAudit(user.ID, "node.test_ssh", "node", n.ID, true, fmt.Sprintf("bird=%s wg=%t writable=%t", res.BirdVersion, res.WGInstalled, res.BirdDirWritable))
	writeSuccess(w, "ssh connectivity verified", map[string]any{
		"latencyMs":       res.LatencyMs,
		"birdVersion":     res.BirdVersion,
		"wgInstalled":     res.WGInstalled,
		"birdDirWritable": res.BirdDirWritable,
		"systemInfo":      sysInfo,
	})
}

// resolveAdHocNodeSSHConfig 从向导传入的 SSH 参数 (或已有 nodeId) 解析仅公钥认证的 SSH 连接配置.
func (s *Server) resolveAdHocNodeSSHConfig(nodeID int64, sshHost string, sshPort int, sshUser, sshKeyID, sshPassword string) (sshclient.ConnectConfig, int, string) {
	if strings.TrimSpace(sshPassword) != "" {
		return sshclient.ConnectConfig{}, http.StatusBadRequest, "ssh password authentication is strictly forbidden; use sshKeyId"
	}
	if nodeID > 0 {
		n, err := s.db.GetNodeByID(nodeID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return sshclient.ConnectConfig{}, http.StatusNotFound, "node not found"
			}
			return sshclient.ConnectConfig{}, http.StatusInternalServerError, "failed to load node"
		}
		cfg, cfgErr := s.buildNodeSSHConfig(n)
		if cfgErr != nil {
			return sshclient.ConnectConfig{}, http.StatusBadRequest, cfgErr.Error()
		}
		return cfg, http.StatusOK, ""
	}

	sshHost = strings.TrimSpace(sshHost)
	sshUser = strings.TrimSpace(sshUser)
	sshKeyID = strings.TrimSpace(sshKeyID)
	if sshPort == 0 {
		sshPort = 22
	}
	for _, vErr := range []error{
		security.ValidateSSHHost(sshHost),
		security.ValidateSSHPort(sshPort),
		security.ValidateSSHUser(sshUser),
	} {
		if vErr != nil {
			return sshclient.ConnectConfig{}, http.StatusBadRequest, vErr.Error()
		}
	}
	if sshKeyID == "" {
		return sshclient.ConnectConfig{}, http.StatusBadRequest, "sshKeyId is required"
	}

	keyPath, _, _, _, _, err := s.resolveNodeSSHKey(sshKeyID, "")
	if err != nil {
		return sshclient.ConnectConfig{}, http.StatusBadRequest, err.Error()
	}
	fullKeyPath, err := sshclient.ResolveManagedKeyPath(s.cfg.UserdataDir, keyPath)
	if err != nil {
		return sshclient.ConnectConfig{}, http.StatusInternalServerError, err.Error()
	}
	return sshclient.ConnectConfig{
		Host:        sshHost,
		Port:        sshPort,
		User:        sshUser,
		KeyFilePath: fullKeyPath,
		Timeout:     15 * time.Second,
	}, http.StatusOK, ""
}

// handleNodesProbeSSH 处理 POST /api/v1/nodes/probeSsh 请求, 在添加节点向导第一步测试未入库节点的 SSH 可达性与基础环境.
func (s *Server) handleNodesProbeSSH(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		NodeID      int64  `json:"nodeId"`
		SSHHost     string `json:"sshHost"`
		SSHPort     int    `json:"sshPort"`
		SSHUser     string `json:"sshUser"`
		SSHKeyID    string `json:"sshKeyId"`
		SSHPassword string `json:"sshPassword"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	sshCfg, status, errMsg := s.resolveAdHocNodeSSHConfig(req.NodeID, req.SSHHost, req.SSHPort, req.SSHUser, req.SSHKeyID, req.SSHPassword)
	if status != http.StatusOK {
		writeError(w, status, errMsg)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	exec, err := s.deployer.DialNode(ctx, sshCfg)
	if err != nil {
		s.recordAudit(user.ID, "node.probe_ssh", "node", req.NodeID, false, fmt.Sprintf("host=%s err=%v", sshCfg.Host, err))
		writeError(w, http.StatusBadGateway, fmt.Sprintf("ssh connection failed: %v", err))
		return
	}
	defer exec.Close()

	res, err := sshclient.TestNodeConnectivity(ctx, exec)
	if err != nil {
		s.recordAudit(user.ID, "node.probe_ssh", "node", req.NodeID, false, fmt.Sprintf("host=%s err=%v", sshCfg.Host, err))
		writeError(w, http.StatusBadGateway, fmt.Sprintf("ssh diagnostics failed: %v", err))
		return
	}

	sysInfo, _ := deployer.CollectNodeSystemInfo(ctx, exec)
	s.recordAudit(user.ID, "node.probe_ssh", "node", req.NodeID, true, fmt.Sprintf("host=%s latency=%dms bird=%s wg=%t", sshCfg.Host, res.LatencyMs, res.BirdVersion, res.WGInstalled))

	writeSuccess(w, "node is reachable via SSH", map[string]any{
		"reachable":       true,
		"latencyMs":       res.LatencyMs,
		"birdVersion":     res.BirdVersion,
		"wgInstalled":     res.WGInstalled,
		"birdDirWritable": res.BirdDirWritable,
		"systemInfo":      sysInfo,
	})
}

// handleNodesProbeBird 处理 POST /api/v1/nodes/probeBird 请求, 按服务端 BIRD 模板键值与目录结构探测节点已有 BIRD 配置及 DN42 Peer.
func (s *Server) handleNodesProbeBird(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		NodeID      int64  `json:"nodeId"`
		SSHHost     string `json:"sshHost"`
		SSHPort     int    `json:"sshPort"`
		SSHUser     string `json:"sshUser"`
		SSHKeyID    string `json:"sshKeyId"`
		SSHPassword string `json:"sshPassword"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	sshCfg, status, errMsg := s.resolveAdHocNodeSSHConfig(req.NodeID, req.SSHHost, req.SSHPort, req.SSHUser, req.SSHKeyID, req.SSHPassword)
	if status != http.StatusOK {
		writeError(w, status, errMsg)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	probeRes, err := s.deployer.ProbeNodeBirdConfig(ctx, sshCfg)
	if err != nil {
		s.recordAudit(user.ID, "node.probe_bird", "node", req.NodeID, false, fmt.Sprintf("host=%s err=%v", sshCfg.Host, err))
		writeError(w, http.StatusBadGateway, fmt.Sprintf("failed to probe BIRD configuration: %v", err))
		return
	}

	s.recordAudit(user.ID, "node.probe_bird", "node", req.NodeID, true, fmt.Sprintf("host=%s matched=%t peers=%d", sshCfg.Host, probeRes.TemplateMatched, len(probeRes.DetectedPeers)))
	writeSuccess(w, "BIRD configuration probed", probeRes)
}

// handleNodesProbeDirs 处理 POST /api/v1/nodes/probeDirs 请求, 探测节点 /etc/bird 与 /etc/wireguard 配置目录是否存在且非空.
func (s *Server) handleNodesProbeDirs(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		NodeID      int64  `json:"nodeId"`
		SSHHost     string `json:"sshHost"`
		SSHPort     int    `json:"sshPort"`
		SSHUser     string `json:"sshUser"`
		SSHKeyID    string `json:"sshKeyId"`
		SSHPassword string `json:"sshPassword"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	sshCfg, status, errMsg := s.resolveAdHocNodeSSHConfig(req.NodeID, req.SSHHost, req.SSHPort, req.SSHUser, req.SSHKeyID, req.SSHPassword)
	if status != http.StatusOK {
		writeError(w, status, errMsg)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	dirsRes, err := s.deployer.ProbeNodeConfigDirs(ctx, sshCfg)
	if err != nil {
		s.recordAudit(user.ID, "node.probe_dirs", "node", req.NodeID, false, fmt.Sprintf("host=%s err=%v", sshCfg.Host, err))
		writeError(w, http.StatusBadGateway, fmt.Sprintf("failed to probe config directories: %v", err))
		return
	}

	s.recordAudit(user.ID, "node.probe_dirs", "node", req.NodeID, true, fmt.Sprintf("host=%s birdNonEmpty=%t wgNonEmpty=%t", sshCfg.Host, dirsRes.Bird.NonEmpty, dirsRes.WireGuard.NonEmpty))
	writeSuccess(w, "configuration directories probed", dirsRes)
}

// handleNodesInitBird 处理 POST /api/v1/nodes/initBird 请求, 使用 ./template/bird 原子下发并重载节点 BIRD 2 配置, 支持按需备份至 /etc/{name}.bak 与导入已有 DN42 Peer.
func (s *Server) handleNodesInitBird(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r)
	var req struct {
		NodeID               int64 `json:"nodeId"`
		ForceBackup          *bool `json:"forceBackup"`
		BackupExistingConfig *bool `json:"backupExistingConfig"`
		ImportExistingPeers  bool  `json:"importExistingPeers"`
	}
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.NodeID <= 0 {
		writeError(w, http.StatusBadRequest, "valid nodeId is required")
		return
	}

	n, err := s.db.GetNodeByID(req.NodeID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}

	sshCfg, err := s.buildNodeSSHConfig(n)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	opts := deployer.BirdInitOptions{}
	if req.BackupExistingConfig != nil {
		opts.BackupExistingConfig = *req.BackupExistingConfig
	} else {
		forceBackup := true
		if req.ForceBackup != nil {
			forceBackup = *req.ForceBackup
		}
		opts.ForceBackup = forceBackup
	}

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	initRes, err := s.deployer.InitNodeBirdWithOptions(ctx, sshCfg, s.nodeBirdParams(n), opts)
	if err != nil {
		detail := err.Error()
		if initRes != nil && initRes.BirdCheckOutput != "" {
			detail = initRes.BirdCheckOutput
		}
		s.recordAudit(user.ID, "node.init_bird", "node", n.ID, false, detail)
		writeError(w, http.StatusBadGateway, fmt.Sprintf("failed to initialize BIRD 2: %v", err))
		return
	}

	if err := s.db.UpdateNodeBirdInitialized(n.ID, true); err != nil {
		postLog.Warning(fmt.Sprintf("BIRD initialized on node %d but failed to update DB flag: %v", n.ID, err))
	}

	// 若用户在向导中确认一并导入节点上已有的 DN42 Peer, 则探测并落库至 peers 表 (保留既有接口名与端口).
	type importedPeerSummary struct {
		ASN         int64  `json:"asn"`
		IfName      string `json:"ifName"`
		LocalWGPort int    `json:"localWgPort"`
	}
	importedPeers := make([]importedPeerSummary, 0)
	skippedPeersCount := 0
	peerImportWarning := ""

	if req.ImportExistingPeers {
		probeRes, probeErr := s.deployer.ProbeNodeBirdConfig(ctx, sshCfg)
		if probeErr != nil {
			peerImportWarning = fmt.Sprintf("failed to scan existing peers: %v", probeErr)
			postLog.Warning(fmt.Sprintf("node %d initialized but existing peer scan failed: %v", n.ID, probeErr))
		} else if probeRes != nil {
			for _, dp := range probeRes.DetectedPeers {
				if security.ValidateDN42ASN(dp.ASN) != nil {
					skippedPeersCount++
					continue
				}
				if dp.PeerIPv4 == "" && dp.PeerIPv6 == "" && dp.PeerLinkLocal == "" {
					skippedPeersCount++
					continue
				}
				ifName := strings.TrimSpace(dp.IfName)
				if security.ValidateWGInterfaceName(ifName) != nil {
					ifName = fmt.Sprintf("dn42_%04d", dp.ASN%10000)
				}
				imported, impErr := s.db.ImportPeer(&database.Peer{
					UserID:              s.resolvePeerOwnerID(dp.ASN, user.ID),
					NodeID:              n.ID,
					ASN:                 dp.ASN,
					IfName:              ifName,
					LocalWGPort:         dp.LocalWGPort,
					PeerWGEndpoint:      strings.TrimSpace(dp.PeerWGEndpoint),
					PeerWGPubKey:        strings.TrimSpace(dp.PeerWGPubKey),
					PeerIPv4:            strings.TrimSpace(dp.PeerIPv4),
					PeerIPv6:            strings.TrimSpace(dp.PeerIPv6),
					PeerLinkLocal:       strings.TrimSpace(dp.PeerLinkLocal),
					PersistentKeepalive: dp.PersistentKeepalive,
					MTU:                 dp.MTU,
					MPBGP:               dp.MPBGP,
					ExtendedNextHop:     dp.ExtendedNextHop,
				})
				if impErr != nil {
					skippedPeersCount++
					postLog.Warning(fmt.Sprintf("skipped importing peer AS%d on node %d: %v", dp.ASN, n.ID, impErr))
					continue
				}
				importedPeers = append(importedPeers, importedPeerSummary{
					ASN:         imported.ASN,
					IfName:      imported.IfName,
					LocalWGPort: imported.LocalWGPort,
				})
			}
		}
	}

	s.recordAudit(user.ID, "node.init_bird", "node", n.ID, true, fmt.Sprintf("backup=%s wgBackup=%s importedPeers=%d skippedPeers=%d", initRes.BirdBackupPath, initRes.WGBackupPath, len(importedPeers), skippedPeersCount))
	postLog.Info(fmt.Sprintf("BIRD 2 initialized on node: id=%d name=%s birdBackup=%s wgBackup=%s importedPeers=%d", n.ID, n.Name, initRes.BirdBackupPath, initRes.WGBackupPath, len(importedPeers)))

	writeSuccess(w, "BIRD 2 initialized", map[string]any{
		"birdInitialized":    initRes.BirdInitialized,
		"backupPath":         initRes.BackupPath,
		"birdBackupPath":     initRes.BirdBackupPath,
		"wgBackupPath":       initRes.WGBackupPath,
		"birdCheckOutput":    initRes.BirdCheckOutput,
		"importedPeersCount": len(importedPeers),
		"skippedPeersCount":  skippedPeersCount,
		"importedPeers":      importedPeers,
		"peerImportWarning":  peerImportWarning,
	})
}

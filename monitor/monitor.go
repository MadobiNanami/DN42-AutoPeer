// 本文件实现后台节点/Peer/WireGuard 定时探针采集任务与失联僵尸 Peer 自动挂起清理调度器.
package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"autopeer/config"
	"autopeer/database"
	"autopeer/deployer"
	"autopeer/global"
	"autopeer/postLog"
	"autopeer/sshclient"
)

// AffectedPeerSummary 僵尸清理任务返回的单条受影响 Peer 摘要.
type AffectedPeerSummary struct {
	PeerID       int64  `json:"peerId"`
	NodeID       int64  `json:"nodeId"`
	ASN          int64  `json:"asn"`
	IfName       string `json:"ifName"`
	LastActiveAt string `json:"lastActiveAt"`
	Action       string `json:"action"`
}

// ZombieCleanupResult 僵尸 Peer 扫描与清理任务的执行摘要.
type ZombieCleanupResult struct {
	DryRun        bool                  `json:"dryRun"`
	ThresholdDays int                   `json:"thresholdDays"`
	AffectedCount int                   `json:"affectedCount"`
	AffectedPeers []AffectedPeerSummary `json:"affectedPeers"`
}

// Manager 负责周期性 SSH 探针采集与失联僵尸 Peer 自动清理.
type Manager struct {
	cfg      *config.Config
	db       *database.Controller
	deployer *deployer.Deployer
}

// New 创建后台探针与生命周期管理器实例.
func New(cfg *config.Config, db *database.Controller, d *deployer.Deployer) *Manager {
	return &Manager{
		cfg:      cfg,
		db:       db,
		deployer: d,
	}
}

// Start 启动探针采集与僵尸 Peer 巡检后台协程, 随 ctx 取消优雅退出.
// probeInterval: 探针周期 (<=0 默认 60s); zombieInterval: 僵尸巡检周期 (<=0 默认 1h).
func (m *Manager) Start(ctx context.Context, probeInterval, zombieInterval time.Duration) {
	if probeInterval <= 0 {
		probeInterval = 60 * time.Second
	}
	if zombieInterval <= 0 {
		zombieInterval = time.Hour
	}

	go func() {
		ticker := time.NewTicker(probeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				probeCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
				m.RunProbeOnce(probeCtx)
				cancel()
			}
		}
	}()

	go func() {
		ticker := time.NewTicker(zombieInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				cleanCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				if res, err := m.RunZombieCleanup(cleanCtx, false, 0); err != nil {
					postLog.Warning(fmt.Sprintf("scheduled zombie cleanup failed: %v", err))
				} else if res.AffectedCount > 0 {
					postLog.Info(fmt.Sprintf("scheduled zombie cleanup suspended %d stale peers", res.AffectedCount))
				}
				cancel()
			}
		}
	}()
}

// RunProbeOnce 对全部非 offline 节点执行一轮 SSH 探针采集并更新 probe_snapshots 与 peers.last_active_at.
func (m *Manager) RunProbeOnce(ctx context.Context) {
	nodes, err := m.db.ListNodes()
	if err != nil {
		postLog.Warning(fmt.Sprintf("probe skipped: failed to list nodes: %v", err))
		return
	}

	now := time.Now().UTC()
	for i := range nodes {
		n := &nodes[i]
		if n.Status == "offline" {
			continue
		}

		if strings.TrimSpace(n.SSHKeyPath) == "" {
			_ = m.db.UpsertProbeSnapshot(&database.ProbeSnapshot{
				TargetType: "node",
				TargetID:   n.ID,
				IsUp:       false,
				RawDetail:  "no SSH key configured",
			})
			continue
		}

		keyPath, err := sshclient.ResolveManagedKeyPath(m.cfg.UserdataDir, n.SSHKeyPath)
		if err != nil {
			continue
		}
		sshCfg := sshclient.ConnectConfig{
			Host:        n.SSHHost,
			Port:        n.SSHPort,
			User:        n.SSHUser,
			KeyFilePath: keyPath,
			Timeout:     10 * time.Second,
		}

		exec, err := m.deployer.DialNode(ctx, sshCfg)
		if err != nil {
			_ = m.db.UpsertProbeSnapshot(&database.ProbeSnapshot{
				TargetType: "node",
				TargetID:   n.ID,
				IsUp:       false,
				RawDetail:  err.Error(),
			})
			continue
		}

		metrics, rawMetrics, mErr := deployer.CollectNodeMetrics(ctx, exec)
		nodeUp := mErr == nil
		latency := 0
		if metrics != nil {
			latency = metrics.LatencyMs
		}
		if mErr != nil {
			rawMetrics = mErr.Error()
		}
		_ = m.db.UpsertProbeSnapshot(&database.ProbeSnapshot{
			TargetType: "node",
			TargetID:   n.ID,
			IsUp:       nodeUp,
			LatencyMs:  latency,
			RawDetail:  rawMetrics,
		})

		wgMap, _ := deployer.CollectWGDump(ctx, exec)
		birdMap, _ := deployer.CollectBirdProtocols(ctx, exec)
		_ = exec.Close()

		peers, pErr := m.db.ListPeers(0, true, n.ID, 0)
		if pErr != nil {
			continue
		}
		for _, p := range peers {
			if !p.IsPassed || p.Status == "suspended" {
				continue
			}
			wgSt, hasWG := wgMap[p.IfName]
			bgpSt, hasBGP := birdMap[p.IfName]
			if !hasBGP {
				if v4, ok := birdMap[p.IfName+"_v4"]; ok {
					bgpSt = v4
					hasBGP = true
				}
			}

			wgHealthy := hasWG && wgSt.LatestHandshake != nil && now.Sub(*wgSt.LatestHandshake) <= 5*time.Minute
			bgpHealthy := hasBGP && strings.EqualFold(bgpSt.State, "Established")

			wgMeta, _ := json.Marshal(map[string]any{"endpoint": wgSt.Endpoint, "ifName": p.IfName})
			_ = m.db.UpsertProbeSnapshot(&database.ProbeSnapshot{
				TargetType:    "wg",
				TargetID:      p.ID,
				IsUp:          wgHealthy,
				WGHandshakeAt: wgSt.LatestHandshake,
				WGRXBytes:     wgSt.RXBytes,
				WGTXBytes:     wgSt.TXBytes,
				RawDetail:     string(wgMeta),
			})

			bgpMeta, _ := json.Marshal(map[string]any{"since": bgpSt.Since, "lastError": bgpSt.LastError})
			_ = m.db.UpsertProbeSnapshot(&database.ProbeSnapshot{
				TargetType:  "peer",
				TargetID:    p.ID,
				IsUp:        bgpHealthy,
				BGPState:    bgpSt.State,
				BGPImported: bgpSt.Imported,
				BGPExported: bgpSt.Exported,
				RawDetail:   string(bgpMeta),
			})

			if wgHealthy || bgpHealthy {
				_ = m.db.TouchPeerLastActive(p.ID, now)
			}
		}
	}
}

// RunZombieCleanup 扫描并清理长期失联的僵尸 Peer; dryRun 为 true 时仅返回待清理清单而不做变更.
// operatorUserID: 触发者用户 ID (0 表示系统定时任务).
func (m *Manager) RunZombieCleanup(ctx context.Context, dryRun bool, operatorUserID int64) (*ZombieCleanupResult, error) {
	zombieDays := 30
	if liveCfg := global.GetConfig(); liveCfg != nil && liveCfg.DN42.ZombieDays > 0 {
		zombieDays = liveCfg.DN42.ZombieDays
	} else if m.cfg != nil && m.cfg.DN42.ZombieDays > 0 {
		zombieDays = m.cfg.DN42.ZombieDays
	}

	cutoff := time.Now().UTC().Add(-time.Duration(zombieDays) * 24 * time.Hour)
	stalePeers, err := m.db.ListStaleActivePeers(cutoff)
	if err != nil {
		return nil, err
	}

	res := &ZombieCleanupResult{
		DryRun:        dryRun,
		ThresholdDays: zombieDays,
		AffectedPeers: make([]AffectedPeerSummary, 0, len(stalePeers)),
	}

	for _, p := range stalePeers {
		action := "would_suspend"
		if !dryRun {
			if node, nErr := m.db.GetNodeByID(p.NodeID); nErr == nil {
				if keyPath, kErr := sshclient.ResolveManagedKeyPath(m.cfg.UserdataDir, node.SSHKeyPath); kErr == nil {
					sshCfg := sshclient.ConnectConfig{
						Host:        node.SSHHost,
						Port:        node.SSHPort,
						User:        node.SSHUser,
						KeyFilePath: keyPath,
						Timeout:     15 * time.Second,
					}
					if rmErr := m.deployer.RemovePeer(ctx, sshCfg, p.IfName, node.SystemInfo.InitSystem); rmErr != nil {
						postLog.Warning(fmt.Sprintf("zombie cleanup remote removal failed (peerId=%d if=%s): %v", p.ID, p.IfName, rmErr))
					}
				}
			}

			if _, updErr := m.db.UpdatePeerStatus(p.ID, "suspended"); updErr != nil {
				postLog.Error(fmt.Sprintf("zombie cleanup failed to suspend peer %d: %v", p.ID, updErr))
				continue
			}
			action = "suspended"
			_ = m.db.CreateAuditLog(&database.AuditLog{
				UserID:     operatorUserID,
				Action:     "zombie.cleanup",
				TargetType: "peer",
				TargetID:   p.ID,
				Success:    true,
				Detail:     fmt.Sprintf("asn=%d if=%s thresholdDays=%d", p.ASN, p.IfName, zombieDays),
			})
		}

		res.AffectedPeers = append(res.AffectedPeers, AffectedPeerSummary{
			PeerID:       p.ID,
			NodeID:       p.NodeID,
			ASN:          p.ASN,
			IfName:       p.IfName,
			LastActiveAt: p.LastActiveAt.UTC().Format(time.RFC3339),
			Action:       action,
		})
	}
	res.AffectedCount = len(res.AffectedPeers)
	return res, nil
}

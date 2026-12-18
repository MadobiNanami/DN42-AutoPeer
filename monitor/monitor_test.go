// 本文件包含探针单轮采集与僵尸 Peer 清理 (dryRun 及实际挂起释放端口) 的单元测试.
package monitor

import (
	"context"
	"os"
	"testing"
	"time"

	"autopeer/config"
	"autopeer/database"
	_ "autopeer/database/sqlite"
	"autopeer/deployer"
	"autopeer/sshclient"
)

type stubMonitorExec struct{}

func (s *stubMonitorExec) Run(_ context.Context, cmd string) (string, string, error) {
	switch {
	case cmd[:3] == "cat":
		return "0.10 0.20 0.30 1/100 123\n---\n86400.5 1000.0\n---\nMemTotal: 2048000 kB\nMemAvailable: 1024000 kB", "", nil
	case cmd[:7] == "wg show":
		return "dn42_1234\tPUB\t(none)\t198.51.100.20:51820\t172.20.0.0/14\t1700000000\t512\t1024\t25", "", nil
	case cmd[:5] == "birdc":
		return "dn42_1234 BGP --- up 2026-12-17 Established\n  Routes: 10 imported, 2 exported", "", nil
	default:
		return "ok", "", nil
	}
}
func (s *stubMonitorExec) WriteFile(_ string, _ []byte, _ os.FileMode) error { return nil }
func (s *stubMonitorExec) MkdirAll(_ string) error                           { return nil }
func (s *stubMonitorExec) Close() error                                      { return nil }

// TestProbeAndZombieCleanup 验证探针写入快照及僵尸清理 dryRun 与实际挂起释放端口行为.
func TestProbeAndZombieCleanup(t *testing.T) {
	cfg := &config.Config{
		UserdataDir: t.TempDir(),
		Database:    config.DatabaseConfig{Type: "sqlite", SQLiteFile: "mon.db"},
		DN42:        config.DN42Config{ZombieDays: 30},
	}
	db, err := database.NewController(cfg)
	if err != nil {
		t.Fatalf("init db failed: %v", err)
	}
	defer db.Close()

	u, _ := db.CreateLocalUser(&database.User{Username: "monadmin", PasswordHash: "h", Email: "m@dn42.example"})
	n, _ := db.CreateNode(&database.Node{
		Name: "edge-mon", Region: "EU-DE", SSHHost: "203.0.113.10", SSHPort: 22, SSHUser: "root",
		SSHKeyPath: "k.key", SSHKeyAlgo: "ed25519", SSHPublicKey: "ssh-ed25519 AAAA",
		RouterID: "172.22.100.1", DN42ASN: 4242421000, LocalDN42IPv4: "172.22.100.1",
		LocalDN42IPv6: "fd42:4242:1000::1", LocalLinkLocal: "fe80::1",
		WGPublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", WGPrivateKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
		PortRangeStart: 20000, PortRangeEnd: 20010, MaxPeers: 10, Status: "online",
	}, "")
	p, _ := db.CreatePeer(&database.Peer{
		UserID: u.ID, NodeID: n.ID, ASN: 4242421234, PeerWGPubKey: "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=",
		PeerIPv4: "172.22.100.2", MPBGP: true, ExtendedNextHop: true, IsPassed: true,
	})

	d := deployer.New("", nil, func(_ context.Context, _ sshclient.ConnectConfig) (sshclient.Executor, error) {
		return &stubMonitorExec{}, nil
	})
	mgr := New(cfg, db, d)

	// 1. 探针采集写入 node / peer / wg 快照.
	mgr.RunProbeOnce(context.Background())
	nodeSnaps, _ := db.ListProbeSnapshots("node")
	peerSnaps, _ := db.ListProbeSnapshots("peer")
	if len(nodeSnaps) != 1 || !nodeSnaps[0].IsUp || len(peerSnaps) != 1 || peerSnaps[0].BGPState != "Established" {
		t.Fatalf("unexpected probe snapshots: node=%+v peer=%+v", nodeSnaps, peerSnaps)
	}

	// 2. 模拟 Peer 失联 45 天并验证 dryRun 与实际挂起清理.
	_ = db.TouchPeerLastActive(p.ID, time.Now().UTC().Add(-45*24*time.Hour))
	dryRes, err := mgr.RunZombieCleanup(context.Background(), true, u.ID)
	if err != nil || dryRes.AffectedCount != 1 {
		t.Fatalf("dryRun cleanup unexpected: res=%+v err=%v", dryRes, err)
	}
	stillActive, _ := db.GetPeerByID(p.ID)
	if stillActive.Status != "active" {
		t.Fatalf("dryRun must not mutate peer status")
	}

	realRes, err := mgr.RunZombieCleanup(context.Background(), false, u.ID)
	if err != nil || realRes.AffectedCount != 1 {
		t.Fatalf("real cleanup unexpected: res=%+v err=%v", realRes, err)
	}
	suspended, _ := db.GetPeerByID(p.ID)
	if suspended.Status != "suspended" || suspended.LocalWGPort != 0 {
		t.Fatalf("expected peer suspended with released port 0, got %+v", suspended)
	}
}

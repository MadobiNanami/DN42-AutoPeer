// 本文件测试节点 BIRD 2 本地镜像保存、编辑参数时按原文区间精确替换 (保留自定义注释)、仅同步变更文件以及预检失败双端回滚逻辑.
package deployer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"autopeer/sshclient"
)

type syncMockExec struct {
	written      map[string]string
	failPreCheck bool
	commands     []string
}

func (m *syncMockExec) Run(_ context.Context, cmd string) (string, string, error) {
	m.commands = append(m.commands, cmd)
	if m.failPreCheck && strings.HasPrefix(cmd, "bird -p") {
		return "bird: /etc/bird/bird.conf: syntax error", "", errors.New("exit status 1")
	}
	return "ok", "", nil
}

func (m *syncMockExec) WriteFile(remotePath string, data []byte, _ os.FileMode) error {
	if m.written == nil {
		m.written = make(map[string]string)
	}
	m.written[remotePath] = string(data)
	return nil
}

func (m *syncMockExec) MkdirAll(_ string) error { return nil }
func (m *syncMockExec) Close() error            { return nil }

// TestLocalMirrorPatchAndSyncFlow 验证初始化镜像落盘、保留自定义行精确替换、增量同步与失败双端回滚.
func TestLocalMirrorPatchAndSyncFlow(t *testing.T) {
	tmp := t.TempDir()
	mirrorDir := GetNodeBirdMirrorDir(tmp, 7)

	mock := &syncMockExec{}
	d := New(filepath.Join("..", "template", "bird"), []string{"rpki1.dn42.us:8082"}, func(_ context.Context, _ sshclient.ConnectConfig) (sshclient.Executor, error) {
		return mock, nil
	})

	initial := BirdNodeParams{
		Name:           "jp-tyo-01",
		Region:         "AP-JP",
		RouterID:       "172.22.100.1",
		DN42ASN:        4242421234,
		LocalDN42IPv4:  "172.22.100.1",
		LocalDN42IPv6:  "fd42:1234::1",
		OwnNetsV4:      []string{"172.22.100.0/24"},
		OwnNetsV6:      []string{"fd42:1234::/48"},
		IntraNetsV4:    []string{"192.168.10.0/24"},
		RPKIServers:    []string{"rpki1.dn42.us:8082"},
		InitSystem:     "systemd",
		BirdService:    "bird",
		LocalMirrorDir: mirrorDir,
	}

	// 1. 初始化下发并确认本地镜像已保存全部 10 份配置.
	initRes, err := d.InitNodeBird(context.Background(), sshclient.ConnectConfig{}, initial, false)
	if err != nil || !initRes.BirdInitialized {
		t.Fatalf("InitNodeBird failed: res=%+v err=%v", initRes, err)
	}
	for _, rel := range birdTemplateFiles {
		if _, err := os.Stat(filepath.Join(mirrorDir, filepath.FromSlash(rel))); err != nil {
			t.Fatalf("expected local mirror file %s to exist: %v", rel, err)
		}
	}

	// 2. 在本地 bird.conf 与 dn42/defs.conf 中追加自定义注释, 验证后续精准区间替换不会抹掉这些内容.
	customMarker := "# custom-admin-preservation-marker"
	birdConfPath := filepath.Join(mirrorDir, "bird.conf")
	rawBird, _ := os.ReadFile(birdConfPath)
	_ = os.WriteFile(birdConfPath, append(rawBird, []byte("\n"+customMarker+"\n")...), 0640)

	defsConfPath := filepath.Join(mirrorDir, "dn42", "defs.conf")
	rawDefs, _ := os.ReadFile(defsConfPath)
	_ = os.WriteFile(defsConfPath, append(rawDefs, []byte("\n"+customMarker+"\n")...), 0640)

	// 3. 更改 RouterID、DN42ASN、OwnNetsV4、IntraNetsV4、RPKIServers 与 Region.
	mock.written = make(map[string]string)
	updated := initial
	updated.RouterID = "172.22.200.1"
	updated.DN42ASN = 4242425678
	updated.LocalDN42IPv4 = "172.22.200.1"
	updated.Region = "EU-DE"
	updated.OwnNetsV4 = []string{"172.22.200.0/24", "172.22.201.0/24"}
	updated.IntraNetsV4 = []string{"10.99.0.0/16"}
	updated.RPKIServers = []string{"rpki2.dn42.us:8082", "rpki3.dn42.us:8282"}

	syncRes, err := d.SyncNodeBirdChanges(context.Background(), sshclient.ConnectConfig{}, mirrorDir, initial, updated)
	if err != nil || !syncRes.BirdSynced {
		t.Fatalf("SyncNodeBirdChanges failed: res=%+v err=%v", syncRes, err)
	}

	// 验证仅变更文件被同步 (未触碰 dn42/pipe.conf、dn42/ebgp.conf 等).
	if _, touched := mock.written["/etc/bird/dn42/pipe.conf"]; touched {
		t.Fatalf("expected untouched file dn42/pipe.conf not to be re-uploaded")
	}

	// 验证替换结果精确生效且自定义注释完整保留.
	newBird, _ := os.ReadFile(birdConfPath)
	if !strings.Contains(string(newBird), "router id 172.22.200.1;") || !strings.Contains(string(newBird), customMarker) {
		t.Fatalf("bird.conf patch did not preserve marker or update router id:\n%s", string(newBird))
	}
	newDefs, _ := os.ReadFile(defsConfPath)
	if !strings.Contains(string(newDefs), "define DN42_OWNAS       = 4242425678;") ||
		!strings.Contains(string(newDefs), "define DN42_OWNIP       = 172.22.200.1;") ||
		!strings.Contains(string(newDefs), "define DN42_REGION      = 41;") ||
		!strings.Contains(string(newDefs), "172.22.201.0/24+") ||
		!strings.Contains(string(newDefs), customMarker) {
		t.Fatalf("dn42/defs.conf patch unexpected:\n%s", string(newDefs))
	}
	newStatic, _ := os.ReadFile(filepath.Join(mirrorDir, "dn42", "static.conf"))
	if !strings.Contains(string(newStatic), "route 172.22.201.0/24 reject;") {
		t.Fatalf("dn42/static.conf patch unexpected:\n%s", string(newStatic))
	}
	newCommon, _ := os.ReadFile(filepath.Join(mirrorDir, "common.conf"))
	if !strings.Contains(string(newCommon), "10.99.0.0/16+") {
		t.Fatalf("common.conf patch unexpected:\n%s", string(newCommon))
	}
	newRPKI, _ := os.ReadFile(filepath.Join(mirrorDir, "dn42", "rpki.conf"))
	if !strings.Contains(string(newRPKI), `remote "rpki3.dn42.us" port 8282;`) {
		t.Fatalf("dn42/rpki.conf patch unexpected:\n%s", string(newRPKI))
	}

	// 4. 模拟远端 bird -p 预检失败, 验证本地镜像必须回滚至修改前的内容.
	mock.failPreCheck = true
	badUpdate := updated
	badUpdate.RouterID = "172.22.250.1"
	if _, err := d.SyncNodeBirdChanges(context.Background(), sshclient.ConnectConfig{}, mirrorDir, updated, badUpdate); err == nil {
		t.Fatalf("expected SyncNodeBirdChanges to fail when bird -p returns error")
	}
	rolledBackBird, _ := os.ReadFile(birdConfPath)
	if !strings.Contains(string(rolledBackBird), "router id 172.22.200.1;") || strings.Contains(string(rolledBackBird), "172.22.250.1") {
		t.Fatalf("expected local mirror bird.conf to roll back on remote pre-check failure:\n%s", string(rolledBackBird))
	}
}

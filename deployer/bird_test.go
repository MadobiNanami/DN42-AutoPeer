// 本文件包含 BIRD 2 模板渲染及原子部署/预检失败回滚逻辑的单元测试.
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

type mockBirdExecutor struct {
	files        map[string]string
	dirs         []string
	commands     []string
	failPreCheck bool
	hasExisting  bool
}

func (m *mockBirdExecutor) Run(_ context.Context, cmd string) (string, string, error) {
	m.commands = append(m.commands, cmd)
	switch {
	case cmd == "test -f /etc/bird/bird.conf":
		if m.hasExisting {
			return "", "", nil
		}
		return "", "", errors.New("not found")
	case strings.HasPrefix(cmd, "bird -p"):
		if m.failPreCheck {
			return "bird: /etc/bird/bird.conf:10: syntax error", "", errors.New("exit status 1")
		}
		return "", "", nil
	default:
		return "Reconfigured", "", nil
	}
}

func (m *mockBirdExecutor) WriteFile(remotePath string, data []byte, _ os.FileMode) error {
	if m.files == nil {
		m.files = make(map[string]string)
	}
	m.files[remotePath] = string(data)
	return nil
}

func (m *mockBirdExecutor) MkdirAll(remotePath string) error {
	m.dirs = append(m.dirs, remotePath)
	return nil
}

func (m *mockBirdExecutor) Close() error { return nil }

// TestRenderBirdConfigs 验证完整 ./template/bird 模板渲染 (含空内网返回 false、自定义内网追加 + 及 RPKI 回退).
func TestRenderBirdConfigs(t *testing.T) {
	tplDir := filepath.Join("..", "template", "bird")
	d := New(tplDir, []string{"rpki1.dn42.us:8082", "rpki2.dn42.us:8082"}, nil)

	files, err := d.RenderBirdConfigs(BirdNodeParams{
		Name:          "hk-edge-01",
		Region:        "AP-HK",
		RouterID:      "172.22.100.1",
		DN42ASN:       4242421234,
		LocalDN42IPv4: "172.22.100.1",
		LocalDN42IPv6: "fd42:4242:1234::1",
		OwnNetsV4:     []string{"172.22.100.0/24"},
		OwnNetsV6:     []string{"fd42:4242:1234::/48"},
		IntraNetsV4:   []string{"192.168.10.0/24"},
		IntraNetsV6:   nil,
	})
	if err != nil {
		t.Fatalf("RenderBirdConfigs failed: %v", err)
	}
	if len(files) != len(birdTemplateFiles) {
		t.Fatalf("expected %d rendered files, got %d", len(birdTemplateFiles), len(files))
	}

	if !strings.Contains(string(files["bird.conf"]), "router id 172.22.100.1;") {
		t.Errorf("bird.conf missing router id")
	}
	common := string(files["common.conf"])
	if !strings.Contains(common, "192.168.10.0/24+") || !strings.Contains(common, "return false;") {
		t.Errorf("common.conf intra_net rendering unexpected:\n%s", common)
	}
	defs := string(files["dn42/defs.conf"])
	if !strings.Contains(defs, "define DN42_OWNAS       = 4242421234;") || !strings.Contains(defs, "define DN42_REGION      = 52;") {
		t.Errorf("defs.conf rendering unexpected:\n%s", defs)
	}
	rpki := string(files["dn42/rpki.conf"])
	if !strings.Contains(rpki, `remote "rpki1.dn42.us" port 8082;`) {
		t.Errorf("rpki.conf fallback servers missing:\n%s", rpki)
	}
}

// TestInitNodeBirdSuccessAndRollback 验证正常初始化重载与预检失败时的自动备份回滚.
func TestInitNodeBirdSuccessAndRollback(t *testing.T) {
	tplDir := filepath.Join("..", "template", "bird")
	params := BirdNodeParams{
		Name:          "de-edge-01",
		Region:        "EU-DE",
		DN42ASN:       4242421234,
		LocalDN42IPv4: "172.22.100.2",
		LocalDN42IPv6: "fd42:4242:1234::2",
	}

	// 1. 预检成功并触发 birdc configure.
	okExec := &mockBirdExecutor{hasExisting: true}
	dOK := New(tplDir, nil, func(_ context.Context, _ sshclient.ConnectConfig) (sshclient.Executor, error) {
		return okExec, nil
	})
	res, err := dOK.InitNodeBird(context.Background(), sshclient.ConnectConfig{}, params, true)
	if err != nil || !res.BirdInitialized || res.BackupPath == "" {
		t.Fatalf("expected successful BIRD init with backup, res=%+v err=%v", res, err)
	}
	if len(okExec.files) != len(birdTemplateFiles) {
		t.Fatalf("expected %d files written via SFTP, got %d", len(birdTemplateFiles), len(okExec.files))
	}

	// 2. 预检失败必须触发备份回滚且不执行 birdc configure.
	failExec := &mockBirdExecutor{hasExisting: true, failPreCheck: true}
	dFail := New(tplDir, nil, func(_ context.Context, _ sshclient.ConnectConfig) (sshclient.Executor, error) {
		return failExec, nil
	})
	failRes, err := dFail.InitNodeBird(context.Background(), sshclient.ConnectConfig{}, params, true)
	if err == nil || failRes.BirdInitialized {
		t.Fatalf("expected pre-check failure to abort init, res=%+v err=%v", failRes, err)
	}
	rolledBack := false
	reloaded := false
	for _, cmd := range failExec.commands {
		if strings.Contains(cmd, "cp -a "+failRes.BackupPath) {
			rolledBack = true
		}
		if strings.Contains(cmd, "birdc configure") {
			reloaded = true
		}
	}
	if !rolledBack || reloaded {
		t.Fatalf("expected rollback without reload, rolledBack=%v reloaded=%v", rolledBack, reloaded)
	}
}

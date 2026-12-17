// 本文件包含 global 包运行时状态与 SoftwareInfo 元数据的单元测试.
package global

import (
	"testing"

	"autopeer/config"
)

// TestSoftwareInfoAndRuntime 验证软件版本构建信息注入、配置覆盖与运行时全局状态读写.
// t: Go 测试上下文对象.
func TestSoftwareInfoAndRuntime(t *testing.T) {
	origInfo := GetSoftwareInfo()
	t.Cleanup(func() {
		softwareInfoMu.Lock()
		SoftwareInfo = origInfo
		softwareInfoMu.Unlock()
	})

	SetBuildInfo("abc1234", "2026-12-17T00:00:00Z")
	ApplyServerMetadata("DN42-AutoPeer-Node", "NanamiNet", "Production DN42 AutoPeer")

	info := GetSoftwareInfo()
	if info.Name != "DN42-AutoPeer-Node" || info.ServerHoster != "NanamiNet" {
		t.Fatalf("unexpected software metadata: %+v", info)
	}
	if info.CommitHash != "abc1234" || info.BuildTime != "2026-12-17T00:00:00Z" {
		t.Fatalf("unexpected build info: %+v", info)
	}
	if info.FullVersion() != info.Version+"."+info.BuildType+".abc1234" {
		t.Fatalf("unexpected full version: %s", info.FullVersion())
	}

	cfg := &config.Config{Debug: true}
	InitRuntime("/etc/autopeer/config.json", cfg)
	SetOnline(true)

	if GetConfig() != cfg {
		t.Fatalf("global config pointer mismatch")
	}
	st := GetStatus()
	if !st.Debug || !st.Online {
		t.Fatalf("unexpected runtime status flags: %+v", st)
	}
}

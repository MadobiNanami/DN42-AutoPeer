// 本文件测试远端节点系统信息 (OS/内核/硬件/Init System) 解析及 systemd/OpenRC/runit/sysvinit 命令适配逻辑.
package deployer

import (
	"strings"
	"testing"
)

// TestParseNodeSystemInfo 验证不同发行版与 Init System 探针输出的解析准确性.
func TestParseNodeSystemInfo(t *testing.T) {
	rawDebian := `OS=Debian GNU/Linux 13 (trixie)
KERNEL=6.12.12-amd64
ARCH=x86_64
INIT=systemd
BIRDSVC=bird
CPU=AMD EPYC 7763 64-Core Processor
CORES=4
MEMKB=4096000
DISKMB=40960
BIRDVER=BIRD version 2.16.1
WGVER=wireguard-tools v1.0.20210914 - https://git.zx2c4.com/wireguard-tools/
`
	info := ParseNodeSystemInfo(rawDebian)
	if info.OSDistro != "Debian GNU/Linux 13 (trixie)" || info.KernelVersion != "6.12.12-amd64" || info.Architecture != "x86_64" {
		t.Fatalf("unexpected OS/kernel/arch: %+v", info)
	}
	if info.InitSystem != "systemd" || info.BirdService != "bird" || info.CPUCores != 4 || info.MemoryTotalMB != 4000 || info.DiskTotalGB != 40 {
		t.Fatalf("unexpected hardware/init fields: %+v", info)
	}
	if !strings.Contains(info.BirdVersion, "2.16.1") || !strings.Contains(info.WGVersion, "wireguard-tools") {
		t.Fatalf("unexpected daemon versions: %+v", info)
	}

	rawAlpine := `OS=Alpine Linux v3.21
KERNEL=6.12.9-0-lts
ARCH=aarch64
INIT=openrc
BIRDSVC=bird2
CPU=Neoverse-N1
CORES=2
MEMKB=1048576
DISKMB=20480
BIRDVER=BIRD version 2.15.1
WGVER=wireguard-tools v1.0.20210914
`
	alpine := ParseNodeSystemInfo(rawAlpine)
	if alpine.InitSystem != "openrc" || alpine.BirdService != "bird2" || alpine.MemoryTotalMB != 1024 || alpine.DiskTotalGB != 20 {
		t.Fatalf("unexpected alpine parsed info: %+v", alpine)
	}
}

// TestInitSystemCommandBuilders 验证各 Init System 下 BIRD 启动与 WireGuard 启停/热重载命令生成.
func TestInitSystemCommandBuilders(t *testing.T) {
	if cmd := BuildStartBirdCommand("systemd", "bird"); !strings.Contains(cmd, "systemctl enable --now bird") {
		t.Fatalf("unexpected systemd bird command: %s", cmd)
	}
	if cmd := BuildStartBirdCommand("openrc", "bird2"); !strings.Contains(cmd, "rc-service bird2 start") || !strings.Contains(cmd, "rc-update add bird2") {
		t.Fatalf("unexpected openrc bird command: %s", cmd)
	}
	if cmd := BuildStartBirdCommand("runit", "bird"); !strings.Contains(cmd, "sv up bird") {
		t.Fatalf("unexpected runit bird command: %s", cmd)
	}
	if cmd := BuildStartBirdCommand("sysvinit", "bird"); !strings.Contains(cmd, "service bird start") {
		t.Fatalf("unexpected sysvinit bird command: %s", cmd)
	}

	if cmd := BuildWGUpCommand("systemd", "dn42_1001"); !strings.Contains(cmd, "systemctl enable --now wg-quick@dn42_1001") {
		t.Fatalf("unexpected systemd wg up command: %s", cmd)
	}
	if cmd := BuildWGDownCommand("systemd", "dn42_1001"); !strings.Contains(cmd, "systemctl disable --now wg-quick@dn42_1001") {
		t.Fatalf("unexpected systemd wg down command: %s", cmd)
	}
	if cmd := BuildWGUpCommand("openrc", "dn42_1001"); !strings.Contains(cmd, "rc-update add wg-quick.dn42_1001") {
		t.Fatalf("unexpected openrc wg up command: %s", cmd)
	}
	if cmd := BuildWGDownCommand("openrc", "dn42_1001"); !strings.Contains(cmd, "rc-service wg-quick.dn42_1001 stop") {
		t.Fatalf("unexpected openrc wg down command: %s", cmd)
	}

	reloadCmd := BuildWGReloadCommand("dn42_1001")
	if strings.Contains(reloadCmd, "bash") || !strings.Contains(reloadCmd, "wg syncconf dn42_1001") {
		t.Fatalf("expected POSIX sh wg reload command without bash: %s", reloadCmd)
	}
}

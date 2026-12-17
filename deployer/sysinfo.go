// 本文件实现远程路由节点发行版/内核/硬件/Init System 探测采集以及多 Init System (systemd/openrc/runit/sysvinit) 服务控制命令适配.
package deployer

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"autopeer/database"
	"autopeer/sshclient"
)

const nodeSysInfoProbeCmd = `sh -c '
OS=""
if [ -f /etc/os-release ]; then
  OS=$(grep -m1 "^PRETTY_NAME=" /etc/os-release | cut -d= -f2- | tr -d "\"'\''")
  if [ -z "$OS" ]; then
    OS=$(grep -m1 "^NAME=" /etc/os-release | cut -d= -f2- | tr -d "\"'\''")
  fi
fi
[ -z "$OS" ] && OS=$(uname -s 2>/dev/null)
echo "OS=$OS"
echo "KERNEL=$(uname -r 2>/dev/null)"
echo "ARCH=$(uname -m 2>/dev/null)"
INIT="unknown"
if [ -d /run/systemd/system ]; then
  INIT="systemd"
elif [ -d /run/openrc ] || command -v rc-service >/dev/null 2>&1; then
  INIT="openrc"
elif [ -d /etc/runit ] || [ -d /run/runit ] || command -v sv >/dev/null 2>&1; then
  INIT="runit"
elif [ -d /etc/init.d ]; then
  INIT="sysvinit"
fi
echo "INIT=$INIT"
BIRDSVC="bird"
if [ -f /lib/systemd/system/bird2.service ] || [ -f /usr/lib/systemd/system/bird2.service ] || [ -f /etc/systemd/system/bird2.service ] || [ -f /etc/init.d/bird2 ] || [ -d /etc/sv/bird2 ]; then
  BIRDSVC="bird2"
fi
echo "BIRDSVC=$BIRDSVC"
CPU=$(grep -m1 -E "^(model name|Hardware|Processor)" /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed "s/^[[:space:]]*//")
echo "CPU=$CPU"
CORES=$(nproc 2>/dev/null || grep -c "^processor" /proc/cpuinfo 2>/dev/null || echo 0)
echo "CORES=$CORES"
MEMKB=$(awk "/^MemTotal:/ {print \$2}" /proc/meminfo 2>/dev/null || echo 0)
echo "MEMKB=$MEMKB"
DISKMB=$(df -Pm / 2>/dev/null | awk "NR==2 {print \$2}" || echo 0)
echo "DISKMB=$DISKMB"
echo "BIRDVER=$(bird --version 2>&1 | head -n1)"
echo "WGVER=$(wg --version 2>&1 | head -n1)"
'`

// CollectNodeSystemInfo 在已建立的 SSH 会话上采集节点的发行版、内核、Init System、CPU/内存/磁盘及 BIRD/WG 版本信息.
func CollectNodeSystemInfo(ctx context.Context, exec sshclient.Executor) (*database.NodeSystemInfo, error) {
	out, _, err := exec.Run(ctx, nodeSysInfoProbeCmd)
	if err != nil {
		return nil, fmt.Errorf("failed to probe node system info: %w", err)
	}
	return ParseNodeSystemInfo(out), nil
}

// CollectNodeSystemInfo 通过 SSH 连接指定节点并采集其系统与 Init System 信息.
func (d *Deployer) CollectNodeSystemInfo(ctx context.Context, sshCfg sshclient.ConnectConfig) (*database.NodeSystemInfo, error) {
	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return nil, err
	}
	defer exec.Close()
	return CollectNodeSystemInfo(ctx, exec)
}

// ParseNodeSystemInfo 解析远端探针输出为标准化的 NodeSystemInfo 结构.
func ParseNodeSystemInfo(raw string) *database.NodeSystemInfo {
	info := &database.NodeSystemInfo{
		InitSystem:  "unknown",
		BirdService: "bird",
		CollectedAt: time.Now().UTC().Format(time.RFC3339),
	}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		switch key {
		case "OS":
			info.OSDistro = val
		case "KERNEL":
			info.KernelVersion = val
		case "ARCH":
			info.Architecture = val
		case "INIT":
			info.InitSystem = normalizeInitSystem(val)
		case "BIRDSVC":
			if val == "bird" || val == "bird2" {
				info.BirdService = val
			}
		case "CPU":
			info.CPUModel = val
		case "CORES":
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				info.CPUCores = n
			}
		case "MEMKB":
			if kb, err := strconv.ParseInt(val, 10, 64); err == nil && kb > 0 {
				info.MemoryTotalMB = kb / 1024
			}
		case "DISKMB":
			if mb, err := strconv.ParseInt(val, 10, 64); err == nil && mb > 0 {
				info.DiskTotalGB = (mb + 512) / 1024
			}
		case "BIRDVER":
			if !strings.Contains(strings.ToLower(val), "not found") {
				info.BirdVersion = val
			}
		case "WGVER":
			if !strings.Contains(strings.ToLower(val), "not found") {
				info.WGVersion = val
			}
		}
	}
	return info
}

// normalizeInitSystem 将 Init System 标识归一化为受支持的枚举值.
func normalizeInitSystem(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "systemd":
		return "systemd"
	case "openrc":
		return "openrc"
	case "runit":
		return "runit"
	case "sysvinit":
		return "sysvinit"
	default:
		return "unknown"
	}
}

// safeBirdServiceName 约束 BIRD 服务名仅允许白名单值 (bird / bird2), 防止命令注入.
func safeBirdServiceName(svc string) string {
	if strings.TrimSpace(svc) == "bird2" {
		return "bird2"
	}
	return "bird"
}

// BuildStartBirdCommand 根据节点记录的 Init System 与 BIRD 服务名生成启动并启用开机自启的 Shell 命令.
func BuildStartBirdCommand(initSystem, birdService string) string {
	svc := safeBirdServiceName(birdService)
	switch normalizeInitSystem(initSystem) {
	case "systemd":
		return fmt.Sprintf("systemctl enable --now %s 2>&1 || bird -c /etc/bird/bird.conf 2>&1", svc)
	case "openrc":
		return fmt.Sprintf("rc-update add %s default 2>/dev/null || true; rc-service %s start 2>&1 || bird -c /etc/bird/bird.conf 2>&1", svc, svc)
	case "runit":
		return fmt.Sprintf("ln -sf /etc/sv/%s /var/service/%s 2>/dev/null || true; sv up %s 2>&1 || bird -c /etc/bird/bird.conf 2>&1", svc, svc, svc)
	case "sysvinit":
		return fmt.Sprintf("service %s start 2>&1 || /etc/init.d/%s start 2>&1 || bird -c /etc/bird/bird.conf 2>&1", svc, svc)
	default:
		return fmt.Sprintf("if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then systemctl enable --now %s 2>&1; elif command -v rc-service >/dev/null 2>&1; then rc-update add %s default 2>/dev/null || true; rc-service %s start 2>&1; elif command -v sv >/dev/null 2>&1; then sv up %s 2>&1; elif command -v service >/dev/null 2>&1; then service %s start 2>&1; else bird -c /etc/bird/bird.conf 2>&1; fi", svc, svc, svc, svc, svc)
	}
}

// BuildWGUpCommand 根据节点 Init System 生成拉起 WireGuard 接口并注册开机自启的命令.
func BuildWGUpCommand(initSystem, ifName string) string {
	switch normalizeInitSystem(initSystem) {
	case "systemd":
		return fmt.Sprintf("systemctl enable --now wg-quick@%s 2>&1 || wg-quick up %s 2>&1", ifName, ifName)
	case "openrc":
		return fmt.Sprintf("wg-quick up %s 2>&1 && if [ -x /etc/init.d/wg-quick ]; then ln -sf /etc/init.d/wg-quick /etc/init.d/wg-quick.%s 2>/dev/null || true; rc-update add wg-quick.%s default 2>/dev/null || true; fi", ifName, ifName, ifName)
	default:
		return fmt.Sprintf("wg-quick up %s 2>&1", ifName)
	}
}

// BuildWGDownCommand 根据节点 Init System 生成停用 WireGuard 接口并清理开机自启项的命令.
func BuildWGDownCommand(initSystem, ifName string) string {
	switch normalizeInitSystem(initSystem) {
	case "systemd":
		return fmt.Sprintf("systemctl disable --now wg-quick@%s 2>&1 || wg-quick down %s 2>&1 || true", ifName, ifName)
	case "openrc":
		return fmt.Sprintf("if [ -e /etc/init.d/wg-quick.%s ]; then rc-update del wg-quick.%s default 2>/dev/null || true; rc-service wg-quick.%s stop 2>/dev/null || true; rm -f /etc/init.d/wg-quick.%s; fi; wg-quick down %s 2>&1 || true", ifName, ifName, ifName, ifName, ifName)
	default:
		return fmt.Sprintf("wg-quick down %s 2>&1 || true", ifName)
	}
}

// BuildWGReloadCommand 生成纯 POSIX sh 兼容的 WireGuard 无损热重载命令 (不依赖 bash 进程替换, 兼容 Alpine ash).
func BuildWGReloadCommand(ifName string) string {
	return fmt.Sprintf(`sh -c 'tmp=$(mktemp) && trap "rm -f \"$tmp\"" EXIT && wg-quick strip %s > "$tmp" && wg syncconf %s "$tmp"' 2>&1`, ifName, ifName)
}

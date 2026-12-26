// 本文件实现节点系统指标、WireGuard 隧道状态与 BIRD BGP 会话探针解析, 以及受限的 Looking Glass 远程排障查询.
package deployer

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"autopeer/security"
	"autopeer/sshclient"
)

// NodeSystemMetrics 节点 CPU 负载、内存占用与运行时长采集结果.
type NodeSystemMetrics struct {
	Load1      float64 `json:"load1"`
	Load5      float64 `json:"load5"`
	Load15     float64 `json:"load15"`
	MemTotalMB int64   `json:"memTotalMb"`
	MemUsedMB  int64   `json:"memUsedMb"`
	UptimeSec  int64   `json:"uptimeSec"`
	LatencyMs  int     `json:"latencyMs"`
}

// WGTunnelStatus 解析自 wg show all dump 的单个隧道状态.
type WGTunnelStatus struct {
	IfName          string
	Endpoint        string
	LatestHandshake *time.Time
	RXBytes         int64
	TXBytes         int64
}

// BirdBGPStatus 解析自 birdc show protocols all 的单个 BGP 会话状态.
type BirdBGPStatus struct {
	Name      string
	State     string
	Since     string
	LastError string
	Imported  int
	Exported  int
}

// PeerInspectResult 封装单次针对目标 Peer 执行远端 BIRD / WireGuard / 接口地址诊断命令的实时输出.
type PeerInspectResult struct {
	BirdCommand string    `json:"birdCommand"`
	BirdOutput  string    `json:"birdOutput"`
	WGCommand   string    `json:"wgCommand"`
	WGOutput    string    `json:"wgOutput"`
	IPCommand   string    `json:"ipCommand"`
	IPOutput    string    `json:"ipOutput"`
	ExecutedAt  time.Time `json:"executedAt"`
}

// CollectNodeMetrics 通过固定只读 /proc 指令采集节点负载、内存与运行时长.
func CollectNodeMetrics(ctx context.Context, exec sshclient.Executor) (*NodeSystemMetrics, string, error) {
	start := time.Now()
	out, _, err := exec.Run(ctx, "cat /proc/loadavg && echo '---' && cat /proc/uptime && echo '---' && grep -E '^(MemTotal|MemAvailable):' /proc/meminfo")
	latency := int(time.Since(start).Milliseconds())
	if err != nil {
		return nil, "", fmt.Errorf("failed to collect node metrics: %w", err)
	}

	m := &NodeSystemMetrics{LatencyMs: latency}
	sections := strings.Split(out, "---")
	if len(sections) >= 1 {
		fields := strings.Fields(sections[0])
		if len(fields) >= 3 {
			m.Load1, _ = strconv.ParseFloat(fields[0], 64)
			m.Load5, _ = strconv.ParseFloat(fields[1], 64)
			m.Load15, _ = strconv.ParseFloat(fields[2], 64)
		}
	}
	if len(sections) >= 2 {
		fields := strings.Fields(sections[1])
		if len(fields) >= 1 {
			if up, pErr := strconv.ParseFloat(fields[0], 64); pErr == nil {
				m.UptimeSec = int64(up)
			}
		}
	}
	if len(sections) >= 3 {
		var totalKB, availKB int64
		for _, line := range strings.Split(sections[2], "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			val, _ := strconv.ParseInt(f[1], 10, 64)
			if strings.HasPrefix(f[0], "MemTotal") {
				totalKB = val
			} else if strings.HasPrefix(f[0], "MemAvailable") {
				availKB = val
			}
		}
		m.MemTotalMB = totalKB / 1024
		if totalKB >= availKB {
			m.MemUsedMB = (totalKB - availKB) / 1024
		}
	}

	rawJSON, _ := json.Marshal(m)
	return m, string(rawJSON), nil
}

// CollectWGDump 执行 wg show all dump 并按接口名解析握手时间、收发字节与对端 Endpoint.
func CollectWGDump(ctx context.Context, exec sshclient.Executor) (map[string]WGTunnelStatus, error) {
	out, _, err := exec.Run(ctx, "wg show all dump 2>/dev/null || true")
	if err != nil {
		return nil, err
	}
	return ParseWGDump(out), nil
}

// ParseWGDump 解析 wg show all dump 原始输出为按接口名索引的状态映射.
func ParseWGDump(raw string) map[string]WGTunnelStatus {
	res := make(map[string]WGTunnelStatus)
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Split(strings.TrimSpace(line), "\t")
		// Peer 行固定为 9 列: ifname, pubkey, psk, endpoint, allowedips, handshake, rx, tx, keepalive
		if len(fields) < 9 {
			continue
		}
		ifName := fields[0]
		endpoint := fields[3]
		if endpoint == "(none)" {
			endpoint = ""
		}
		hsSec, _ := strconv.ParseInt(fields[5], 10, 64)
		var hsPtr *time.Time
		if hsSec > 0 {
			t := time.Unix(hsSec, 0).UTC()
			hsPtr = &t
		}
		rx, _ := strconv.ParseInt(fields[6], 10, 64)
		tx, _ := strconv.ParseInt(fields[7], 10, 64)
		res[ifName] = WGTunnelStatus{
			IfName:          ifName,
			Endpoint:        endpoint,
			LatestHandshake: hsPtr,
			RXBytes:         rx,
			TXBytes:         tx,
		}
	}
	return res
}

// CollectBirdProtocols 执行 birdc show protocols all 并按协议名解析 BGP 状态与收发路由数.
func CollectBirdProtocols(ctx context.Context, exec sshclient.Executor) (map[string]BirdBGPStatus, error) {
	out, _, err := exec.Run(ctx, "birdc show protocols all 2>/dev/null || true")
	if err != nil {
		return nil, err
	}
	return ParseBirdProtocolsAll(out), nil
}

// ParseBirdProtocolsAll 解析 birdc show protocols all 输出, 提取各 BGP 协议的 State、Since、LastError 与 Imported/Exported 前缀数.
func ParseBirdProtocolsAll(raw string) map[string]BirdBGPStatus {
	res := make(map[string]BirdBGPStatus)
	var current *BirdBGPStatus

	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if line == "" || strings.HasPrefix(line, "BIRD ") || strings.HasPrefix(line, "Name ") {
			continue
		}
		// 非缩进行为协议头: <Name> <Proto> <Table> <State> <Since> [Info]
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			fields := strings.Fields(line)
			if len(fields) >= 5 && strings.EqualFold(fields[1], "BGP") {
				state := fields[3]
				if len(fields) >= 6 {
					state = fields[5]
				}
				entry := BirdBGPStatus{
					Name:  fields[0],
					State: state,
					Since: fields[4],
				}
				res[fields[0]] = entry
				tmp := res[fields[0]]
				current = &tmp
			} else {
				current = nil
			}
			continue
		}

		if current == nil {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Last error:") {
			current.LastError = strings.TrimSpace(strings.TrimPrefix(trimmed, "Last error:"))
		} else if strings.HasPrefix(trimmed, "Routes:") {
			// 格式示例: Routes: 120 imported, 5 exported, 120 preferred
			parts := strings.Split(strings.TrimPrefix(trimmed, "Routes:"), ",")
			for _, p := range parts {
				f := strings.Fields(strings.TrimSpace(p))
				if len(f) >= 2 {
					n, _ := strconv.Atoi(f[0])
					switch f[1] {
					case "imported":
						current.Imported += n
					case "exported":
						current.Exported += n
					}
				}
			}
		}
		res[current.Name] = *current
	}
	return res
}

// RunLookingGlass 在校验命令与 DN42 目标范围后, 于远端节点执行受限 ping / traceroute / birdc 路由查询.
func (d *Deployer) RunLookingGlass(ctx context.Context, sshCfg sshclient.ConnectConfig, command, target string) (string, time.Time, error) {
	isV6, normalized, err := security.ValidateLookingGlassTarget(command, target)
	if err != nil {
		return "", time.Time{}, err
	}

	var remoteCmd string
	switch strings.ToLower(strings.TrimSpace(command)) {
	case "ping":
		if isV6 {
			remoteCmd = fmt.Sprintf("ping6 -c 4 -W 2 %s 2>&1", normalized)
		} else {
			remoteCmd = fmt.Sprintf("ping -c 4 -W 2 %s 2>&1", normalized)
		}
	case "traceroute":
		if isV6 {
			remoteCmd = fmt.Sprintf("traceroute -6 -n -m 15 -w 2 %s 2>&1", normalized)
		} else {
			remoteCmd = fmt.Sprintf("traceroute -4 -n -m 15 -w 2 %s 2>&1", normalized)
		}
	case "route":
		table := "dn42_table_v4"
		if isV6 {
			table = "dn42_table_v6"
		}
		remoteCmd = fmt.Sprintf("birdc show route table %s for %s all 2>&1", table, normalized)
	}

	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return "", time.Time{}, err
	}
	defer exec.Close()

	executedAt := time.Now().UTC()
	out, errOut, runErr := exec.Run(ctx, remoteCmd)
	combined := strings.TrimSpace(out)
	if errOut != "" {
		if combined != "" {
			combined += "\n" + strings.TrimSpace(errOut)
		} else {
			combined = strings.TrimSpace(errOut)
		}
	}
	// ping 丢包或无路由时命令本身可能返回非 0 退出码, 只要拿到诊断输出即正常返回给排障界面.
	if runErr != nil && combined == "" {
		return "", executedAt, fmt.Errorf("looking glass command failed: %w", runErr)
	}
	return combined, executedAt, nil
}

// InspectPeer 在目标边缘节点上针对指定 Peer 接口实时执行 BIRD 2 协议详情、WireGuard 运行态及接口地址查询 (绝不暴露任何私钥).
func (d *Deployer) InspectPeer(ctx context.Context, sshCfg sshclient.ConnectConfig, ifName string, mpBGP bool) (*PeerInspectResult, error) {
	ifName = strings.TrimSpace(ifName)
	if err := security.ValidateWGInterfaceName(ifName); err != nil {
		return nil, err
	}

	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return nil, err
	}
	defer exec.Close()

	executedAt := time.Now().UTC()
	birdCmd, birdOut := collectPeerBirdInspect(ctx, exec, ifName, mpBGP)

	wgCmd := fmt.Sprintf("wg show %s", ifName)
	wgRaw, wgErrOut, _ := exec.Run(ctx, wgCmd+" 2>&1 || true")
	wgOut := sanitizeWGInspectOutput(combineCommandOutput(wgRaw, wgErrOut))

	ipCmd := fmt.Sprintf("ip addr show dev %s", ifName)
	ipRaw, ipErrOut, _ := exec.Run(ctx, ipCmd+" 2>&1 || true")
	ipOut := combineCommandOutput(ipRaw, ipErrOut)

	return &PeerInspectResult{
		BirdCommand: birdCmd,
		BirdOutput:  birdOut,
		WGCommand:   wgCmd,
		WGOutput:    wgOut,
		IPCommand:   ipCmd,
		IPOutput:    ipOut,
		ExecutedAt:  executedAt,
	}, nil
}

// collectPeerBirdInspect 按 MP-BGP 与双栈分离协议命名规则查询目标 Peer 对应的 BIRD 2 协议详情.
func collectPeerBirdInspect(ctx context.Context, exec sshclient.Executor, ifName string, mpBGP bool) (string, string) {
	runProto := func(proto string) (string, bool) {
		out, errOut, _ := exec.Run(ctx, fmt.Sprintf("birdc show protocols all %s 2>&1 || true", proto))
		combined := combineCommandOutput(out, errOut)
		matched := combined != "" && !strings.Contains(strings.ToLower(combined), "no protocols match")
		return combined, matched
	}

	if mpBGP {
		primaryCmd := fmt.Sprintf("birdc show protocols all %s", ifName)
		out, matched := runProto(ifName)
		if matched {
			return primaryCmd, out
		}
		// 兼容已导入的非 MP-BGP 命名 (<ifName>_v4 / <ifName>_v6).
		if splitCmd, splitOut, ok := collectSplitBirdInspect(runProto, ifName); ok {
			return splitCmd, splitOut
		}
		return primaryCmd, out
	}

	if splitCmd, splitOut, ok := collectSplitBirdInspect(runProto, ifName); ok {
		return splitCmd, splitOut
	}
	fallbackCmd := fmt.Sprintf("birdc show protocols all %s", ifName)
	fallbackOut, _ := runProto(ifName)
	return fallbackCmd, fallbackOut
}

func collectSplitBirdInspect(runProto func(string) (string, bool), ifName string) (string, string, bool) {
	protos := []string{ifName + "_v4", ifName + "_v6"}
	cmds := make([]string, 0, 2)
	outputs := make([]string, 0, 2)
	for _, p := range protos {
		if out, matched := runProto(p); matched {
			cmds = append(cmds, fmt.Sprintf("birdc show protocols all %s", p))
			outputs = append(outputs, out)
		}
	}
	if len(outputs) == 0 {
		return "", "", false
	}
	return strings.Join(cmds, " && "), strings.Join(outputs, "\n\n"), true
}

func combineCommandOutput(stdout, stderr string) string {
	out := strings.TrimSpace(stdout)
	errOut := strings.TrimSpace(stderr)
	if errOut == "" {
		return out
	}
	if out == "" {
		return errOut
	}
	return out + "\n" + errOut
}

// sanitizeWGInspectOutput 作为纵深防御确保 wg show 输出中不包含任何非 (hidden) 的私钥行.
func sanitizeWGInspectOutput(raw string) string {
	if raw == "" {
		return ""
	}
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trimmed), "private key:") {
			indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			lines[i] = indent + "private key: (hidden)"
		}
	}
	return strings.Join(lines, "\n")
}

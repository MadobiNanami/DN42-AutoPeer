// 本文件实现基于 ./template/bird 的 BIRD 2 模板渲染器及原子化远程部署逻辑 (支持备份、预检、失败自动回滚与无损重载).
package deployer

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/template"
	"time"

	"autopeer/config"
	"autopeer/postLog"
	"autopeer/sshclient"
)

// birdTemplateFiles 定义必须渲染并下发至远端 /etc/bird 的模板文件相对路径清单.
var birdTemplateFiles = []string{
	"bird.conf",
	"common.conf",
	"kernel.conf",
	"dn42/dn42.conf",
	"dn42/defs.conf",
	"dn42/rpki.conf",
	"dn42/static.conf",
	"dn42/ebgp.conf",
	"dn42/ibgp.conf",
	"dn42/pipe.conf",
}

// RPKIServerConfig 对应 template/bird/dn42/rpki.conf 中的单个 RTR 服务器配置.
type RPKIServerConfig struct {
	Host    string
	Port    int
	Refresh int
	Retry   int
	Expire  int
}

// BirdDN42Data 对应 BIRD 2 模板中的 DN42 路由域渲染上下文.
type BirdDN42Data struct {
	OwnAS         int64
	OwnIPv4       string
	OwnIPv6       string
	RegionCode    int
	OwnNetsV4     []string
	OwnNetsV6     []string
	ImportLimitV4 int
	ImportLimitV6 int
	RPKIServers   []RPKIServerConfig
}

// BirdTemplateData 对应 ./template/bird 模板树的顶层渲染数据结构.
type BirdTemplateData struct {
	RouterID    string
	IntraNetsV4 []string
	IntraNetsV6 []string
	DN42        BirdDN42Data
}

// BirdNodeParams 传入 BIRD 2 模板渲染的节点配置参数.
type BirdNodeParams struct {
	Name           string
	Region         string
	RouterID       string
	DN42ASN        int64
	LocalDN42IPv4  string
	LocalDN42IPv6  string
	OwnNetsV4      []string
	OwnNetsV6      []string
	IntraNetsV4    []string
	IntraNetsV6    []string
	RPKIServers    []string
	InitSystem     string
	BirdService    string
	LocalMirrorDir string
}

// BirdInitOptions 控制节点初始化时的原有配置备份策略.
type BirdInitOptions struct {
	ForceBackup          bool // 兼容旧逻辑: 将既有 /etc/bird 备份到 /etc/bird.bak.<timestamp>
	BackupExistingConfig bool // 向导逻辑: 若非空则将 /etc/bird 与 /etc/wireguard 分别备份到 /etc/bird.bak 与 /etc/wireguard.bak
}

// BirdInitResult 记录一次节点 BIRD 2 初始化部署的返回结果.
type BirdInitResult struct {
	BirdInitialized bool   `json:"birdInitialized"`
	BackupPath      string `json:"backupPath"`
	BirdBackupPath  string `json:"birdBackupPath,omitempty"`
	WGBackupPath    string `json:"wgBackupPath,omitempty"`
	BirdCheckOutput string `json:"birdCheckOutput"`
}

// Deployer 封装模板目录路径、默认 RPKI 列表、全局 WireGuard 默认配置读取器与 SSH 连接拨号器.
type Deployer struct {
	templateDir        string
	defaultRPKIServers []string
	wgConfigProvider   func() config.WireGuardConfig
	dial               sshclient.DialFunc
}

// New 创建 BIRD 2 / WireGuard 远程部署器实例.
// templateDir: BIRD 2 模板目录 (为空时默认 ./template/bird); dial: 可选自定义 SSH 拨号器 (nil 时使用 sshclient.Dial).
func New(templateDir string, defaultRPKIServers []string, dial sshclient.DialFunc) *Deployer {
	if strings.TrimSpace(templateDir) == "" {
		templateDir = filepath.Join(".", "template", "bird")
	}
	if dial == nil {
		dial = sshclient.Dial
	}
	return &Deployer{
		templateDir:        templateDir,
		defaultRPKIServers: defaultRPKIServers,
		dial:               dial,
	}
}

// SetWGConfigProvider 注册动态读取全局 WireGuard 默认配置 (AllowedIPs / PostUp / PostDown) 的回调.
func (d *Deployer) SetWGConfigProvider(fn func() config.WireGuardConfig) {
	d.wgConfigProvider = fn
}

// effectiveWGConfig 获取当前生效的全局 WireGuard 默认配置.
func (d *Deployer) effectiveWGConfig() config.WireGuardConfig {
	if d.wgConfigProvider != nil {
		return d.wgConfigProvider()
	}
	return config.WireGuardConfig{
		AllowedIPs: config.DefaultWireGuardAllowedIPs,
	}
}

// DialNode 通过配置的仅公钥认证拨号器连接远程边缘节点.
func (d *Deployer) DialNode(ctx context.Context, cfg sshclient.ConnectConfig) (sshclient.Executor, error) {
	return d.dial(ctx, cfg)
}

// RenderBirdConfigs 根据节点配置与全局默认 RPKI 列表渲染 ./template/bird 下的全部 BIRD 2 配置文件.
func (d *Deployer) RenderBirdConfigs(params BirdNodeParams) (map[string][]byte, error) {
	routerID := strings.TrimSpace(params.RouterID)
	if routerID == "" {
		routerID = strings.TrimSpace(params.LocalDN42IPv4)
	}

	rawRPKI := params.RPKIServers
	if len(rawRPKI) == 0 {
		rawRPKI = d.defaultRPKIServers
	}
	rpkiList, err := parseRPKIServers(rawRPKI)
	if err != nil {
		return nil, err
	}

	data := BirdTemplateData{
		RouterID:    routerID,
		IntraNetsV4: params.IntraNetsV4,
		IntraNetsV6: params.IntraNetsV6,
		DN42: BirdDN42Data{
			OwnAS:         params.DN42ASN,
			OwnIPv4:       strings.TrimSpace(params.LocalDN42IPv4),
			OwnIPv6:       strings.TrimSpace(params.LocalDN42IPv6),
			RegionCode:    mapDN42RegionCode(params.Region),
			OwnNetsV4:     params.OwnNetsV4,
			OwnNetsV6:     params.OwnNetsV6,
			ImportLimitV4: 10000,
			ImportLimitV6: 10000,
			RPKIServers:   rpkiList,
		},
	}

	rendered := make(map[string][]byte, len(birdTemplateFiles))
	for _, rel := range birdTemplateFiles {
		tplPath := filepath.Join(d.templateDir, filepath.FromSlash(rel))
		rawTpl, err := os.ReadFile(tplPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read bird template %s: %w", rel, err)
		}
		tpl, err := template.New(rel).Parse(string(rawTpl))
		if err != nil {
			return nil, fmt.Errorf("failed to parse bird template %s: %w", rel, err)
		}
		var buf bytes.Buffer
		if err := tpl.Execute(&buf, data); err != nil {
			return nil, fmt.Errorf("failed to render bird template %s: %w", rel, err)
		}
		rendered[rel] = buf.Bytes()
	}

	return rendered, nil
}

// InitNodeBird 渲染并原子化部署 BIRD 2 基础配置至目标节点 (备份 -> SFTP 写入 -> bird -p 预检 -> 失败回滚 / 成功重载), 保留既有 peers 与 ibgp 配置.
func (d *Deployer) InitNodeBird(ctx context.Context, sshCfg sshclient.ConnectConfig, params BirdNodeParams, forceBackup bool) (*BirdInitResult, error) {
	return d.InitNodeBirdWithOptions(ctx, sshCfg, params, BirdInitOptions{
		ForceBackup: forceBackup,
	})
}

// InitNodeBirdWithOptions 按指定备份选项原子化部署 BIRD 2 基础配置 (支持按用户确认将 /etc/bird 与 /etc/wireguard 备份到 /etc/{name}.bak).
func (d *Deployer) InitNodeBirdWithOptions(ctx context.Context, sshCfg sshclient.ConnectConfig, params BirdNodeParams, opts BirdInitOptions) (*BirdInitResult, error) {
	rendered, err := d.RenderBirdConfigs(params)
	if err != nil {
		return nil, err
	}

	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return nil, err
	}
	defer exec.Close()

	result := &BirdInitResult{}
	rollbackPath := ""
	tempRollback := false

	// 1. 按需执行用户确认的持久化目录备份 (/etc/bird -> /etc/bird.bak, /etc/wireguard -> /etc/wireguard.bak) 或旧版时间戳备份.
	if opts.BackupExistingConfig {
		birdOut, _, _ := exec.Run(ctx, `sh -c 'if [ -d /etc/bird ] && [ -n "$(ls -A /etc/bird 2>/dev/null)" ]; then echo "NONEMPTY"; fi'`)
		if strings.TrimSpace(birdOut) == "NONEMPTY" {
			if out, errOut, cpErr := exec.Run(ctx, "rm -rf /etc/bird.bak && cp -a /etc/bird /etc/bird.bak"); cpErr != nil {
				return nil, fmt.Errorf("failed to backup /etc/bird to /etc/bird.bak: %v (%s %s)", cpErr, out, errOut)
			}
			result.BirdBackupPath = "/etc/bird.bak"
			result.BackupPath = "/etc/bird.bak"
			rollbackPath = "/etc/bird.bak"
		}

		wgOut, _, _ := exec.Run(ctx, `sh -c 'if [ -d /etc/wireguard ] && [ -n "$(ls -A /etc/wireguard 2>/dev/null)" ]; then echo "NONEMPTY"; fi'`)
		if strings.TrimSpace(wgOut) == "NONEMPTY" {
			if out, errOut, cpErr := exec.Run(ctx, "rm -rf /etc/wireguard.bak && cp -a /etc/wireguard /etc/wireguard.bak"); cpErr != nil {
				return nil, fmt.Errorf("failed to backup /etc/wireguard to /etc/wireguard.bak: %v (%s %s)", cpErr, out, errOut)
			}
			result.WGBackupPath = "/etc/wireguard.bak"
		}
	} else if opts.ForceBackup {
		_, _, existsErr := exec.Run(ctx, "test -f /etc/bird/bird.conf")
		if existsErr == nil {
			backupPath := fmt.Sprintf("/etc/bird.bak.%s", time.Now().UTC().Format("20060102_150405"))
			if out, errOut, cpErr := exec.Run(ctx, fmt.Sprintf("cp -a /etc/bird %s", backupPath)); cpErr != nil {
				return nil, fmt.Errorf("failed to backup existing /etc/bird to %s: %v (%s %s)", backupPath, cpErr, out, errOut)
			}
			result.BackupPath = backupPath
			result.BirdBackupPath = backupPath
			rollbackPath = backupPath
		}
	}

	// 即使用户未勾选持久化备份, 仍在 /tmp 创建一次性临时回滚副本, 预检失败时安全回滚、成功后清理.
	if rollbackPath == "" {
		_, _, existsErr := exec.Run(ctx, "test -f /etc/bird/bird.conf")
		if existsErr == nil {
			tmpBak := fmt.Sprintf("/tmp/autopeer_bird_init_%d", time.Now().UTC().UnixNano())
			if _, _, cpErr := exec.Run(ctx, fmt.Sprintf("cp -a /etc/bird %s", tmpBak)); cpErr == nil {
				rollbackPath = tmpBak
				tempRollback = true
			}
		}
	}
	cleanupTempRollback := func() {
		if tempRollback && rollbackPath != "" {
			_, _, _ = exec.Run(ctx, fmt.Sprintf("rm -rf %s", rollbackPath))
		}
	}

	// 2. 确保远端基础目录以及 peers / ibgp 子目录存在.
	requiredDirs := []string{
		"/etc/bird",
		"/etc/bird/dn42",
		"/etc/bird/dn42/peers",
		"/etc/bird/dn42/ibgp",
	}
	for _, dir := range requiredDirs {
		if err := exec.MkdirAll(dir); err != nil {
			cleanupTempRollback()
			return nil, fmt.Errorf("failed to create remote directory %s: %w", dir, err)
		}
	}

	// 3. 按固定顺序通过 SFTP 写入渲染文件, 不触碰 dn42/peers/*.conf 与 dn42/ibgp/*.conf.
	paths := make([]string, 0, len(rendered))
	for rel := range rendered {
		paths = append(paths, rel)
	}
	sort.Strings(paths)

	for _, rel := range paths {
		remotePath := path.Join("/etc/bird", rel)
		if err := exec.WriteFile(remotePath, rendered[rel], 0644); err != nil {
			rollbackBirdConfig(ctx, exec, rollbackPath)
			cleanupTempRollback()
			return result, fmt.Errorf("failed to write remote file %s: %w", remotePath, err)
		}
	}

	// 4. 执行 bird -p 语法与语义预检; 失败时立即恢复备份, 严禁带错重载.
	checkOut, checkErrOut, checkErr := exec.Run(ctx, "bird -p -c /etc/bird/bird.conf 2>&1")
	combinedCheck := strings.TrimSpace(strings.TrimSpace(checkOut) + " " + strings.TrimSpace(checkErrOut))
	if combinedCheck == "" && checkErr == nil {
		combinedCheck = "bird configuration syntax check passed"
	}
	result.BirdCheckOutput = combinedCheck

	if checkErr != nil {
		postLog.Warning(fmt.Sprintf("bird pre-check failed on node %s, rolling back: %s", params.Name, combinedCheck))
		rollbackBirdConfig(ctx, exec, rollbackPath)
		cleanupTempRollback()
		return result, fmt.Errorf("bird configuration pre-check failed: %s", combinedCheck)
	}

	cleanupTempRollback()

	// 5. 预检通过后热重载 BIRD (若服务尚未启动则按节点 Init System 适配启动并开启自启).
	if reloadOut, reloadErrOut, reloadErr := exec.Run(ctx, "birdc configure 2>&1"); reloadErr != nil {
		startCmd := BuildStartBirdCommand(params.InitSystem, params.BirdService)
		startOut, startErrOut, startErr := exec.Run(ctx, startCmd)
		if startErr != nil {
			detail := strings.TrimSpace(strings.Join([]string{reloadOut, reloadErrOut, startOut, startErrOut}, " "))
			return result, fmt.Errorf("bird config validated but reload/start failed: %s", detail)
		}
	}

	// 6. 下发并重载成功后, 在本地持久化完全一致的 BIRD 配置镜像, 供后续参数编辑按原文区间精确替换并同步.
	if params.LocalMirrorDir != "" {
		if mirrorErr := SaveLocalBirdMirror(params.LocalMirrorDir, rendered); mirrorErr != nil {
			postLog.Warning(fmt.Sprintf("bird initialized on node %s but failed to save local config mirror: %v", params.Name, mirrorErr))
		}
	}

	result.BirdInitialized = true
	return result, nil
}

// rollbackBirdConfig 在 BIRD 预检或写入失败时从备份路径恢复基础配置文件, 保留 peers 与 ibgp 目录.
func rollbackBirdConfig(ctx context.Context, exec sshclient.Executor, backupPath string) {
	if backupPath == "" {
		return
	}
	for _, rel := range birdTemplateFiles {
		src := path.Join(backupPath, rel)
		dst := path.Join("/etc/bird", rel)
		_, _, _ = exec.Run(ctx, fmt.Sprintf("if [ -f %s ]; then cp -a %s %s; fi", src, src, dst))
	}
}

// parseRPKIServers 将 host:port 格式字符串列表解析为模板使用的 RPKIServerConfig 结构切片.
func parseRPKIServers(raw []string) ([]RPKIServerConfig, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]RPKIServerConfig, 0, len(raw))
	for _, entry := range raw {
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(entry))
		if err != nil {
			return nil, fmt.Errorf("invalid rpki server entry %q: %w", entry, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid rpki server port in %q", entry)
		}
		out = append(out, RPKIServerConfig{
			Host:    host,
			Port:    port,
			Refresh: 600,
			Retry:   300,
			Expire:  7200,
		})
	}
	return out, nil
}

// mapDN42RegionCode 将节点区域代码前缀映射为 DN42 社区标准数字区域码, 未知区域返回 0 (模板自动省略).
func mapDN42RegionCode(region string) int {
	upper := strings.ToUpper(strings.TrimSpace(region))
	switch {
	case strings.HasPrefix(upper, "EU"):
		return 41
	case strings.HasPrefix(upper, "NA-E"), strings.HasPrefix(upper, "US-E"):
		return 42
	case strings.HasPrefix(upper, "NA-C"), strings.HasPrefix(upper, "US-C"):
		return 43
	case strings.HasPrefix(upper, "NA-W"), strings.HasPrefix(upper, "US-W"), strings.HasPrefix(upper, "NA"), strings.HasPrefix(upper, "US"):
		return 44
	case strings.HasPrefix(upper, "CA"):
		return 45
	case strings.HasPrefix(upper, "SA"):
		return 46
	case strings.HasPrefix(upper, "AF"):
		return 48
	case strings.HasPrefix(upper, "AS-S"), strings.HasPrefix(upper, "AP-IN"):
		return 50
	case strings.HasPrefix(upper, "AS-SE"), strings.HasPrefix(upper, "AP-SG"):
		return 51
	case strings.HasPrefix(upper, "AP"), strings.HasPrefix(upper, "AS"), strings.HasPrefix(upper, "CN"), strings.HasPrefix(upper, "HK"), strings.HasPrefix(upper, "JP"):
		return 52
	case strings.HasPrefix(upper, "OC"), strings.HasPrefix(upper, "AU"):
		return 53
	case strings.HasPrefix(upper, "ME"):
		return 54
	default:
		return 0
	}
}

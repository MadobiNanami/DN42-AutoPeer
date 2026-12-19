// 本文件实现新节点添加向导所需的远端配置探测、既有 DN42 Peer 解析以及 /etc/bird 与 /etc/wireguard 配置目录非空探测.
package deployer

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"autopeer/security"
	"autopeer/sshclient"
)

// DetectedBirdPeer 表示从远端 /etc/bird/dn42/peers/*.conf 与 /etc/wireguard/*.conf 探测到的既有 DN42 Peer.
type DetectedBirdPeer struct {
	IfName              string `json:"ifName"`
	ASN                 int64  `json:"asn"`
	LocalWGPort         int    `json:"localWgPort"`
	PeerWGPubKey        string `json:"peerWgPubKey"`
	PeerWGEndpoint      string `json:"peerWgEndpoint"`
	PeerIPv4            string `json:"peerIpv4"`
	PeerIPv6            string `json:"peerIpv6"`
	PeerLinkLocal       string `json:"peerLinkLocal"`
	PersistentKeepalive int    `json:"persistentKeepalive"`
	MTU                 int    `json:"mtu"`
	MPBGP               bool   `json:"mpBgp"`
	ExtendedNextHop     bool   `json:"extendedNextHop"`
	HasWGConfig         bool   `json:"hasWgConfig"`
	SourceFile          string `json:"sourceFile"`
}

// BirdProbeResult 记录按照服务端 ./template/bird 模板键值与目录结构探测远端节点配置的结果.
type BirdProbeResult struct {
	TemplateMatched bool               `json:"templateMatched"`
	MatchedFiles    []string           `json:"matchedFiles"`
	RouterID        string             `json:"routerId"`
	DN42ASN         int64              `json:"dn42Asn"`
	LocalDN42IPv4   string             `json:"localDn42Ipv4"`
	LocalDN42IPv6   string             `json:"localDn42Ipv6"`
	LocalLinkLocal  string             `json:"localLinkLocal"`
	RegionCode      int                `json:"regionCode"`
	DN42OwnNetsV4   []string           `json:"dn42OwnNetsV4"`
	DN42OwnNetsV6   []string           `json:"dn42OwnNetsV6"`
	IntraNetsV4     []string           `json:"intraNetsV4"`
	IntraNetsV6     []string           `json:"intraNetsV6"`
	RPKIServers     []string           `json:"rpkiServers"`
	WGPublicKey     string             `json:"wgPubKey"`
	WGPrivateKey    string             `json:"wgPrivKey"`
	DetectedPeers   []DetectedBirdPeer `json:"detectedPeers"`
}

// ConfigDirStatus 描述远端单个配置目录 (/etc/bird 或 /etc/wireguard) 的存在性与非空状态.
type ConfigDirStatus struct {
	Name        string   `json:"name"`
	Path        string   `json:"path"`
	BackupPath  string   `json:"backupPath"`
	Exists      bool     `json:"exists"`
	NonEmpty    bool     `json:"nonEmpty"`
	FileCount   int      `json:"fileCount"`
	SampleFiles []string `json:"sampleFiles"`
}

// ConfigDirsProbeResult 汇总远端 BIRD 与 WireGuard 配置目录的探测结果.
type ConfigDirsProbeResult struct {
	Bird        ConfigDirStatus `json:"bird"`
	WireGuard   ConfigDirStatus `json:"wireguard"`
	HasExisting bool            `json:"hasExisting"`
}

var (
	reRouterID          = regexp.MustCompile(`(?m)^\s*router\s+id\s+([0-9.]+)\s*;`)
	reDefineOwnAS       = regexp.MustCompile(`(?m)^\s*define\s+DN42_OWNAS\s*=\s*(\d+)\s*;`)
	reDefineOwnIP       = regexp.MustCompile(`(?m)^\s*define\s+DN42_OWNIP\s*=\s*([0-9.]+)\s*;`)
	reDefineOwnIPv6     = regexp.MustCompile(`(?m)^\s*define\s+DN42_OWNIPv6\s*=\s*([0-9a-fA-F:]+)\s*;`)
	reDefineRegion      = regexp.MustCompile(`(?m)^\s*define\s+DN42_REGION\s*=\s*(\d+)\s*;`)
	reDefineOwnNetSet   = regexp.MustCompile(`(?s)define\s+DN42_OWNNETSET\s*=\s*\[([^\]]*)\]\s*;`)
	reDefineOwnNetSetV6 = regexp.MustCompile(`(?s)define\s+DN42_OWNNETSETv6\s*=\s*\[([^\]]*)\]\s*;`)
	reIntraNet4         = regexp.MustCompile(`(?s)function\s+is_intra_net4\s*\(\)\s*\{([^}]*)\}`)
	reIntraNet6         = regexp.MustCompile(`(?s)function\s+is_intra_net6\s*\(\)\s*\{([^}]*)\}`)
	reNetSetBracket     = regexp.MustCompile(`(?s)net\s*~\s*\[([^\]]*)\]`)
	reStaticV4Block     = regexp.MustCompile(`(?s)protocol\s+static\s+dn42_static_v4\s*\{(.*?)\n\}`)
	reStaticV6Block     = regexp.MustCompile(`(?s)protocol\s+static\s+dn42_static_v6\s*\{(.*?)\n\}`)
	reStaticRoute       = regexp.MustCompile(`(?m)^\s*route\s+([0-9a-fA-F:.]+/\d+)\s+`)
	reRPKIRemote        = regexp.MustCompile(`(?m)^\s*remote\s+"?([^"\s;]+)"?\s+port\s+(\d+)\s*;`)
	reBGPProtoBlock     = regexp.MustCompile(`(?s)protocol\s+bgp\s+([A-Za-z0-9_]+)(?:\s+from\s+[A-Za-z0-9_]+)?\s*\{(.*?)\n\}`)
	reNeighborLine      = regexp.MustCompile(`(?m)^\s*neighbor\s+([0-9a-fA-F:.]+)(?:\s*%\s*['"]?([A-Za-z0-9_.-]+)['"]?)?\s+as\s+(\d+)\s*;`)
	reIPv4Block         = regexp.MustCompile(`(?s)\bipv4\s*\{([^}]*)\}`)
	reIPv6Block         = regexp.MustCompile(`(?s)\bipv6\s*\{([^}]*)\}`)
	reExtNextHopOn      = regexp.MustCompile(`\bextended\s+next\s+hop\s+on\b`)
	reImportExportNone  = regexp.MustCompile(`\bimport\s+none\b`)
	reWGPeerV4PostUp    = regexp.MustCompile(`\bpeer\s+(\d+\.\d+\.\d+\.\d+)(?:/\d{1,2})?\b`)
	reWGLocalLLPostUp   = regexp.MustCompile(`\b(fe80:[0-9a-fA-F:]+)(?:/\d{1,3})?\b`)
)

// ProbeNodeBirdConfig 通过 SSH 按服务端模板结构探测节点 /etc/bird 配置与已有 DN42 Peer.
func (d *Deployer) ProbeNodeBirdConfig(ctx context.Context, sshCfg sshclient.ConnectConfig) (*BirdProbeResult, error) {
	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return nil, err
	}
	defer exec.Close()
	return ProbeNodeBirdConfig(ctx, exec)
}

// ProbeNodeBirdConfig 在已建立的 SSH 会话上探测符合 ./template/bird 结构的 BIRD 配置与既有 DN42 Peer.
func ProbeNodeBirdConfig(ctx context.Context, exec sshclient.Executor) (*BirdProbeResult, error) {
	result := &BirdProbeResult{
		MatchedFiles:  []string{},
		DN42OwnNetsV4: []string{},
		DN42OwnNetsV6: []string{},
		IntraNetsV4:   []string{},
		IntraNetsV6:   []string{},
		RPKIServers:   []string{},
		DetectedPeers: []DetectedBirdPeer{},
	}

	probeFiles := []string{
		"bird.conf",
		"common.conf",
		"dn42/dn42.conf",
		"dn42/defs.conf",
		"dn42/static.conf",
		"dn42/rpki.conf",
		"dn42/ebgp.conf",
	}
	contents := make(map[string]string, len(probeFiles))
	for _, rel := range probeFiles {
		remotePath := path.Join("/etc/bird", rel)
		out, _, err := exec.Run(ctx, fmt.Sprintf("if [ -f %s ]; then cat %s; fi", remotePath, remotePath))
		if err == nil && strings.TrimSpace(out) != "" {
			contents[rel] = out
			result.MatchedFiles = append(result.MatchedFiles, rel)
		}
	}

	// 解析核心模板文件键值.
	if raw := contents["bird.conf"]; raw != "" {
		if m := reRouterID.FindStringSubmatch(stripBirdComments(raw)); len(m) == 2 {
			result.RouterID = strings.TrimSpace(m[1])
		}
	}

	if raw := contents["common.conf"]; raw != "" {
		cleaned := stripBirdComments(raw)
		if fn := reIntraNet4.FindStringSubmatch(cleaned); len(fn) == 2 {
			result.IntraNetsV4 = parseCIDRListFromBracket(fn[1])
		}
		if fn := reIntraNet6.FindStringSubmatch(cleaned); len(fn) == 2 {
			result.IntraNetsV6 = parseCIDRListFromBracket(fn[1])
		}
	}

	if raw := contents["dn42/defs.conf"]; raw != "" {
		cleaned := stripBirdComments(raw)
		if m := reDefineOwnAS.FindStringSubmatch(cleaned); len(m) == 2 {
			if asn, err := strconv.ParseInt(m[1], 10, 64); err == nil && security.ValidateDN42ASN(asn) == nil {
				result.DN42ASN = asn
			}
		}
		if m := reDefineOwnIP.FindStringSubmatch(cleaned); len(m) == 2 {
			result.LocalDN42IPv4 = strings.TrimSpace(m[1])
		}
		if m := reDefineOwnIPv6.FindStringSubmatch(cleaned); len(m) == 2 {
			result.LocalDN42IPv6 = strings.TrimSpace(m[1])
		}
		if m := reDefineRegion.FindStringSubmatch(cleaned); len(m) == 2 {
			if code, err := strconv.Atoi(m[1]); err == nil {
				result.RegionCode = code
			}
		}
		if m := reDefineOwnNetSet.FindStringSubmatch(cleaned); len(m) == 2 {
			result.DN42OwnNetsV4 = parseBirdPrefixList(m[1])
		}
		if m := reDefineOwnNetSetV6.FindStringSubmatch(cleaned); len(m) == 2 {
			result.DN42OwnNetsV6 = parseBirdPrefixList(m[1])
		}
	}

	// 若 defs.conf 未显式声明网段集合, 回退从 dn42/static.conf 提取宣告网段.
	if raw := contents["dn42/static.conf"]; raw != "" {
		cleaned := stripBirdComments(raw)
		if len(result.DN42OwnNetsV4) == 0 {
			if blk := reStaticV4Block.FindStringSubmatch(cleaned); len(blk) == 2 {
				result.DN42OwnNetsV4 = extractStaticRoutes(blk[1])
			}
		}
		if len(result.DN42OwnNetsV6) == 0 {
			if blk := reStaticV6Block.FindStringSubmatch(cleaned); len(blk) == 2 {
				result.DN42OwnNetsV6 = extractStaticRoutes(blk[1])
			}
		}
	}

	if raw := contents["dn42/rpki.conf"]; raw != "" {
		cleaned := stripBirdComments(raw)
		seen := make(map[string]struct{})
		for _, m := range reRPKIRemote.FindAllStringSubmatch(cleaned, -1) {
			if len(m) == 3 {
				entry := fmt.Sprintf("%s:%s", strings.TrimSpace(m[1]), strings.TrimSpace(m[2]))
				if _, dup := seen[entry]; !dup {
					seen[entry] = struct{}{}
					result.RPKIServers = append(result.RPKIServers, entry)
				}
			}
		}
	}

	// 探测 /etc/bird/dn42/peers/*.conf 中的既有 DN42 Peer, 并关联 /etc/wireguard/<ifName>.conf 补充 WireGuard 信息.
	peerListOut, _, _ := exec.Run(ctx, `sh -c 'if [ -d /etc/bird/dn42/peers ]; then ls -1 /etc/bird/dn42/peers/*.conf 2>/dev/null || true; fi'`)
	peerPaths := parseNonEmptyLines(peerListOut)
	sort.Strings(peerPaths)

	seenPeerASN := make(map[int64]struct{})
	for _, peerPath := range peerPaths {
		baseName := path.Base(peerPath)
		if !strings.HasSuffix(baseName, ".conf") || strings.Contains(baseName, "..") {
			continue
		}
		rawPeer, _, err := exec.Run(ctx, fmt.Sprintf("cat %s 2>/dev/null", peerPath))
		if err != nil || strings.TrimSpace(rawPeer) == "" {
			continue
		}
		parsedPeers := parseBirdPeerFile(baseName, rawPeer)
		for _, p := range parsedPeers {
			if _, dup := seenPeerASN[p.ASN]; dup {
				continue
			}
			// 尝试读取对应 WireGuard 配置文件补充 ListenPort / PublicKey / Endpoint / Keepalive、本地 Link-Local 及节点 WG 私钥.
			if security.ValidateWGInterfaceName(p.IfName) == nil {
				wgPath := path.Join("/etc/wireguard", p.IfName+".conf")
				if rawWG, _, wgErr := exec.Run(ctx, fmt.Sprintf("if [ -f %s ]; then cat %s; fi", wgPath, wgPath)); wgErr == nil && strings.TrimSpace(rawWG) != "" {
					p.HasWGConfig = true
					localLL, ifacePrivKey := enrichPeerFromWGConfig(&p, rawWG)
					if result.LocalLinkLocal == "" && localLL != "" {
						result.LocalLinkLocal = localLL
					}
					if result.WGPrivateKey == "" && ifacePrivKey != "" {
						applyDetectedWGKeys(result, ifacePrivKey)
					}
				}
			}
			seenPeerASN[p.ASN] = struct{}{}
			result.DetectedPeers = append(result.DetectedPeers, p)
		}
	}

	// 若尚未从 Peer 关联配置中提取到本节点 WireGuard 私钥 (或 Link-Local), 继续扫描 /etc/wireguard/*.conf 兜底提取.
	if result.WGPrivateKey == "" || result.LocalLinkLocal == "" {
		wgListOut, _, _ := exec.Run(ctx, `sh -c 'if [ -d /etc/wireguard ]; then ls -1 /etc/wireguard/*.conf 2>/dev/null || true; fi'`)
		wgPaths := parseNonEmptyLines(wgListOut)
		sort.Strings(wgPaths)
		for _, wgPath := range wgPaths {
			baseName := path.Base(wgPath)
			if !strings.HasSuffix(baseName, ".conf") || strings.Contains(baseName, "..") {
				continue
			}
			rawWG, _, err := exec.Run(ctx, fmt.Sprintf("cat %s 2>/dev/null", wgPath))
			if err != nil || strings.TrimSpace(rawWG) == "" {
				continue
			}
			var dummy DetectedBirdPeer
			localLL, ifacePrivKey := enrichPeerFromWGConfig(&dummy, rawWG)
			if result.LocalLinkLocal == "" && localLL != "" {
				result.LocalLinkLocal = localLL
			}
			if result.WGPrivateKey == "" && ifacePrivKey != "" {
				applyDetectedWGKeys(result, ifacePrivKey)
			}
			if result.WGPrivateKey != "" && result.LocalLinkLocal != "" {
				break
			}
		}
	}

	// 判定是否符合服务端 BIRD 模板结构: 至少命中 bird.conf + dn42/defs.conf (或 dn42/dn42.conf) 且提取出关键模板键值.
	_, hasBirdConf := contents["bird.conf"]
	_, hasDefsConf := contents["dn42/defs.conf"]
	_, hasDN42Conf := contents["dn42/dn42.conf"]
	hasAnyKey := result.DN42ASN > 0 || result.RouterID != "" || result.LocalDN42IPv4 != "" || result.LocalDN42IPv6 != ""
	result.TemplateMatched = (hasBirdConf && (hasDefsConf || hasDN42Conf) && hasAnyKey) || (hasDefsConf && hasAnyKey)

	return result, nil
}

// ProbeNodeConfigDirs 通过 SSH 探测远端节点 /etc/bird 与 /etc/wireguard 配置目录的存在性与非空状态.
func (d *Deployer) ProbeNodeConfigDirs(ctx context.Context, sshCfg sshclient.ConnectConfig) (*ConfigDirsProbeResult, error) {
	exec, err := d.dial(ctx, sshCfg)
	if err != nil {
		return nil, err
	}
	defer exec.Close()
	return ProbeNodeConfigDirs(ctx, exec)
}

// ProbeNodeConfigDirs 在已建立的 SSH 会话上探测 /etc/bird 与 /etc/wireguard 配置目录是否非空.
func ProbeNodeConfigDirs(ctx context.Context, exec sshclient.Executor) (*ConfigDirsProbeResult, error) {
	birdStatus, err := probeSingleConfigDir(ctx, exec, "bird", "/etc/bird", "/etc/bird.bak")
	if err != nil {
		return nil, err
	}
	wgStatus, err := probeSingleConfigDir(ctx, exec, "wireguard", "/etc/wireguard", "/etc/wireguard.bak")
	if err != nil {
		return nil, err
	}
	return &ConfigDirsProbeResult{
		Bird:        birdStatus,
		WireGuard:   wgStatus,
		HasExisting: birdStatus.NonEmpty || wgStatus.NonEmpty,
	}, nil
}

func probeSingleConfigDir(ctx context.Context, exec sshclient.Executor, name, dirPath, backupPath string) (ConfigDirStatus, error) {
	cmd := fmt.Sprintf(`sh -c 'if [ -d %s ]; then echo "EXISTS=1"; ls -1A %s 2>/dev/null; else echo "EXISTS=0"; fi'`, dirPath, dirPath)
	out, _, err := exec.Run(ctx, cmd)
	if err != nil {
		return ConfigDirStatus{}, fmt.Errorf("failed to inspect %s: %w", dirPath, err)
	}
	status := ConfigDirStatus{
		Name:        name,
		Path:        dirPath,
		BackupPath:  backupPath,
		SampleFiles: []string{},
	}
	lines := parseNonEmptyLines(out)
	for _, line := range lines {
		if line == "EXISTS=1" {
			status.Exists = true
			continue
		}
		if line == "EXISTS=0" {
			status.Exists = false
			continue
		}
		status.FileCount++
		if len(status.SampleFiles) < 8 {
			status.SampleFiles = append(status.SampleFiles, line)
		}
	}
	status.NonEmpty = status.Exists && status.FileCount > 0
	return status, nil
}

// stripBirdComments 移除 BIRD 配置文件中 # 后的行内注释, 避免注释干扰键值正则匹配.
func stripBirdComments(raw string) string {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for i, line := range lines {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			lines[i] = line[:idx]
		}
	}
	return strings.Join(lines, "\n")
}

func parseCIDRListFromBracket(block string) []string {
	m := reNetSetBracket.FindStringSubmatch(block)
	if len(m) < 2 {
		return []string{}
	}
	return parseBirdPrefixList(m[1])
}

func parseBirdPrefixList(raw string) []string {
	out := make([]string, 0)
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		item := strings.TrimSpace(part)
		item = strings.TrimSuffix(item, "+")
		if braceIdx := strings.IndexByte(item, '{'); braceIdx > 0 {
			item = strings.TrimSpace(item[:braceIdx])
		}
		if item == "" || !strings.Contains(item, "/") {
			continue
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func extractStaticRoutes(block string) []string {
	out := make([]string, 0)
	seen := make(map[string]struct{})
	for _, m := range reStaticRoute.FindAllStringSubmatch(block, -1) {
		if len(m) == 2 {
			cidr := strings.TrimSpace(m[1])
			if _, dup := seen[cidr]; !dup {
				seen[cidr] = struct{}{}
				out = append(out, cidr)
			}
		}
	}
	return out
}

func parseNonEmptyLines(raw string) []string {
	out := make([]string, 0)
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// parseBirdPeerFile 解析单个 /etc/bird/dn42/peers/<file>.conf 文件并合并同一 ASN 的 IPv4/IPv6 协议块.
func parseBirdPeerFile(fileName, raw string) []DetectedBirdPeer {
	cleaned := stripBirdComments(raw)
	blocks := reBGPProtoBlock.FindAllStringSubmatch(cleaned, -1)
	if len(blocks) == 0 {
		return nil
	}

	defaultIfName := strings.TrimSuffix(fileName, ".conf")
	byASN := make(map[int64]*DetectedBirdPeer)
	order := make([]int64, 0)

	for _, blk := range blocks {
		if len(blk) < 3 {
			continue
		}
		protoName := strings.TrimSpace(blk[1])
		body := blk[2]
		nm := reNeighborLine.FindStringSubmatch(body)
		if len(nm) < 4 {
			continue
		}
		addr := strings.TrimSpace(nm[1])
		iface := strings.TrimSpace(nm[2])
		asn, err := strconv.ParseInt(nm[3], 10, 64)
		if err != nil || security.ValidateDN42ASN(asn) != nil {
			continue
		}

		p, exists := byASN[asn]
		if !exists {
			ifName := iface
			if ifName == "" {
				ifName = defaultIfName
			}
			if ifName == "" {
				ifName = strings.TrimSuffix(strings.TrimSuffix(protoName, "_v4"), "_v6")
			}
			p = &DetectedBirdPeer{
				IfName:              ifName,
				ASN:                 asn,
				PersistentKeepalive: 25,
				SourceFile:          fileName,
			}
			byASN[asn] = p
			order = append(order, asn)
		} else if iface != "" && p.IfName == "" {
			p.IfName = iface
		}

		lowerAddr := strings.ToLower(addr)
		switch {
		case strings.HasPrefix(lowerAddr, "fe80:"):
			p.PeerLinkLocal = lowerAddr
		case strings.Contains(addr, ":"):
			p.PeerIPv6 = lowerAddr
		default:
			p.PeerIPv4 = addr
		}

		// 判定 MP-BGP 与 Extended Next Hop: 若协议块不是显式 _v4/_v6 分离块且未禁用 ipv4/ipv6, 视为 MP-BGP.
		isSplitProto := strings.HasSuffix(protoName, "_v4") || strings.HasSuffix(protoName, "_v6")
		v4Blk := reIPv4Block.FindStringSubmatch(body)
		v6Blk := reIPv6Block.FindStringSubmatch(body)
		if len(v4Blk) == 2 && reExtNextHopOn.MatchString(v4Blk[1]) {
			p.ExtendedNextHop = true
			p.MPBGP = true
		}
		if !isSplitProto {
			v4Disabled := len(v4Blk) == 2 && reImportExportNone.MatchString(v4Blk[1])
			v6Disabled := len(v6Blk) == 2 && reImportExportNone.MatchString(v6Blk[1])
			if !v4Disabled && !v6Disabled {
				p.MPBGP = true
			}
		}
	}

	out := make([]DetectedBirdPeer, 0, len(order))
	for _, asn := range order {
		out = append(out, *byASN[asn])
	}
	return out
}

// deriveWGPublicKey 根据 32 字节 Base64 WireGuard 私钥推导对应的 Curve25519 公钥 (与 wg pubkey 等价).
func deriveWGPublicKey(privKeyBase64 string) (string, error) {
	cleaned := strings.TrimSpace(privKeyBase64)
	if err := security.ValidateWGKey("wgPrivKey", cleaned); err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("invalid wireguard private key bytes")
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

func applyDetectedWGKeys(result *BirdProbeResult, privKey string) {
	cleaned := strings.TrimSpace(privKey)
	if cleaned == "" {
		return
	}
	pubKey, err := deriveWGPublicKey(cleaned)
	if err != nil {
		return
	}
	result.WGPrivateKey = cleaned
	result.WGPublicKey = pubKey
}

// enrichPeerFromWGConfig 从匹配的 /etc/wireguard/<ifName>.conf 提取端口、公钥、Endpoint、Keepalive 及对端 IPv4, 返回本端 Link-Local IPv6 与本端接口私钥.
func enrichPeerFromWGConfig(peer *DetectedBirdPeer, rawWG string) (string, string) {
	section := ""
	localLinkLocal := ""
	ifacePrivKey := ""

	for _, rawLine := range strings.Split(strings.ReplaceAll(rawWG, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])
		if hashIdx := strings.Index(val, " #"); hashIdx >= 0 {
			val = strings.TrimSpace(val[:hashIdx])
		}

		switch section {
		case "interface":
			switch key {
			case "privatekey":
				if ifacePrivKey == "" && security.ValidateWGKey("wgPrivKey", val) == nil {
					ifacePrivKey = val
				}
			case "listenport":
				if port, err := strconv.Atoi(val); err == nil && port > 0 && port <= 65535 {
					peer.LocalWGPort = port
				}
			case "mtu":
				if mtu, err := strconv.Atoi(val); err == nil && security.ValidateWGMTU(mtu) == nil {
					peer.MTU = mtu
				}
			case "postup":
				if peer.PeerIPv4 == "" {
					if m := reWGPeerV4PostUp.FindStringSubmatch(val); len(m) == 2 {
						peer.PeerIPv4 = m[1]
					}
				}
				if localLinkLocal == "" && strings.Contains(val, "/64") {
					if m := reWGLocalLLPostUp.FindStringSubmatch(val); len(m) == 2 {
						localLinkLocal = strings.ToLower(m[1])
					}
				}
			case "address":
				if localLinkLocal == "" {
					if m := reWGLocalLLPostUp.FindStringSubmatch(val); len(m) == 2 {
						localLinkLocal = strings.ToLower(m[1])
					}
				}
			}
		case "peer":
			switch key {
			case "publickey":
				if peer.PeerWGPubKey == "" {
					peer.PeerWGPubKey = val
				}
			case "endpoint":
				if peer.PeerWGEndpoint == "" {
					peer.PeerWGEndpoint = val
				}
			case "persistentkeepalive":
				if ka, err := strconv.Atoi(val); err == nil && ka >= 0 && ka <= 65535 {
					peer.PersistentKeepalive = ka
				}
			}
		}
	}
	return localLinkLocal, ifacePrivKey
}

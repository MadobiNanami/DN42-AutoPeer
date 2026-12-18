// 本文件实现节点管理与路由安全所需的网络字段校验函数, 覆盖节点名、SSH 参数、IP/CIDR、WireGuard 密钥与 RPKI 服务器地址.
package security

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	nodeNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}$`)
	regionPattern   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{1,31}$`)
	sshUserPattern  = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	hostnamePattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)

	linkLocalPrefix = netip.MustParsePrefix("fe80::/64")
	ulaPrefix       = netip.MustParsePrefix("fd00::/8")
	dn42V4Prefixes  = []netip.Prefix{
		netip.MustParsePrefix("172.20.0.0/14"),
		netip.MustParsePrefix("172.31.0.0/16"),
		netip.MustParsePrefix("10.0.0.0/8"),
	}
)

// ValidateNodeName 校验节点名称长度、字符集及注入安全性.
func ValidateNodeName(name string) error {
	if err := CheckSafeInput("name", name); err != nil {
		return err
	}
	if !nodeNamePattern.MatchString(name) {
		return fmt.Errorf("node name must be 2-64 characters of letters, digits, '.', '_', or '-'")
	}
	return nil
}

// ValidateRegion 校验节点地理区域代码格式 (如 AP-HK、EU-DE).
func ValidateRegion(region string) error {
	if err := CheckSafeInput("region", region); err != nil {
		return err
	}
	if !regionPattern.MatchString(region) {
		return fmt.Errorf("region must be 2-32 characters of letters, digits, '_', or '-'")
	}
	return nil
}

// ValidateSSHHost 校验 SSH 主机地址是否为合法 IP 或域名, 拦截空白与命令注入字符.
func ValidateSSHHost(host string) error {
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 128 {
		return fmt.Errorf("sshHost is required and must be at most 128 characters")
	}
	if err := CheckSafeInput("sshHost", host); err != nil {
		return err
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	if !hostnamePattern.MatchString(host) {
		return fmt.Errorf("invalid sshHost format")
	}
	return nil
}

// ValidateSSHPort 校验 SSH 端口是否处于有效范围 (1 - 65535).
func ValidateSSHPort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("sshPort must be between 1 and 65535")
	}
	return nil
}

// ValidateSSHUser 校验 SSH 登录用户名格式, 防止 Shell 参数注入.
func ValidateSSHUser(user string) error {
	if err := CheckSafeInput("sshUser", user); err != nil {
		return err
	}
	if !sshUserPattern.MatchString(user) || strings.HasPrefix(user, "-") {
		return fmt.Errorf("invalid sshUser format")
	}
	return nil
}

// ValidateNodeStatus 校验节点管理状态枚举值 (online / maintenance / offline).
func ValidateNodeStatus(status string) error {
	switch status {
	case "online", "maintenance", "offline":
		return nil
	default:
		return fmt.Errorf("status must be one of online, maintenance, or offline")
	}
}

// ValidateWhoisServer 校验 DN42 WHOIS 服务器地址 (支持 host 或 host:port, 未指定端口时自动补全 :43).
func ValidateWhoisServer(raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil
	}
	if len(v) > 253 {
		return "", fmt.Errorf("whoisServer must be at most 253 characters")
	}
	if err := CheckSafeInput("whoisServer", v); err != nil {
		return "", err
	}
	if strings.ContainsAny(v, " \t\r\n/") {
		return "", fmt.Errorf("invalid whoisServer format (expected host or host:port)")
	}

	host := v
	portStr := "43"
	if h, p, err := net.SplitHostPort(v); err == nil {
		host = strings.TrimSpace(h)
		portStr = strings.TrimSpace(p)
	} else {
		// 若为不带端口的裸 IPv6 地址, 直接按 IPv6 解析并补全默认 43 端口.
		if addr, ipErr := netip.ParseAddr(strings.Trim(v, "[]")); ipErr == nil {
			return net.JoinHostPort(addr.String(), "43"), nil
		}
		if strings.Contains(v, ":") {
			return "", fmt.Errorf("invalid whoisServer format (expected host or host:port)")
		}
	}

	if host == "" {
		return "", fmt.Errorf("whoisServer host must not be empty")
	}
	if _, err := netip.ParseAddr(host); err != nil && !hostnamePattern.MatchString(host) {
		return "", fmt.Errorf("invalid whoisServer host: %s", host)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("whoisServer port must be between 1 and 65535")
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// ValidatePublicAddress 校验节点公网接入地址 (允许为空, 支持 IPv4、IPv6 或域名, 拦截空白与注入字符).
func ValidatePublicAddress(field, value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if len(value) > 253 {
		return fmt.Errorf("field %s must be at most 253 characters", field)
	}
	if err := CheckSafeInput(field, value); err != nil {
		return err
	}
	if strings.ContainsAny(value, " \t\r\n/") {
		return fmt.Errorf("field %s must be a valid IP address or domain name", field)
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return nil
	}
	if !hostnamePattern.MatchString(value) {
		return fmt.Errorf("field %s must be a valid IP address or domain name", field)
	}
	return nil
}

// ValidateIPv4 校验单个 IPv4 地址合法性 (required 为 false 时允许为空).
func ValidateIPv4(field, value string, required bool) error {
	value = strings.TrimSpace(value)
	if value == "" {
		if required {
			return fmt.Errorf("field %s is required", field)
		}
		return nil
	}
	if err := CheckSafeInput(field, value); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.Is4() || addr.Is4In6() {
		return fmt.Errorf("field %s must be a valid IPv4 address", field)
	}
	return nil
}

// ValidateIPv6 校验单个 IPv6 地址合法性 (required 为 false 时允许为空).
func ValidateIPv6(field, value string, required bool) error {
	value = strings.TrimSpace(value)
	if value == "" {
		if required {
			return fmt.Errorf("field %s is required", field)
		}
		return nil
	}
	if err := CheckSafeInput(field, value); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return fmt.Errorf("field %s must be a valid IPv6 address", field)
	}
	return nil
}

// ValidateDN42IPv4 校验地址是否属于合法的 DN42 生态 IPv4 范围.
func ValidateDN42IPv4(field, value string) error {
	if err := ValidateIPv4(field, value, true); err != nil {
		return err
	}
	addr := netip.MustParseAddr(strings.TrimSpace(value))
	for _, p := range dn42V4Prefixes {
		if p.Contains(addr) {
			return nil
		}
	}
	return fmt.Errorf("field %s must be within DN42 IPv4 space", field)
}

// ValidateDN42IPv6 校验地址是否属于合法的 DN42 ULA IPv6 范围 (fd00::/8).
func ValidateDN42IPv6(field, value string) error {
	if err := ValidateIPv6(field, value, true); err != nil {
		return err
	}
	addr := netip.MustParseAddr(strings.TrimSpace(value))
	if !ulaPrefix.Contains(addr) {
		return fmt.Errorf("field %s must be within DN42 IPv6 ULA space (fd00::/8)", field)
	}
	return nil
}

// ValidateLinkLocalIPv6 校验地址是否为合法的 Link-Local IPv6 地址 (fe80::/64).
func ValidateLinkLocalIPv6(field, value string) error {
	if err := ValidateIPv6(field, value, true); err != nil {
		return err
	}
	addr := netip.MustParseAddr(strings.TrimSpace(value))
	if !linkLocalPrefix.Contains(addr) {
		return fmt.Errorf("field %s must be a valid Link-Local IPv6 address in fe80::/64", field)
	}
	return nil
}

// ValidateCIDRList 严格校验 CIDR 列表并标准化输出, 防止 BIRD 配置注入 (如附加 +、分号或换行).
// wantIPv6: 为 true 时仅允许 IPv6 CIDR, 否则仅允许 IPv4 CIDR.
func ValidateCIDRList(field string, cidrs []string, wantIPv6 bool) ([]string, error) {
	if len(cidrs) == 0 {
		return []string{}, nil
	}
	if len(cidrs) > 128 {
		return nil, fmt.Errorf("field %s exceeds maximum allowed CIDR entries (128)", field)
	}
	seen := make(map[string]struct{}, len(cidrs))
	out := make([]string, 0, len(cidrs))
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, fmt.Errorf("field %s contains an empty CIDR entry", field)
		}
		if err := CheckSafeInput(field, s); err != nil {
			return nil, err
		}
		prefix, err := netip.ParsePrefix(s)
		if err != nil || !prefix.IsValid() {
			return nil, fmt.Errorf("field %s contains invalid CIDR %q", field, s)
		}
		if wantIPv6 && (!prefix.Addr().Is6() || prefix.Addr().Is4In6()) {
			return nil, fmt.Errorf("field %s requires IPv6 CIDR, got %q", field, s)
		}
		if !wantIPv6 && (!prefix.Addr().Is4() || prefix.Addr().Is4In6()) {
			return nil, fmt.Errorf("field %s requires IPv4 CIDR, got %q", field, s)
		}
		canonical := prefix.Masked().String()
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out, nil
}

// ValidateRPKIServers 校验 RPKI RTR 服务器地址列表 (格式 host:port 或 [ipv6]:port), 防止 BIRD 配置注入.
func ValidateRPKIServers(servers []string) ([]string, error) {
	if len(servers) == 0 {
		return []string{}, nil
	}
	if len(servers) > 16 {
		return nil, fmt.Errorf("rpkiServers exceeds maximum allowed entries (16)")
	}
	out := make([]string, 0, len(servers))
	seen := make(map[string]struct{}, len(servers))
	for _, raw := range servers {
		s := strings.TrimSpace(raw)
		if s == "" || len(s) > 160 {
			return nil, fmt.Errorf("rpkiServers contains an empty or overly long entry")
		}
		if err := CheckSafeInput("rpkiServers", s); err != nil {
			return nil, err
		}
		if strings.ContainsAny(s, "\"';\r\n\t ") {
			return nil, fmt.Errorf("rpkiServers entry %q contains forbidden characters", s)
		}
		host, portStr, err := net.SplitHostPort(s)
		if err != nil || host == "" {
			return nil, fmt.Errorf("rpkiServers entry %q must use host:port format", s)
		}
		if _, ipErr := netip.ParseAddr(host); ipErr != nil && !hostnamePattern.MatchString(host) {
			return nil, fmt.Errorf("rpkiServers entry %q has an invalid host", s)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("rpkiServers entry %q has an invalid port", s)
		}
		normalized := net.JoinHostPort(host, strconv.Itoa(port))
		if _, dup := seen[normalized]; dup {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out, nil
}

// ValidateWGKey 严格校验 WireGuard Base64 密钥格式及解码长度 (必须为 32 字节).
func ValidateWGKey(field, key string) error {
	key = strings.TrimSpace(key)
	if len(key) != 44 {
		return fmt.Errorf("field %s must be a valid 44-character base64 WireGuard key", field)
	}
	if strings.ContainsAny(key, " \t\r\n") {
		return fmt.Errorf("field %s must not contain whitespace", field)
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(decoded) != 32 {
		return fmt.Errorf("field %s is not a valid 32-byte base64 WireGuard key", field)
	}
	return nil
}

// ValidatePortRange 校验节点 WireGuard 自动分配端口池范围 (1024 - 65535 且 start <= end).
func ValidatePortRange(start, end int) error {
	if start < 1024 || end > 65535 || start > end {
		return fmt.Errorf("port range must satisfy 1024 <= portRangeStart <= portRangeEnd <= 65535")
	}
	return nil
}

// ValidateMaxPeers 校验节点允许承载的最大 Peer 数量范围.
func ValidateMaxPeers(maxPeers int) error {
	if maxPeers < 1 || maxPeers > 10000 {
		return fmt.Errorf("maxPeers must be between 1 and 10000")
	}
	return nil
}

// ValidateSSHKeyComment 校验可选 SSH 密钥注释字段, 拦截控制字符、引号与注入内容.
func ValidateSSHKeyComment(comment string) error {
	if comment == "" {
		return nil
	}
	if len(comment) > 128 {
		return fmt.Errorf("comment must be at most 128 characters")
	}
	if err := CheckSafeInput("comment", comment); err != nil {
		return err
	}
	for _, r := range comment {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\'' || r == '`' || r == ';' {
			return fmt.Errorf("comment contains forbidden characters")
		}
	}
	return nil
}

// 本文件实现 Peer 申请、WireGuard 接口与 Looking Glass 查询的严格安全边界校验, 防范 SSRF、环路与命令/配置注入.
package security

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var (
	wgIfNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{1,14}$`)

	blockedEndpointV4 = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	blockedEndpointV6 = []netip.Prefix{
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
		netip.MustParsePrefix("fc00::/7"),
	}
	dn42AllowedEndpointV4 = netip.MustParsePrefix("172.20.0.0/14")
	dn42AllowedEndpointV6 = netip.MustParsePrefix("fd00::/8")
)

// ValidateWGEndpoint 校验对端 WireGuard Endpoint (允许为空表示被动接入), 拦截回环、非 DN42 私有段与节点自身 IP 以防止 SSRF 与隧道环路.
// nodeSelfIPs: 当前边缘节点自身的公网及内网 IP 列表, 不允许作为对端 Endpoint.
func ValidateWGEndpoint(endpoint string, nodeSelfIPs []string) error {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return nil
	}
	if len(endpoint) > 128 {
		return fmt.Errorf("wgEndpoint must be at most 128 characters")
	}
	if err := CheckSafeInput("wgEndpoint", endpoint); err != nil {
		return err
	}
	if strings.ContainsAny(endpoint, " \t\r\n;\"'`$|&") {
		return fmt.Errorf("wgEndpoint contains forbidden characters")
	}

	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" {
		return fmt.Errorf("wgEndpoint must use host:port or [ipv6]:port format")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("wgEndpoint port must be between 1 and 65535")
	}

	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
		for _, selfRaw := range nodeSelfIPs {
			if selfAddr, sErr := netip.ParseAddr(strings.TrimSpace(selfRaw)); sErr == nil && selfAddr == addr {
				return fmt.Errorf("wgEndpoint must not point to the node's own IP address")
			}
		}
		if addr.Is4() {
			if !dn42AllowedEndpointV4.Contains(addr) {
				for _, p := range blockedEndpointV4 {
					if p.Contains(addr) {
						return fmt.Errorf("wgEndpoint IP %s is in a forbidden loopback or non-DN42 private range", addr)
					}
				}
			}
		} else {
			if !dn42AllowedEndpointV6.Contains(addr) {
				for _, p := range blockedEndpointV6 {
					if p.Contains(addr) {
						return fmt.Errorf("wgEndpoint IP %s is in a forbidden loopback or non-DN42 private range", addr)
					}
				}
			}
		}
		return nil
	}

	lowerHost := strings.ToLower(host)
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") || !hostnamePattern.MatchString(host) {
		return fmt.Errorf("wgEndpoint host %q is invalid or forbidden", host)
	}
	return nil
}

// ValidateWGInterfaceName 校验 Linux WireGuard 接口名合法性 (2-15 字符, 仅允许字母数字下划线连字符), 防止路径穿越与命令注入.
func ValidateWGInterfaceName(ifName string) error {
	if err := CheckSafeInput("ifName", ifName); err != nil {
		return err
	}
	if !wgIfNamePattern.MatchString(ifName) {
		return fmt.Errorf("ifName must be 2-15 characters of letters, digits, '_', or '-'")
	}
	return nil
}

// ValidatePeerStatus 校验 Peer 管理状态枚举值 (pending / active / suspended / error).
func ValidatePeerStatus(status string) error {
	switch status {
	case "pending", "active", "suspended", "error":
		return nil
	default:
		return fmt.Errorf("peer status must be one of pending, active, suspended, or error")
	}
}

// ValidateRouterType 校验对端配置生成器支持的路由器类型 (bird2 / frr / openbgpd).
func ValidateRouterType(routerType string) error {
	switch strings.ToLower(strings.TrimSpace(routerType)) {
	case "bird2", "frr", "openbgpd":
		return nil
	default:
		return fmt.Errorf("routerType must be one of bird2, frr, or openbgpd")
	}
}

// ValidateLookingGlassTarget 严格校验 Looking Glass 命令及目标 DN42 IP/前缀, 防止命令注入与非 DN42 扫描滥用.
func ValidateLookingGlassTarget(command, target string) (isIPv6 bool, normalized string, err error) {
	cmd := strings.ToLower(strings.TrimSpace(command))
	t := strings.TrimSpace(target)
	if t == "" || len(t) > 64 {
		return false, "", fmt.Errorf("target is required and must be at most 64 characters")
	}
	if err := CheckSafeInput("target", t); err != nil {
		return false, "", err
	}
	if strings.ContainsAny(t, " \t\r\n;\"'`$|&<>()") {
		return false, "", fmt.Errorf("target contains forbidden characters")
	}

	switch cmd {
	case "ping", "traceroute":
		addr, pErr := netip.ParseAddr(t)
		if pErr != nil {
			return false, "", fmt.Errorf("target for %s must be a valid DN42 IP address", cmd)
		}
		if addr.Is4() && !addr.Is4In6() {
			if err := ValidateDN42IPv4("target", addr.String()); err != nil {
				return false, "", err
			}
			return false, addr.String(), nil
		}
		if err := ValidateDN42IPv6("target", addr.String()); err != nil {
			return false, "", err
		}
		return true, addr.String(), nil

	case "route":
		if strings.Contains(t, "/") {
			pfx, pErr := netip.ParsePrefix(t)
			if pErr != nil || !pfx.IsValid() {
				return false, "", fmt.Errorf("invalid CIDR prefix for route lookup")
			}
			if pfx.Addr().Is4() && !pfx.Addr().Is4In6() {
				if err := ValidateDN42IPv4("target", pfx.Masked().Addr().String()); err != nil {
					return false, "", err
				}
				return false, pfx.Masked().String(), nil
			}
			if err := ValidateDN42IPv6("target", pfx.Masked().Addr().String()); err != nil {
				return false, "", err
			}
			return true, pfx.Masked().String(), nil
		}
		addr, pErr := netip.ParseAddr(t)
		if pErr != nil {
			return false, "", fmt.Errorf("target for route lookup must be a valid DN42 IP or CIDR")
		}
		if addr.Is4() && !addr.Is4In6() {
			if err := ValidateDN42IPv4("target", addr.String()); err != nil {
				return false, "", err
			}
			return false, addr.String(), nil
		}
		if err := ValidateDN42IPv6("target", addr.String()); err != nil {
			return false, "", err
		}
		return true, addr.String(), nil

	default:
		return false, "", fmt.Errorf("command must be one of ping, traceroute, or route")
	}
}

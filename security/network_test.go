// 本文件包含节点与网络字段安全校验函数的单元测试, 覆盖 CIDR/RPKI 防配置注入、WireGuard 密钥及地址边界校验.
package security

import (
	"encoding/base64"
	"testing"
)

// TestValidateNodeAndNetworkFields 验证节点名、SSH、IP/CIDR、RPKI、WireGuard 密钥与端口范围校验逻辑.
func TestValidateNodeAndNetworkFields(t *testing.T) {
	if err := ValidateNodeName("hk-edge-01"); err != nil {
		t.Errorf("valid node name rejected: %v", err)
	}
	if err := ValidateNodeName("bad;rm -rf /"); err == nil {
		t.Errorf("malicious node name should be rejected")
	}

	if err := ValidateSSHHost("203.0.113.10"); err != nil {
		t.Errorf("valid IPv4 sshHost rejected: %v", err)
	}
	if err := ValidateSSHHost("edge01.dn42.example"); err != nil {
		t.Errorf("valid hostname sshHost rejected: %v", err)
	}
	if err := ValidateSSHHost("host;id"); err == nil {
		t.Errorf("shell-injected sshHost should be rejected")
	}

	if err := ValidateSSHUser("root"); err != nil {
		t.Errorf("valid sshUser rejected: %v", err)
	}
	if err := ValidateSSHUser("-oProxyCommand=id"); err == nil {
		t.Errorf("option-injected sshUser should be rejected")
	}

	if err := ValidateDN42IPv4("localDn42Ipv4", "172.22.100.1"); err != nil {
		t.Errorf("valid DN42 IPv4 rejected: %v", err)
	}
	if err := ValidateDN42IPv4("localDn42Ipv4", "127.0.0.1"); err == nil {
		t.Errorf("loopback IPv4 should be rejected")
	}

	if err := ValidateDN42IPv6("localDn42Ipv6", "fd42:4242:1234::1"); err != nil {
		t.Errorf("valid DN42 IPv6 rejected: %v", err)
	}
	if err := ValidateDN42IPv6("localDn42Ipv6", "2001:db8::1"); err == nil {
		t.Errorf("non-ULA IPv6 should be rejected")
	}

	if err := ValidateLinkLocalIPv6("localLinkLocal", "fe80::1"); err != nil {
		t.Errorf("valid link-local IPv6 rejected: %v", err)
	}
	if err := ValidateLinkLocalIPv6("localLinkLocal", "fd00::1"); err == nil {
		t.Errorf("non-link-local IPv6 should be rejected")
	}

	v4Nets, err := ValidateCIDRList("dn42OwnNetsV4", []string{"172.22.100.1/24", "172.22.100.0/24"}, false)
	if err != nil || len(v4Nets) != 1 || v4Nets[0] != "172.22.100.0/24" {
		t.Fatalf("unexpected canonical CIDR result: nets=%v err=%v", v4Nets, err)
	}
	if _, err := ValidateCIDRList("intraNetsV4", []string{"192.168.1.0/24+;"}, false); err == nil {
		t.Errorf("BIRD injection in CIDR should be rejected")
	}

	rpki, err := ValidateRPKIServers([]string{"rpki1.dn42.us:8082", "[fd00::1]:8082"})
	if err != nil || len(rpki) != 2 {
		t.Fatalf("valid RPKI servers rejected: rpki=%v err=%v", rpki, err)
	}
	if _, err := ValidateRPKIServers([]string{"rpki.example\"; drop:8082"}); err == nil {
		t.Errorf("BIRD injection in RPKI server should be rejected")
	}

	validKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if err := ValidateWGKey("wgPubKey", validKey); err != nil {
		t.Errorf("valid WireGuard key rejected: %v", err)
	}
	if err := ValidateWGKey("wgPubKey", "not-a-valid-wg-key"); err == nil {
		t.Errorf("invalid WireGuard key should be rejected")
	}

	if err := ValidatePortRange(20000, 29999); err != nil {
		t.Errorf("valid port range rejected: %v", err)
	}
	if err := ValidatePortRange(30000, 20000); err == nil {
		t.Errorf("inverted port range should be rejected")
	}
}

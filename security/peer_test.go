// 本文件包含 Peer Endpoint 防 SSRF、WireGuard 接口名、Looking Glass 目标及本地 DN42 Registry 缓存校验的单元测试.
package security

import (
	"os"
	"path/filepath"
	"testing"
)

// TestValidatePeerAndLookingGlass 验证 Endpoint SSRF/环路拦截、WG 接口名、Looking Glass 目标及本地 Registry 校验.
func TestValidatePeerAndLookingGlass(t *testing.T) {
	selfIPs := []string{"203.0.113.10", "172.22.100.1"}

	if err := ValidateWGEndpoint("", selfIPs); err != nil {
		t.Errorf("empty passive endpoint should be allowed: %v", err)
	}
	if err := ValidateWGEndpoint("198.51.100.20:51820", selfIPs); err != nil {
		t.Errorf("public endpoint rejected: %v", err)
	}
	if err := ValidateWGEndpoint("172.22.50.1:51820", selfIPs); err != nil {
		t.Errorf("DN42 endpoint rejected: %v", err)
	}
	for _, bad := range []string{
		"127.0.0.1:51820",
		"[::1]:51820",
		"192.168.1.5:51820",
		"10.0.0.5:51820",
		"203.0.113.10:51820",
		"localhost:51820",
		"peer.example:51820;id",
	} {
		if err := ValidateWGEndpoint(bad, selfIPs); err == nil {
			t.Errorf("expected endpoint %q to be rejected", bad)
		}
	}

	if err := ValidateWGInterfaceName("dn42_1234"); err != nil {
		t.Errorf("valid WG ifName rejected: %v", err)
	}
	if err := ValidateWGInterfaceName("dn42;rm -rf /"); err == nil {
		t.Errorf("malicious WG ifName should be rejected")
	}

	isV6, norm, err := ValidateLookingGlassTarget("ping", "172.22.100.1")
	if err != nil || isV6 || norm != "172.22.100.1" {
		t.Fatalf("unexpected LG ping validation: isV6=%v norm=%s err=%v", isV6, norm, err)
	}
	if _, _, err := ValidateLookingGlassTarget("ping", "8.8.8.8"); err == nil {
		t.Errorf("non-DN42 IP should be rejected by Looking Glass")
	}
	isV6, norm, err = ValidateLookingGlassTarget("route", "fd42:4242:1234::1/48")
	if err != nil || !isV6 || norm != "fd42:4242:1234::/48" {
		t.Fatalf("unexpected LG route validation: isV6=%v norm=%s err=%v", isV6, norm, err)
	}

	// 本地 Registry 缓存测试: 存在缓存目录时校验 ASN 存在性.
	tmp := t.TempDir()
	if err := CheckASNInLocalRegistry(tmp, 4242421234); err != nil {
		t.Fatalf("empty registry cache should allow valid DN42 ASN: %v", err)
	}
	autNumDir := filepath.Join(tmp, "registry", "data", "aut-num")
	if err := os.MkdirAll(autNumDir, 0750); err != nil {
		t.Fatalf("mkdir aut-num failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(autNumDir, "AS4242421234"), []byte("aut-num: AS4242421234\n"), 0644); err != nil {
		t.Fatalf("write AS file failed: %v", err)
	}
	if err := CheckASNInLocalRegistry(tmp, 4242421234); err != nil {
		t.Fatalf("present ASN in registry should pass: %v", err)
	}
	if err := CheckASNInLocalRegistry(tmp, 4242429999); err == nil {
		t.Fatalf("absent ASN in populated registry should be rejected")
	}
}

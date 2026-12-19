// 本文件包含安全校验模块的单元测试, 覆盖 SQL 注入、XSS 注入及用户/ASN 格式边界检查.
package security

import "testing"

// TestCheckSQLInjection 验证各类常见 SQL 注入载荷被拦截且正常字符串通过.
func TestCheckSQLInjection(t *testing.T) {
	malicious := []string{
		"admin' OR '1'='1",
		"admin'; DROP TABLE users;--",
		"1 UNION SELECT username,password FROM users",
		"test/*comment*/",
		"user\x00name",
		"1 OR 1=1",
		"sleep(5)",
	}
	for _, input := range malicious {
		if err := CheckSQLInjection("test", input); err == nil {
			t.Errorf("预期拦截 SQL 注入输入 %q, 实际通过", input)
		}
	}

	safe := []string{"alice_dn42", "user.name@example.com", "MNT-EXAMPLE", "abc123DEF-_."}
	for _, input := range safe {
		if err := CheckSQLInjection("test", input); err != nil {
			t.Errorf("预期合法输入 %q 通过, 实际报错: %v", input, err)
		}
	}
}

// TestCheckXSS 验证各类常见 XSS 载荷被拦截.
func TestCheckXSS(t *testing.T) {
	malicious := []string{
		"<script>alert(1)</script>",
		"javascript:alert(1)",
		"onerror=alert(1)",
		"<img src=x onerror=alert(1)>",
		"data:text/html,<svg/onload=alert(1)>",
	}
	for _, input := range malicious {
		if err := CheckXSS("test", input); err == nil {
			t.Errorf("预期拦截 XSS 输入 %q, 实际通过", input)
		}
	}
}

// TestValidateFields 验证用户名、密码、邮箱、ASN、Maintainer 与 OAuth 参数校验边界.
func TestValidateFields(t *testing.T) {
	if err := ValidateUsername("alice_01"); err != nil {
		t.Errorf("合法用户名被拒绝: %v", err)
	}
	if err := ValidateUsername("ab"); err == nil {
		t.Errorf("过短用户名应被拒绝")
	}
	if err := ValidateUsername("_badstart"); err == nil {
		t.Errorf("下划线开头用户名应被拒绝")
	}
	for _, blocked := range []string{"AS4242421234", "as4242421234", "AsUser", "aS_test"} {
		if err := ValidateUsernameChange(blocked); err == nil {
			t.Errorf("以 AS 开头的用户名更改 %q 应被拒绝", blocked)
		}
	}
	for _, allowed := range []string{"alice_01", "nanami_as", "xas1234"} {
		if err := ValidateUsernameChange(allowed); err != nil {
			t.Errorf("合法用户名更改 %q 被拒绝: %v", allowed, err)
		}
	}

	if err := ValidatePassword("Str0ng!Pass#2026"); err != nil {
		t.Errorf("合法强密码被拒绝: %v", err)
	}
	if err := ValidatePassword("short"); err == nil {
		t.Errorf("过短密码应被拒绝")
	}

	if err := ValidateEmail("alice@dn42.example"); err != nil {
		t.Errorf("合法邮箱被拒绝: %v", err)
	}
	if err := ValidateEmail("not-an-email"); err == nil {
		t.Errorf("非法邮箱应被拒绝")
	}

	if err := ValidateDN42ASN(4242421234); err != nil {
		t.Errorf("合法 DN42 ASN 被拒绝: %v", err)
	}
	if err := ValidateDN42ASN(65000); err == nil {
		t.Errorf("非 DN42 区间 ASN 应被拒绝")
	}
	if err := ValidateDN42ASN(4242430000); err == nil {
		t.Errorf("越界 ASN 应被拒绝")
	}
	for _, validMTU := range []int{0, 1280, 1380, 1420, 1500, 9000} {
		if err := ValidateWGMTU(validMTU); err != nil {
			t.Errorf("合法 MTU %d 被拒绝: %v", validMTU, err)
		}
	}
	for _, invalidMTU := range []int{-1, 576, 1279, 9001} {
		if err := ValidateWGMTU(invalidMTU); err == nil {
			t.Errorf("非法 MTU %d 应被拒绝", invalidMTU)
		}
	}

	if err := ValidateMntner("NANAMI-MNT"); err != nil {
		t.Errorf("合法 Maintainer 被拒绝: %v", err)
	}
	if err := ValidateOAuthParam("code", "valid_oauth_code_12345"); err != nil {
		t.Errorf("合法 OAuth 参数被拒绝: %v", err)
	}
	if err := ValidateOAuthParam("code", "base64url--token--with--double-dash"); err != nil {
		t.Errorf("含双连字符的合法 OAuth 令牌被拒绝: %v", err)
	}
	if err := ValidateOAuthParam("state", "bad state"); err == nil {
		t.Errorf("含空格的 OAuth 参数应被拒绝")
	}
	if err := ValidateOAuthSubject("oauth_sub", "kioubit--sub--001"); err != nil {
		t.Errorf("含双连字符的合法 oauth_sub 被拒绝: %v", err)
	}
	if err := ValidateOAuthSubject("oauth_sub", "<script>alert(1)</script>"); err == nil {
		t.Errorf("含 XSS 载荷的 oauth_sub 应被拒绝")
	}
	if err := ValidateOAuthSubject("oauth_sub", "sub\x00bad"); err == nil {
		t.Errorf("含空字节的 oauth_sub 应被拒绝")
	}
}

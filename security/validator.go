// 本文件实现面向 HTTP 层与数据库操作前的安全校验函数, 包括 SQL 注入检测、XSS 检测及用户/DN42 字段格式校验.
package security

import (
	"fmt"
	"net/mail"
	"regexp"
	"strings"
)

const (
	// DN42ASNMin DN42 规范允许的最小 ASN.
	DN42ASNMin int64 = 4242420000
	// DN42ASNMax DN42 规范允许的最大 ASN.
	DN42ASNMax int64 = 4242429999
)

var (
	usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{2,63}$`)
	mntnerPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	sqliPatterns    = []*regexp.Regexp{
		regexp.MustCompile(`(?i)(\bunion\b[\s/*]+\bselect\b)`),
		regexp.MustCompile(`(?i)(;\s*(drop|delete|insert|update|alter|create|truncate|exec|execute)\b)`),
		regexp.MustCompile(`(?i)(--|/\*|\*/)`),
		regexp.MustCompile(`(?i)('\s*(or|and)\s*'?[0-9a-zA-Z]+'?\s*=\s*'?[0-9a-zA-Z]+)`),
		regexp.MustCompile(`(?i)(\b(or|and)\b\s+\d+\s*=\s*\d+)`),
		regexp.MustCompile(`(?i)(\b(sleep|benchmark|waitfor\s+delay|load_file|into\s+outfile)\s*\()`),
	}
	xssPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)<\s*/?\s*(script|iframe|object|embed|svg|img|style|link|meta|form)\b`),
		regexp.MustCompile(`(?i)(javascript|vbscript)\s*:`),
		regexp.MustCompile(`(?i)data\s*:\s*text/html`),
		regexp.MustCompile(`(?i)\bon[a-z]+\s*=`),
	}
)

// CheckSQLInjection 检查输入文本是否包含常见 SQL 注入特征或空字节.
// field: 用于错误提示的字段名.
func CheckSQLInjection(field, value string) error {
	if strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("field %s contains illegal null byte", field)
	}
	for _, re := range sqliPatterns {
		if re.MatchString(value) {
			return fmt.Errorf("field %s contains potential SQL injection pattern", field)
		}
	}
	return nil
}

// CheckXSS 检查输入文本是否包含常见 XSS 注入特征或未转义 HTML 标签符.
// field: 用于错误提示的字段名.
func CheckXSS(field, value string) error {
	if strings.ContainsAny(value, "<>") {
		return fmt.Errorf("field %s contains forbidden HTML angle brackets", field)
	}
	for _, re := range xssPatterns {
		if re.MatchString(value) {
			return fmt.Errorf("field %s contains potential XSS pattern", field)
		}
	}
	return nil
}

// CheckSafeInput 对输入字段同时执行 SQL 注入检查与 XSS 检查.
func CheckSafeInput(field, value string) error {
	if err := CheckSQLInjection(field, value); err != nil {
		return err
	}
	return CheckXSS(field, value)
}

// ValidateUsername 校验用户名长度、字符集与安全性.
func ValidateUsername(username string) error {
	if err := CheckSafeInput("username", username); err != nil {
		return err
	}
	if !usernamePattern.MatchString(username) {
		return fmt.Errorf("username must be 3-64 characters of letters, digits, '_', '.', or '-', starting with a letter or digit")
	}
	return nil
}

// IsReservedUsernamePrefix 判断用户名是否使用了保留前缀 "AS" (不区分大小写).
func IsReservedUsernamePrefix(username string) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(username)), "AS")
}

// ValidateUsernameChange 校验更改用户名时的格式、安全性及保留前缀审查规则 (禁止以 AS 开头).
func ValidateUsernameChange(username string) error {
	if err := ValidateUsername(username); err != nil {
		return err
	}
	if IsReservedUsernamePrefix(username) {
		return fmt.Errorf("username cannot start with 'AS'")
	}
	return nil
}

// ValidatePassword 校验密码长度及是否包含非法控制字符.
func ValidatePassword(password string) error {
	if len(password) < 8 || len(password) > 128 {
		return fmt.Errorf("password must be between 8 and 128 characters")
	}
	for _, r := range password {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("password contains illegal control characters")
		}
	}
	return nil
}

// ValidateEmail 校验邮箱格式、长度与注入安全性.
func ValidateEmail(email string) error {
	email = strings.TrimSpace(email)
	if email == "" || len(email) > 128 {
		return fmt.Errorf("email is required and must be at most 128 characters")
	}
	if err := CheckSafeInput("email", email); err != nil {
		return err
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email {
		return fmt.Errorf("invalid email format")
	}
	parts := strings.Split(email, "@")
	if len(parts) != 2 || !strings.Contains(parts[1], ".") || strings.HasPrefix(parts[1], ".") || strings.HasSuffix(parts[1], ".") {
		return fmt.Errorf("invalid email domain")
	}
	return nil
}

// ValidateDN42ASN 校验 ASN 是否处于 DN42 规范区间 (4242420000 - 4242429999).
func ValidateDN42ASN(asn int64) error {
	if asn < DN42ASNMin || asn > DN42ASNMax {
		return fmt.Errorf("ASN %d is outside valid DN42 range (%d - %d)", asn, DN42ASNMin, DN42ASNMax)
	}
	return nil
}

// ValidateWGMTU 校验 WireGuard 接口 MTU (0 表示自动/不显式下发, 非零值需位于 1280 - 9000 之间以满足 IPv6 最小 MTU 要求).
func ValidateWGMTU(mtu int) error {
	if mtu == 0 {
		return nil
	}
	if mtu < 1280 || mtu > 9000 {
		return fmt.Errorf("mtu must be 0 (auto) or between 1280 and 9000")
	}
	return nil
}

// ValidateMntner 校验可选的 DN42 Maintainer 名称格式与安全性 (允许为空).
func ValidateMntner(mntner string) error {
	if mntner == "" {
		return nil
	}
	if err := CheckSafeInput("mntner", mntner); err != nil {
		return err
	}
	if !mntnerPattern.MatchString(mntner) {
		return fmt.Errorf("invalid mntner format")
	}
	return nil
}

// ValidateOAuthParam 校验 OAuth 回调参数 (如 code、state、accessToken) 的长度、空白、控制字符与 XSS 安全性.
// 不套用 SQL 注释符正则, 避免误杀合法 Base64URL 令牌中的 "--".
func ValidateOAuthParam(field, value string) error {
	if value == "" || len(value) > 2048 {
		return fmt.Errorf("parameter %s is required and must be at most 2048 characters", field)
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return fmt.Errorf("parameter %s must not contain whitespace", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("parameter %s contains illegal control characters", field)
		}
	}
	return CheckXSS(field, value)
}

// ValidateOAuthSubject 校验外部 OAuth 用户唯一标识 (oauth_sub) 的长度与字符安全性.
// 数据库层全程使用参数化占位符, 允许合法 OIDC sub 中的 "--" 等 URL 安全字符, 仅拦截空字节、控制字符、空白及 HTML/XSS 载荷.
func ValidateOAuthSubject(field, value string) error {
	if value == "" || len(value) > 255 {
		return fmt.Errorf("field %s must be between 1 and 255 characters", field)
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return fmt.Errorf("field %s must not contain whitespace", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("field %s contains illegal control characters", field)
		}
	}
	return CheckXSS(field, value)
}

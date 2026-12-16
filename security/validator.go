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
// field: 被检查字段名称, 用于构造错误提示; value: 待检查的字段值.
func CheckSQLInjection(field, value string) error {
	if strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("字段 %s 包含非法空字符", field)
	}
	for _, re := range sqliPatterns {
		if re.MatchString(value) {
			return fmt.Errorf("字段 %s 疑似包含 SQL 注入风险字符", field)
		}
	}
	return nil
}

// CheckXSS 检查输入文本是否包含常见 XSS 注入特征或未转义 HTML 标签符.
// field: 被检查字段名称, 用于构造错误提示; value: 待检查的字段值.
func CheckXSS(field, value string) error {
	if strings.ContainsAny(value, "<>") {
		return fmt.Errorf("字段 %s 包含非法 HTML 字符", field)
	}
	for _, re := range xssPatterns {
		if re.MatchString(value) {
			return fmt.Errorf("字段 %s 疑似包含 XSS 注入特征", field)
		}
	}
	return nil
}

// CheckSafeInput 对输入字段同时执行 SQL 注入检查与 XSS 检查.
// field: 被检查字段名称; value: 待检查的字段值.
func CheckSafeInput(field, value string) error {
	if err := CheckSQLInjection(field, value); err != nil {
		return err
	}
	return CheckXSS(field, value)
}

// ValidateUsername 校验用户名长度、字符集与安全性.
// username: 待校验的用户名.
func ValidateUsername(username string) error {
	if err := CheckSafeInput("username", username); err != nil {
		return err
	}
	if !usernamePattern.MatchString(username) {
		return fmt.Errorf("用户名需为 3-64 位字母、数字、下划线、点或连字符, 且以字母或数字开头")
	}
	return nil
}

// ValidatePassword 校验密码长度及是否包含非法控制字符.
// password: 待校验的明文密码.
func ValidatePassword(password string) error {
	if len(password) < 8 || len(password) > 128 {
		return fmt.Errorf("密码长度需在 8 到 128 个字符之间")
	}
	for _, r := range password {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("密码包含非法控制字符")
		}
	}
	return nil
}

// ValidateEmail 校验邮箱格式、长度与注入安全性.
// email: 待校验的邮箱地址.
func ValidateEmail(email string) error {
	email = strings.TrimSpace(email)
	if email == "" || len(email) > 128 {
		return fmt.Errorf("邮箱不能为空且长度不能超过 128 个字符")
	}
	if err := CheckSafeInput("email", email); err != nil {
		return err
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email {
		return fmt.Errorf("邮箱格式不合法")
	}
	parts := strings.Split(email, "@")
	if len(parts) != 2 || !strings.Contains(parts[1], ".") || strings.HasPrefix(parts[1], ".") || strings.HasSuffix(parts[1], ".") {
		return fmt.Errorf("邮箱域名不合法")
	}
	return nil
}

// ValidateDN42ASN 校验 ASN 是否处于 DN42 规范区间 (4242420000 - 4242429999).
// asn: 待校验的自治系统号.
func ValidateDN42ASN(asn int64) error {
	if asn < DN42ASNMin || asn > DN42ASNMax {
		return fmt.Errorf("ASN %d 不在 DN42 合法范围 (%d - %d) 内", asn, DN42ASNMin, DN42ASNMax)
	}
	return nil
}

// ValidateMntner 校验可选的 DN42 Maintainer 名称格式与安全性.
// mntner: 待校验的 Maintainer 名称, 允许为空.
func ValidateMntner(mntner string) error {
	if mntner == "" {
		return nil
	}
	if err := CheckSafeInput("mntner", mntner); err != nil {
		return err
	}
	if !mntnerPattern.MatchString(mntner) {
		return fmt.Errorf("mntner 格式不合法")
	}
	return nil
}

// ValidateOAuthParam 校验 OAuth 回调参数 (如 code、state) 的长度、空白与注入安全性.
// field: 参数名称; value: 参数值.
func ValidateOAuthParam(field, value string) error {
	if value == "" || len(value) > 512 {
		return fmt.Errorf("参数 %s 不能为空且长度不能超过 512 个字符", field)
	}
	if strings.ContainsAny(value, " \t\r\n") {
		return fmt.Errorf("参数 %s 不能包含空白字符", field)
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("参数 %s 包含非法控制字符", field)
		}
	}
	return CheckSafeInput(field, value)
}

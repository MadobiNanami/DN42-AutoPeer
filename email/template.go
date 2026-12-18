// 本文件实现内嵌于二进制中的 email/template/*.html 邮件模板读取与 {{ variable }} 动态变量安全替换引擎.
package email

import (
	"embed"
	"fmt"
	"html"
	"regexp"
	"strconv"
	"strings"
	"time"

	"autopeer/global"
)

//go:embed template/*.html
var embeddedTemplates embed.FS

var templateVarPattern = regexp.MustCompile(`\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}`)

// RenderTemplate 从内嵌的 email/template 目录读取指定 HTML 模板, 并安全替换 {{ variable }} 动态占位符.
func RenderTemplate(templateName string, vars map[string]string) (string, error) {
	name := strings.TrimSpace(templateName)
	if name == "" || !strings.HasSuffix(name, ".html") || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid email template name: %s", templateName)
	}

	rawBytes, err := embeddedTemplates.ReadFile("template/" + name)
	if err != nil {
		return "", fmt.Errorf("embedded email template %s not found: %w", name, err)
	}

	// 兼容 verivacation_code 与 verification_code 两种变量名写法, 并注入软件版本与版权默认变量.
	sw := global.GetSoftwareInfo()
	merged := map[string]string{
		"software_name":      sw.Name,
		"software_version":   sw.Version,
		"software_build_ver": strconv.Itoa(int(sw.BuildVer)),
		"software_developer": sw.Developer,
		"software_notes":     sw.Notes,
		"year":               strconv.Itoa(time.Now().UTC().Year()),
	}
	for k, v := range vars {
		merged[k] = v
	}
	if v, ok := merged["verivacation_code"]; ok && merged["verification_code"] == "" {
		merged["verification_code"] = v
	} else if v, ok := merged["verification_code"]; ok && merged["verivacation_code"] == "" {
		merged["verivacation_code"] = v
	}

	rendered := templateVarPattern.ReplaceAllStringFunc(string(rawBytes), func(match string) string {
		sub := templateVarPattern.FindStringSubmatch(match)
		if len(sub) < 2 {
			return match
		}
		if val, ok := merged[sub[1]]; ok {
			return html.EscapeString(val)
		}
		return ""
	})
	return rendered, nil
}

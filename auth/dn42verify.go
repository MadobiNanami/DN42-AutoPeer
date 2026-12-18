// 本文件实现 DN42 Registry (本地镜像优先 + WHOIS 回退) 的 ASN Maintainer / Email / PGP 指纹解析以及 OpenPGP 签名密码学校验.
package auth

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"autopeer/security"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
)

// ASNRegistryInfo 表示从 DN42 Registry 解析得到的某 ASN 权威维护者、联系邮箱及 PGP 指纹集合.
type ASNRegistryInfo struct {
	ASN             int64
	Mntners         []string
	Emails          []string
	PGPFingerprints []string
	PGPPublicKeys   []string
}

// GetPrimaryMntner 返回主 Maintainer 名称 (若无则返回空字符串).
func (info *ASNRegistryInfo) GetPrimaryMntner() string {
	if info == nil || len(info.Mntners) == 0 {
		return ""
	}
	return info.Mntners[0]
}

// RegistryResolver 定义查询 DN42 ASN 权威联系邮箱与 PGP 指纹的抽象接口.
type RegistryResolver interface {
	LookupASN(ctx context.Context, asn int64) (*ASNRegistryInfo, error)
}

// DN42RegistryResolver 优先读取本地 userdataDir/registry 镜像, 未命中时自动回退至 DN42 WHOIS 查询.
type DN42RegistryResolver struct {
	mu          sync.RWMutex
	UserdataDir string
	WhoisServer string
	HTTPClient  *http.Client
}

// NewDN42RegistryResolver 创建默认 DN42 Registry 解析器.
func NewDN42RegistryResolver(userdataDir string) *DN42RegistryResolver {
	return &DN42RegistryResolver{
		UserdataDir: userdataDir,
		WhoisServer: "whois.dn42.dev:43",
		HTTPClient:  &http.Client{Timeout: 10 * time.Second},
	}
}

// SetWhoisServer 线程安全地动态更新 DN42 WHOIS 服务器地址 (空值回退至默认 whois.dn42.dev:43).
func (r *DN42RegistryResolver) SetWhoisServer(server string) {
	if r == nil {
		return
	}
	v := strings.TrimSpace(server)
	if v == "" {
		v = "whois.dn42.dev:43"
	}
	r.mu.Lock()
	r.WhoisServer = v
	r.mu.Unlock()
}

// GetWhoisServer 线程安全地返回当前生效的 DN42 WHOIS 服务器地址.
func (r *DN42RegistryResolver) GetWhoisServer() string {
	if r == nil {
		return "whois.dn42.dev:43"
	}
	r.mu.RLock()
	v := strings.TrimSpace(r.WhoisServer)
	r.mu.RUnlock()
	if v == "" {
		return "whois.dn42.dev:43"
	}
	return v
}

var (
	emailExtractRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	hexOnlyRe      = regexp.MustCompile(`^[0-9A-Fa-f]{40,64}$`)
)

// LookupASN 从本地 Registry 缓存或 DN42 WHOIS 解析目标 ASN 的 Maintainer、Email 与 PGP 指纹.
func (r *DN42RegistryResolver) LookupASN(ctx context.Context, asn int64) (*ASNRegistryInfo, error) {
	if err := security.ValidateDN42ASN(asn); err != nil {
		return nil, err
	}

	if baseDir := r.findLocalRegistryBase(); baseDir != "" {
		info, err := lookupASNFromLocalDir(baseDir, asn)
		if err == nil {
			return info, nil
		}
		return nil, err
	}

	return r.lookupASNFromWhois(ctx, asn)
}

// findLocalRegistryBase 查找本地已同步的 DN42 Registry 数据目录 (支持 registry/data 与 registry 两种结构).
func (r *DN42RegistryResolver) findLocalRegistryBase() string {
	if strings.TrimSpace(r.UserdataDir) == "" {
		return ""
	}
	candidates := []string{
		filepath.Join(r.UserdataDir, "registry", "data"),
		filepath.Join(r.UserdataDir, "registry"),
	}
	for _, base := range candidates {
		autNumDir := filepath.Join(base, "aut-num")
		if info, err := os.Stat(autNumDir); err == nil && info.IsDir() {
			if entries, readErr := os.ReadDir(autNumDir); readErr == nil && len(entries) > 0 {
				return base
			}
		}
	}
	return ""
}

// lookupASNFromLocalDir 递归解析本地 RPSL 文件 (aut-num -> mntner / person / role / organisation).
func lookupASNFromLocalDir(baseDir string, asn int64) (*ASNRegistryInfo, error) {
	autNumPath := filepath.Join(baseDir, "aut-num", fmt.Sprintf("AS%d", asn))
	raw, err := os.ReadFile(autNumPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("ASN AS%d was not found in local DN42 Registry", asn)
		}
		return nil, fmt.Errorf("failed to read local aut-num record: %w", err)
	}

	info := &ASNRegistryInfo{ASN: asn}
	autFields := parseRPSLFields(string(raw))

	mntSet := make(map[string]struct{})
	contactSet := make(map[string]struct{})
	emailSet := make(map[string]struct{})
	fpSet := make(map[string]struct{})
	keySet := make(map[string]struct{})

	collectFromFields := func(fields map[string][]string) {
		for _, m := range fields["mnt-by"] {
			addUniqueUpper(mntSet, &info.Mntners, m)
		}
		for _, key := range []string{"admin-c", "tech-c", "org"} {
			for _, ref := range fields[key] {
				ref = strings.TrimSpace(ref)
				if ref != "" {
					contactSet[ref] = struct{}{}
				}
			}
		}
		for _, key := range []string{"e-mail", "contact"} {
			for _, val := range fields[key] {
				for _, em := range emailExtractRe.FindAllString(val, -1) {
					addUniqueLower(emailSet, &info.Emails, em)
				}
			}
		}
		for _, authLine := range fields["auth"] {
			if fp := extractPGPFingerprint(authLine); fp != "" {
				addUniqueUpper(fpSet, &info.PGPFingerprints, fp)
			}
		}
		for _, pgpBlock := range fields["pgp-key"] {
			if strings.Contains(pgpBlock, "BEGIN PGP PUBLIC KEY BLOCK") {
				addUniqueExact(keySet, &info.PGPPublicKeys, pgpBlock)
			}
		}
	}

	collectFromFields(autFields)

	// 解析全部关联的 mntner 对象.
	for _, mnt := range append([]string(nil), info.Mntners...) {
		if b, rErr := readSafeRegistryObject(baseDir, "mntner", mnt); rErr == nil {
			collectFromFields(parseRPSLFields(string(b)))
		}
	}

	// 解析全部关联的 person / role / organisation 对象以收集联系邮箱.
	for ref := range contactSet {
		for _, dir := range []string{"person", "role", "organisation"} {
			if b, rErr := readSafeRegistryObject(baseDir, dir, ref); rErr == nil {
				collectFromFields(parseRPSLFields(string(b)))
			}
		}
	}

	// 若本地目录中存在以指纹命名的 .asc/.pgp 公钥文件则一并加载.
	for _, fp := range info.PGPFingerprints {
		for _, sub := range []string{"pgp", "keys"} {
			for _, ext := range []string{"", ".asc", ".pgp"} {
				if b, rErr := readSafeRegistryObject(baseDir, sub, fp+ext); rErr == nil && strings.Contains(string(b), "BEGIN PGP PUBLIC KEY BLOCK") {
					addUniqueExact(keySet, &info.PGPPublicKeys, string(b))
				}
			}
		}
	}

	return info, nil
}

// lookupASNFromWhois 在本地未同步 Registry 镜像时回退查询 DN42 WHOIS 服务.
func (r *DN42RegistryResolver) lookupASNFromWhois(ctx context.Context, asn int64) (*ASNRegistryInfo, error) {
	server := r.GetWhoisServer()

	raw, err := queryWhois(ctx, server, fmt.Sprintf("AS%d", asn))
	if err != nil {
		return nil, fmt.Errorf("failed to query DN42 WHOIS for AS%d: %w", asn, err)
	}
	if strings.Contains(strings.ToLower(raw), "not found") || strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("ASN AS%d was not found in DN42 WHOIS", asn)
	}

	info := &ASNRegistryInfo{ASN: asn}
	mntSet := make(map[string]struct{})
	emailSet := make(map[string]struct{})
	fpSet := make(map[string]struct{})
	contactRefs := make(map[string]struct{})

	parseAndCollect := func(text string) {
		fields := parseRPSLFields(text)
		for _, m := range fields["mnt-by"] {
			addUniqueUpper(mntSet, &info.Mntners, m)
		}
		for _, k := range []string{"admin-c", "tech-c", "org"} {
			for _, ref := range fields[k] {
				ref = strings.TrimSpace(ref)
				if ref != "" {
					contactRefs[ref] = struct{}{}
				}
			}
		}
		for _, k := range []string{"e-mail", "contact"} {
			for _, val := range fields[k] {
				for _, em := range emailExtractRe.FindAllString(val, -1) {
					addUniqueLower(emailSet, &info.Emails, em)
				}
			}
		}
		for _, authLine := range fields["auth"] {
			if fp := extractPGPFingerprint(authLine); fp != "" {
				addUniqueUpper(fpSet, &info.PGPFingerprints, fp)
			}
		}
	}

	parseAndCollect(raw)

	for _, mnt := range append([]string(nil), info.Mntners...) {
		if mRaw, qErr := queryWhois(ctx, server, mnt); qErr == nil {
			parseAndCollect(mRaw)
		}
	}
	for ref := range contactRefs {
		if cRaw, qErr := queryWhois(ctx, server, ref); qErr == nil {
			parseAndCollect(cRaw)
		}
	}

	return info, nil
}

// queryWhois 执行单次 TCP 43 端口 WHOIS 查询.
func queryWhois(ctx context.Context, server, query string) (string, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", server)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	}
	if _, err := fmt.Fprintf(conn, "%s\r\n", strings.TrimSpace(query)); err != nil {
		return "", err
	}
	out, err := io.ReadAll(io.LimitReader(conn, 256*1024))
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// VerifyPGPSignature 使用 OpenPGP 验证 Clearsigned 或 Detached 签名, 并严格核对签名公钥指纹是否属于 DN42 Registry 登记指纹.
func VerifyPGPSignature(ctx context.Context, challengeText, pgpSignature, armoredPubKey string, allowedFingerprints, fallbackPubKeys []string) (string, error) {
	if len(allowedFingerprints) == 0 {
		return "", errors.New("target ASN has no registered PGP fingerprint in DN42 Registry")
	}
	sig := strings.TrimSpace(pgpSignature)
	if sig == "" {
		return "", errors.New("pgpSignature is required")
	}

	allowed := make(map[string]struct{}, len(allowedFingerprints))
	for _, fp := range allowedFingerprints {
		clean := normalizeFingerprint(fp)
		if clean != "" {
			allowed[clean] = struct{}{}
		}
	}

	// 聚合候选公钥环: 用户提交的公钥 + Registry 本地公钥 + (若仍为空则尝试 keys.openpgp.org).
	var keyRing openpgp.EntityList
	addArmoredKeys := func(armored string) {
		armored = strings.TrimSpace(armored)
		if armored == "" {
			return
		}
		if el, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored)); err == nil {
			keyRing = append(keyRing, el...)
		}
	}

	addArmoredKeys(armoredPubKey)
	for _, k := range fallbackPubKeys {
		addArmoredKeys(k)
	}

	if len(keyRing) == 0 {
		for fp := range allowed {
			if fetched, err := fetchKeyFromOpenPGPOrg(ctx, fp); err == nil {
				addArmoredKeys(fetched)
			}
		}
	}

	if len(keyRing) == 0 {
		return "", errors.New("no valid OpenPGP public key available; please paste your ASCII-armored PGP public key matching the registered fingerprint")
	}

	// 仅保留指纹与 DN42 Registry 权威指纹完全匹配的公钥实体, 杜绝任意伪造公钥通过校验.
	var authorizedRing openpgp.EntityList
	entityMatchedFP := make(map[*openpgp.Entity]string)
	for _, entity := range keyRing {
		if matchedFP := matchEntityFingerprint(entity, allowed); matchedFP != "" {
			authorizedRing = append(authorizedRing, entity)
			entityMatchedFP[entity] = matchedFP
		}
	}
	if len(authorizedRing) == 0 {
		return "", errors.New("provided PGP public key fingerprint does not match any pgp-fingerprint registered for this ASN in DN42 Registry")
	}

	var (
		signer *openpgp.Entity
		err    error
	)

	if strings.Contains(sig, "-----BEGIN PGP SIGNED MESSAGE-----") {
		block, _ := clearsign.Decode([]byte(sig))
		if block == nil {
			return "", errors.New("failed to parse PGP clearsigned message")
		}
		if normalizeLineEndings(string(block.Plaintext)) != normalizeLineEndings(challengeText) {
			return "", errors.New("signed message text does not match the issued verification challenge")
		}
		signer, err = openpgp.CheckDetachedSignature(authorizedRing, bytes.NewReader(block.Bytes), block.ArmoredSignature.Body, nil)
		if err != nil {
			return "", fmt.Errorf("PGP clearsigned signature verification failed: %w", err)
		}
	} else if strings.Contains(sig, "-----BEGIN PGP SIGNATURE-----") {
		signer, err = openpgp.CheckArmoredDetachedSignature(authorizedRing, strings.NewReader(challengeText), strings.NewReader(sig), nil)
		if err != nil {
			// 兼容签名端采用 CRLF 换行的情况.
			crlfText := strings.ReplaceAll(normalizeLineEndings(challengeText), "\n", "\r\n")
			signer, err = openpgp.CheckArmoredDetachedSignature(authorizedRing, strings.NewReader(crlfText), strings.NewReader(sig), nil)
			if err != nil {
				return "", fmt.Errorf("PGP detached signature verification failed: %w", err)
			}
		}
	} else {
		return "", errors.New("pgpSignature must be an ASCII-armored PGP clearsigned message or detached signature")
	}

	if signer == nil {
		return "", errors.New("PGP signature verification returned no signer")
	}
	matchedFP := entityMatchedFP[signer]
	if matchedFP == "" {
		matchedFP = matchEntityFingerprint(signer, allowed)
	}
	if matchedFP == "" {
		return "", errors.New("verified PGP signer fingerprint is not authorized for this ASN")
	}
	return matchedFP, nil
}

// matchEntityFingerprint 检查 OpenPGP 实体的主密钥或子密钥指纹是否命中权威允许集合.
func matchEntityFingerprint(entity *openpgp.Entity, allowed map[string]struct{}) string {
	if entity == nil {
		return ""
	}
	if entity.PrimaryKey != nil {
		fp := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint))
		if _, ok := allowed[fp]; ok {
			return fp
		}
	}
	for _, sub := range entity.Subkeys {
		if sub.PublicKey != nil {
			fp := strings.ToUpper(hex.EncodeToString(sub.PublicKey.Fingerprint))
			if _, ok := allowed[fp]; ok {
				return fp
			}
		}
	}
	return ""
}

// fetchKeyFromOpenPGPOrg 按指纹从 keys.openpgp.org 拉取 ASCII-armored 公钥.
func fetchKeyFromOpenPGPOrg(ctx context.Context, fingerprint string) (string, error) {
	client := &http.Client{Timeout: 8 * time.Second}
	url := fmt.Sprintf("https://keys.openpgp.org/vks/v1/by-fingerprint/%s", strings.ToUpper(fingerprint))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("keyserver returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// parseRPSLFields 解析 RPSL 对象文本 (支持续行) 为小写字段名 -> 值列表映射.
func parseRPSLFields(raw string) map[string][]string {
	fields := make(map[string][]string)
	var lastKey string
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "%") {
			continue
		}
		if strings.TrimSpace(line) == "" {
			lastKey = ""
			continue
		}
		if (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "+")) && lastKey != "" {
			cont := strings.TrimPrefix(line, "+")
			vals := fields[lastKey]
			if len(vals) > 0 {
				vals[len(vals)-1] = vals[len(vals)-1] + "\n" + strings.TrimSpace(cont)
				fields[lastKey] = vals
			}
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := strings.TrimSpace(line[idx+1:])
		fields[key] = append(fields[key], val)
		lastKey = key
	}
	return fields
}

// extractPGPFingerprint 从 mntner 的 auth 行 (如 "pgp-fingerprint ABCD...") 中提取规范化 40 位十六进制指纹.
func extractPGPFingerprint(authLine string) string {
	lower := strings.ToLower(strings.TrimSpace(authLine))
	if !strings.HasPrefix(lower, "pgp-fingerprint") {
		return ""
	}
	rest := strings.TrimSpace(authLine[len("pgp-fingerprint"):])
	return normalizeFingerprint(rest)
}

func normalizeFingerprint(raw string) string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), " ", "")
	cleaned = strings.TrimPrefix(strings.ToUpper(cleaned), "0X")
	if !hexOnlyRe.MatchString(cleaned) {
		return ""
	}
	return cleaned
}

func readSafeRegistryObject(baseDir, subDir, name string) ([]byte, error) {
	cleanName := strings.TrimSpace(name)
	if cleanName == "" || strings.ContainsAny(cleanName, `/\`) || strings.Contains(cleanName, "..") {
		return nil, errors.New("invalid registry object name")
	}
	return os.ReadFile(filepath.Join(baseDir, subDir, cleanName))
}

func normalizeLineEndings(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.TrimRight(s, "\n")
}

func addUniqueUpper(set map[string]struct{}, dst *[]string, val string) {
	v := strings.ToUpper(strings.TrimSpace(val))
	if v == "" {
		return
	}
	if _, exists := set[v]; !exists {
		set[v] = struct{}{}
		*dst = append(*dst, v)
	}
}

func addUniqueLower(set map[string]struct{}, dst *[]string, val string) {
	v := strings.ToLower(strings.TrimSpace(val))
	if v == "" {
		return
	}
	if _, exists := set[v]; !exists {
		set[v] = struct{}{}
		*dst = append(*dst, v)
	}
}

func addUniqueExact(set map[string]struct{}, dst *[]string, val string) {
	v := strings.TrimSpace(val)
	if v == "" {
		return
	}
	if _, exists := set[v]; !exists {
		set[v] = struct{}{}
		*dst = append(*dst, v)
	}
}

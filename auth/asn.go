// 本文件实现多 ASN 管理的通用工具类型与归属校验逻辑, 供用户鉴权与后续 Peer 管理模块复用.
package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"autopeer/security"
)

var (
	// ErrASNNotOwned 表示当前用户未持有指定 DN42 ASN 的操作权限.
	ErrASNNotOwned = errors.New("ASN is not bound to the current account")
)

// FlexASN 支持解析 JSON 数值 (4242421234) 或字符串 ("AS4242421234" / "4242421234") 形式的 DN42 ASN.
type FlexASN int64

// UnmarshalJSON 将 JSON 数值或带 AS 前缀的字符串解析为合法 DN42 ASN.
// data: 原始 JSON 字段字节切片.
func (a *FlexASN) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*a = 0
		return nil
	}

	var parsed int64
	if trimmed[0] == '"' {
		var raw string
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return errors.New("invalid ASN string format")
		}
		cleaned := strings.TrimSpace(strings.ToUpper(raw))
		cleaned = strings.TrimPrefix(cleaned, "AS")
		if cleaned == "" {
			return errors.New("ASN must not be empty")
		}
		v, err := strconv.ParseInt(cleaned, 10, 64)
		if err != nil {
			return errors.New("invalid ASN numeric value")
		}
		parsed = v
	} else {
		var v int64
		if err := json.Unmarshal(trimmed, &v); err != nil {
			return errors.New("invalid ASN numeric format")
		}
		parsed = v
	}

	*a = FlexASN(parsed)
	return nil
}

// Int64 返回底层 int64 类型的 ASN 数值.
func (a FlexASN) Int64() int64 {
	return int64(a)
}

// NormalizeDN42ASNs 过滤非法项并对 DN42 ASN 切片去重与升序排列.
// raw: 原始候选 ASN 切片.
func NormalizeDN42ASNs(raw []int64) []int64 {
	seen := make(map[int64]struct{}, len(raw))
	out := make([]int64, 0, len(raw))
	for _, asn := range raw {
		if security.ValidateDN42ASN(asn) != nil {
			continue
		}
		if _, dup := seen[asn]; dup {
			continue
		}
		seen[asn] = struct{}{}
		out = append(out, asn)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// VerifyASNOwnership 校验指定用户是否有权操作目标 DN42 ASN; 管理员可操作任意合法 DN42 ASN, 普通用户必须已绑定该 ASN.
// role: 当前用户角色; userID: 当前用户 ID; asn: 目标 DN42 ASN; hasBinding: 查询数据库判断归属关系的回调函数.
func VerifyASNOwnership(role Role, userID, asn int64, hasBinding func(userID, asn int64) (bool, error)) error {
	if err := security.ValidateDN42ASN(asn); err != nil {
		return err
	}
	if role == RoleAdmin {
		return nil
	}
	if hasBinding == nil {
		return errors.New("ASN ownership checker is not configured")
	}
	owned, err := hasBinding(userID, asn)
	if err != nil {
		return fmt.Errorf("failed to verify ASN ownership: %w", err)
	}
	if !owned {
		return ErrASNNotOwned
	}
	return nil
}

// 本文件包含多 ASN 解析类型 FlexASN、去重归一化以及归属权限校验的单元测试.
package auth

import (
	"encoding/json"
	"errors"
	"testing"
)

// TestFlexASNUnmarshal 验证 FlexASN 兼容整数、数字字符串与带 AS 前缀字符串并拒绝非法格式.
// t: Go 测试上下文对象.
func TestFlexASNUnmarshal(t *testing.T) {
	cases := []struct {
		raw     string
		want    int64
		wantErr bool
	}{
		{`{"asn": 4242421234}`, 4242421234, false},
		{`{"asn": "4242421234"}`, 4242421234, false},
		{`{"asn": "AS4242421234"}`, 4242421234, false},
		{`{"asn": "as4242429999"}`, 4242429999, false},
		{`{"asn": "ASinvalid"}`, 0, true},
		{`{"asn": ""}`, 0, true},
	}

	for _, tc := range cases {
		var body struct {
			ASN FlexASN `json:"asn"`
		}
		err := json.Unmarshal([]byte(tc.raw), &body)
		if (err != nil) != tc.wantErr {
			t.Errorf("Unmarshal(%s) err=%v, wantErr=%v", tc.raw, err, tc.wantErr)
			continue
		}
		if !tc.wantErr && body.ASN.Int64() != tc.want {
			t.Errorf("Unmarshal(%s) = %d, want %d", tc.raw, body.ASN.Int64(), tc.want)
		}
	}
}

// TestNormalizeAndVerifyASNOwnership 验证 DN42 ASN 去重排序与多角色归属校验逻辑.
// t: Go 测试上下文对象.
func TestNormalizeAndVerifyASNOwnership(t *testing.T) {
	got := NormalizeDN42ASNs([]int64{4242422000, 65001, 4242421000, 4242422000, 4242430000})
	if len(got) != 2 || got[0] != 4242421000 || got[1] != 4242422000 {
		t.Fatalf("unexpected normalized ASNs: %+v", got)
	}

	checker := func(uid, asn int64) (bool, error) {
		return uid == 10 && asn == 4242421000, nil
	}

	if err := VerifyASNOwnership(RoleAdmin, 1, 4242429999, checker); err != nil {
		t.Fatalf("admin should be allowed to operate any valid DN42 ASN: %v", err)
	}
	if err := VerifyASNOwnership(RoleUser, 10, 4242421000, checker); err != nil {
		t.Fatalf("bound user should pass ownership check: %v", err)
	}
	if err := VerifyASNOwnership(RoleUser, 10, 4242422000, checker); !errors.Is(err, ErrASNNotOwned) {
		t.Fatalf("unbound ASN should return ErrASNNotOwned, got: %v", err)
	}
	if err := VerifyASNOwnership(RoleAdmin, 1, 65001, checker); err == nil {
		t.Fatalf("invalid DN42 ASN should be rejected even for admin")
	}
}

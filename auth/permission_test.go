// 本文件包含权限清单与角色鉴权判断的单元测试.
package auth

import "testing"

// TestPermissionManifest 验证各角色对公开、普通用户、管理员及未知权限的访问判定.
func TestPermissionManifest(t *testing.T) {
	if RequiresAuth("user/register") || RequiresAuth("user/login") || RequiresAuth("user/oauthLogin") {
		t.Fatalf("公开鉴权接口不应要求携带 Bearer Token")
	}
	if !RequiresAuth("user/getInfo") || !RequiresAuth("nodes/add") || !RequiresAuth("unknown/action") {
		t.Fatalf("受保护及未知接口均应要求鉴权")
	}

	cases := []struct {
		role Role
		perm string
		want bool
	}{
		{RoleNone, "user/login", true},
		{RoleNone, "nodes/list", true},
		{RoleNone, "user/getInfo", false},
		{RoleUser, "user/getInfo", true},
		{RoleUser, "user/bindAsn", true},
		{RoleUser, "peers/add", true},
		{RoleUser, "user/list", false},
		{RoleUser, "peers/toggle", false},
		{RoleUser, "nodes/add", false},
		{RoleUser, "utils/sshKey/generate", false},
		{RoleAdmin, "user/getInfo", true},
		{RoleAdmin, "user/list", true},
		{RoleAdmin, "peers/toggle", true},
		{RoleAdmin, "nodes/initBird", true},
		{RoleAdmin, "system/settings", true},
		{RoleAdmin, "not/exist", false},
		{Role("invalid"), "user/login", false},
	}

	for _, tc := range cases {
		if got := HasPermission(tc.role, tc.perm); got != tc.want {
			t.Errorf("HasPermission(%q, %q) = %v, 预期 %v", tc.role, tc.perm, got, tc.want)
		}
	}
}

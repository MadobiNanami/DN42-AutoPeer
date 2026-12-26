// 本文件实现基于权限清单的角色鉴权系统, 通过查询清单值判断功能所需权限等级.
package auth

import "strings"

// Role 表示系统权限等级标识.
type Role string

const (
	// RoleNone 游客/未登录权限.
	RoleNone Role = "none"
	// RoleUser 普通已认证用户权限.
	RoleUser Role = "user"
	// RoleAdmin 系统管理员权限.
	RoleAdmin Role = "admin"
)

// roleRank 定义各角色的权限层级顺序, 数值越高权限越大.
var roleRank = map[Role]int{
	RoleNone:  0,
	RoleUser:  1,
	RoleAdmin: 2,
}

// permissionManifest 权限清单, 映射每个功能标识到所需的最低权限等级.
var permissionManifest = map[string]Role{
	// 用户与鉴权 (user)
	"user/register":          RoleNone,
	"user/verifyEmail":       RoleNone,
	"user/resendVerifyEmail": RoleNone,
	"user/login":             RoleNone,
	"user/oauthLogin":        RoleNone,
	"user/logout":            RoleUser,
	"user/destroy":           RoleUser,
	"user/edit":                 RoleUser,
	"user/emailChangeChallenge": RoleUser,
	"user/getInfo":              RoleUser,
	"user/list":                 RoleAdmin,
	"user/bindAsn":           RoleUser,
	"user/asnMethods":        RoleUser,
	"user/asnChallenge":      RoleUser,

	// 节点管理 (nodes)
	"nodes/list":      RoleNone,
	"nodes/getInfo":   RoleUser,
	"nodes/add":       RoleAdmin,
	"nodes/edit":      RoleAdmin,
	"nodes/delete":    RoleAdmin,
	"nodes/testSsh":   RoleAdmin,
	"nodes/probeSsh":  RoleAdmin,
	"nodes/probeBird": RoleAdmin,
	"nodes/probeDirs": RoleAdmin,
	"nodes/initBird":  RoleAdmin,

	// Peer 管理 (peers)
	"peers/list":           RoleUser,
	"peers/getInfo":        RoleUser,
	"peers/add":            RoleUser,
	"peers/edit":           RoleUser,
	"peers/delete":         RoleUser,
	"peers/sync":           RoleUser,
	"peers/generateConfig": RoleUser,
	"peers/pass":           RoleAdmin,
	"peers/toggle":         RoleAdmin,

	// WireGuard 接口管理 (wg)
	"wg/list":    RoleAdmin,
	"wg/getInfo": RoleAdmin,
	"wg/create":  RoleAdmin,
	"wg/edit":    RoleAdmin,
	"wg/delete":  RoleAdmin,
	"wg/reload":  RoleAdmin,

	// 探针与排障 (probe)
	"probe/nodes":        RoleNone,
	"probe/peers":        RoleUser,
	"probe/wireguard":    RoleUser,
	"probe/inspect":      RoleUser,
	"probe/lookingGlass": RoleUser,

	// 工具接口 (utils)
	"utils/sshKey/algorithms": RoleAdmin,
	"utils/sshKey/generate":   RoleAdmin,
	"utils/sshKey/validate":   RoleAdmin,
	"utils/sshKey/list":       RoleAdmin,
	"utils/sshKey/import":     RoleAdmin,
	"utils/sshKey/delete":     RoleAdmin,

	// 系统运维 (system)
	"health":                RoleNone,
	"system/info":           RoleNone,
	"system/settings":       RoleAdmin,
	"system/testSmtp":       RoleAdmin,
	"system/testEmail":      RoleAdmin,
	"system/auditLog":       RoleAdmin,
	"system/cleanupZombies": RoleAdmin,
}

// GetRequiredRole 查询权限清单, 返回指定功能标识 (如 "user/getInfo") 所需的最低角色及是否存在于清单中.
func GetRequiredRole(permission string) (Role, bool) {
	role, ok := permissionManifest[strings.TrimSpace(permission)]
	return role, ok
}

// RequiresAuth 判断访问指定功能是否要求携带 Bearer Token 鉴权 (即非 none 权限).
func RequiresAuth(permission string) bool {
	reqRole, ok := GetRequiredRole(permission)
	if !ok {
		return true
	}
	return reqRole != RoleNone
}

// HasPermission 判断指定用户角色是否满足权限清单中对应功能的访问要求 (未知权限默认拒绝).
func HasPermission(userRole Role, permission string) bool {
	reqRole, ok := GetRequiredRole(permission)
	if !ok {
		return false
	}
	userLevel, ok := roleRank[userRole]
	if !ok {
		return false
	}
	return userLevel >= roleRank[reqRole]
}

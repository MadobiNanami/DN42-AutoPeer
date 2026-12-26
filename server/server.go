// 本文件实现基于 net/http 的 HTTP 服务端框架、统一 JSON 响应封装、路由注册及权限清单鉴权.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"autopeer/auth"
	"autopeer/config"
	"autopeer/database"
	"autopeer/deployer"
	"autopeer/email"
	"autopeer/monitor"
	"autopeer/postLog"
)

const apiPrefix = "/api/v1"

// contextKey 请求上下文中存放认证信息的键类型.
type contextKey string

const (
	ctxKeyUser   contextKey = "auth_user"
	ctxKeyClaims contextKey = "auth_claims"
)

// apiResponse 所有 HTTP API 的统一 JSON 返回模板.
type apiResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Data    any    `json:"data"`
}

// PeerCleanupHook 账号注销时用于通知远程节点清理 Peer 配置的回调钩子.
type PeerCleanupHook func(ctx context.Context, peers []database.Peer) error

// Server 封装 HTTP 路由、数据库连接、鉴权组件、SMTP 发信、挑战码、DN42 Registry 解析及限流器.
type Server struct {
	cfg           *config.Config
	db            *database.Controller
	tokens        *auth.TokenManager
	oauthRegistry *auth.OAuthRegistry
	mailer        *email.Sender
	challenges    *auth.ChallengeStore
	registry      auth.RegistryResolver
	deployer      *deployer.Deployer
	monitor       *monitor.Manager
	authLimiter   *authRateLimiter
	mux           *http.ServeMux
	peerCleanup   PeerCleanupHook
	staticHandler http.HandlerFunc
}

// New 初始化 HTTP 服务端实例并注册已实现的业务路由 (oauthRegistry 为 nil 时自动挂载默认 Kioubit 客户端).
func New(cfg *config.Config, db *database.Controller, tokens *auth.TokenManager, oauthRegistry *auth.OAuthRegistry) *Server {
	if oauthRegistry == nil {
		oauthRegistry = auth.NewOAuthRegistry(auth.ProviderKioubit)
		if cfg != nil {
			oauthRegistry.Register(auth.NewKioubitClient(cfg.OAuth.Kioubit, cfg.GetOAuthCallbackURL(), nil))
		}
	}
	var (
		defaultRPKI []string
		userdataDir string
	)
	if cfg != nil {
		defaultRPKI = cfg.DN42.DefaultRPKIServers
		userdataDir = cfg.UserdataDir
	}
	d := deployer.New("", defaultRPKI, nil)
	d.SetWGConfigProvider(func() config.WireGuardConfig {
		if cfg == nil {
			return config.WireGuardConfig{AllowedIPs: config.DefaultWireGuardAllowedIPs}
		}
		return cfg.WireGuard
	})
	registryResolver := auth.NewDN42RegistryResolver(userdataDir)
	if cfg != nil {
		registryResolver.SetWhoisServer(cfg.GetEffectiveWhoisServer())
	}
	s := &Server{
		cfg:           cfg,
		db:            db,
		tokens:        tokens,
		oauthRegistry: oauthRegistry,
		mailer:        email.NewSender(cfg),
		challenges:    auth.NewChallengeStore(),
		registry:      registryResolver,
		deployer:      d,
		monitor:       monitor.New(cfg, db, d),
		authLimiter:   newAuthRateLimiter(30, time.Minute),
		mux:           http.NewServeMux(),
	}
	s.peerCleanup = s.cleanupUserPeers
	s.registerRoutes()
	return s
}

// GetMailer 返回当前服务端关联的 SMTP 发信器实例.
func (s *Server) GetMailer() *email.Sender {
	return s.mailer
}

// GetChallenges 返回当前服务端关联的验证码与挑战码管理器.
func (s *Server) GetChallenges() *auth.ChallengeStore {
	return s.challenges
}

// SetRegistryResolver 替换 DN42 Registry 查询解析器 (便于自定义 WHOIS 源或单元测试).
func (s *Server) SetRegistryResolver(r auth.RegistryResolver) {
	if r != nil {
		s.registry = r
	}
}

// SetDeployer 替换远程节点 SSH/BIRD 部署器实例并同步更新探针与清理管理器.
func (s *Server) SetDeployer(d *deployer.Deployer) {
	if d != nil {
		d.SetWGConfigProvider(func() config.WireGuardConfig {
			if s.cfg == nil {
				return config.WireGuardConfig{AllowedIPs: config.DefaultWireGuardAllowedIPs}
			}
			return s.cfg.WireGuard
		})
		s.deployer = d
		s.monitor = monitor.New(s.cfg, s.db, d)
	}
}

// GetMonitor 返回当前服务端关联的探针与僵尸清理管理器实例.
func (s *Server) GetMonitor() *monitor.Manager {
	return s.monitor
}

// SetPeerCleanupHook 注册注销用户前清理远端节点 Peer 配置的回调函数.
func (s *Server) SetPeerCleanupHook(hook PeerCleanupHook) {
	s.peerCleanup = hook
}

// SetStaticHandler 注册用于托管前端静态资源与 SPA 回退的处理器 (非 /api/ 路径生效).
func (s *Server) SetStaticHandler(handler http.HandlerFunc) {
	s.staticHandler = handler
}

// SetAuthRateLimit 自定义鉴权接口限流阈值与时间窗口 (便于生产调优与单元测试).
func (s *Server) SetAuthRateLimit(maxHits int, window time.Duration) {
	s.authLimiter = newAuthRateLimiter(maxHits, window)
}

// GetHandler 返回供 http.Server 或测试使用的顶层 HTTP 处理器.
func (s *Server) GetHandler() http.Handler {
	return s.mux
}

// registerRoutes 统一注册所有 /api/v1 下的业务路由及前端静态资源兜底路由.
func (s *Server) registerRoutes() {
	s.registerRoute(http.MethodPost, "/user/register", "user/register", true, s.handleUserRegister)
	s.registerRoute(http.MethodPost, "/user/verifyEmail", "user/verifyEmail", true, s.handleUserVerifyEmail)
	s.registerRoute(http.MethodPost, "/user/resendVerifyEmail", "user/resendVerifyEmail", true, s.handleUserResendVerifyEmail)
	s.registerRoute(http.MethodPost, "/user/login", "user/login", true, s.handleUserLogin)
	s.registerRoute(http.MethodPost, "/user/oauthLogin", "user/oauthLogin", true, s.handleUserOAuthLogin)
	s.registerRoute(http.MethodPost, "/user/logout", "user/logout", false, s.handleUserLogout)
	s.registerRoute(http.MethodGet, "/user/getInfo", "user/getInfo", false, s.handleUserGetInfo)
	s.registerRoute(http.MethodGet, "/user/list", "user/list", false, s.handleUserList)
	s.registerRoute(http.MethodPut, "/user/edit", "user/edit", false, s.handleUserEdit)
	s.registerRoute(http.MethodPost, "/user/emailChangeChallenge", "user/emailChangeChallenge", true, s.handleUserEmailChangeChallenge)
	s.registerRoute(http.MethodGet, "/user/asnMethods", "user/asnMethods", false, s.handleUserASNMethods)
	s.registerRoute(http.MethodPost, "/user/asnChallenge", "user/asnChallenge", true, s.handleUserASNChallenge)
	s.registerRoute(http.MethodPost, "/user/bindAsn", "user/bindAsn", false, s.handleUserBindASN)
	s.registerRoute(http.MethodDelete, "/user/destroy", "user/destroy", false, s.handleUserDestroy)

	// 节点管理 (nodes)
	s.registerRoute(http.MethodGet, "/nodes/list", "nodes/list", false, s.handleNodesList)
	s.registerRoute(http.MethodGet, "/nodes/getInfo", "nodes/getInfo", false, s.handleNodesGetInfo)
	s.registerRoute(http.MethodPost, "/nodes/add", "nodes/add", false, s.handleNodesAdd)
	s.registerRoute(http.MethodPut, "/nodes/edit", "nodes/edit", false, s.handleNodesEdit)
	s.registerRoute(http.MethodDelete, "/nodes/delete", "nodes/delete", false, s.handleNodesDelete)
	s.registerRoute(http.MethodPost, "/nodes/testSsh", "nodes/testSsh", false, s.handleNodesTestSSH)
	s.registerRoute(http.MethodPost, "/nodes/probeSsh", "nodes/probeSsh", false, s.handleNodesProbeSSH)
	s.registerRoute(http.MethodPost, "/nodes/probeBird", "nodes/probeBird", false, s.handleNodesProbeBird)
	s.registerRoute(http.MethodPost, "/nodes/probeDirs", "nodes/probeDirs", false, s.handleNodesProbeDirs)
	s.registerRoute(http.MethodPost, "/nodes/initBird", "nodes/initBird", false, s.handleNodesInitBird)

	// 工具接口 (utils)
	s.registerRoute(http.MethodGet, "/utils/sshKey/algorithms", "utils/sshKey/algorithms", false, s.handleSSHKeyAlgorithms)
	s.registerRoute(http.MethodPost, "/utils/sshKey/generate", "utils/sshKey/generate", false, s.handleSSHKeyGenerate)
	s.registerRoute(http.MethodPost, "/utils/sshKey/validate", "utils/sshKey/validate", false, s.handleSSHKeyValidate)
	s.registerRoute(http.MethodGet, "/utils/sshKey/list", "utils/sshKey/list", false, s.handleSSHKeyList)
	s.registerRoute(http.MethodPost, "/utils/sshKey/import", "utils/sshKey/import", false, s.handleSSHKeyImport)
	s.registerRoute(http.MethodDelete, "/utils/sshKey/delete", "utils/sshKey/delete", false, s.handleSSHKeyDelete)

	// Peer 管理 (peers)
	s.registerRoute(http.MethodGet, "/peers/list", "peers/list", false, s.handlePeersList)
	s.registerRoute(http.MethodGet, "/peers/getInfo", "peers/getInfo", false, s.handlePeersGetInfo)
	s.registerRoute(http.MethodPost, "/peers/add", "peers/add", false, s.handlePeersAdd)
	s.registerRoute(http.MethodPut, "/peers/edit", "peers/edit", false, s.handlePeersEdit)
	s.registerRoute(http.MethodDelete, "/peers/delete", "peers/delete", false, s.handlePeersDelete)
	s.registerRoute(http.MethodPost, "/peers/sync", "peers/sync", false, s.handlePeersSync)
	s.registerRoute(http.MethodPost, "/peers/pass", "peers/pass", false, s.handlePeersPass)
	s.registerRoute(http.MethodPost, "/peers/toggle", "peers/toggle", false, s.handlePeersToggle)
	s.registerRoute(http.MethodGet, "/peers/generateConfig", "peers/generateConfig", false, s.handlePeersGenerateConfig)

	// WireGuard 接口管理 (wg)
	s.registerRoute(http.MethodGet, "/wg/list", "wg/list", false, s.handleWGList)
	s.registerRoute(http.MethodGet, "/wg/getInfo", "wg/getInfo", false, s.handleWGGetInfo)
	s.registerRoute(http.MethodPost, "/wg/create", "wg/create", false, s.handleWGCreate)
	s.registerRoute(http.MethodPut, "/wg/edit", "wg/edit", false, s.handleWGEdit)
	s.registerRoute(http.MethodDelete, "/wg/delete", "wg/delete", false, s.handleWGDelete)
	s.registerRoute(http.MethodPost, "/wg/reload", "wg/reload", false, s.handleWGReload)

	// 探针与排障 (probe)
	s.registerRoute(http.MethodGet, "/probe/nodes", "probe/nodes", false, s.handleProbeNodes)
	s.registerRoute(http.MethodGet, "/probe/peers", "probe/peers", false, s.handleProbePeers)
	s.registerRoute(http.MethodGet, "/probe/wireguard", "probe/wireguard", false, s.handleProbeWireGuard)
	s.registerRoute(http.MethodGet, "/probe/inspect", "probe/inspect", false, s.handleProbeInspect)
	s.registerRoute(http.MethodPost, "/probe/lookingGlass", "probe/lookingGlass", false, s.handleProbeLookingGlass)

	// 系统运维 (system)
	s.registerRoute(http.MethodGet, "/health", "health", false, s.handleHealth)
	s.registerRoute(http.MethodGet, "/system/info", "system/info", false, s.handleSystemInfo)
	s.registerRoute(http.MethodGet+","+http.MethodPut, "/system/settings", "system/settings", false, s.handleSystemSettings)
	s.registerRoute(http.MethodPost, "/system/testSmtp", "system/testSmtp", false, s.handleSystemTestSMTP)
	s.registerRoute(http.MethodPost, "/system/testEmail", "system/testEmail", false, s.handleSystemTestEmail)
	s.registerRoute(http.MethodGet, "/system/auditLog", "system/auditLog", false, s.handleSystemAuditLog)
	s.registerRoute(http.MethodPost, "/system/cleanupZombies", "system/cleanupZombies", false, s.handleSystemCleanupZombies)

	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			writeError(w, http.StatusNotFound, "endpoint not found")
			return
		}
		if s.staticHandler != nil {
			s.staticHandler(w, r)
			return
		}
		http.NotFound(w, r)
	})
}

// registerRoute 向 ServeMux 注册单条带方法校验、安全响应头、查询参数检查、可选限流、异常恢复及权限清单鉴权的路由.
// endpoint: 不含 /api/v1 前缀的路径; permission: 权限清单标识; rateLimited: 是否启用防爆破限流.
func (s *Server) registerRoute(method, endpoint, permission string, rateLimited bool, handler http.HandlerFunc) {
	fullPath := apiPrefix + endpoint
	s.mux.HandleFunc(fullPath, func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, statusCode: http.StatusOK}
		defer func() {
			if panicVal := recover(); panicVal != nil {
				postLog.Error(fmt.Sprintf("HTTP handler panic (%s %s): %v", r.Method, r.URL.Path, panicVal))
				writeError(rec, http.StatusInternalServerError, "internal server error")
			}
			logRequest(r, rec.statusCode, start)
		}()

		// 统一安全响应头, 防范浏览器 MIME 嗅探、点击劫持与基础 XSS.
		rec.Header().Set("Content-Type", "application/json; charset=utf-8")
		rec.Header().Set("X-Content-Type-Options", "nosniff")
		rec.Header().Set("X-Frame-Options", "DENY")
		rec.Header().Set("X-XSS-Protection", "1; mode=block")
		rec.Header().Set("Cache-Control", "no-store")

		methodAllowed := false
		for _, m := range strings.Split(method, ",") {
			if r.Method == m {
				methodAllowed = true
				break
			}
		}
		if !methodAllowed {
			writeError(rec, http.StatusMethodNotAllowed, "method not allowed")
			return
		}

		if err := validateQueryParams(r); err != nil {
			writeError(rec, http.StatusBadRequest, err.Error())
			return
		}

		if rateLimited && s.authLimiter != nil {
			key := extractClientIP(r) + ":" + fullPath
			if !s.authLimiter.Allow(key) {
				writeError(rec, http.StatusTooManyRequests, "too many requests, please try again later")
				return
			}
		}

		// 限制单次请求体最大为 1MB, 防止恶意大包消耗内存.
		if r.Body != nil {
			r.Body = http.MaxBytesReader(rec, r.Body, 1<<20)
		}

		// 查询权限清单: 非 none 权限必须携带合法 Bearer Token 并校验实时角色权限.
		if auth.RequiresAuth(permission) {
			authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
			if !strings.HasPrefix(authHeader, "Bearer ") {
				writeError(rec, http.StatusUnauthorized, "missing valid Authorization Bearer token")
				return
			}
			tokenStr := strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
			claims, err := s.tokens.ParseAndValidate(tokenStr)
			if err != nil {
				writeError(rec, http.StatusUnauthorized, "invalid or expired token")
				return
			}

			user, err := s.db.GetUserByID(claims.UserID)
			if err != nil {
				if errors.Is(err, database.ErrNotFound) {
					writeError(rec, http.StatusUnauthorized, "user does not exist or has been deleted")
					return
				}
				postLog.Error(fmt.Sprintf("failed to load authenticated user (userId=%d): %v", claims.UserID, err))
				writeError(rec, http.StatusInternalServerError, "authentication service error")
				return
			}

			if !auth.HasPermission(auth.Role(user.Role), permission) {
				writeError(rec, http.StatusForbidden, "permission denied")
				return
			}

			ctx := context.WithValue(r.Context(), ctxKeyUser, user)
			ctx = context.WithValue(ctx, ctxKeyClaims, claims)
			r = r.WithContext(ctx)
		}

		handler(rec, r)
	})
}

// VerifyUserASN 校验当前已登录用户是否有权操作指定 DN42 ASN (供 Peer 管理等业务模块统一复用).
func (s *Server) VerifyUserASN(r *http.Request, asn int64) error {
	user := currentUser(r)
	if user == nil {
		return auth.ErrASNNotOwned
	}
	return auth.VerifyASNOwnership(auth.Role(user.Role), user.ID, asn, s.db.HasUserASN)
}

// writeSuccess 返回统一格式的成功 JSON 响应.
// data: 业务私有数据对象 (为 nil 时自动输出空对象 {}).
func writeSuccess(w http.ResponseWriter, message string, data any) {
	if data == nil {
		data = map[string]any{}
	}
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(apiResponse{
		Success: true,
		Message: message,
		Data:    data,
	})
}

// writeError 返回统一格式的失败 JSON 响应.
func writeError(w http.ResponseWriter, statusCode int, message string) {
	writeErrorData(w, statusCode, message, nil)
}

// writeErrorData 返回携带附加业务字段的失败 JSON 响应 (用于如邮箱未验证等结构化提示).
func writeErrorData(w http.ResponseWriter, statusCode int, message string, data any) {
	if data == nil {
		data = map[string]any{}
	}
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(apiResponse{
		Success: false,
		Message: message,
		Data:    data,
	})
}

// decodeJSONBody 解析请求体中的 JSON 数据到目标结构体 dst 并拒绝尾随垃圾数据.
func decodeJSONBody(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("request body must not be empty")
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON request body: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body contains trailing JSON data")
	}
	return nil
}

// currentUser 从已鉴权的请求上下文中提取当前登录用户对象.
func currentUser(r *http.Request) *database.User {
	user, _ := r.Context().Value(ctxKeyUser).(*database.User)
	return user
}

// currentClaims 从已鉴权的请求上下文中提取当前令牌载荷声明.
func currentClaims(r *http.Request) *auth.Claims {
	claims, _ := r.Context().Value(ctxKeyClaims).(*auth.Claims)
	return claims
}

// recordAudit 安全记录审计日志, 若写入失败仅记录警告日志不影响主流程响应.
// action: 操作标识 (如 user.login); targetType: 目标类型 (如 user/node/peer).
func (s *Server) recordAudit(userID int64, action, targetType string, targetID int64, success bool, detail string) {
	if err := s.db.CreateAuditLog(&database.AuditLog{
		UserID:     userID,
		Action:     action,
		TargetType: targetType,
		TargetID:   targetID,
		Success:    success,
		Detail:     detail,
		CreatedAt:  time.Now().UTC(),
	}); err != nil {
		postLog.Warning(fmt.Sprintf("failed to write audit log (action=%s): %v", action, err))
	}
}

// 本文件实现 HTTP 中间件组件, 包括鉴权接口防爆破限流器、查询参数 XSS/SQLi 拦截、请求日志与客户端 IP 解析.
package server

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"autopeer/postLog"
	"autopeer/security"
)

// statusRecorder 包装 http.ResponseWriter 以捕获响应状态码供日志记录.
type statusRecorder struct {
	http.ResponseWriter
	statusCode int
}

// WriteHeader 记录响应状态码并透传至底层 ResponseWriter.
// code: HTTP 响应状态码.
func (sr *statusRecorder) WriteHeader(code int) {
	sr.statusCode = code
	sr.ResponseWriter.WriteHeader(code)
}

// authRateLimiter 基于滑动时间窗口的内存限流器, 用于防范登录、注册与 OAuth 接口暴力尝试.
type authRateLimiter struct {
	mu       sync.Mutex
	maxHits  int
	window   time.Duration
	hits     map[string][]time.Time
	lastGCAt time.Time
}

// newAuthRateLimiter 创建指定阈值与时间窗口的限流器实例.
// maxHits: 单窗口内允许的最大请求次数; window: 滑动窗口时长.
func newAuthRateLimiter(maxHits int, window time.Duration) *authRateLimiter {
	if maxHits <= 0 {
		maxHits = 30
	}
	if window <= 0 {
		window = time.Minute
	}
	return &authRateLimiter{
		maxHits:  maxHits,
		window:   window,
		hits:     make(map[string][]time.Time),
		lastGCAt: time.Now().UTC(),
	}
}

// Allow 判断指定键 (通常为客户端 IP + 路径) 在当前滑动窗口内是否允许放行.
// key: 限流维度标识键.
func (rl *authRateLimiter) Allow(key string) bool {
	now := time.Now().UTC()
	cutoff := now.Add(-rl.window)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	// 定期回收过期键以防止高并发扫描导致内存膨胀.
	if now.Sub(rl.lastGCAt) >= rl.window {
		for k, times := range rl.hits {
			kept := filterRecent(times, cutoff)
			if len(kept) == 0 {
				delete(rl.hits, k)
			} else {
				rl.hits[k] = kept
			}
		}
		rl.lastGCAt = now
	}

	recent := filterRecent(rl.hits[key], cutoff)
	if len(recent) >= rl.maxHits {
		rl.hits[key] = recent
		return false
	}
	rl.hits[key] = append(recent, now)
	return true
}

// filterRecent 保留晚于 cutoff 的时间戳切片.
// times: 原始时间戳切片; cutoff: 窗口截止时刻.
func filterRecent(times []time.Time, cutoff time.Time) []time.Time {
	n := 0
	for _, t := range times {
		if t.After(cutoff) {
			times[n] = t
			n++
		}
	}
	return times[:n]
}

// validateQueryParams 对 HTTP 请求中的所有 URL 查询参数执行 XSS 与 SQL 注入检查.
// r: 当前 HTTP 请求对象.
func validateQueryParams(r *http.Request) error {
	for key, vals := range r.URL.Query() {
		if err := security.CheckSafeInput("query_key", key); err != nil {
			return err
		}
		for _, v := range vals {
			if err := security.CheckSafeInput(key, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// extractClientIP 解析请求来源 IP, 优先取 X-Real-IP / X-Forwarded-For 首项并回退至 RemoteAddr.
// r: 当前 HTTP 请求对象.
func extractClientIP(r *http.Request) string {
	if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
		if ip := net.ParseIP(realIP); ip != nil {
			return ip.String()
		}
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if ip := net.ParseIP(first); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

// logRequest 以 Debug 级别记录 HTTP 请求耗时、状态码与来源 IP.
// r: HTTP 请求对象; status: 响应状态码; start: 请求开始时间.
func logRequest(r *http.Request, status int, start time.Time) {
	postLog.Debug(fmt.Sprintf("HTTP %s %s status=%d duration=%s ip=%s",
		r.Method, r.URL.Path, status, time.Since(start).Round(time.Microsecond), extractClientIP(r),
	))
}

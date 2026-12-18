// 本文件封装 Kioubit DN42 OAuth2 授权跳转 URL 构造与回调状态 (sessionStorage) 管理, 供登录页与 ASN 绑定页复用.
import { siteState } from './site.js'

const FLOW_STORAGE_KEY = 'dn42_oauth_flow'
const LEGACY_STATE_KEY = 'dn42_oauth_state'
const DEFAULT_KIOUBIT_AUTH_URL = 'https://auth.kioubit.dn42/oauth/authorize'

// 生成用于防 CSRF 的随机 OAuth2 state 参数.
function generateOAuthState() {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID()
  }
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    const bytes = new Uint8Array(16)
    crypto.getRandomValues(bytes)
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  }
  return `${Date.now()}-${Math.random().toString(36).slice(2)}`
}

// 获取当前生效的 Kioubit OAuth 跳转配置 (优先使用服务端 /api/v1/system/info 下发配置, 兼容构建期环境变量回退).
export function getKioubitOAuthConfig() {
  const srv = siteState.oauth.kioubit
  const envClientId = (import.meta.env.VITE_KIOUBIT_CLIENT_ID || '').trim()
  const envAuthUrl = (import.meta.env.VITE_KIOUBIT_AUTH_URL || '').trim()

  const clientId = srv.clientId || envClientId
  const authUrl = srv.authUrl || envAuthUrl || DEFAULT_KIOUBIT_AUTH_URL
  const originFallback =
    typeof window !== 'undefined' && window.location?.origin
      ? `${window.location.origin}/oauth/callback`
      : '/oauth/callback'
  const redirectUri = srv.redirectUri || originFallback
  const enabled = Boolean(srv.enabled || envClientId)

  return {
    enabled,
    clientId,
    authUrl,
    redirectUri
  }
}

// 记录本次 OAuth 跳转意图 (登录或 ASN 绑定) 并直接跳转至 Kioubit OAuth 授权登录页.
export function startKioubitOAuth({ mode = 'login', asn = '', mntner = '', returnTo = '' } = {}) {
  const cfg = getKioubitOAuthConfig()
  if (!cfg.enabled || !cfg.clientId) {
    throw new Error('Kioubit OAuth is not configured on this server.')
  }

  const state = generateOAuthState()
  const flow = {
    mode,
    state,
    asn: String(asn || '').trim(),
    mntner: String(mntner || '').trim(),
    returnTo: String(returnTo || '').trim(),
    createdAt: Date.now()
  }

  sessionStorage.setItem(FLOW_STORAGE_KEY, JSON.stringify(flow))
  sessionStorage.setItem(LEGACY_STATE_KEY, state)

  const params = new URLSearchParams({
    client_id: cfg.clientId,
    redirect_uri: cfg.redirectUri,
    response_type: 'code',
    scope: 'openid profile email dn42',
    state
  })

  window.location.assign(`${cfg.authUrl}?${params.toString()}`)
}

// 读取并清理本次 OAuth 跳转保存的意图与 state 信息 (兼容旧版单键 storage).
export function consumeOAuthFlowState() {
  const raw = sessionStorage.getItem(FLOW_STORAGE_KEY)
  const legacyState = sessionStorage.getItem(LEGACY_STATE_KEY) || ''
  sessionStorage.removeItem(FLOW_STORAGE_KEY)
  sessionStorage.removeItem(LEGACY_STATE_KEY)

  if (raw) {
    try {
      const parsed = JSON.parse(raw)
      if (parsed && typeof parsed === 'object') {
        return {
          mode: parsed.mode === 'bind_asn' ? 'bind_asn' : 'login',
          state: typeof parsed.state === 'string' ? parsed.state : legacyState,
          asn: typeof parsed.asn === 'string' ? parsed.asn : '',
          mntner: typeof parsed.mntner === 'string' ? parsed.mntner : '',
          returnTo: typeof parsed.returnTo === 'string' ? parsed.returnTo : ''
        }
      }
    } catch {
      // 解析失败时回退至 legacyState.
    }
  }

  if (legacyState) {
    return {
      mode: 'login',
      state: legacyState,
      asn: '',
      mntner: '',
      returnTo: ''
    }
  }

  return null
}

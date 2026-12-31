// 本文件封装 Kioubit DN42 OAuth2 授权跳转 URL 构造与回调状态 (sessionStorage + localStorage 双重回退) 管理, 供登录页与 ASN 绑定页复用.
import { siteState } from './site.js'
import { translate } from '../i18n/index.js'

const FLOW_STORAGE_KEY = 'dn42_oauth_flow'
const LEGACY_STATE_KEY = 'dn42_oauth_state'
const FLOW_TTL_MS = 15 * 60 * 1000
const DEFAULT_KIOUBIT_AUTH_URL = 'https://auth.kioubit.dn42/oauth/authorize'

// 解析并校验存储中的 OAuth 跳转意图对象 (过滤过期记录).
function parseStoredFlow(raw, legacyState = '') {
  if (!raw) return null
  try {
    const parsed = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object') return null
    if (typeof parsed.createdAt === 'number' && Date.now() - parsed.createdAt > FLOW_TTL_MS) {
      return null
    }
    return {
      mode: parsed.mode === 'bind_asn' ? 'bind_asn' : 'login',
      state: typeof parsed.state === 'string' ? parsed.state : legacyState,
      asn: typeof parsed.asn === 'string' ? parsed.asn : '',
      mntner: typeof parsed.mntner === 'string' ? parsed.mntner : '',
      returnTo: typeof parsed.returnTo === 'string' ? parsed.returnTo : ''
    }
  } catch {
    return null
  }
}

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
    throw new Error(translate('auth.oauthNotConfiguredError'))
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

  const serialized = JSON.stringify(flow)
  sessionStorage.setItem(FLOW_STORAGE_KEY, serialized)
  sessionStorage.setItem(LEGACY_STATE_KEY, state)
  try {
    localStorage.setItem(FLOW_STORAGE_KEY, serialized)
  } catch {
    // 忽略无痕模式下 localStorage 不可用错误.
  }

  const params = new URLSearchParams({
    client_id: cfg.clientId,
    redirect_uri: cfg.redirectUri,
    response_type: 'code',
    scope: 'openid profile email dn42',
    state
  })

  window.location.assign(`${cfg.authUrl}?${params.toString()}`)
}

// 读取并清理本次 OAuth 跳转保存的意图与 state 信息 (优先 sessionStorage, 缺失时回退 localStorage 并校验 state/TTL).
export function consumeOAuthFlowState(expectedState = '') {
  const sessionRaw = sessionStorage.getItem(FLOW_STORAGE_KEY)
  const legacyState = sessionStorage.getItem(LEGACY_STATE_KEY) || ''
  sessionStorage.removeItem(FLOW_STORAGE_KEY)
  sessionStorage.removeItem(LEGACY_STATE_KEY)

  let localRaw = null
  try {
    localRaw = localStorage.getItem(FLOW_STORAGE_KEY)
    localStorage.removeItem(FLOW_STORAGE_KEY)
  } catch {
    // 忽略 localStorage 访问异常.
  }

  const fromSession = parseStoredFlow(sessionRaw, legacyState)
  if (fromSession && (!expectedState || !fromSession.state || fromSession.state === expectedState)) {
    return fromSession
  }

  const fromLocal = parseStoredFlow(localRaw)
  if (fromLocal && (!expectedState || !fromLocal.state || fromLocal.state === expectedState)) {
    return fromLocal
  }

  if (fromSession) {
    return fromSession
  }
  if (fromLocal) {
    return fromLocal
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

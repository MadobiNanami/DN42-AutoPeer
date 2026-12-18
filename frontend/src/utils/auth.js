// 本文件实现基于 Vue 3 响应式对象的全局鉴权状态管理, 负责 Token 持久化、用户信息同步与退出清理.
import { reactive, computed } from 'vue'
import { userApi } from '../api/user.js'

const STORAGE_TOKEN_KEY = 'dn42_autopeer_token'
const STORAGE_EXPIRE_KEY = 'dn42_autopeer_expire_at'

const state = reactive({
  token: localStorage.getItem(STORAGE_TOKEN_KEY) || '',
  expireAt: localStorage.getItem(STORAGE_EXPIRE_KEY) || '',
  user: null,
  asns: [],
  loading: false,
  initialized: false
})

// 写入或更新本地会话令牌与过期时间.
export function setSession(token, expireAt) {
  state.token = token || ''
  state.expireAt = expireAt || ''
  if (state.token) {
    localStorage.setItem(STORAGE_TOKEN_KEY, state.token)
  } else {
    localStorage.removeItem(STORAGE_TOKEN_KEY)
  }
  if (state.expireAt) {
    localStorage.setItem(STORAGE_EXPIRE_KEY, state.expireAt)
  } else {
    localStorage.removeItem(STORAGE_EXPIRE_KEY)
  }
}

// 清除全部本地登录状态与缓存资料.
export function clearSession() {
  setSession('', '')
  state.user = null
  state.asns = []
  state.initialized = true
}

// 从后端拉取当前登录用户的最新资料与绑定 ASN 列表.
export async function fetchCurrentUser() {
  if (!state.token) {
    state.user = null
    state.asns = []
    state.initialized = true
    return null
  }
  state.loading = true
  try {
    const res = await userApi.getInfo()
    const data = res.data || {}
    state.user = {
      userId: data.userId,
      username: data.username,
      email: data.email || '',
      role: data.role || 'user',
      oauthProvider: data.oauthProvider || ''
    }
    state.asns = Array.isArray(data.asns) ? data.asns : []
    state.initialized = true
    return state.user
  } catch (err) {
    clearSession()
    throw err
  } finally {
    state.loading = false
  }
}

// 用最新的 ASN 列表覆盖当前内存状态.
export function updateBoundAsns(asns) {
  state.asns = Array.isArray(asns) ? asns : []
}

// 调用后端注销当前令牌并清空本地会话.
export async function logoutSession() {
  try {
    if (state.token) {
      await userApi.logout()
    }
  } finally {
    clearSession()
  }
}

export const authState = state
export const isAuthenticated = computed(() => Boolean(state.token))
export const isAdmin = computed(() => state.user?.role === 'admin')

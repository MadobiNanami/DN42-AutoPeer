// 本文件初始化 Axios 实例, 统一挂载 /api/v1 前缀、Bearer Token 注入及 401 鉴权失效回调处理.
import axios from 'axios'
import { translate } from '../i18n/index.js'

let tokenGetter = () => ''
let unauthorizedHandler = null

// 配置鉴权回调, 避免 API 层与状态层产生循环依赖.
export function configureApiAuth({ getToken, onUnauthorized }) {
  if (typeof getToken === 'function') {
    tokenGetter = getToken
  }
  if (typeof onUnauthorized === 'function') {
    unauthorizedHandler = onUnauthorized
  }
}

const api = axios.create({
  baseURL: '/api/v1',
  timeout: 15000,
  headers: {
    'Content-Type': 'application/json'
  }
})

api.interceptors.request.use(
  (config) => {
    const token = tokenGetter()
    if (token) {
      config.headers.Authorization = `Bearer ${token}`
    }
    return config
  },
  (error) => Promise.reject(error)
)

api.interceptors.response.use(
  (response) => response.data,
  (error) => {
    const status = error.response?.status
    const payload = error.response?.data

    // 仅当存在登录态且收到 401 (排除登录/修改密码/注销等显式密码校验接口) 时触发会话清理.
    const url = error.config?.url || ''
    const isPasswordCheckRoute =
      url.includes('/user/login') ||
      url.includes('/user/oauthLogin') ||
      url.includes('/user/edit') ||
      url.includes('/user/destroy')

    if (status === 401 && tokenGetter() && !isPasswordCheckRoute && unauthorizedHandler) {
      unauthorizedHandler()
    }

    if (payload && typeof payload === 'object') {
      return Promise.reject({
        status,
        success: false,
        message: payload.message || translate('common.requestFailed'),
        data: payload.data || {}
      })
    }

    return Promise.reject({
      status: status || 0,
      success: false,
      message: translate('common.networkError'),
      data: {}
    })
  }
)

export default api

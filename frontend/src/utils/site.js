// 本文件管理全局站点展示信息 (siteName / domain) 与公开 OAuth 跳转配置, 页面加载时从 /api/v1/system/info 拉取并同步浏览器标题.
import { reactive } from 'vue'
import { systemApi } from '../api/system.js'

const DEFAULT_KIOUBIT_AUTH_URL = 'https://auth.kioubit.dn42/oauth/authorize'

export const siteState = reactive({
  loaded: false,
  siteName: 'DN42-AutoPeer',
  domain: '',
  oauth: {
    kioubit: {
      enabled: false,
      clientId: '',
      authUrl: DEFAULT_KIOUBIT_AUTH_URL,
      redirectUri: ''
    }
  }
})

// 更新内存中的站点名称并同步 document.title.
export function setSiteName(name) {
  const clean = (name || '').trim() || 'DN42-AutoPeer'
  siteState.siteName = clean
  if (typeof document !== 'undefined') {
    document.title = clean
  }
}

// 从服务端公开接口拉取当前站点名称、公开域名及非敏感 OAuth 跳转参数.
export async function loadSiteInfo() {
  try {
    const res = await systemApi.info()
    const data = res.data || {}
    if (data.siteName) {
      setSiteName(data.siteName)
    }
    if (typeof data.domain === 'string') {
      siteState.domain = data.domain
    }
    const kioubit = data.oauth?.kioubit
    if (kioubit && typeof kioubit === 'object') {
      siteState.oauth.kioubit.enabled = Boolean(kioubit.enabled)
      siteState.oauth.kioubit.clientId = typeof kioubit.clientId === 'string' ? kioubit.clientId.trim() : ''
      siteState.oauth.kioubit.authUrl =
        (typeof kioubit.authUrl === 'string' && kioubit.authUrl.trim()) || DEFAULT_KIOUBIT_AUTH_URL
      siteState.oauth.kioubit.redirectUri =
        typeof kioubit.redirectUri === 'string' ? kioubit.redirectUri.trim() : ''
    }
  } catch {
    // 公开信息拉取失败时保持默认站点名称, 不阻塞页面渲染.
  } finally {
    siteState.loaded = true
  }
}

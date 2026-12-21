// 本文件管理全局站点展示信息 (siteName / domain)、服务端软件元信息 (/health) 与公开 OAuth 跳转配置, 页面加载时并行拉取并同步浏览器标题.
import { reactive } from 'vue'
import { systemApi } from '../api/system.js'

const DEFAULT_KIOUBIT_AUTH_URL = 'https://auth.kioubit.dn42/oauth/authorize'

export const siteState = reactive({
  loaded: false,
  siteName: 'DN42-AutoPeer',
  domain: '',
  smtpEnabled: false,
  server: {
    name: '',
    hoster: '',
    notes: ''
  },
  softwareInfo: {
    name: '',
    version: '',
    developer: '',
    buildVer: 0,
    notes: ''
  },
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

// 从服务端公开接口并行拉取站点名称、OAuth 参数及 /health 服务端软件信息.
export async function loadSiteInfo() {
  try {
    const [infoRes, healthRes] = await Promise.allSettled([
      systemApi.info(),
      systemApi.health()
    ])

    if (infoRes.status === 'fulfilled') {
      const data = infoRes.value?.data || {}
      if (data.siteName) {
        setSiteName(data.siteName)
      }
      if (typeof data.domain === 'string') {
        siteState.domain = data.domain
      }
      siteState.smtpEnabled = Boolean(data.smtpEnabled)
      const kioubit = data.oauth?.kioubit
      if (kioubit && typeof kioubit === 'object') {
        siteState.oauth.kioubit.enabled = Boolean(kioubit.enabled)
        siteState.oauth.kioubit.clientId =
          typeof kioubit.clientId === 'string' ? kioubit.clientId.trim() : ''
        siteState.oauth.kioubit.authUrl =
          (typeof kioubit.authUrl === 'string' && kioubit.authUrl.trim()) || DEFAULT_KIOUBIT_AUTH_URL
        siteState.oauth.kioubit.redirectUri =
          typeof kioubit.redirectUri === 'string' ? kioubit.redirectUri.trim() : ''
      }
    }

    if (healthRes.status === 'fulfilled') {
      const hData = healthRes.value?.data || {}
      if (hData.server && typeof hData.server === 'object') {
        siteState.server.name = typeof hData.server.name === 'string' ? hData.server.name : ''
        siteState.server.hoster = typeof hData.server.hoster === 'string' ? hData.server.hoster : ''
        siteState.server.notes = typeof hData.server.notes === 'string' ? hData.server.notes : ''
      }
      if (hData.softwareInfo && typeof hData.softwareInfo === 'object') {
        siteState.softwareInfo.name =
          typeof hData.softwareInfo.name === 'string' ? hData.softwareInfo.name : ''
        siteState.softwareInfo.version =
          typeof hData.softwareInfo.version === 'string' ? hData.softwareInfo.version : ''
        siteState.softwareInfo.developer =
          typeof hData.softwareInfo.developer === 'string' ? hData.softwareInfo.developer : ''
        siteState.softwareInfo.buildVer = Number(hData.softwareInfo.buildVer || 0)
        siteState.softwareInfo.notes =
          typeof hData.softwareInfo.notes === 'string' ? hData.softwareInfo.notes : ''
      }
    }
  } catch {
    // 公开信息拉取失败时保持默认值, 不阻塞页面渲染.
  } finally {
    siteState.loaded = true
  }
}

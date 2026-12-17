// 本文件管理全局站点展示信息 (siteName / domain), 页面加载时从公开接口 /api/v1/system/info 拉取并同步浏览器标题.
import { reactive } from 'vue'
import { systemApi } from '../api/system.js'

export const siteState = reactive({
  siteName: 'DN42-AutoPeer',
  domain: ''
})

// 更新内存中的站点名称并同步 document.title.
export function setSiteName(name) {
  const clean = (name || '').trim() || 'DN42-AutoPeer'
  siteState.siteName = clean
  if (typeof document !== 'undefined') {
    document.title = clean
  }
}

// 从服务端公开接口拉取当前站点名称与公开域名.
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
  } catch {
    // 公开信息拉取失败时保持默认站点名称, 不阻塞页面渲染.
  }
}

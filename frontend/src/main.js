// 本文件为 DN42-AutoPeer Vue3 前端入口, 组装全局样式、Axios 鉴权拦截器、vue-i18n 与路由实例.
import { createApp } from 'vue'
import './styles/main.css'
import App from './App.vue'
import router from './router/index.js'
import i18n, { translate } from './i18n/index.js'
import { configureApiAuth } from './api/index.js'
import { authState, clearSession } from './utils/auth.js'
import { loadSiteInfo } from './utils/site.js'
import { pushToast } from './utils/toast.js'

configureApiAuth({
  getToken: () => authState.token,
  onUnauthorized: () => {
    clearSession()
    pushToast(translate('common.sessionExpired'), 'error')
    if (router.currentRoute.value.path !== '/login') {
      router.replace('/login')
    }
  }
})

const app = createApp(App)
app.use(i18n)
app.use(router)
app.mount('#app')
loadSiteInfo()

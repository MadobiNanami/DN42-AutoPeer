// 本文件配置 Vue Router 路由表与全局前置鉴权守卫, 自动校验登录态并在刷新页面时恢复用户信息.
import { createRouter, createWebHistory } from 'vue-router'
import AuthView from '../views/AuthView.vue'
import OAuthCallbackView from '../views/OAuthCallbackView.vue'
import AppShell from '../components/AppShell.vue'
import NodesView from '../views/NodesView.vue'
import PeersView from '../views/PeersView.vue'
import ProbeView from '../views/ProbeView.vue'
import WireGuardView from '../views/WireGuardView.vue'
import SystemView from '../views/SystemView.vue'
import AuditLogView from '../views/AuditLogView.vue'
import AsnView from '../views/AsnView.vue'
import SshKeysView from '../views/SshKeysView.vue'
import UserManagerView from '../views/UserManagerView.vue'
import AccountView from '../views/AccountView.vue'
import SecurityView from '../views/SecurityView.vue'
import { authState, fetchCurrentUser } from '../utils/auth.js'

const routes = [
  {
    path: '/login',
    name: 'login',
    component: AuthView,
    meta: { guestOnly: true }
  },
  {
    path: '/register',
    name: 'register',
    component: AuthView,
    meta: { guestOnly: true }
  },
  {
    path: '/oauth/callback',
    name: 'oauth-callback',
    component: OAuthCallbackView
  },
  {
    path: '/',
    component: AppShell,
    meta: { requiresAuth: true },
    redirect: '/peers',
    children: [
      {
        path: 'peers',
        name: 'peers',
        component: PeersView
      },
      {
        path: 'nodes',
        name: 'nodes',
        component: NodesView
      },
      {
        path: 'probe',
        name: 'probe',
        component: ProbeView
      },
      {
        path: 'asns',
        name: 'asns',
        component: AsnView
      },
      {
        path: 'wg',
        name: 'wg',
        component: WireGuardView,
        meta: { requiresAdmin: true }
      },
      {
        path: 'ssh-keys',
        name: 'ssh-keys',
        component: SshKeysView,
        meta: { requiresAdmin: true }
      },
      {
        path: 'users',
        name: 'users',
        component: UserManagerView,
        meta: { requiresAdmin: true }
      },
      {
        path: 'system',
        name: 'system',
        component: SystemView,
        meta: { requiresAdmin: true }
      },
      {
        path: 'audit-log',
        name: 'audit-log',
        component: AuditLogView,
        meta: { requiresAdmin: true }
      },
      {
        path: 'account',
        name: 'account',
        component: AccountView
      },
      {
        path: 'security',
        name: 'security',
        component: SecurityView
      }
    ]
  },
  {
    path: '/:pathMatch(.*)*',
    redirect: '/'
  }
]

const router = createRouter({
  history: createWebHistory(),
  routes
})

router.beforeEach(async (to) => {
  // 页面初次加载且本地存在 Token 时, 自动向 /api/v1/user/getInfo 拉取实时身份.
  if (authState.token && !authState.user) {
    try {
      await fetchCurrentUser()
    } catch {
      // Token 失效时 fetchCurrentUser 已清理本地状态, 后续按未登录处理.
    }
  }

  const authed = Boolean(authState.token && authState.user)

  if (to.meta.requiresAuth && !authed) {
    return {
      path: '/login',
      query: to.fullPath && to.fullPath !== '/' ? { redirect: to.fullPath } : {}
    }
  }

  if (to.meta.requiresAdmin && authState.user?.role !== 'admin') {
    return '/nodes'
  }

  if (to.meta.guestOnly && authed) {
    return '/peers'
  }

  return true
})

export default router

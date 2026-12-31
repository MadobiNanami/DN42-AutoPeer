<!-- 本组件实现已登录控制台的响应式左侧导航栏与工作区容器, 包含当前用户信息与退出登录操作. -->
<template>
  <div class="shell-layout">
    <aside class="shell-rail">
      <div class="rail-top">
        <div class="rail-brand">
          <img :src="logoUrl" alt="" class="rail-logo" aria-hidden="true" />
          <span class="rail-title">{{ siteState.siteName }}</span>
        </div>

        <nav class="rail-nav" :aria-label="t('nav.consoleSections')">
          <router-link to="/peers" class="rail-link" active-class="active">
            {{ t('nav.peers') }}
          </router-link>
          <router-link to="/nodes" class="rail-link" active-class="active">
            {{ t('nav.nodes') }}
          </router-link>
          <router-link to="/probe" class="rail-link" active-class="active">
            {{ t('nav.probe') }}
          </router-link>
          <router-link to="/asns" class="rail-link" active-class="active">
            {{ t('nav.asns') }}
          </router-link>
          <router-link
            v-if="isAdmin"
            to="/wg"
            class="rail-link"
            active-class="active"
          >
            {{ t('nav.wg') }}
          </router-link>
          <router-link
            v-if="isAdmin"
            to="/ssh-keys"
            class="rail-link"
            active-class="active"
          >
            {{ t('nav.sshKeys') }}
          </router-link>
          <router-link
            v-if="isAdmin"
            to="/users"
            class="rail-link"
            active-class="active"
          >
            {{ t('nav.users') }}
          </router-link>
          <router-link
            v-if="isAdmin"
            to="/system"
            class="rail-link"
            active-class="active"
          >
            {{ t('nav.system') }}
          </router-link>
          <router-link
            v-if="isAdmin"
            to="/audit-log"
            class="rail-link"
            active-class="active"
          >
            {{ t('nav.auditLog') }}
          </router-link>
          <router-link to="/account" class="rail-link" active-class="active">
            {{ t('nav.account') }}
          </router-link>
          <router-link to="/security" class="rail-link" active-class="active">
            {{ t('nav.security') }}
          </router-link>
        </nav>
      </div>

      <div class="rail-footer">
        <div class="rail-account-block">
          <div v-if="authState.user" class="rail-user">
            <div class="rail-user-name">{{ authState.user.username }}</div>
            <span
              class="badge"
              :class="authState.user.role === 'admin' ? 'badge-signal' : ''"
            >
              {{ formatRole(authState.user.role) }}
            </span>
          </div>
          <button
            type="button"
            class="btn btn-secondary rail-signout"
            :disabled="signingOut"
            @click="handleSignOut"
          >
            {{ signingOut ? t('nav.signingOut') : t('nav.signOut') }}
          </button>
        </div>

        <footer v-if="siteState.softwareInfo.name" class="rail-meta" :title="softwareTooltip">
          <div class="rail-meta-name">{{ siteState.softwareInfo.name }}</div>
          <div class="rail-meta-ver mono">
            v{{ siteState.softwareInfo.version }}<span v-if="siteState.softwareInfo.buildVer > 0"> · {{ t('nav.buildVer', { buildVer: siteState.softwareInfo.buildVer }) }}</span>
          </div>
          <div v-if="siteState.server.hoster" class="rail-meta-line">
            {{ t('nav.hostedBy', { hoster: siteState.server.hoster }) }}
          </div>
          <div class="rail-meta-copy">
            &copy; {{ currentYear }} {{ siteState.softwareInfo.developer || siteState.softwareInfo.name }}
          </div>
          <div class="rail-meta-links">
            <a
              href="https://github.com/MadobiNanami/DN42-AutoPeer"
              target="_blank"
              rel="noopener noreferrer"
            >GitHub</a>
            <span aria-hidden="true">&middot;</span>
            <a
              href="https://gitea.nanami.tech/NanamiAdmin/DN42-AutoPeer"
              target="_blank"
              rel="noopener noreferrer"
            >Gitea</a>
          </div>
        </footer>
      </div>
    </aside>

    <main class="shell-content">
      <div class="shell-inner">
        <router-view />
      </div>
    </main>
  </div>
</template>

<script setup>
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import logoUrl from '../assets/logo.svg'
import { authState, isAdmin, logoutSession } from '../utils/auth.js'
import { siteState } from '../utils/site.js'
import { pushToast } from '../utils/toast.js'

const { t } = useI18n()
const router = useRouter()
const signingOut = ref(false)
const currentYear = new Date().getFullYear()

function formatRole(role) {
  if (role === 'admin') return t('common.roles.admin')
  if (role === 'user') return t('common.roles.user')
  return role || ''
}

const softwareTooltip = computed(() => {
  const parts = []
  if (siteState.softwareInfo.notes) {
    parts.push(siteState.softwareInfo.notes)
  }
  if (siteState.server.notes && siteState.server.notes !== siteState.softwareInfo.notes) {
    parts.push(siteState.server.notes)
  }
  return parts.join(' — ')
})

// 注销当前会话令牌并返回登录页.
async function handleSignOut() {
  signingOut.value = true
  try {
    await logoutSession()
    pushToast(t('nav.signedOut'), 'info')
    await router.replace('/login')
  } finally {
    signingOut.value = false
  }
}
</script>

<style scoped>
.shell-layout {
  height: 100vh;
  height: 100dvh;
  overflow: hidden;
  display: grid;
  grid-template-columns: 236px minmax(0, 1fr);
}

.shell-rail {
  height: 100%;
  min-height: 0;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 20px;
  padding: 24px 16px;
  background-color: var(--paper);
  border-right: 1px solid var(--line);
}

.rail-top {
  display: flex;
  flex-direction: column;
  gap: 28px;
}

.rail-brand {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 0 8px;
}

.rail-logo {
  width: 26px;
  height: 26px;
  flex-shrink: 0;
  display: block;
  border-radius: 6px;
}

.rail-title {
  font-size: 0.98rem;
  font-weight: 600;
  color: var(--ink);
}

.rail-nav {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.rail-link {
  display: block;
  padding: 9px 12px;
  border-radius: var(--radius);
  border-left: 3px solid transparent;
  color: var(--muted);
  font-size: 0.92rem;
  font-weight: 500;
  text-decoration: none;
}

.rail-link:hover {
  color: var(--ink);
  background-color: #ebf0f5;
  text-decoration: none;
}

.rail-link.active {
  color: var(--signal);
  background-color: var(--surface);
  border-left-color: var(--signal);
}

.rail-footer {
  flex-shrink: 0;
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding-top: 18px;
  border-top: 1px solid var(--line);
}

.rail-account-block {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.rail-user {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 0 4px;
}

.rail-user-name {
  font-size: 0.9rem;
  font-weight: 500;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.rail-signout {
  width: 100%;
  min-height: 36px;
}

.rail-meta {
  display: flex;
  flex-direction: column;
  gap: 3px;
  padding: 12px 4px 0;
  border-top: 1px solid var(--line);
  font-size: 0.74rem;
  line-height: 1.45;
  color: var(--muted);
}

.rail-meta-name {
  font-weight: 600;
  color: var(--ink);
  word-break: break-word;
}

.rail-meta-ver {
  font-size: 0.72rem;
}

.rail-meta-line,
.rail-meta-copy {
  word-break: break-word;
}

.rail-meta-links {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-top: 2px;
}

.rail-meta-links a {
  color: var(--muted);
  text-decoration: none;
}

.rail-meta-links a:hover {
  color: var(--signal);
  text-decoration: underline;
}

.shell-content {
  min-width: 0;
  min-height: 0;
  height: 100%;
  overflow-y: auto;
  background-color: var(--surface);
  padding: 36px 40px;
}

.shell-inner {
  width: 100%;
}

@media (max-width: 820px) {
  .shell-layout {
    height: auto;
    min-height: 100vh;
    overflow: visible;
    grid-template-columns: 1fr;
  }

  .shell-rail {
    height: auto;
    overflow: visible;
    gap: 16px;
    padding: 16px 20px;
    border-right: none;
    border-bottom: 1px solid var(--line);
  }

  .rail-top {
    gap: 12px;
  }

  .rail-nav {
    flex-direction: row;
    flex-wrap: wrap;
    gap: 6px;
  }

  .rail-link {
    border-left: none;
    border-bottom: 2px solid transparent;
    padding: 6px 10px;
  }

  .rail-link.active {
    border-left-color: transparent;
    border-bottom-color: var(--signal);
  }

  .rail-footer {
    gap: 10px;
    padding-top: 12px;
  }

  .rail-account-block {
    flex-direction: row;
    align-items: center;
    justify-content: space-between;
  }

  .rail-signout {
    width: auto;
  }

  .rail-meta {
    flex-direction: row;
    flex-wrap: wrap;
    column-gap: 12px;
    row-gap: 4px;
    padding-top: 10px;
  }

  .shell-content {
    height: auto;
    overflow: visible;
    padding: 28px 20px;
  }
}
</style>

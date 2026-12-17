<!-- 本页面提供本地账号登录、本地注册 (首用户自动成为管理员) 以及 Kioubit DN42 OAuth2 回调登录入口. -->
<template>
  <div class="auth-layout">
    <AuthPlate />

    <main class="auth-main">
      <div class="auth-panel">
        <div class="auth-heading">
          <h1>{{ headingText }}</h1>
          <p class="muted">{{ subtitleText }}</p>
        </div>

        <nav class="mode-tabs" aria-label="Authentication mode">
          <button
            type="button"
            class="mode-tab"
            :class="{ active: activeTab === 'login' }"
            @click="switchTab('login')"
          >
            Sign in
          </button>
          <button
            type="button"
            class="mode-tab"
            :class="{ active: activeTab === 'register' }"
            @click="switchTab('register')"
          >
            Create account
          </button>
          <button
            type="button"
            class="mode-tab"
            :class="{ active: activeTab === 'oauth' }"
            @click="switchTab('oauth')"
          >
            Kioubit OAuth
          </button>
        </nav>

        <div v-if="errorMessage" class="notice notice-error" role="alert">
          {{ errorMessage }}
        </div>

        <!-- 本地登录表单 -->
        <form v-if="activeTab === 'login'" class="auth-form" @submit.prevent="submitLogin">
          <div class="field">
            <label class="field-label" for="login-username">Username</label>
            <input
              id="login-username"
              v-model.trim="loginForm.username"
              type="text"
              class="input"
              autocomplete="username"
              placeholder="alice_dn42"
              required
            />
          </div>

          <div class="field">
            <label class="field-label" for="login-password">Password</label>
            <input
              id="login-password"
              v-model="loginForm.password"
              type="password"
              class="input"
              autocomplete="current-password"
              placeholder="Enter your password"
              required
            />
          </div>

          <div class="form-actions">
            <button type="submit" class="btn btn-primary" :disabled="submitting">
              {{ submitting ? 'Signing in...' : 'Sign in' }}
            </button>
          </div>
        </form>

        <!-- 本地注册表单 -->
        <form v-if="activeTab === 'register'" class="auth-form" @submit.prevent="submitRegister">
          <div class="notice">
            If no accounts exist yet, the first registered account automatically receives administrator permissions.
          </div>

          <div class="field">
            <label class="field-label" for="reg-username">Username</label>
            <input
              id="reg-username"
              v-model.trim="registerForm.username"
              type="text"
              class="input"
              autocomplete="username"
              placeholder="3-64 characters: letters, digits, _, ., -"
              required
            />
          </div>

          <div class="field">
            <label class="field-label" for="reg-email">Contact email</label>
            <input
              id="reg-email"
              v-model.trim="registerForm.email"
              type="email"
              class="input"
              autocomplete="email"
              placeholder="noc@example.dn42"
              required
            />
          </div>

          <div class="field">
            <label class="field-label" for="reg-password">Password</label>
            <input
              id="reg-password"
              v-model="registerForm.password"
              type="password"
              class="input"
              autocomplete="new-password"
              placeholder="Minimum 8 characters"
              minlength="8"
              required
            />
          </div>

          <div class="form-actions">
            <button type="submit" class="btn btn-primary" :disabled="submitting">
              {{ submitting ? 'Creating account...' : 'Create account' }}
            </button>
          </div>
        </form>

        <!-- Kioubit OAuth2 登录与手动回调提交 -->
        <form v-if="activeTab === 'oauth'" class="auth-form" @submit.prevent="submitOAuth">
          <p class="muted">
            Sign in with Kioubit DN42 OAuth2 to verify your maintainer and automatically sync all owned ASNs.
          </p>

          <div v-if="kioubitAuthorizeUrl" class="oauth-redirect-box">
            <a :href="kioubitAuthorizeUrl" class="btn btn-primary">
              Continue with Kioubit OAuth
            </a>
            <span class="field-hint">
              Redirects to auth.kioubit.dn42 and returns to <span class="mono">/oauth/callback</span>.
            </span>
          </div>

          <div class="oauth-divider">
            <span>Or submit an authorization callback directly</span>
          </div>

          <div class="field">
            <label class="field-label" for="oauth-code">Authorization code</label>
            <input
              id="oauth-code"
              v-model.trim="oauthForm.code"
              type="text"
              class="input mono"
              placeholder="Paste callback code"
              required
            />
          </div>

          <div class="field">
            <label class="field-label" for="oauth-state">State parameter</label>
            <input
              id="oauth-state"
              v-model.trim="oauthForm.state"
              type="text"
              class="input mono"
              placeholder="Paste callback state"
              required
            />
          </div>

          <div class="form-actions">
            <button type="submit" class="btn btn-secondary" :disabled="submitting">
              {{ submitting ? 'Verifying callback...' : 'Complete OAuth sign in' }}
            </button>
          </div>
        </form>
      </div>
    </main>
  </div>
</template>

<script setup>
import { ref, reactive, computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AuthPlate from '../components/AuthPlate.vue'
import { userApi } from '../api/user.js'
import { setSession, fetchCurrentUser } from '../utils/auth.js'
import { pushToast } from '../utils/toast.js'

const route = useRoute()
const router = useRouter()

const activeTab = ref(route.name === 'register' ? 'register' : 'login')
const submitting = ref(false)
const errorMessage = ref('')

const loginForm = reactive({
  username: '',
  password: ''
})

const registerForm = reactive({
  username: '',
  email: '',
  password: ''
})

const oauthForm = reactive({
  code: '',
  state: ''
})

// 若构建环境配置了 VITE_KIOUBIT_CLIENT_ID, 自动生成标准 Kioubit OAuth2 授权跳转地址.
const kioubitAuthorizeUrl = computed(() => {
  const clientId = (import.meta.env.VITE_KIOUBIT_CLIENT_ID || '').trim()
  if (!clientId) {
    return ''
  }
  const authEndpoint =
    (import.meta.env.VITE_KIOUBIT_AUTH_URL || '').trim() ||
    'https://auth.kioubit.dn42/oauth/authorize'
  const redirectUri = `${window.location.origin}/oauth/callback`
  const state = crypto.randomUUID ? crypto.randomUUID() : String(Date.now())
  sessionStorage.setItem('dn42_oauth_state', state)

  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: 'code',
    scope: 'openid profile email dn42',
    state
  })
  return `${authEndpoint}?${params.toString()}`
})

watch(
  () => route.name,
  (name) => {
    if (name === 'register') {
      activeTab.value = 'register'
    } else if (name === 'login' && activeTab.value === 'register') {
      activeTab.value = 'login'
    }
  }
)

const headingText = computed(() => {
  if (activeTab.value === 'register') return 'Create local account'
  if (activeTab.value === 'oauth') return 'Kioubit DN42 OAuth2'
  return 'Sign in to AutoPeer'
})

const subtitleText = computed(() => {
  if (activeTab.value === 'register') {
    return 'Register a local account for administrative access or manual ASN management.'
  }
  if (activeTab.value === 'oauth') {
    return 'Verify maintainer ownership and import your DN42 ASNs automatically.'
  }
  return 'Use your local AutoPeer credentials to manage bound ASNs and account security.'
})

// 切换登录、注册或 OAuth 标签页并同步对应路径.
function switchTab(tab) {
  activeTab.value = tab
  errorMessage.value = ''
  if (tab === 'register' && route.path !== '/register') {
    router.replace('/register')
  } else if (tab === 'login' && route.path !== '/login') {
    router.replace('/login')
  }
}

// 解析登录成功后应跳转的目标路由.
function nextRoute() {
  const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : ''
  if (redirect && redirect.startsWith('/') && !redirect.startsWith('//')) {
    return redirect
  }
  return '/asns'
}

// 提交本地账号密码登录请求.
async function submitLogin() {
  errorMessage.value = ''
  submitting.value = true
  try {
    const res = await userApi.login({
      username: loginForm.username,
      password: loginForm.password
    })
    setSession(res.data.token, res.data.expireAt)
    await fetchCurrentUser()
    pushToast('Signed in', 'ok')
    await router.replace(nextRoute())
  } catch (err) {
    errorMessage.value = err.message || 'Sign in failed'
  } finally {
    submitting.value = false
  }
}

// 提交本地账号注册请求, 成功后切回登录页并预填用户名.
async function submitRegister() {
  errorMessage.value = ''
  submitting.value = true
  try {
    const res = await userApi.register({
      username: registerForm.username,
      email: registerForm.email,
      password: registerForm.password
    })
    const role = res.data?.role || 'user'
    pushToast(`Account created with ${role} role`, 'ok')
    loginForm.username = registerForm.username
    loginForm.password = ''
    registerForm.password = ''
    switchTab('login')
  } catch (err) {
    errorMessage.value = err.message || 'Account creation failed'
  } finally {
    submitting.value = false
  }
}

// 提交 OAuth2 授权回调参数并完成 ASN 同步登录.
async function submitOAuth() {
  errorMessage.value = ''
  submitting.value = true
  try {
    const res = await userApi.oauthLogin({
      code: oauthForm.code,
      state: oauthForm.state
    })
    setSession(res.data.token, res.data.expireAt)
    await fetchCurrentUser()
    const count = Array.isArray(res.data?.asns) ? res.data.asns.length : 0
    pushToast(`Signed in via Kioubit OAuth (${count} ASN synced)`, 'ok')
    await router.replace(nextRoute())
  } catch (err) {
    errorMessage.value = err.message || 'OAuth sign in failed'
  } finally {
    submitting.value = false
  }
}
</script>

<style scoped>
.auth-layout {
  min-height: 100vh;
  display: grid;
  grid-template-columns: minmax(320px, 42%) 1fr;
}

.auth-main {
  display: flex;
  align-items: center;
  padding: 48px 56px;
  background-color: var(--surface);
}

.auth-panel {
  width: 100%;
  max-width: 440px;
  display: flex;
  flex-direction: column;
  gap: 24px;
}

.auth-heading {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.mode-tabs {
  display: flex;
  border-bottom: 1px solid var(--line);
  gap: 20px;
}

.mode-tab {
  position: relative;
  padding: 10px 0;
  border: none;
  background: transparent;
  color: var(--muted);
  font-size: 0.92rem;
  font-weight: 500;
  cursor: pointer;
}

.mode-tab:hover {
  color: var(--ink);
}

.mode-tab.active {
  color: var(--signal);
}

.mode-tab.active::after {
  content: '';
  position: absolute;
  left: 0;
  right: 0;
  bottom: -1px;
  height: 2px;
  background-color: var(--signal);
}

.auth-form {
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.form-actions {
  padding-top: 4px;
}

.oauth-redirect-box {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 8px;
}

.oauth-divider {
  display: flex;
  align-items: center;
  gap: 12px;
  color: var(--muted);
  font-size: 0.82rem;
}

.oauth-divider::before,
.oauth-divider::after {
  content: '';
  flex: 1;
  height: 1px;
  background-color: var(--line);
}

@media (max-width: 860px) {
  .auth-layout {
    grid-template-columns: 1fr;
  }

  .auth-main {
    align-items: flex-start;
    padding: 32px 20px;
  }
}
</style>

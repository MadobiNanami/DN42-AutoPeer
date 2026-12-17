<!-- 本页面提供本地账号登录、本地注册与邮箱验证码激活以及 Kioubit DN42 OAuth2 回调登录入口. -->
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
            :class="{ active: activeTab === 'verify' }"
            @click="switchTab('verify')"
          >
            Verify email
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
          <div>{{ errorMessage }}</div>
          <div v-if="pendingVerifyPrompt" class="inline-action">
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              @click="goToVerifyFromLogin"
            >
              Verify email now
            </button>
          </div>
        </div>

        <div v-if="infoMessage" class="notice notice-ok">
          {{ infoMessage }}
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
            If no accounts exist yet, the first registered account automatically receives administrator permissions. Email verification is required before signing in.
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

        <!-- 注册邮箱验证码激活表单 -->
        <form v-if="activeTab === 'verify'" class="auth-form" @submit.prevent="submitVerifyEmail">
          <div class="field">
            <label class="field-label" for="verify-account">Username or email</label>
            <input
              id="verify-account"
              v-model.trim="verifyForm.identifier"
              type="text"
              class="input"
              placeholder="alice_dn42 or noc@example.dn42"
              required
            />
          </div>

          <div class="field">
            <label class="field-label" for="verify-code">Verification code</label>
            <input
              id="verify-code"
              v-model.trim="verifyForm.code"
              type="text"
              inputmode="numeric"
              maxlength="12"
              class="input mono"
              placeholder="6-digit code from your email"
              required
            />
          </div>

          <div class="form-actions">
            <button type="submit" class="btn btn-primary" :disabled="submitting">
              {{ submitting ? 'Verifying...' : 'Verify email' }}
            </button>
            <button
              type="button"
              class="btn btn-secondary"
              :disabled="resending || !verifyForm.identifier"
              @click="resendCode"
            >
              {{ resending ? 'Sending...' : 'Resend code' }}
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
import { siteState } from '../utils/site.js'
import { pushToast } from '../utils/toast.js'

const route = useRoute()
const router = useRouter()

const activeTab = ref(route.name === 'register' ? 'register' : 'login')
const submitting = ref(false)
const resending = ref(false)
const errorMessage = ref('')
const infoMessage = ref('')
const pendingVerifyPrompt = ref(false)

const loginForm = reactive({
  username: '',
  password: ''
})

const registerForm = reactive({
  username: '',
  email: '',
  password: ''
})

const verifyForm = reactive({
  identifier: '',
  code: ''
})

const oauthForm = reactive({
  code: '',
  state: ''
})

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
  if (activeTab.value === 'verify') return 'Verify your email'
  if (activeTab.value === 'oauth') return 'Kioubit DN42 OAuth2'
  return `Sign in to ${siteState.siteName}`
})

const subtitleText = computed(() => {
  if (activeTab.value === 'register') {
    return 'Register a local account and confirm your email address with a verification code.'
  }
  if (activeTab.value === 'verify') {
    return 'Enter the 6-digit verification code sent to your registered email address to unlock sign-in.'
  }
  if (activeTab.value === 'oauth') {
    return 'Verify maintainer ownership and import your DN42 ASNs automatically.'
  }
  return 'Use your verified AutoPeer credentials to manage peers, edge nodes, and bound ASNs.'
})

// 切换认证标签页并清理瞬时错误提示.
function switchTab(tab, keepInfo = false) {
  activeTab.value = tab
  errorMessage.value = ''
  pendingVerifyPrompt.value = false
  if (!keepInfo) {
    infoMessage.value = ''
  }
  if (tab === 'register' && route.path !== '/register') {
    router.replace('/register')
  } else if (tab === 'login' && route.path !== '/login') {
    router.replace('/login')
  }
}

function goToVerifyFromLogin() {
  verifyForm.identifier = loginForm.username
  verifyForm.code = ''
  switchTab('verify')
}

function buildIdentifierPayload(identifier) {
  const val = (identifier || '').trim()
  if (val.includes('@')) {
    return { email: val }
  }
  return { username: val }
}

function nextRoute() {
  const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : ''
  if (redirect && redirect.startsWith('/') && !redirect.startsWith('//')) {
    return redirect
  }
  return '/peers'
}

// 提交本地账号密码登录请求, 若邮箱未验证则引导至验证流程.
async function submitLogin() {
  errorMessage.value = ''
  infoMessage.value = ''
  pendingVerifyPrompt.value = false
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
    if (err.data?.requiresEmailVerification) {
      pendingVerifyPrompt.value = true
      verifyForm.identifier = err.data.username || loginForm.username
    }
  } finally {
    submitting.value = false
  }
}

// 提交本地注册请求, 成功后自动进入邮箱验证码确认界面.
async function submitRegister() {
  errorMessage.value = ''
  infoMessage.value = ''
  submitting.value = true
  try {
    const res = await userApi.register({
      username: registerForm.username,
      email: registerForm.email,
      password: registerForm.password
    })
    const role = res.data?.role || 'user'
    verifyForm.identifier = registerForm.username
    verifyForm.code = ''
    loginForm.username = registerForm.username
    loginForm.password = ''
    registerForm.password = ''

    if (res.data?.emailSent) {
      infoMessage.value = `Account created (${role}). A 6-digit verification code was sent to ${registerForm.email}.`
      pushToast('Verification code sent', 'ok')
    } else {
      infoMessage.value = `Account created (${role}), but the verification email could not be delivered yet: ${res.data?.emailError || 'SMTP is not configured'}.`
      pushToast('Account created; verify email to sign in', 'info')
    }
    switchTab('verify', true)
  } catch (err) {
    errorMessage.value = err.message || 'Account creation failed'
  } finally {
    submitting.value = false
  }
}

// 提交 6 位邮箱验证码并激活账号.
async function submitVerifyEmail() {
  errorMessage.value = ''
  infoMessage.value = ''
  submitting.value = true
  try {
    await userApi.verifyEmail({
      ...buildIdentifierPayload(verifyForm.identifier),
      code: verifyForm.code
    })
    if (!verifyForm.identifier.includes('@')) {
      loginForm.username = verifyForm.identifier
    }
    verifyForm.code = ''
    infoMessage.value = 'Email verified. You can now sign in with your password.'
    pushToast('Email verified', 'ok')
    switchTab('login', true)
  } catch (err) {
    errorMessage.value = err.message || 'Email verification failed'
  } finally {
    submitting.value = false
  }
}

// 重新发送注册邮箱验证码.
async function resendCode() {
  errorMessage.value = ''
  infoMessage.value = ''
  resending.value = true
  try {
    const res = await userApi.resendVerifyEmail(buildIdentifierPayload(verifyForm.identifier))
    infoMessage.value = `A new verification code has been sent to ${res.data?.email || 'your registered email'}.`
    pushToast('Verification code sent', 'ok')
  } catch (err) {
    errorMessage.value = err.message || 'Failed to resend verification code'
  } finally {
    resending.value = false
  }
}

// 提交 OAuth2 授权回调参数并完成 ASN 同步登录.
async function submitOAuth() {
  errorMessage.value = ''
  infoMessage.value = ''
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
  justify-content: center;
  padding: 40px 32px;
  background-color: var(--surface);
}

.auth-panel {
  width: 100%;
  max-width: 440px;
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.auth-heading {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.mode-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  border-bottom: 1px solid var(--line);
}

.mode-tab {
  padding: 9px 12px;
  background: none;
  border: none;
  border-bottom: 2px solid transparent;
  color: var(--muted);
  font-size: 0.88rem;
  font-weight: 500;
  cursor: pointer;
}

.mode-tab:hover {
  color: var(--ink);
}

.mode-tab.active {
  color: var(--signal);
  border-bottom-color: var(--signal);
}

.auth-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.form-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  padding-top: 4px;
}

.inline-action {
  margin-top: 10px;
}

.btn-compact {
  min-height: 32px;
  padding: 0 10px;
  font-size: 0.825rem;
}

.oauth-redirect-box {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.oauth-divider {
  display: flex;
  align-items: center;
  gap: 12px;
  font-size: 0.82rem;
  color: var(--muted);
}

.oauth-divider::before,
.oauth-divider::after {
  content: '';
  flex: 1;
  height: 1px;
  background-color: var(--line);
}

@media (max-width: 820px) {
  .auth-layout {
    grid-template-columns: 1fr;
  }

  .auth-main {
    padding: 32px 20px;
  }
}
</style>

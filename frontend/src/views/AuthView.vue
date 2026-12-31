<!-- 本页面提供本地账号登录 (Account / Kioubit OAuth 子切换)、本地注册以及弹窗式邮箱验证码激活流程. -->
<template>
  <div class="auth-layout">
    <AuthPlate />

    <main class="auth-main">
      <div class="auth-panel">
        <div class="auth-topbar">
          <LanguageSelector id="auth-lang-select" compact />
        </div>

        <div class="auth-heading">
          <h1>{{ headingText }}</h1>
          <p class="muted">{{ subtitleText }}</p>
        </div>

        <nav class="mode-tabs" :aria-label="t('auth.modeAria')">
          <button
            type="button"
            class="mode-tab"
            :class="{ active: activeTab === 'login' }"
            @click="switchTab('login')"
          >
            {{ t('auth.tabSignIn') }}
          </button>
          <button
            type="button"
            class="mode-tab"
            :class="{ active: activeTab === 'register' }"
            @click="switchTab('register')"
          >
            {{ t('auth.tabRegister') }}
          </button>
        </nav>

        <div v-if="errorMessage" class="notice notice-error" role="alert">
          <div>{{ errorMessage }}</div>
          <div v-if="siteState.smtpEnabled && pendingVerifyPrompt" class="inline-action">
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              @click="reopenVerifyDialog"
            >
              {{ t('auth.verifyEmailNow') }}
            </button>
          </div>
        </div>

        <div v-if="infoMessage" class="notice notice-ok">
          {{ infoMessage }}
        </div>

        <!-- 登录子页面: 支持 Account 与 Kioubit OAuth 两种方式切换 -->
        <div v-if="activeTab === 'login'" class="login-section">
          <div class="login-subtabs" role="tablist" :aria-label="t('auth.methodAria')">
            <button
              type="button"
              role="tab"
              class="sub-tab"
              :class="{ active: loginMethod === 'account' }"
              :aria-selected="loginMethod === 'account'"
              @click="switchLoginMethod('account')"
            >
              {{ t('auth.methodAccount') }}
            </button>
            <button
              type="button"
              role="tab"
              class="sub-tab"
              :class="{ active: loginMethod === 'oauth' }"
              :aria-selected="loginMethod === 'oauth'"
              @click="switchLoginMethod('oauth')"
            >
              {{ t('auth.methodOAuth') }}
            </button>
          </div>

          <!-- Account: 用户名密码登录 -->
          <form v-if="loginMethod === 'account'" class="auth-form" @submit.prevent="submitLogin">
            <div class="field">
              <label class="field-label" for="login-username">{{ t('auth.username') }}</label>
              <input
                id="login-username"
                v-model.trim="loginForm.username"
                type="text"
                class="input"
                autocomplete="username"
                :placeholder="t('auth.usernamePlaceholder')"
                required
              />
            </div>

            <div class="field">
              <label class="field-label" for="login-password">{{ t('auth.password') }}</label>
              <input
                id="login-password"
                v-model="loginForm.password"
                type="password"
                class="input"
                autocomplete="current-password"
                :placeholder="t('auth.passwordPlaceholder')"
                required
              />
            </div>

            <div class="form-actions">
              <button type="submit" class="btn btn-primary" :disabled="submitting">
                {{ submitting ? t('auth.signingIn') : t('auth.signInButton') }}
              </button>
            </div>
          </form>

          <!-- Kioubit OAuth: 一键跳转至 Kioubit 授权登录页, 并在折叠区域保留手动回调兜底 -->
          <div v-else class="auth-form">
            <div class="notice">
              {{ t('auth.oauthAutoCreateNotice') }}
            </div>

            <div v-if="!siteState.loaded" class="notice">
              {{ t('auth.oauthLoadingConfig') }}
            </div>

            <div v-else-if="kioubitOAuth.enabled" class="oauth-redirect-box">
              <button
                type="button"
                class="btn btn-primary"
                :disabled="redirectingOAuth"
                @click="beginKioubitLogin"
              >
                {{ redirectingOAuth ? t('auth.oauthRedirecting') : t('auth.oauthContinue') }}
              </button>
              <span class="field-hint">
                {{ t('auth.oauthRedirectHintBefore') }} <span class="mono">{{ kioubitOAuth.authUrl }}</span> {{ t('auth.oauthRedirectHintMid') }}
                <span class="mono">{{ kioubitOAuth.redirectUri }}</span>.
              </span>
            </div>

            <div v-else class="notice notice-warn">
              {{ t('auth.oauthNotConfigured') }}
            </div>

            <details class="oauth-manual-details">
              <summary class="oauth-manual-summary">{{ t('auth.oauthManualSummary') }}</summary>
              <form class="auth-form manual-oauth-form" @submit.prevent="submitOAuth">
                <div class="field">
                  <label class="field-label" for="oauth-code">{{ t('auth.oauthCodeLabel') }}</label>
                  <input
                    id="oauth-code"
                    v-model.trim="oauthForm.code"
                    type="text"
                    class="input mono"
                    :placeholder="t('auth.oauthCodePlaceholder')"
                    required
                  />
                </div>

                <div class="field">
                  <label class="field-label" for="oauth-state">{{ t('auth.oauthStateLabel') }}</label>
                  <input
                    id="oauth-state"
                    v-model.trim="oauthForm.state"
                    type="text"
                    class="input mono"
                    :placeholder="t('auth.oauthStatePlaceholder')"
                    required
                  />
                </div>

                <div class="form-actions">
                  <button type="submit" class="btn btn-secondary" :disabled="submitting">
                    {{ submitting ? t('auth.oauthVerifyingCallback') : t('auth.oauthCompleteSignIn') }}
                  </button>
                </div>
              </form>
            </details>
          </div>
        </div>

        <!-- 本地注册表单 -->
        <form v-if="activeTab === 'register'" class="auth-form" @submit.prevent="submitRegister">
          <div class="notice">
            {{ t('auth.registerNotice') }}<template v-if="siteState.smtpEnabled">{{ t('auth.registerNoticeSmtpSuffix') }}</template>
          </div>

          <div class="field">
            <label class="field-label" for="reg-username">{{ t('auth.username') }}</label>
            <input
              id="reg-username"
              v-model.trim="registerForm.username"
              type="text"
              class="input"
              autocomplete="username"
              :placeholder="t('auth.regUsernamePlaceholder')"
              required
            />
          </div>

          <div v-if="siteState.smtpEnabled" class="field">
            <label class="field-label" for="reg-email">{{ t('auth.contactEmail') }}</label>
            <input
              id="reg-email"
              v-model.trim="registerForm.email"
              type="email"
              class="input"
              autocomplete="email"
              :placeholder="t('auth.contactEmailPlaceholder')"
              required
            />
          </div>

          <div class="field">
            <label class="field-label" for="reg-password">{{ t('auth.password') }}</label>
            <input
              id="reg-password"
              v-model="registerForm.password"
              type="password"
              class="input"
              autocomplete="new-password"
              :placeholder="t('auth.regPasswordPlaceholder')"
              minlength="8"
              required
            />
          </div>

          <div class="form-actions">
            <button type="submit" class="btn btn-primary" :disabled="submitting">
              {{ submitting ? t('auth.creatingAccount') : t('auth.createAccountButton') }}
            </button>
          </div>
        </form>
      </div>
    </main>

    <!-- 邮箱验证码确认对话框 (复用 BaseDialog 框体, 仅在 SMTP 开启时可用) -->
    <BaseDialog
      v-if="siteState.smtpEnabled"
      v-model="verifyDialogOpen"
      :title="t('auth.verifyDialogTitle')"
      :subtitle="t('auth.verifyDialogSubtitle')"
    >
      <form class="auth-form" @submit.prevent="submitVerifyEmail">
        <div v-if="verifyError" class="notice notice-error" role="alert">
          {{ verifyError }}
        </div>

        <div v-if="verifyInfo" class="notice" :class="verifyInfoType === 'ok' ? 'notice-ok' : ''">
          {{ verifyInfo }}
        </div>

        <div class="field">
          <label class="field-label" for="verify-account">{{ t('auth.verifyAccountLabel') }}</label>
          <input
            id="verify-account"
            v-model.trim="verifyForm.identifier"
            type="text"
            class="input"
            :placeholder="t('auth.verifyAccountPlaceholder')"
            required
          />
        </div>

        <div class="field">
          <label class="field-label" for="verify-code">{{ t('auth.verifyCodeLabel') }}</label>
          <input
            id="verify-code"
            v-model.trim="verifyForm.code"
            type="text"
            inputmode="numeric"
            maxlength="12"
            class="input mono"
            :placeholder="t('auth.verifyCodePlaceholder')"
            required
          />
        </div>

        <div class="form-actions">
          <button type="submit" class="btn btn-primary" :disabled="verifying">
            {{ verifying ? t('auth.verifying') : t('auth.verifyEmailButton') }}
          </button>
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="resending || !verifyForm.identifier"
            @click="resendCode"
          >
            {{ resending ? t('auth.sending') : t('auth.resendCode') }}
          </button>
        </div>
      </form>
    </BaseDialog>
  </div>
</template>

<script setup>
import { ref, reactive, computed, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import AuthPlate from '../components/AuthPlate.vue'
import BaseDialog from '../components/BaseDialog.vue'
import LanguageSelector from '../components/LanguageSelector.vue'
import { userApi } from '../api/user.js'
import { setSession, fetchCurrentUser } from '../utils/auth.js'
import { getKioubitOAuthConfig, startKioubitOAuth } from '../utils/oauth.js'
import { siteState } from '../utils/site.js'
import { pushToast } from '../utils/toast.js'

const { t } = useI18n()
const route = useRoute()
const router = useRouter()

const activeTab = ref(route.name === 'register' ? 'register' : 'login')
const loginMethod = ref('account')
const submitting = ref(false)
const redirectingOAuth = ref(false)
const verifying = ref(false)
const resending = ref(false)
const errorMessage = ref('')
const infoMessage = ref('')
const pendingVerifyPrompt = ref(false)

const verifyDialogOpen = ref(false)
const verifyError = ref('')
const verifyInfo = ref('')
const verifyInfoType = ref('info')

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

const kioubitOAuth = computed(() => getKioubitOAuthConfig())

function beginKioubitLogin() {
  errorMessage.value = ''
  infoMessage.value = ''
  redirectingOAuth.value = true
  try {
    const redirect = typeof route.query.redirect === 'string' ? route.query.redirect : ''
    const returnTo = redirect && redirect.startsWith('/') && !redirect.startsWith('//') ? redirect : '/asns'
    startKioubitOAuth({ mode: 'login', returnTo })
  } catch (err) {
    redirectingOAuth.value = false
    errorMessage.value = err.message || t('auth.oauthStartFailed')
  }
}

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
  if (activeTab.value === 'register') return t('auth.registerHeading')
  return t('auth.signInHeading', { siteName: siteState.siteName })
})

const subtitleText = computed(() => {
  if (activeTab.value === 'register') {
    return siteState.smtpEnabled
      ? t('auth.registerSubtitleSmtp')
      : t('auth.registerSubtitleNoSmtp')
  }
  if (loginMethod.value === 'oauth') {
    return t('auth.oauthSubtitle')
  }
  return t('auth.accountSubtitle')
})

// 切换顶层标签页 (Sign in / Create account) 并清理瞬时提示.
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

// 切换登录子方式 (Account / Kioubit OAuth).
function switchLoginMethod(method) {
  if (loginMethod.value === method) {
    return
  }
  loginMethod.value = method
  errorMessage.value = ''
  infoMessage.value = ''
  pendingVerifyPrompt.value = false
}

// 打开邮箱验证对话框并预填账号标识与提示文案.
function openVerifyDialog({ identifier = '', info = '', infoType = 'info', error = '' } = {}) {
  verifyForm.identifier = identifier || verifyForm.identifier
  verifyForm.code = ''
  verifyError.value = error
  verifyInfo.value = info
  verifyInfoType.value = infoType
  verifyDialogOpen.value = true
}

function reopenVerifyDialog() {
  openVerifyDialog({
    identifier: verifyForm.identifier || loginForm.username,
    info: t('auth.reopenVerifyInfo')
  })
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

// 提交本地账号密码登录请求, 若邮箱未验证则直接弹出邮箱验证对话框.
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
    pushToast(t('auth.signedInToast'), 'ok')
    await router.replace(nextRoute())
  } catch (err) {
    errorMessage.value = err.message || t('auth.signInFailed')
    if (siteState.smtpEnabled && err.data?.requiresEmailVerification) {
      pendingVerifyPrompt.value = true
      openVerifyDialog({
        identifier: err.data.username || loginForm.username,
        error: err.message || t('auth.emailVerifyRequired')
      })
    }
  } finally {
    submitting.value = false
  }
}

// 提交本地注册请求; 若开启 SMTP 则弹出邮箱验证码确认对话框, 未开启 SMTP 时直接引导登录.
async function submitRegister() {
  errorMessage.value = ''
  infoMessage.value = ''
  submitting.value = true
  try {
    const createdUsername = registerForm.username
    const createdEmail = siteState.smtpEnabled ? registerForm.email : ''
    const payload = {
      username: createdUsername,
      password: registerForm.password
    }
    if (siteState.smtpEnabled) {
      payload.email = createdEmail
    }
    const res = await userApi.register(payload)
    const role = res.data?.role || 'user'
    const roleLabel = role === 'admin' ? t('common.roles.admin') : t('common.roles.user')
    loginForm.username = createdUsername
    loginForm.password = ''
    registerForm.password = ''

    if (res.data?.verificationRequired === false || !siteState.smtpEnabled) {
      loginMethod.value = 'account'
      infoMessage.value = t('auth.accountCreatedNoSmtp', { role: roleLabel })
      pushToast(t('auth.accountCreatedToast'), 'ok')
      switchTab('login', true)
      return
    }

    if (res.data?.emailSent) {
      pushToast(t('auth.codeSentToast'), 'ok')
      openVerifyDialog({
        identifier: createdUsername,
        info: t('auth.accountCreatedEmailSent', { role: roleLabel, email: createdEmail }),
        infoType: 'ok'
      })
    } else {
      pushToast(t('auth.accountCreatedVerifyToast'), 'info')
      openVerifyDialog({
        identifier: createdUsername,
        error: t('auth.accountCreatedEmailFailed', {
          role: roleLabel,
          error: res.data?.emailError || t('auth.smtpNotConfigured')
        })
      })
    }
  } catch (err) {
    errorMessage.value = err.message || t('auth.accountCreateFailed')
  } finally {
    submitting.value = false
  }
}

// 提交 6 位邮箱验证码并激活账号, 成功后关闭对话框并切回账号登录页.
async function submitVerifyEmail() {
  verifyError.value = ''
  verifyInfo.value = ''
  verifying.value = true
  try {
    await userApi.verifyEmail({
      ...buildIdentifierPayload(verifyForm.identifier),
      code: verifyForm.code
    })
    if (!verifyForm.identifier.includes('@')) {
      loginForm.username = verifyForm.identifier
    }
    verifyForm.code = ''
    verifyDialogOpen.value = false
    loginMethod.value = 'account'
    infoMessage.value = t('auth.emailVerifiedInfo')
    pushToast(t('auth.emailVerifiedToast'), 'ok')
    switchTab('login', true)
  } catch (err) {
    verifyError.value = err.message || t('auth.emailVerifyFailed')
  } finally {
    verifying.value = false
  }
}

// 重新发送注册邮箱验证码.
async function resendCode() {
  verifyError.value = ''
  verifyInfo.value = ''
  resending.value = true
  try {
    const res = await userApi.resendVerifyEmail(buildIdentifierPayload(verifyForm.identifier))
    verifyInfo.value = t('auth.resendSuccess', {
      email: res.data?.email || t('auth.yourRegisteredEmail')
    })
    verifyInfoType.value = 'ok'
    pushToast(t('auth.codeSentToast'), 'ok')
  } catch (err) {
    verifyError.value = err.message || t('auth.resendFailed')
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
    pushToast(t('auth.oauthSignedInToast', { count }), 'ok')
    await router.replace(nextRoute())
  } catch (err) {
    errorMessage.value = err.message || t('auth.oauthSignInFailed')
  } finally {
    submitting.value = false
  }
}
</script>

<style scoped>
.auth-layout {
  height: 100vh;
  height: 100dvh;
  overflow: hidden;
  display: grid;
  grid-template-columns: minmax(320px, 42%) 1fr;
}

.auth-main {
  min-width: 0;
  min-height: 0;
  height: 100%;
  overflow-y: auto;
  display: flex;
  align-items: flex-start;
  justify-content: center;
  padding: 40px 32px;
  background-color: var(--surface);
}

.auth-panel {
  width: 100%;
  max-width: 440px;
  margin: auto 0;
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.auth-topbar {
  display: flex;
  justify-content: flex-end;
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

.login-section {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.login-subtabs {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 4px;
  padding: 4px;
  background-color: var(--paper);
  border: 1px solid var(--line);
  border-radius: var(--radius);
}

.sub-tab {
  min-height: 34px;
  padding: 6px 12px;
  background-color: transparent;
  border: 1px solid transparent;
  border-radius: calc(var(--radius) - 1px);
  color: var(--muted);
  font-size: 0.85rem;
  font-weight: 500;
  cursor: pointer;
}

.sub-tab:hover {
  color: var(--ink);
}

.sub-tab.active {
  background-color: var(--surface);
  border-color: var(--line-strong);
  color: var(--signal);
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

.oauth-manual-details {
  border-top: 1px solid var(--line);
  padding-top: 12px;
}

.oauth-manual-summary {
  font-size: 0.82rem;
  color: var(--muted);
  cursor: pointer;
  user-select: none;
}

.oauth-manual-summary:hover {
  color: var(--ink);
}

.manual-oauth-form {
  margin-top: 14px;
}

@media (max-width: 820px) {
  .auth-layout {
    height: auto;
    min-height: 100vh;
    overflow: visible;
    grid-template-columns: 1fr;
  }

  .auth-main {
    height: auto;
    overflow: visible;
    padding: 32px 20px;
  }
}
</style>

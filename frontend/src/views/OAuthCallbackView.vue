<!-- 本页面承接 /oauth/callback GET 回调路由, 按跳转意图自动向后端提交 code 与 state 完成 OAuth2 登录或已登录用户的 ASN 绑定同步. -->
<template>
  <div class="auth-layout">
    <AuthPlate />

    <main class="auth-main">
      <div class="callback-panel">
        <h1>{{ headingText }}</h1>

        <div v-if="processing" class="notice">
          {{ processingText }}
        </div>

        <div v-else-if="errorMessage" class="callback-error">
          <div class="notice notice-error" role="alert">
            {{ errorMessage }}
          </div>
          <p class="muted">
            Authorization codes expire quickly and can only be used once. Start the Kioubit OAuth flow again from
            {{ isBindFlow ? 'the Bound ASNs page' : 'the sign in page' }}.
          </p>
          <div>
            <router-link :to="returnPath" class="btn btn-secondary">
              {{ isBindFlow ? 'Return to Bound ASNs' : 'Return to sign in' }}
            </router-link>
          </div>
        </div>
      </div>
    </main>
  </div>
</template>

<script setup>
import { computed, ref, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AuthPlate from '../components/AuthPlate.vue'
import { userApi } from '../api/user.js'
import { authState, setSession, fetchCurrentUser, updateBoundAsns } from '../utils/auth.js'
import { consumeOAuthFlowState } from '../utils/oauth.js'
import { pushToast } from '../utils/toast.js'

const route = useRoute()
const router = useRouter()

const processing = ref(true)
const errorMessage = ref('')
const isBindFlow = ref(false)
const returnPath = ref('/login')

const headingText = computed(() =>
  isBindFlow.value ? 'Kioubit OAuth ASN verification' : 'Kioubit OAuth callback'
)

const processingText = computed(() =>
  isBindFlow.value
    ? 'Verifying your Kioubit OAuth authorization code and syncing your DN42 ASNs...'
    : 'Exchanging authorization code and syncing your DN42 ASNs...'
)

onMounted(async () => {
  const oauthError = typeof route.query.error === 'string' ? route.query.error.trim() : ''
  const oauthErrorDesc =
    typeof route.query.error_description === 'string' ? route.query.error_description.trim() : ''
  const code = typeof route.query.code === 'string' ? route.query.code.trim() : ''
  const state = typeof route.query.state === 'string' ? route.query.state.trim() : ''
  const provider = typeof route.query.provider === 'string' ? route.query.provider.trim() : ''

  const flow = consumeOAuthFlowState(state)
  if (flow?.mode === 'bind_asn') {
    isBindFlow.value = true
    returnPath.value = flow.returnTo || '/asns'
  }

  if (oauthError) {
    processing.value = false
    errorMessage.value = oauthErrorDesc
      ? `Kioubit OAuth authorization failed (${oauthError}): ${oauthErrorDesc}`
      : `Kioubit OAuth authorization failed: ${oauthError}`
    return
  }

  if (!code || !state) {
    processing.value = false
    errorMessage.value = 'Missing code or state parameter in OAuth callback URL.'
    return
  }

  if (flow?.state && flow.state !== state) {
    processing.value = false
    errorMessage.value = 'OAuth state mismatch. Please start the authorization flow again.'
    return
  }

  // 已登录用户从 Bound ASNs 页发起的授权跳转: 调用 /user/bindAsn 完成 ASN 校验/同步.
  if (isBindFlow.value) {
    if (!authState.token) {
      processing.value = false
      returnPath.value = '/login'
      errorMessage.value = 'Your session expired before OAuth verification completed. Please sign in and try again.'
      return
    }
    try {
      const payload = {
        method: 'oauth',
        code,
        state
      }
      if (provider) payload.provider = provider
      if (flow?.asn) payload.asn = flow.asn
      if (flow?.mntner) payload.mntner = flow.mntner

      const res = await userApi.bindAsn(payload)
      const asns = Array.isArray(res.data?.asns) ? res.data.asns : []
      updateBoundAsns(asns)
      await fetchCurrentUser()
      const linkWarning = typeof res.data?.oauthLinkWarning === 'string' ? res.data.oauthLinkWarning.trim() : ''
      if (linkWarning) {
        pushToast(
          flow?.asn
            ? `ASN bound, but OAuth login was not linked: ${linkWarning}`
            : `Synced ${asns.length} ASN(s), but OAuth login was not linked: ${linkWarning}`,
          'warn'
        )
      } else {
        pushToast(
          flow?.asn
            ? 'ASN verified and bound via Kioubit OAuth'
            : `Synced ${asns.length} ASN(s) via Kioubit OAuth`,
          'ok'
        )
      }
      await router.replace(flow?.returnTo || '/asns')
    } catch (err) {
      errorMessage.value = err.message || 'OAuth ASN verification failed.'
      processing.value = false
    }
    return
  }

  // 登录流程: 调用 /user/oauthLogin 签发会话令牌并同步名下全部 ASN.
  try {
    const payload = { code, state }
    if (provider) {
      payload.provider = provider
    }
    const res = await userApi.oauthLogin(payload)
    setSession(res.data.token, res.data.expireAt)
    await fetchCurrentUser()
    const count = Array.isArray(res.data?.asns) ? res.data.asns.length : 0
    pushToast(`Signed in via Kioubit OAuth (${count} ASN synced)`, 'ok')
    await router.replace(flow?.returnTo || '/asns')
  } catch (err) {
    errorMessage.value = err.message || 'OAuth callback verification failed.'
    processing.value = false
  }
})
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

.callback-panel {
  width: 100%;
  max-width: 460px;
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.callback-error {
  display: flex;
  flex-direction: column;
  gap: 16px;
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

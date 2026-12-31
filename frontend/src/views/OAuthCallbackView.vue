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
            {{ isBindFlow ? t('oauthCallback.retryHintBind') : t('oauthCallback.retryHintLogin') }}
          </p>
          <div>
            <router-link :to="returnPath" class="btn btn-secondary">
              {{ isBindFlow ? t('oauthCallback.returnToAsns') : t('oauthCallback.returnToSignIn') }}
            </router-link>
          </div>
        </div>
      </div>
    </main>
  </div>
</template>

<script setup>
import { computed, ref, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import AuthPlate from '../components/AuthPlate.vue'
import { userApi } from '../api/user.js'
import { authState, setSession, fetchCurrentUser, updateBoundAsns } from '../utils/auth.js'
import { consumeOAuthFlowState } from '../utils/oauth.js'
import { pushToast } from '../utils/toast.js'

const { t } = useI18n()
const route = useRoute()
const router = useRouter()

const processing = ref(true)
const errorMessage = ref('')
const isBindFlow = ref(false)
const returnPath = ref('/login')

const headingText = computed(() =>
  isBindFlow.value ? t('oauthCallback.bindHeading') : t('oauthCallback.loginHeading')
)

const processingText = computed(() =>
  isBindFlow.value
    ? t('oauthCallback.bindProcessing')
    : t('oauthCallback.loginProcessing')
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
      ? t('oauthCallback.authFailedDesc', { error: oauthError, desc: oauthErrorDesc })
      : t('oauthCallback.authFailed', { error: oauthError })
    return
  }

  if (!code || !state) {
    processing.value = false
    errorMessage.value = t('oauthCallback.missingParams')
    return
  }

  if (flow?.state && flow.state !== state) {
    processing.value = false
    errorMessage.value = t('oauthCallback.stateMismatch')
    return
  }

  // 已登录用户从 Bound ASNs 页发起的授权跳转: 调用 /user/bindAsn 完成 ASN 校验/同步.
  if (isBindFlow.value) {
    if (!authState.token) {
      processing.value = false
      returnPath.value = '/login'
      errorMessage.value = t('oauthCallback.sessionExpired')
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
            ? t('oauthCallback.asnBoundLinkWarn', { warning: linkWarning })
            : t('oauthCallback.asnsSyncedLinkWarn', { count: asns.length, warning: linkWarning }),
          'warn'
        )
      } else {
        pushToast(
          flow?.asn
            ? t('oauthCallback.asnBoundToast')
            : t('oauthCallback.asnsSyncedToast', { count: asns.length }),
          'ok'
        )
      }
      await router.replace(flow?.returnTo || '/asns')
    } catch (err) {
      errorMessage.value = err.message || t('oauthCallback.asnVerifyFailed')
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
    pushToast(t('oauthCallback.signedInToast', { count }), 'ok')
    await router.replace(flow?.returnTo || '/asns')
  } catch (err) {
    errorMessage.value = err.message || t('oauthCallback.callbackFailed')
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

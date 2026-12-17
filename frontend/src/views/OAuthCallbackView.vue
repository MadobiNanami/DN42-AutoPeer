<!-- 本页面承接 /oauth/callback 回调路由, 自动向后端提交 code 与 state 完成 OAuth2 登录及 ASN 同步. -->
<template>
  <div class="auth-layout">
    <AuthPlate />

    <main class="auth-main">
      <div class="callback-panel">
        <h1>Kioubit OAuth callback</h1>

        <div v-if="processing" class="notice">
          Exchanging authorization code and syncing your DN42 ASNs...
        </div>

        <div v-else-if="errorMessage" class="callback-error">
          <div class="notice notice-error" role="alert">
            {{ errorMessage }}
          </div>
          <p class="muted">
            Authorization codes expire quickly and can only be used once. Start the OAuth flow again from the sign in page.
          </p>
          <div>
            <router-link to="/login" class="btn btn-secondary">
              Return to sign in
            </router-link>
          </div>
        </div>
      </div>
    </main>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import AuthPlate from '../components/AuthPlate.vue'
import { userApi } from '../api/user.js'
import { setSession, fetchCurrentUser } from '../utils/auth.js'
import { pushToast } from '../utils/toast.js'

const route = useRoute()
const router = useRouter()

const processing = ref(true)
const errorMessage = ref('')

onMounted(async () => {
  const code = typeof route.query.code === 'string' ? route.query.code.trim() : ''
  const state = typeof route.query.state === 'string' ? route.query.state.trim() : ''
  const provider = typeof route.query.provider === 'string' ? route.query.provider.trim() : ''

  if (!code || !state) {
    processing.value = false
    errorMessage.value = 'Missing code or state parameter in OAuth callback URL.'
    return
  }

  const expectedState = sessionStorage.getItem('dn42_oauth_state')
  if (expectedState && expectedState !== state) {
    processing.value = false
    errorMessage.value = 'OAuth state mismatch. Please start sign in again.'
    sessionStorage.removeItem('dn42_oauth_state')
    return
  }
  sessionStorage.removeItem('dn42_oauth_state')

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
    await router.replace('/asns')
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

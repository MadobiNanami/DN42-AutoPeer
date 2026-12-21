<!-- 本页面展示当前登录用户的账号摘要信息, 并提供用户名修改与带新邮箱验证码校验的联系邮箱修改功能. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>Account</h1>
          <p class="muted">
            Identity details and current session metadata retrieved from the server.
          </p>
        </div>
        <button
          type="button"
          class="btn btn-secondary"
          :disabled="reloading"
          @click="reloadProfile"
        >
          {{ reloading ? 'Reloading...' : 'Reload profile' }}
        </button>
      </div>

      <dl v-if="authState.user" class="kv-list">
        <div class="kv-row">
          <dt>User ID</dt>
          <dd class="mono">{{ authState.user.userId }}</dd>
        </div>
        <div class="kv-row">
          <dt>Username</dt>
          <dd class="mono">{{ authState.user.username }}</dd>
        </div>
        <div class="kv-row">
          <dt>Role</dt>
          <dd>
            <span
              class="badge"
              :class="authState.user.role === 'admin' ? 'badge-signal' : ''"
            >
              {{ authState.user.role }}
            </span>
          </dd>
        </div>
        <div class="kv-row">
          <dt>Bound ASNs</dt>
          <dd class="mono">{{ authState.asns.length }}</dd>
        </div>
        <div class="kv-row">
          <dt>OAuth provider</dt>
          <dd class="mono">{{ authState.user.oauthProvider || 'Not linked' }}</dd>
        </div>
        <div class="kv-row">
          <dt>Session expires</dt>
          <dd class="mono">{{ formatExpire(authState.expireAt) }}</dd>
        </div>
      </dl>
    </section>

    <section class="section-block">
      <div class="section-head">
        <div>
          <h2>Username</h2>
          <p class="muted">
            Change your login username. Must be 3–64 characters of letters, digits, '_', '.', or '-', starting with a letter or digit, and cannot start with 'AS'.
          </p>
        </div>
      </div>

      <div v-if="usernameError" class="notice notice-error block-gap" role="alert">
        {{ usernameError }}
      </div>

      <form class="profile-form" @submit.prevent="submitUsernameChange">
        <div class="field">
          <label class="field-label" for="account-username">Username</label>
          <input
            id="account-username"
            v-model.trim="username"
            type="text"
            class="input mono"
            autocomplete="username"
            minlength="3"
            maxlength="64"
            placeholder="your_username"
            :disabled="savingUsername"
            required
          />
        </div>

        <div class="form-actions">
          <button
            type="submit"
            class="btn btn-primary"
            :disabled="savingUsername || !username || username === (authState.user?.username || '')"
          >
            {{ savingUsername ? 'Updating...' : 'Update username' }}
          </button>
        </div>
      </form>
    </section>

    <section v-if="siteState.smtpEnabled" class="section-block">
      <div class="section-head">
        <div>
          <h2>Contact email</h2>
          <p class="muted">
            Used for administrative contact regarding your peering sessions. A 6-digit verification code will be sent to the new address before saving.
          </p>
        </div>
      </div>

      <div v-if="errorMessage" class="notice notice-error block-gap" role="alert">
        {{ errorMessage }}
      </div>

      <form class="profile-form" @submit.prevent="requestEmailChange">
        <div class="field">
          <label class="field-label" for="account-email">Email address</label>
          <input
            id="account-email"
            v-model.trim="email"
            type="email"
            class="input"
            autocomplete="email"
            placeholder="noc@example.dn42"
            required
          />
        </div>

        <div class="form-actions">
          <button type="submit" class="btn btn-primary" :disabled="sendingCode">
            {{ sendingCode ? 'Sending verification code...' : 'Verify and update email' }}
          </button>
        </div>
      </form>
    </section>

    <!-- 修改联系邮箱验证码确认对话框 (仅在 SMTP 开启时显示) -->
    <BaseDialog
      v-if="siteState.smtpEnabled"
      v-model="verifyDialogOpen"
      title="Confirm your new email"
      subtitle="Enter the 6-digit verification code sent to your new email address to complete the change."
      @close="closeVerifyDialog"
    >
      <form class="dialog-form" @submit.prevent="confirmEmailChange">
        <div v-if="verifyError" class="notice notice-error" role="alert">
          {{ verifyError }}
        </div>

        <div v-if="verifyInfo" class="notice notice-ok">
          {{ verifyInfo }}
        </div>

        <div class="field">
          <label class="field-label" for="account-new-email">New email address</label>
          <input
            id="account-new-email"
            :value="pendingEmail"
            type="email"
            class="input mono"
            disabled
          />
        </div>

        <div class="field">
          <label class="field-label" for="account-email-code">Verification code</label>
          <input
            id="account-email-code"
            v-model.trim="verificationCode"
            type="text"
            inputmode="numeric"
            maxlength="12"
            class="input mono"
            placeholder="6-digit code from your new inbox"
            required
          />
        </div>

        <div class="form-actions">
          <button type="submit" class="btn btn-primary" :disabled="saving">
            {{ saving ? 'Verifying...' : 'Confirm email change' }}
          </button>
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="resending || saving"
            @click="resendChangeCode"
          >
            {{ resending ? 'Sending...' : 'Resend code' }}
          </button>
        </div>
      </form>
    </BaseDialog>
  </div>
</template>

<script setup>
import { ref, watch } from 'vue'
import BaseDialog from '../components/BaseDialog.vue'
import { userApi } from '../api/user.js'
import { authState, fetchCurrentUser } from '../utils/auth.js'
import { siteState } from '../utils/site.js'
import { pushToast } from '../utils/toast.js'

const username = ref(authState.user?.username || '')
const savingUsername = ref(false)
const usernameError = ref('')

const email = ref(authState.user?.email || '')
const sendingCode = ref(false)
const saving = ref(false)
const resending = ref(false)
const reloading = ref(false)
const errorMessage = ref('')

const verifyDialogOpen = ref(false)
const pendingEmail = ref('')
const verificationCode = ref('')
const verifyError = ref('')
const verifyInfo = ref('')

watch(
  () => authState.user?.username,
  (val) => {
    if (typeof val === 'string') {
      username.value = val
    }
  }
)

watch(
  () => authState.user?.email,
  (val) => {
    if (typeof val === 'string') {
      email.value = val
    }
  }
)

// 将会话过期时间格式化为紧凑 UTC 字符串.
function formatExpire(iso) {
  if (!iso) return 'Active session'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}

// 从服务端刷新当前账号资料.
async function reloadProfile() {
  reloading.value = true
  try {
    await fetchCurrentUser()
    pushToast('Profile reloaded', 'info')
  } catch (err) {
    pushToast(err.message || 'Failed to reload profile', 'error')
  } finally {
    reloading.value = false
  }
}

// 提交新的用户名并刷新本地会话用户信息.
async function submitUsernameChange() {
  usernameError.value = ''
  const target = (username.value || '').trim()
  if (!target) return
  if (target === (authState.user?.username || '').trim()) {
    usernameError.value = 'New username must be different from your current username.'
    return
  }
  if (/^as/i.test(target)) {
    usernameError.value = "Username cannot start with 'AS'."
    return
  }

  savingUsername.value = true
  try {
    await userApi.edit({ username: target })
    await fetchCurrentUser()
    pushToast('Username updated', 'ok')
  } catch (err) {
    usernameError.value = err.message || 'Failed to update username'
  } finally {
    savingUsername.value = false
  }
}

// 向新邮箱发送验证码并打开确认对话框.
async function requestEmailChange() {
  errorMessage.value = ''
  const target = (email.value || '').trim()
  if (!target) return
  if (target.toLowerCase() === (authState.user?.email || '').trim().toLowerCase()) {
    errorMessage.value = 'New email must be different from your current email.'
    return
  }

  sendingCode.value = true
  try {
    const res = await userApi.emailChangeChallenge(target)
    pendingEmail.value = res.data?.email || target
    verificationCode.value = ''
    verifyError.value = ''
    verifyInfo.value = `A 6-digit verification code was sent to ${pendingEmail.value}.`
    verifyDialogOpen.value = true
    pushToast('Verification code sent', 'ok')
  } catch (err) {
    errorMessage.value = err.message || 'Failed to send verification code'
  } finally {
    sendingCode.value = false
  }
}

// 重发修改邮箱验证码.
async function resendChangeCode() {
  verifyError.value = ''
  verifyInfo.value = ''
  resending.value = true
  try {
    await userApi.emailChangeChallenge(pendingEmail.value)
    verifyInfo.value = `A new verification code was sent to ${pendingEmail.value}.`
    pushToast('Verification code sent', 'ok')
  } catch (err) {
    verifyError.value = err.message || 'Failed to resend verification code'
  } finally {
    resending.value = false
  }
}

// 提交新邮箱与 6 位验证码完成联系邮箱更新.
async function confirmEmailChange() {
  verifyError.value = ''
  verifyInfo.value = ''
  saving.value = true
  try {
    await userApi.edit({
      email: pendingEmail.value,
      emailCode: verificationCode.value
    })
    verifyDialogOpen.value = false
    verificationCode.value = ''
    await fetchCurrentUser()
    pushToast('Email updated', 'ok')
  } catch (err) {
    verifyError.value = err.message || 'Failed to verify new email'
  } finally {
    saving.value = false
  }
}

function closeVerifyDialog() {
  verifyDialogOpen.value = false
  verifyError.value = ''
  verifyInfo.value = ''
  verificationCode.value = ''
}
</script>

<style scoped>
.block-gap {
  margin-bottom: 16px;
}

.kv-list {
  margin: 0;
  border-top: 1px solid var(--line-strong);
  border-bottom: 1px solid var(--line);
}

.kv-row {
  display: grid;
  grid-template-columns: 180px 1fr;
  gap: 16px;
  padding: 12px 4px;
  border-bottom: 1px solid var(--line);
  align-items: center;
}

.kv-row:last-child {
  border-bottom: none;
}

.kv-row dt {
  font-size: 0.875rem;
  color: var(--muted);
}

.kv-row dd {
  margin: 0;
  font-size: 0.92rem;
}

.profile-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
  max-width: 440px;
}

.dialog-form {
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

@media (max-width: 560px) {
  .kv-row {
    grid-template-columns: 1fr;
    gap: 4px;
  }
}
</style>

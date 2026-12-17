<!-- 本页面提供密码轮换 (自动吊销所有旧会话) 以及带双重确认的账号永久注销功能. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>Security</h1>
          <p class="muted">
            Rotate account credentials or permanently remove your account and associated peering records.
          </p>
        </div>
      </div>

      <h2 class="sub-heading">Change password</h2>
      <div class="notice block-gap">
        Updating your password revokes all active tokens for this account. You will be signed out immediately.
      </div>

      <div v-if="pwError" class="notice notice-error block-gap" role="alert">
        {{ pwError }}
      </div>

      <form class="sec-form" @submit.prevent="submitPasswordChange">
        <div class="field">
          <label class="field-label" for="sec-old-pw">Current password</label>
          <input
            id="sec-old-pw"
            v-model="pwForm.oldPassword"
            type="password"
            class="input"
            autocomplete="current-password"
            required
          />
        </div>

        <div class="field">
          <label class="field-label" for="sec-new-pw">New password</label>
          <input
            id="sec-new-pw"
            v-model="pwForm.newPassword"
            type="password"
            class="input"
            autocomplete="new-password"
            placeholder="Minimum 8 characters"
            minlength="8"
            required
          />
        </div>

        <div class="field">
          <label class="field-label" for="sec-confirm-pw">Confirm new password</label>
          <input
            id="sec-confirm-pw"
            v-model="pwForm.confirmPassword"
            type="password"
            class="input"
            autocomplete="new-password"
            minlength="8"
            required
          />
        </div>

        <div class="form-actions">
          <button type="submit" class="btn btn-primary" :disabled="savingPw">
            {{ savingPw ? 'Updating password...' : 'Update password' }}
          </button>
        </div>
      </form>
    </section>

    <section class="section-block">
      <div class="section-head">
        <div>
          <h2 class="danger-title">Delete account</h2>
          <p class="muted">
            Permanently deletes your user record, unbinds all ASNs, and removes all peers owned by this account. This action cannot be undone.
          </p>
        </div>
      </div>

      <div v-if="destroyError" class="notice notice-error block-gap" role="alert">
        {{ destroyError }}
      </div>

      <form class="sec-form" @submit.prevent="submitDestroy">
        <div class="field">
          <label class="field-label" for="destroy-username">
            Type <span class="mono">{{ authState.user?.username }}</span> to confirm
          </label>
          <input
            id="destroy-username"
            v-model.trim="destroyForm.confirmUsername"
            type="text"
            class="input mono"
            autocomplete="off"
            required
          />
        </div>

        <div class="field">
          <label class="field-label" for="destroy-password">Current password</label>
          <input
            id="destroy-password"
            v-model="destroyForm.password"
            type="password"
            class="input"
            autocomplete="current-password"
            required
          />
        </div>

        <div class="form-actions">
          <button
            type="submit"
            class="btn btn-danger"
            :disabled="destroying || !canDestroy"
          >
            {{ destroying ? 'Deleting account...' : 'Delete account' }}
          </button>
        </div>
      </form>
    </section>
  </div>
</template>

<script setup>
import { ref, reactive, computed } from 'vue'
import { useRouter } from 'vue-router'
import { userApi } from '../api/user.js'
import { authState, clearSession } from '../utils/auth.js'
import { pushToast } from '../utils/toast.js'

const router = useRouter()

const savingPw = ref(false)
const pwError = ref('')
const pwForm = reactive({
  oldPassword: '',
  newPassword: '',
  confirmPassword: ''
})

const destroying = ref(false)
const destroyError = ref('')
const destroyForm = reactive({
  confirmUsername: '',
  password: ''
})

const canDestroy = computed(() => {
  return (
    Boolean(authState.user?.username) &&
    destroyForm.confirmUsername === authState.user.username &&
    destroyForm.password.length > 0
  )
})

// 修改密码后清空当前已失效的会话并引导重新登录.
async function submitPasswordChange() {
  pwError.value = ''
  if (pwForm.newPassword !== pwForm.confirmPassword) {
    pwError.value = 'New password and confirmation do not match.'
    return
  }
  savingPw.value = true
  try {
    await userApi.edit({
      oldPassword: pwForm.oldPassword,
      newPassword: pwForm.newPassword
    })
    clearSession()
    pushToast('Password updated. Sign in with your new password.', 'ok', 4500)
    await router.replace('/login')
  } catch (err) {
    pwError.value = err.message || 'Failed to update password'
  } finally {
    savingPw.value = false
  }
}

// 校验密码并永久注销当前账号.
async function submitDestroy() {
  destroyError.value = ''
  if (!canDestroy.value) {
    destroyError.value = 'Enter your exact username and password to continue.'
    return
  }
  destroying.value = true
  try {
    await userApi.destroy({ password: destroyForm.password })
    clearSession()
    pushToast('Account deleted', 'info', 4500)
    await router.replace('/login')
  } catch (err) {
    destroyError.value = err.message || 'Failed to delete account'
  } finally {
    destroying.value = false
  }
}
</script>

<style scoped>
.sub-heading {
  margin-bottom: 12px;
}

.block-gap {
  margin-bottom: 16px;
}

.sec-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
  max-width: 440px;
}

.form-actions {
  padding-top: 4px;
}

.danger-title {
  color: var(--danger);
}
</style>

<!-- 本页面提供带弹窗二次确认的密码轮换 (自动吊销所有旧会话) 以及账号永久注销功能. -->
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

      <form class="sec-form" @submit.prevent="openPasswordConfirm">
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
          <button type="submit" class="btn btn-primary" :disabled="pwDialog.loading">
            Update password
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

      <div class="form-actions">
        <button
          type="button"
          class="btn btn-danger"
          @click="openDestroyConfirm"
        >
          Delete account
        </button>
      </div>
    </section>

    <!-- 修改密码二次确认对话框 -->
    <ConfirmDialog
      v-model="pwDialog.open"
      title="Confirm password update"
      message="Updating your password will immediately revoke all active tokens for this account and sign you out. Continue?"
      confirm-text="Update password"
      loading-text="Updating password..."
      variant="primary"
      :loading="pwDialog.loading"
      :error="pwDialog.error"
      @confirm="executePasswordChange"
      @cancel="resetPasswordDialog"
    />

    <!-- 注销账号二次确认对话框 -->
    <ConfirmDialog
      v-model="destroyDialog.open"
      title="Delete account"
      subtitle="This permanently deletes your account, unbinds all ASNs, and removes all owned peers."
      confirm-text="Delete account"
      loading-text="Deleting account..."
      variant="danger"
      :loading="destroyDialog.loading"
      :confirm-disabled="!canDestroy"
      :error="destroyDialog.error"
      @confirm="executeDestroy"
      @cancel="resetDestroyDialog"
    >
      <div class="dialog-fields">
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
            :disabled="destroyDialog.loading"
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
            :disabled="destroyDialog.loading"
            required
            @keyup.enter="canDestroy && !destroyDialog.loading && executeDestroy()"
          />
        </div>
      </div>
    </ConfirmDialog>
  </div>
</template>

<script setup>
import { ref, reactive, computed } from 'vue'
import { useRouter } from 'vue-router'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { userApi } from '../api/user.js'
import { authState, clearSession } from '../utils/auth.js'
import { pushToast } from '../utils/toast.js'

const router = useRouter()

const pwError = ref('')
const pwForm = reactive({
  oldPassword: '',
  newPassword: '',
  confirmPassword: ''
})

const pwDialog = reactive({
  open: false,
  loading: false,
  error: ''
})

const destroyForm = reactive({
  confirmUsername: '',
  password: ''
})

const destroyDialog = reactive({
  open: false,
  loading: false,
  error: ''
})

const canDestroy = computed(() => {
  return (
    Boolean(authState.user?.username) &&
    destroyForm.confirmUsername === authState.user.username &&
    destroyForm.password.length > 0
  )
})

function openPasswordConfirm() {
  pwError.value = ''
  if (pwForm.newPassword !== pwForm.confirmPassword) {
    pwError.value = 'New password and confirmation do not match.'
    return
  }
  pwDialog.error = ''
  pwDialog.loading = false
  pwDialog.open = true
}

function resetPasswordDialog() {
  if (pwDialog.loading) return
  pwDialog.open = false
  pwDialog.error = ''
}

// 确认后执行密码修改, 成功后清空会话并跳转登录页.
async function executePasswordChange() {
  pwDialog.loading = true
  pwDialog.error = ''
  try {
    await userApi.edit({
      oldPassword: pwForm.oldPassword,
      newPassword: pwForm.newPassword
    })
    pwDialog.loading = false
    pwDialog.open = false
    clearSession()
    pushToast('Password updated. Sign in with your new password.', 'ok', 4500)
    await router.replace('/login')
  } catch (err) {
    pwDialog.error = err.message || 'Failed to update password'
    pwDialog.loading = false
  }
}

function openDestroyConfirm() {
  destroyForm.confirmUsername = ''
  destroyForm.password = ''
  destroyDialog.error = ''
  destroyDialog.loading = false
  destroyDialog.open = true
}

function resetDestroyDialog() {
  if (destroyDialog.loading) return
  destroyDialog.open = false
  destroyDialog.error = ''
  destroyForm.confirmUsername = ''
  destroyForm.password = ''
}

// 校验用户名与当前密码后永久注销账号.
async function executeDestroy() {
  destroyDialog.error = ''
  if (!canDestroy.value) {
    destroyDialog.error = 'Enter your exact username and password to continue.'
    return
  }
  destroyDialog.loading = true
  try {
    await userApi.destroy({ password: destroyForm.password })
    destroyDialog.loading = false
    destroyDialog.open = false
    clearSession()
    pushToast('Account deleted', 'info', 4500)
    await router.replace('/login')
  } catch (err) {
    destroyDialog.error = err.message || 'Failed to delete account'
    destroyDialog.loading = false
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

.dialog-fields {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.form-actions {
  padding-top: 4px;
}

.danger-title {
  color: var(--danger);
}
</style>

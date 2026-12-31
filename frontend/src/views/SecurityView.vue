<!-- 本页面提供带弹窗二次确认的密码轮换 (自动吊销所有旧会话) 以及账号永久注销功能. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>{{ t('security.title') }}</h1>
          <p class="muted">
            {{ t('security.subtitle') }}
          </p>
        </div>
      </div>

      <h2 class="sub-heading">{{ t('security.changePasswordTitle') }}</h2>
      <div class="notice block-gap">
        {{ t('security.changePasswordNotice') }}
      </div>

      <div v-if="pwError" class="notice notice-error block-gap" role="alert">
        {{ pwError }}
      </div>

      <form class="sec-form" @submit.prevent="openPasswordConfirm">
        <div class="field">
          <label class="field-label" for="sec-old-pw">{{ t('security.currentPassword') }}</label>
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
          <label class="field-label" for="sec-new-pw">{{ t('security.newPassword') }}</label>
          <input
            id="sec-new-pw"
            v-model="pwForm.newPassword"
            type="password"
            class="input"
            autocomplete="new-password"
            :placeholder="t('security.newPasswordPlaceholder')"
            minlength="8"
            required
          />
        </div>

        <div class="field">
          <label class="field-label" for="sec-confirm-pw">{{ t('security.confirmNewPassword') }}</label>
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
            {{ t('security.updatePassword') }}
          </button>
        </div>
      </form>
    </section>

    <section class="section-block">
      <div class="section-head">
        <div>
          <h2 class="danger-title">{{ t('security.deleteAccountTitle') }}</h2>
          <p class="muted">
            {{ t('security.deleteAccountDesc') }}
          </p>
        </div>
      </div>

      <div class="form-actions">
        <button
          type="button"
          class="btn btn-danger"
          @click="openDestroyConfirm"
        >
          {{ t('security.deleteAccountButton') }}
        </button>
      </div>
    </section>

    <!-- 修改密码二次确认对话框 -->
    <ConfirmDialog
      v-model="pwDialog.open"
      :title="t('security.pwConfirmTitle')"
      :message="t('security.pwConfirmMessage')"
      :confirm-text="t('security.updatePassword')"
      :loading-text="t('security.updatingPassword')"
      variant="primary"
      :loading="pwDialog.loading"
      :error="pwDialog.error"
      @confirm="executePasswordChange"
      @cancel="resetPasswordDialog"
    />

    <!-- 注销账号二次确认对话框 -->
    <ConfirmDialog
      v-model="destroyDialog.open"
      :title="t('security.destroyConfirmTitle')"
      :subtitle="t('security.destroyConfirmSubtitle')"
      :confirm-text="t('security.deleteAccountButton')"
      :loading-text="t('security.deletingAccount')"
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
            {{ t('security.typeUsernamePrefix') }} <span class="mono">{{ authState.user?.username }}</span> {{ t('security.typeUsernameSuffix') }}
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
          <label class="field-label" for="destroy-password">{{ t('security.currentPassword') }}</label>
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
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { userApi } from '../api/user.js'
import { authState, clearSession } from '../utils/auth.js'
import { pushToast } from '../utils/toast.js'

const { t } = useI18n()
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
    pwError.value = t('security.pwMismatch')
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
    pushToast(t('security.pwUpdatedToast'), 'ok', 4500)
    await router.replace('/login')
  } catch (err) {
    pwDialog.error = err.message || t('security.pwUpdateFailed')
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
    destroyDialog.error = t('security.destroyValidation')
    return
  }
  destroyDialog.loading = true
  try {
    await userApi.destroy({ password: destroyForm.password })
    destroyDialog.loading = false
    destroyDialog.open = false
    clearSession()
    pushToast(t('security.accountDeletedToast'), 'info', 4500)
    await router.replace('/login')
  } catch (err) {
    destroyDialog.error = err.message || t('security.accountDeleteFailed')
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

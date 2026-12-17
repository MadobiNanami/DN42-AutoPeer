<!-- 本页面展示当前登录用户的账号摘要信息, 并提供联系邮箱修改功能. -->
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
          <dt>Session expires</dt>
          <dd class="mono">{{ formatExpire(authState.expireAt) }}</dd>
        </div>
      </dl>
    </section>

    <section class="section-block">
      <div class="section-head">
        <div>
          <h2>Contact email</h2>
          <p class="muted">
            Used for administrative contact regarding your peering sessions.
          </p>
        </div>
      </div>

      <div v-if="errorMessage" class="notice notice-error block-gap" role="alert">
        {{ errorMessage }}
      </div>

      <form class="profile-form" @submit.prevent="saveEmail">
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
          <button type="submit" class="btn btn-primary" :disabled="saving">
            {{ saving ? 'Saving email...' : 'Save email' }}
          </button>
        </div>
      </form>
    </section>
  </div>
</template>

<script setup>
import { ref, watch } from 'vue'
import { userApi } from '../api/user.js'
import { authState, fetchCurrentUser } from '../utils/auth.js'
import { pushToast } from '../utils/toast.js'

const email = ref(authState.user?.email || '')
const saving = ref(false)
const reloading = ref(false)
const errorMessage = ref('')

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

// 提交联系邮箱修改请求.
async function saveEmail() {
  errorMessage.value = ''
  saving.value = true
  try {
    await userApi.edit({ email: email.value })
    await fetchCurrentUser()
    pushToast('Email saved', 'ok')
  } catch (err) {
    errorMessage.value = err.message || 'Failed to save email'
  } finally {
    saving.value = false
  }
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

.form-actions {
  padding-top: 4px;
}

@media (max-width: 560px) {
  .kv-row {
    grid-template-columns: 1fr;
    gap: 4px;
  }
}
</style>

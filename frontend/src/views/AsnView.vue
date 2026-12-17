<!-- 本页面实现多 DN42 ASN 绑定台账管理, 支持管理员免校验绑定、普通用户 OAuth 验证/全量刷新以及安全解绑. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>Bound ASNs</h1>
          <p class="muted">
            Autonomous System Numbers linked to this account for DN42 peering operations.
          </p>
        </div>
        <button
          type="button"
          class="btn btn-secondary"
          :disabled="reloading"
          @click="reloadList"
        >
          {{ reloading ? 'Refreshing...' : 'Refresh list' }}
        </button>
      </div>

      <div v-if="tableError" class="notice notice-error block-gap" role="alert">
        {{ tableError }}
      </div>

      <div v-if="authState.asns.length === 0" class="empty-state">
        <p class="empty-title">No DN42 ASNs bound yet</p>
        <p class="muted">
          {{
            isAdmin
              ? 'Use the form below to bind an AS424242xxxx directly as an administrator.'
              : 'Sign in with Kioubit OAuth or supply a Kioubit OAuth access token below to import your maintainer ASNs.'
          }}
        </p>
      </div>

      <div v-else class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>AS number</th>
              <th>Maintainer</th>
              <th>Verification</th>
              <th>Bound at</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in authState.asns" :key="item.asn">
              <td class="mono asn-cell">AS{{ item.asn }}</td>
              <td class="mono">{{ item.mntner || '—' }}</td>
              <td>
                <span
                  class="badge"
                  :class="item.verifiedBy === 'admin' ? 'badge-signal' : 'badge-ok'"
                >
                  {{ formatVerification(item.verifiedBy) }}
                </span>
              </td>
              <td class="mono muted">{{ formatTime(item.createdAt) }}</td>
              <td>
                <div v-if="pendingUnbind === item.asn" class="confirm-inline">
                  <button
                    type="button"
                    class="btn btn-danger btn-compact"
                    :disabled="unbindingAsn === item.asn"
                    @click="confirmUnbind(item.asn)"
                  >
                    {{ unbindingAsn === item.asn ? 'Unbinding...' : 'Confirm unbind' }}
                  </button>
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    :disabled="unbindingAsn === item.asn"
                    @click="pendingUnbind = null"
                  >
                    Cancel
                  </button>
                </div>
                <button
                  v-else
                  type="button"
                  class="btn btn-ghost-danger"
                  @click="pendingUnbind = item.asn"
                >
                  Unbind
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="section-block">
      <div class="section-head">
        <div>
          <h2>Bind or refresh ASN</h2>
          <p class="muted">
            {{
              isAdmin
                ? 'Administrators can bind any valid DN42 ASN directly, or specify a target user ID.'
                : 'Bind a specific ASN using your Kioubit OAuth access token, or leave AS number empty to sync all ASNs under your maintainer.'
            }}
          </p>
        </div>
      </div>

      <div v-if="formError" class="notice notice-error block-gap" role="alert">
        {{ formError }}
      </div>

      <form class="asn-form" @submit.prevent="submitBind">
        <div class="form-grid">
          <div class="field">
            <label class="field-label" for="bind-asn">
              AS number {{ isAdmin ? '' : '(leave blank for full OAuth refresh)' }}
            </label>
            <input
              id="bind-asn"
              v-model.trim="bindForm.asn"
              type="text"
              class="input mono"
              placeholder="AS4242421234 or 4242421234"
              :required="isAdmin"
            />
          </div>

          <div class="field">
            <label class="field-label" for="bind-mntner">Maintainer (optional)</label>
            <input
              id="bind-mntner"
              v-model.trim="bindForm.mntner"
              type="text"
              class="input mono"
              placeholder="EXAMPLE-MNT"
            />
          </div>
        </div>

        <div v-if="isAdmin" class="field narrow-field">
          <label class="field-label" for="bind-userid">Target user ID (optional)</label>
          <input
            id="bind-userid"
            v-model.trim="bindForm.userId"
            type="number"
            min="1"
            class="input mono"
            placeholder="Defaults to your own account"
          />
        </div>

        <div v-else class="field">
          <label class="field-label" for="bind-oauth-token">Kioubit OAuth access token</label>
          <input
            id="bind-oauth-token"
            v-model.trim="bindForm.oauthAccessToken"
            type="password"
            class="input mono"
            placeholder="Required to verify a new ASN or refresh all ASNs"
          />
          <span class="field-hint">
            Leave empty only when refreshing metadata for an ASN already bound to your account.
          </span>
        </div>

        <div class="form-actions">
          <button type="submit" class="btn btn-primary" :disabled="binding">
            {{
              binding
                ? 'Saving...'
                : !isAdmin && !bindForm.asn && bindForm.oauthAccessToken
                  ? 'Refresh ASNs from OAuth'
                  : 'Bind ASN'
            }}
          </button>
        </div>
      </form>
    </section>
  </div>
</template>

<script setup>
import { ref, reactive } from 'vue'
import { userApi } from '../api/user.js'
import { authState, isAdmin, fetchCurrentUser, updateBoundAsns } from '../utils/auth.js'
import { pushToast } from '../utils/toast.js'

const reloading = ref(false)
const binding = ref(false)
const tableError = ref('')
const formError = ref('')
const pendingUnbind = ref(null)
const unbindingAsn = ref(null)

const bindForm = reactive({
  asn: '',
  mntner: '',
  userId: '',
  oauthAccessToken: ''
})

// 将后端验证方式标识格式化为易读标签.
function formatVerification(verifiedBy) {
  if (verifiedBy === 'admin') return 'Admin'
  if (verifiedBy === 'kioubit_oauth') return 'Kioubit OAuth'
  return verifiedBy || 'Verified'
}

// 将 RFC3339 时间格式化为紧凑 UTC 日期时间.
function formatTime(iso) {
  if (!iso) return '—'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}

// 重新从后端拉取当前用户的最新 ASN 绑定列表.
async function reloadList() {
  tableError.value = ''
  reloading.value = true
  try {
    await fetchCurrentUser()
    pushToast('ASN list refreshed', 'info')
  } catch (err) {
    tableError.value = err.message || 'Failed to refresh ASN list'
  } finally {
    reloading.value = false
  }
}

// 提交绑定或 OAuth 全量刷新请求.
async function submitBind() {
  formError.value = ''
  const payload = {}
  const targetOtherUser = isAdmin.value && bindForm.userId !== ''

  if (bindForm.asn) {
    payload.asn = bindForm.asn
  }
  if (bindForm.mntner) {
    payload.mntner = bindForm.mntner
  }
  if (isAdmin.value && bindForm.userId) {
    const uid = Number.parseInt(bindForm.userId, 10)
    if (!Number.isFinite(uid) || uid <= 0) {
      formError.value = 'Target user ID must be a positive integer.'
      return
    }
    payload.userId = uid
  }
  if (!isAdmin.value && bindForm.oauthAccessToken) {
    payload.oauthAccessToken = bindForm.oauthAccessToken
  }

  if (!payload.asn && !payload.oauthAccessToken) {
    formError.value = 'Provide an AS number or a Kioubit OAuth access token.'
    return
  }

  binding.value = true
  try {
    const res = await userApi.bindAsn(payload)
    if (!targetOtherUser || Number(bindForm.userId) === authState.user?.userId) {
      updateBoundAsns(res.data?.asns || [])
    }
    const wasRefresh = !payload.asn && Boolean(payload.oauthAccessToken)
    pushToast(wasRefresh ? 'ASN list refreshed' : 'ASN bound', 'ok')
    bindForm.asn = ''
    bindForm.mntner = ''
    bindForm.oauthAccessToken = ''
  } catch (err) {
    formError.value = err.message || 'Failed to bind ASN'
  } finally {
    binding.value = false
  }
}

// 确认解绑指定 ASN (后端会拦截仍关联活跃 Peer 的解绑操作).
async function confirmUnbind(asn) {
  tableError.value = ''
  unbindingAsn.value = asn
  try {
    const res = await userApi.bindAsn({ asn, action: 'unbind' })
    updateBoundAsns(res.data?.asns || [])
    pendingUnbind.value = null
    pushToast(`AS${asn} unbound`, 'ok')
  } catch (err) {
    tableError.value = err.message || 'Failed to unbind ASN'
  } finally {
    unbindingAsn.value = null
  }
}
</script>

<style scoped>
.block-gap {
  margin-bottom: 16px;
}

.empty-state {
  padding: 24px 20px;
  border: 1px dashed var(--line-strong);
  border-radius: var(--radius);
  background-color: var(--paper);
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.empty-title {
  font-weight: 600;
  color: var(--ink);
}

.asn-cell {
  font-weight: 500;
}

.confirm-inline {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.btn-compact {
  min-height: 30px;
  padding: 0 10px;
  font-size: 0.8rem;
}

.asn-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
  max-width: 640px;
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

.narrow-field {
  max-width: 280px;
}

.form-actions {
  padding-top: 4px;
}

@media (max-width: 640px) {
  .form-grid {
    grid-template-columns: 1fr;
  }

  .narrow-field {
    max-width: none;
  }
}
</style>

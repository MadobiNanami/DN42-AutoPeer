<!-- 本页面为管理员专属 User Manager 页面, 以列表形式展示全量用户账号、邮箱认证状态、来源及绑定 ASN, 并提供管理员编辑与删除弹窗操作. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>{{ t('users.title') }}</h1>
          <p class="muted">
            {{
              siteState.smtpEnabled
                ? t('users.subtitleSmtp')
                : t('users.subtitleNoSmtp')
            }}
          </p>
        </div>
        <button
          type="button"
          class="btn btn-secondary"
          :disabled="loading"
          @click="loadUsers"
        >
          {{ loading ? t('common.refreshing') : t('common.refresh') }}
        </button>
      </div>

      <!-- 搜索与角色筛选栏 -->
      <div class="filter-bar">
        <div class="field filter-search">
          <label class="field-label" for="um-search">{{ t('users.search') }}</label>
          <input
            id="um-search"
            v-model.trim="searchQuery"
            type="text"
            class="input"
            :placeholder="
              siteState.smtpEnabled
                ? t('users.searchPlaceholderSmtp')
                : t('users.searchPlaceholderNoSmtp')
            "
          />
        </div>
        <div class="field filter-role">
          <label class="field-label" for="um-role">{{ t('common.role') }}</label>
          <select id="um-role" v-model="roleFilter" class="input">
            <option value="">{{ t('users.allRoles') }}</option>
            <option value="admin">{{ t('common.roles.admin') }}</option>
            <option value="user">{{ t('common.roles.user') }}</option>
          </select>
        </div>
        <div class="filter-summary muted mono">
          {{ t('users.countSummary', { filtered: filteredUsers.length, total: users.length }) }}
        </div>
      </div>

      <div v-if="errorMessage" class="notice notice-error block-gap" role="alert">
        {{ errorMessage }}
      </div>

      <div v-if="!loading && filteredUsers.length === 0" class="empty-state">
        <p class="empty-title">{{ t('users.emptyTitle') }}</p>
        <p class="muted">
          {{ users.length === 0 ? t('users.emptyNoUsers') : t('users.emptyClearFilter') }}
        </p>
      </div>

      <div v-else-if="filteredUsers.length > 0" class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>{{ t('users.colId') }}</th>
              <th>{{ t('users.colUsername') }}</th>
              <th v-if="siteState.smtpEnabled">{{ t('users.colEmail') }}</th>
              <th v-if="siteState.smtpEnabled">{{ t('users.colEmailVerified') }}</th>
              <th>{{ t('users.colRole') }}</th>
              <th>{{ t('users.colOAuthProvider') }}</th>
              <th>{{ t('users.colCreator') }}</th>
              <th>{{ t('users.colAsns') }}</th>
              <th>{{ t('users.colCreatedAt') }}</th>
              <th>{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="u in filteredUsers" :key="u.id">
              <td class="mono muted">#{{ u.id }}</td>
              <td class="mono strong-cell">
                <span>{{ u.username }}</span>
                <span v-if="isSelf(u)" class="badge self-tag">{{ t('users.youBadge') }}</span>
              </td>
              <td v-if="siteState.smtpEnabled" class="mono">{{ u.email || '—' }}</td>
              <td v-if="siteState.smtpEnabled">
                <span class="badge" :class="u.emailVerified ? 'badge-ok' : 'badge-warn'">
                  {{ u.emailVerified ? t('users.verified') : t('users.unverified') }}
                </span>
              </td>
              <td>
                <span class="badge" :class="u.role === 'admin' ? 'badge-signal' : ''">
                  {{ formatRole(u.role) }}
                </span>
              </td>
              <td class="mono">{{ u.oauthProvider || '—' }}</td>
              <td class="mono">{{ u.creator || '—' }}</td>
              <td>
                <div v-if="u.asns && u.asns.length > 0" class="asn-stack">
                  <div v-for="item in u.asns" :key="item.asn" class="asn-row">
                    <span class="mono strong-cell">AS{{ item.asn }}</span>
                    <span class="mono muted">{{ item.mntner || '—' }}</span>
                    <span class="badge badge-signal">{{ formatVerifiedBy(item.verifiedBy) }}</span>
                  </div>
                </div>
                <span v-else class="muted">—</span>
              </td>
              <td class="mono muted time-cell">{{ formatTime(u.createdAt) }}</td>
              <td>
                <div class="row-actions">
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="openEditDialog(u)"
                  >
                    {{ t('common.edit') }}
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost-danger"
                    @click="openDeleteDialog(u)"
                  >
                    {{ t('common.delete') }}
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- 编辑用户弹出对话框 -->
    <BaseDialog
      v-model="editDialog.open"
      :title="editDialog.user ? t('users.editDialogTitle', { username: editDialog.user.username }) : t('users.editDialogDefaultTitle')"
      :subtitle="editDialog.user ? t('users.editDialogSubtitle', { id: editDialog.user.id }) : ''"
      max-width="520px"
      :persistent="editDialog.saving"
      @close="resetEditDialog"
    >
      <form v-if="editDialog.user" class="dialog-form" @submit.prevent="submitEditUser">
        <div v-if="editDialog.error" class="notice notice-error" role="alert">
          {{ editDialog.error }}
        </div>

        <div class="field">
          <label class="field-label" for="um-edit-username">{{ t('users.colUsername') }}</label>
          <input
            id="um-edit-username"
            v-model.trim="editForm.username"
            type="text"
            class="input mono"
            minlength="3"
            maxlength="64"
            :placeholder="t('users.usernamePlaceholder')"
            :disabled="editDialog.saving"
            required
          />
          <span class="field-hint">
            {{ t('users.usernameHint') }}
          </span>
        </div>

        <div v-if="siteState.smtpEnabled" class="field">
          <label class="field-label" for="um-edit-email">{{ t('users.emailAddress') }}</label>
          <input
            id="um-edit-email"
            v-model.trim="editForm.email"
            type="email"
            class="input mono"
            placeholder="noc@example.dn42"
            :disabled="editDialog.saving || isEditingSelf"
          />
          <span v-if="isEditingSelf" class="field-hint">
            {{ t('users.editOwnEmailHintBefore') }}
            <router-link to="/account" @click="resetEditDialog">{{ t('nav.account') }}</router-link>
            {{ t('users.editOwnEmailHintAfter') }}
          </span>
        </div>

        <div class="field">
          <label class="field-label" for="um-edit-role">{{ t('common.role') }}</label>
          <select
            id="um-edit-role"
            v-model="editForm.role"
            class="input"
            :disabled="editDialog.saving"
          >
            <option value="user">{{ t('common.roles.user') }}</option>
            <option value="admin">{{ t('common.roles.admin') }}</option>
          </select>
        </div>

        <label v-if="siteState.smtpEnabled" class="check-row">
          <input
            v-model="editForm.emailVerified"
            type="checkbox"
            :disabled="editDialog.saving"
          />
          <span>{{ t('users.emailVerifiedCheckbox') }}</span>
        </label>

        <div v-if="isEditingSelf" class="field">
          <label class="field-label" for="um-edit-old-pw">{{ t('users.currentPasswordSelf') }}</label>
          <input
            id="um-edit-old-pw"
            v-model="editForm.oldPassword"
            type="password"
            class="input"
            autocomplete="current-password"
            :disabled="editDialog.saving"
          />
        </div>

        <div class="field">
          <label class="field-label" for="um-edit-new-pw">{{ t('users.newPasswordOptional') }}</label>
          <input
            id="um-edit-new-pw"
            v-model="editForm.newPassword"
            type="password"
            class="input"
            autocomplete="new-password"
            :placeholder="t('users.newPasswordPlaceholder')"
            minlength="8"
            :disabled="editDialog.saving"
          />
          <span class="field-hint">
            {{ t('users.revokeTokensHint') }}
          </span>
        </div>

        <div class="form-actions">
          <button type="submit" class="btn btn-primary" :disabled="editDialog.saving">
            {{ editDialog.saving ? t('common.saving') : t('common.saveChanges') }}
          </button>
          <button type="button" class="btn btn-secondary" :disabled="editDialog.saving" @click="resetEditDialog">
            {{ t('common.cancel') }}
          </button>
        </div>
      </form>
    </BaseDialog>

    <!-- 删除用户二次确认对话框 -->
    <ConfirmDialog
      v-model="deleteDialog.open"
      :title="deleteDialog.user ? t('users.deleteDialogTitle', { username: deleteDialog.user.username }) : t('users.deleteDialogDefaultTitle')"
      :message="
        deleteDialog.user
          ? t('users.deleteDialogMessage', { username: deleteDialog.user.username, id: deleteDialog.user.id })
          : ''
      "
      :confirm-text="t('users.deleteConfirmText')"
      :loading-text="t('common.deleting')"
      variant="danger"
      :loading="deleteDialog.loading"
      :confirm-disabled="isDeletingSelf && !deleteDialog.password"
      :error="deleteDialog.error"
      @confirm="executeDeleteUser"
      @cancel="resetDeleteDialog"
    >
      <div v-if="isDeletingSelf" class="field">
        <label class="field-label" for="um-del-pw">{{ t('users.deleteSelfPasswordLabel') }}</label>
        <input
          id="um-del-pw"
          v-model="deleteDialog.password"
          type="password"
          class="input"
          autocomplete="current-password"
          :disabled="deleteDialog.loading"
          required
          @keyup.enter="deleteDialog.password && !deleteDialog.loading && executeDeleteUser()"
        />
      </div>
    </ConfirmDialog>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'
import BaseDialog from '../components/BaseDialog.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { userApi } from '../api/user.js'
import { authState, clearSession, fetchCurrentUser } from '../utils/auth.js'
import { siteState } from '../utils/site.js'
import { pushToast } from '../utils/toast.js'

const { t } = useI18n()
const router = useRouter()

function formatRole(role) {
  if (role === 'admin') return t('common.roles.admin')
  if (role === 'user') return t('common.roles.user')
  return role || ''
}

const users = ref([])
const loading = ref(false)
const errorMessage = ref('')
const searchQuery = ref('')
const roleFilter = ref('')

const editDialog = reactive({
  open: false,
  user: null,
  saving: false,
  error: ''
})

const editForm = reactive({
  username: '',
  email: '',
  role: 'user',
  emailVerified: false,
  oldPassword: '',
  newPassword: ''
})

const deleteDialog = reactive({
  open: false,
  user: null,
  password: '',
  loading: false,
  error: ''
})

const isEditingSelf = computed(() => Boolean(editDialog.user && editDialog.user.id === authState.user?.userId))
const isDeletingSelf = computed(() => Boolean(deleteDialog.user && deleteDialog.user.id === authState.user?.userId))

function isSelf(u) {
  return u.id === authState.user?.userId
}

const filteredUsers = computed(() => {
  const q = searchQuery.value.toLowerCase()
  const role = roleFilter.value
  return users.value.filter((u) => {
    if (role && u.role !== role) {
      return false
    }
    if (!q) {
      return true
    }
    const baseMatch =
      String(u.id).includes(q) ||
      (u.username || '').toLowerCase().includes(q) ||
      (u.email || '').toLowerCase().includes(q) ||
      (u.oauthProvider || '').toLowerCase().includes(q) ||
      (u.creator || '').toLowerCase().includes(q)
    if (baseMatch) {
      return true
    }
    const asns = Array.isArray(u.asns) ? u.asns : []
    return asns.some(
      (item) =>
        String(item.asn).includes(q) ||
        `as${item.asn}`.includes(q) ||
        (item.mntner || '').toLowerCase().includes(q) ||
        (item.verifiedBy || '').toLowerCase().includes(q)
    )
  })
})

function formatTime(iso) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').slice(0, 19)
}

function formatVerifiedBy(verifiedBy) {
  if (!verifiedBy) return '—'
  const map = {
    kioubit_oauth: t('users.verifiedBy.kioubitOAuth'),
    registry_email: t('users.verifiedBy.registryEmail'),
    email: t('users.verifiedBy.registryEmail'),
    registry_pgp: t('users.verifiedBy.registryPgp'),
    pgp: t('users.verifiedBy.registryPgp'),
    admin: t('users.verifiedBy.admin')
  }
  return map[verifiedBy] || verifiedBy
}

async function loadUsers() {
  loading.value = true
  errorMessage.value = ''
  try {
    const res = await userApi.list()
    users.value = Array.isArray(res.data?.users) ? res.data.users : []
  } catch (err) {
    errorMessage.value = err.message || t('users.loadFailed')
  } finally {
    loading.value = false
  }
}

function openEditDialog(u) {
  editDialog.user = u
  editDialog.error = ''
  editDialog.saving = false
  editForm.username = u.username || ''
  editForm.email = u.email || ''
  editForm.role = u.role || 'user'
  editForm.emailVerified = Boolean(u.emailVerified)
  editForm.oldPassword = ''
  editForm.newPassword = ''
  editDialog.open = true
}

function resetEditDialog() {
  if (editDialog.saving) return
  editDialog.open = false
  editDialog.user = null
  editDialog.error = ''
  editForm.oldPassword = ''
  editForm.newPassword = ''
}

async function submitEditUser() {
  const target = editDialog.user
  if (!target) return

  editDialog.error = ''
  const payload = { userId: target.id }
  let hasChanges = false

  if (editForm.username && editForm.username !== target.username) {
    if (/^as/i.test(editForm.username)) {
      editDialog.error = t('users.usernameNoAsPrefix')
      return
    }
    payload.username = editForm.username
    hasChanges = true
  }
  if (siteState.smtpEnabled && !isEditingSelf.value && editForm.email && editForm.email.toLowerCase() !== (target.email || '').toLowerCase()) {
    payload.email = editForm.email
    hasChanges = true
  }
  if (editForm.role !== target.role) {
    payload.role = editForm.role
    hasChanges = true
  }
  if (siteState.smtpEnabled && editForm.emailVerified !== Boolean(target.emailVerified)) {
    payload.emailVerified = editForm.emailVerified
    hasChanges = true
  }
  if (editForm.newPassword) {
    if (isEditingSelf.value && !editForm.oldPassword) {
      editDialog.error = t('users.selfPasswordRequired')
      return
    }
    payload.newPassword = editForm.newPassword
    if (editForm.oldPassword) {
      payload.oldPassword = editForm.oldPassword
    }
    hasChanges = true
  }

  if (!hasChanges) {
    editDialog.error = t('users.noChanges')
    return
  }

  const selfTokenRevoked = isEditingSelf.value && (Boolean(payload.newPassword) || Boolean(payload.role))

  editDialog.saving = true
  try {
    await userApi.edit(payload)
    editDialog.saving = false
    resetEditDialog()
    if (selfTokenRevoked) {
      clearSession()
      pushToast(t('users.selfRevokedToast'), 'ok', 4500)
      await router.replace('/login')
      return
    }
    pushToast(t('users.updatedToast', { username: payload.username || target.username }), 'ok')
    await loadUsers()
    if (isSelf(target)) {
      await fetchCurrentUser()
    }
  } catch (err) {
    editDialog.error = err.message || t('users.updateFailed')
    editDialog.saving = false
  }
}

function openDeleteDialog(u) {
  deleteDialog.user = u
  deleteDialog.password = ''
  deleteDialog.error = ''
  deleteDialog.loading = false
  deleteDialog.open = true
}

function resetDeleteDialog() {
  if (deleteDialog.loading) return
  deleteDialog.open = false
  deleteDialog.user = null
  deleteDialog.password = ''
  deleteDialog.error = ''
}

async function executeDeleteUser() {
  const target = deleteDialog.user
  if (!target) return

  deleteDialog.loading = true
  deleteDialog.error = ''
  try {
    const payload = { userId: target.id }
    if (isDeletingSelf.value) {
      payload.password = deleteDialog.password
    }
    await userApi.destroy(payload)
    const deletedSelf = isDeletingSelf.value
    deleteDialog.loading = false
    resetDeleteDialog()
    if (deletedSelf) {
      clearSession()
      pushToast(t('users.accountDeletedToast'), 'info', 4500)
      await router.replace('/login')
      return
    }
    pushToast(t('users.deletedToast', { username: target.username }), 'ok')
    await loadUsers()
  } catch (err) {
    deleteDialog.error = err.message || t('users.deleteFailed')
    deleteDialog.loading = false
  }
}

onMounted(loadUsers)
</script>

<style scoped>
.block-gap {
  margin-bottom: 16px;
}

.filter-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 12px;
  margin-bottom: 18px;
}

.filter-search {
  flex: 1 1 260px;
  max-width: 380px;
}

.filter-role {
  width: 150px;
}

.filter-summary {
  margin-left: auto;
  padding-bottom: 9px;
  font-size: 0.84rem;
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
}

.strong-cell {
  font-weight: 500;
}

.self-tag {
  margin-left: 6px;
}

.time-cell {
  white-space: nowrap;
  font-size: 0.84rem;
}

.asn-stack {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.asn-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  font-size: 0.84rem;
}

.row-actions {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}

.btn-compact {
  min-height: 30px;
  padding: 0 10px;
  font-size: 0.8rem;
}

.dialog-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.check-row {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 0.9rem;
  cursor: pointer;
}

.form-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  padding-top: 4px;
}

.badge-warn {
  border-color: #ebd0a3;
  background-color: var(--warn-soft);
  color: var(--warn);
}
</style>

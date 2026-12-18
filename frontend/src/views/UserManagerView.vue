<!-- 本页面为管理员专属 User Manager 页面, 以列表形式展示全量用户账号、邮箱认证状态、来源及已绑定的 DN42 ASN / Maintainer / 验证方式. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>User Manager</h1>
          <p class="muted">
            View all registered accounts, email verification status, authentication origin, and bound DN42 ASNs.
          </p>
        </div>
        <button
          type="button"
          class="btn btn-secondary"
          :disabled="loading"
          @click="loadUsers"
        >
          {{ loading ? 'Refreshing...' : 'Refresh' }}
        </button>
      </div>

      <!-- 搜索与角色筛选栏 -->
      <div class="filter-bar">
        <div class="field filter-search">
          <label class="field-label" for="um-search">Search</label>
          <input
            id="um-search"
            v-model.trim="searchQuery"
            type="text"
            class="input"
            placeholder="Filter by username, email, ASN, or maintainer"
          />
        </div>
        <div class="field filter-role">
          <label class="field-label" for="um-role">Role</label>
          <select id="um-role" v-model="roleFilter" class="input">
            <option value="">All roles</option>
            <option value="admin">admin</option>
            <option value="user">user</option>
          </select>
        </div>
        <div class="filter-summary muted mono">
          {{ filteredUsers.length }} / {{ users.length }} users
        </div>
      </div>

      <div v-if="errorMessage" class="notice notice-error block-gap" role="alert">
        {{ errorMessage }}
      </div>

      <div v-if="!loading && filteredUsers.length === 0" class="empty-state">
        <p class="empty-title">No users match the current filter</p>
        <p class="muted">
          {{ users.length === 0 ? 'No user accounts exist yet.' : 'Try clearing the search query or role filter.' }}
        </p>
      </div>

      <div v-else-if="filteredUsers.length > 0" class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Username</th>
              <th>Email</th>
              <th>Email Verified</th>
              <th>Role</th>
              <th>OAuth Provider</th>
              <th>Creator</th>
              <th>ASN / Maintainer / Verified By</th>
              <th>Created At (UTC)</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="u in filteredUsers" :key="u.id">
              <td class="mono muted">#{{ u.id }}</td>
              <td class="mono strong-cell">{{ u.username }}</td>
              <td class="mono">{{ u.email || '—' }}</td>
              <td>
                <span class="badge" :class="u.emailVerified ? 'badge-ok' : 'badge-warn'">
                  {{ u.emailVerified ? 'Verified' : 'Unverified' }}
                </span>
              </td>
              <td>
                <span class="badge" :class="u.role === 'admin' ? 'badge-signal' : ''">
                  {{ u.role }}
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
            </tr>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { userApi } from '../api/user.js'

const users = ref([])
const loading = ref(false)
const errorMessage = ref('')
const searchQuery = ref('')
const roleFilter = ref('')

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
    kioubit_oauth: 'Kioubit OAuth',
    registry_email: 'Registry Email',
    registry_pgp: 'Registry PGP',
    admin: 'Admin'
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
    errorMessage.value = err.message || 'Failed to load user list'
  } finally {
    loading.value = false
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

.badge-warn {
  border-color: #ebd0a3;
  background-color: var(--warn-soft);
  color: var(--warn);
}
</style>

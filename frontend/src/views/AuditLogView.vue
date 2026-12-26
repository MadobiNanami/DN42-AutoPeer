<!-- 本页面为管理员专属审计日志页, 提供按目标类型筛选与分页检索的系统操作审计记录视图. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>Audit Log</h1>
          <p class="muted">
            Chronological record of authentication, node provisioning, peer lifecycle, and SSH deployment events.
          </p>
        </div>
        <div class="head-actions">
          <select
            v-model="auditTargetType"
            class="input audit-filter"
            aria-label="Filter by target type"
            @change="resetAuditPage"
          >
            <option value="">All target types</option>
            <option value="user">user</option>
            <option value="node">node</option>
            <option value="peer">peer</option>
            <option value="wg">wg</option>
            <option value="sshkey">sshkey</option>
            <option value="system">system</option>
          </select>
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="loadingAudit"
            @click="loadAuditLogs"
          >
            {{ loadingAudit ? 'Loading...' : 'Refresh' }}
          </button>
        </div>
      </div>

      <div v-if="auditError" class="notice notice-error block-gap" role="alert">
        {{ auditError }}
      </div>

      <div v-if="!loadingAudit && auditLogs.length === 0" class="empty-state">
        <p class="empty-title">No audit entries match this filter</p>
      </div>

      <div v-else-if="auditLogs.length > 0">
        <div class="data-table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>Time (UTC)</th>
                <th>Action</th>
                <th>Target</th>
                <th>User</th>
                <th>Result</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="entry in auditLogs" :key="entry.id">
                <td class="mono muted time-cell">{{ formatTime(entry.createdAt) }}</td>
                <td class="mono">{{ entry.action }}</td>
                <td class="mono">{{ entry.targetType }}#{{ entry.targetId }}</td>
                <td class="mono">#{{ entry.userId }}</td>
                <td>
                  <span class="badge" :class="entry.success ? 'badge-ok' : 'badge-danger'">
                    {{ entry.success ? 'OK' : 'Failed' }}
                  </span>
                </td>
                <td class="mono detail-cell">{{ entry.detail || '-' }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="pager">
          <span class="muted mono">
            Page {{ auditPage }} of {{ totalPages }} ({{ auditTotal }} total)
          </span>
          <div class="head-actions">
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              :disabled="auditPage <= 1 || loadingAudit"
              @click="changeAuditPage(auditPage - 1)"
            >
              Previous
            </button>
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              :disabled="auditPage >= totalPages || loadingAudit"
              @click="changeAuditPage(auditPage + 1)"
            >
              Next
            </button>
          </div>
        </div>
      </div>
    </section>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { systemApi } from '../api/system.js'

const loadingAudit = ref(false)
const auditError = ref('')
const auditLogs = ref([])
const auditTotal = ref(0)
const auditPage = ref(1)
const auditPageSize = 20
const auditTargetType = ref('')

const totalPages = computed(() => Math.max(1, Math.ceil(auditTotal.value / auditPageSize)))

function formatTime(iso) {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').slice(0, 19)
}

async function loadAuditLogs() {
  loadingAudit.value = true
  auditError.value = ''
  try {
    const params = { page: auditPage.value, pageSize: auditPageSize }
    if (auditTargetType.value) {
      params.targetType = auditTargetType.value
    }
    const res = await systemApi.auditLog(params)
    auditLogs.value = res.data?.logs || []
    auditTotal.value = res.data?.total || 0
  } catch (err) {
    auditError.value = err.message || 'Failed to load audit logs'
  } finally {
    loadingAudit.value = false
  }
}

function resetAuditPage() {
  auditPage.value = 1
  loadAuditLogs()
}

function changeAuditPage(nextPage) {
  auditPage.value = nextPage
  loadAuditLogs()
}

onMounted(() => {
  loadAuditLogs()
})
</script>

<style scoped>
.head-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}

.block-gap {
  margin-bottom: 16px;
}

.audit-filter {
  width: 170px;
}

.time-cell {
  white-space: nowrap;
  font-size: 0.82rem;
}

.detail-cell {
  font-size: 0.82rem;
  max-width: 340px;
  word-break: break-word;
}

.badge-danger {
  border-color: #f3c4c0;
  background-color: var(--danger-soft);
  color: var(--danger);
}

.pager {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-top: 14px;
  font-size: 0.875rem;
}

.btn-compact {
  min-height: 32px;
  padding: 0 10px;
  font-size: 0.825rem;
}

.empty-state {
  padding: 28px 0;
  border-top: 1px solid var(--line);
  border-bottom: 1px solid var(--line);
}

.empty-title {
  font-weight: 600;
}
</style>

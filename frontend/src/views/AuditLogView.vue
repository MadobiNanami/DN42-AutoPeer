<!-- 本页面为管理员专属审计日志页, 提供按目标类型筛选与分页检索的系统操作审计记录视图. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>{{ t('auditLog.title') }}</h1>
          <p class="muted">
            {{ t('auditLog.subtitle') }}
          </p>
        </div>
        <div class="head-actions">
          <select
            v-model="auditTargetType"
            class="input audit-filter"
            :aria-label="t('auditLog.filterAria')"
            @change="resetAuditPage"
          >
            <option value="">{{ t('auditLog.allTargetTypes') }}</option>
            <option value="user">{{ t('auditLog.targets.user') }}</option>
            <option value="node">{{ t('auditLog.targets.node') }}</option>
            <option value="peer">{{ t('auditLog.targets.peer') }}</option>
            <option value="wg">{{ t('auditLog.targets.wg') }}</option>
            <option value="sshkey">{{ t('auditLog.targets.sshkey') }}</option>
            <option value="system">{{ t('auditLog.targets.system') }}</option>
          </select>
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="loadingAudit"
            @click="loadAuditLogs"
          >
            {{ loadingAudit ? t('common.loading') : t('common.refresh') }}
          </button>
        </div>
      </div>

      <div v-if="auditError" class="notice notice-error block-gap" role="alert">
        {{ auditError }}
      </div>

      <div v-if="!loadingAudit && auditLogs.length === 0" class="empty-state">
        <p class="empty-title">{{ t('auditLog.emptyTitle') }}</p>
      </div>

      <div v-else-if="auditLogs.length > 0">
        <div class="data-table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>{{ t('auditLog.colTime') }}</th>
                <th>{{ t('auditLog.colAction') }}</th>
                <th>{{ t('auditLog.colTarget') }}</th>
                <th>{{ t('auditLog.colUser') }}</th>
                <th>{{ t('auditLog.colResult') }}</th>
                <th>{{ t('auditLog.colDetail') }}</th>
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
                    {{ entry.success ? t('auditLog.resultOk') : t('auditLog.resultFailed') }}
                  </span>
                </td>
                <td class="mono detail-cell">{{ entry.detail || '-' }}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="pager">
          <span class="muted mono">
            {{ t('auditLog.pagerInfo', { page: auditPage, totalPages, total: auditTotal }) }}
          </span>
          <div class="head-actions">
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              :disabled="auditPage <= 1 || loadingAudit"
              @click="changeAuditPage(auditPage - 1)"
            >
              {{ t('auditLog.previous') }}
            </button>
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              :disabled="auditPage >= totalPages || loadingAudit"
              @click="changeAuditPage(auditPage + 1)"
            >
              {{ t('auditLog.next') }}
            </button>
          </div>
        </div>
      </div>
    </section>
  </div>
</template>

<script setup>
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { systemApi } from '../api/system.js'

const { t } = useI18n()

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
    auditError.value = err.message || t('auditLog.loadFailed')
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

<!-- 本页面实现实时节点探针指标、BGP 会话/WireGuard 隧道状态监控以及受限 DN42 Looking Glass 排障工具. -->
<template>
  <div class="page-stack">
    <!-- 节点探针状态表 -->
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>{{ t('probe.title') }}</h1>
          <p class="muted">
            {{ t('probe.subtitle') }}
          </p>
        </div>
        <button
          type="button"
          class="btn btn-secondary"
          :disabled="loading"
          @click="loadTelemetry"
        >
          {{ loading ? t('common.refreshing') : t('probe.refreshTelemetry') }}
        </button>
      </div>

      <div v-if="errorMsg" class="notice notice-error block-gap" role="alert">
        {{ errorMsg }}
      </div>

      <div v-if="!loading && nodeMetrics.length === 0" class="empty-state">
        <p class="empty-title">{{ t('probe.emptyNodesTitle') }}</p>
        <p class="muted">
          {{ t('probe.emptyNodesDesc') }}
        </p>
      </div>

      <div v-else-if="nodeMetrics.length > 0" class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>{{ t('common.node') }}</th>
              <th>{{ t('probe.colReachability') }}</th>
              <th>{{ t('probe.colSshLatency') }}</th>
              <th>{{ t('probe.colLoadAverage') }}</th>
              <th>{{ t('probe.colMemory') }}</th>
              <th>{{ t('probe.colPeers') }}</th>
              <th>{{ t('probe.colUptime') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in nodeMetrics" :key="item.nodeId">
              <td>
                <div class="strong-cell">{{ item.name }}</div>
                <div class="muted sub-cell">{{ item.region }}</div>
              </td>
              <td>
                <span class="badge" :class="item.isUp ? 'badge-ok' : 'badge-danger'">
                  {{ item.isUp ? t('probe.stateUp') : t('probe.stateDown') }}
                </span>
              </td>
              <td class="mono">{{ item.isUp ? `${item.latencyMs} ms` : '-' }}</td>
              <td class="mono">
                {{ formatLoad(item) }}
              </td>
              <td class="mono">
                {{ item.memTotalMb ? `${item.memUsedMb} / ${item.memTotalMb} MB` : '-' }}
              </td>
              <td class="mono">{{ item.peerCount }} / {{ item.maxPeers }}</td>
              <td class="mono muted">{{ formatUptime(item.uptimeSec) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- BGP 会话与 WireGuard 隧道监控 -->
    <section class="section-block">
      <div class="section-head">
        <div>
          <h2>{{ t('probe.sessionTelemetryTitle') }}</h2>
          <p class="muted">
            {{ t('probe.sessionTelemetryDesc') }}
          </p>
        </div>
      </div>

      <nav class="sub-tabs" :aria-label="t('probe.telemetryViewAria')">
        <button
          type="button"
          class="sub-tab"
          :class="{ active: activeTab === 'bgp' }"
          @click="activeTab = 'bgp'"
        >
          {{ t('probe.tabBgp', { count: bgpSessions.length }) }}
        </button>
        <button
          type="button"
          class="sub-tab"
          :class="{ active: activeTab === 'wg' }"
          @click="activeTab = 'wg'"
        >
          {{ t('probe.tabWg', { count: wgTunnels.length }) }}
        </button>
      </nav>

      <!-- BGP 会话表 -->
      <div v-if="activeTab === 'bgp'">
        <div v-if="bgpSessions.length === 0" class="empty-state">
          <p class="empty-title">{{ t('probe.emptyBgpTitle') }}</p>
          <p class="muted">{{ t('probe.emptyBgpDesc') }}</p>
        </div>
        <div v-else class="data-table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>{{ t('probe.colAsnInterface') }}</th>
                <th>{{ t('common.node') }}</th>
                <th>{{ t('probe.colState') }}</th>
                <th>{{ t('probe.colImported') }}</th>
                <th>{{ t('probe.colExported') }}</th>
                <th>{{ t('probe.colSince') }}</th>
                <th>{{ t('probe.colLastError') }}</th>
                <th>{{ t('common.actions') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="s in bgpSessions" :key="s.peerId">
                <td>
                  <div class="mono strong-cell">AS{{ s.asn }}</div>
                  <div class="mono muted sub-cell">{{ s.ifName }}</div>
                </td>
                <td>
                  <div class="strong-cell">{{ resolveNodeName(s) }}</div>
                  <div v-if="resolveNodeRegion(s)" class="muted sub-cell">{{ resolveNodeRegion(s) }}</div>
                </td>
                <td>
                  <span class="badge" :class="s.isUp ? 'badge-ok' : 'badge-danger'">
                    {{ s.state || t('probe.stateUnknown') }}
                  </span>
                </td>
                <td class="mono">{{ s.imported }}</td>
                <td class="mono">{{ s.exported }}</td>
                <td class="mono muted">{{ s.since || '-' }}</td>
                <td class="mono muted">{{ s.lastError || '-' }}</td>
                <td>
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="openInspect(s)"
                  >
                    {{ t('common.inspect') }}
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- WireGuard 隧道表 -->
      <div v-else>
        <div v-if="wgTunnels.length === 0" class="empty-state">
          <p class="empty-title">{{ t('probe.emptyWgTitle') }}</p>
          <p class="muted">{{ t('probe.emptyWgDesc') }}</p>
        </div>
        <div v-else class="data-table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>{{ t('probe.colAsnInterface') }}</th>
                <th>{{ t('common.node') }}</th>
                <th>{{ t('probe.colLink') }}</th>
                <th>{{ t('probe.colLatestHandshake') }}</th>
                <th>{{ t('probe.colRxTx') }}</th>
                <th>{{ t('probe.colEndpoint') }}</th>
                <th>{{ t('common.actions') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="tItem in wgTunnels" :key="tItem.peerId">
                <td>
                  <div class="mono strong-cell">AS{{ tItem.asn }}</div>
                  <div class="mono muted sub-cell">{{ tItem.ifName }}</div>
                </td>
                <td>
                  <div class="strong-cell">{{ resolveNodeName(tItem) }}</div>
                  <div v-if="resolveNodeRegion(tItem)" class="muted sub-cell">{{ resolveNodeRegion(tItem) }}</div>
                </td>
                <td>
                  <span class="badge" :class="tItem.isUp ? 'badge-ok' : ''">
                    {{ tItem.isUp ? t('probe.linkActive') : t('probe.linkIdle') }}
                  </span>
                </td>
                <td class="mono muted">{{ formatTime(tItem.latestHandshake) }}</td>
                <td class="mono">{{ formatBytes(tItem.rxBytes) }} / {{ formatBytes(tItem.txBytes) }}</td>
                <td class="mono muted">{{ tItem.endpoint || '-' }}</td>
                <td>
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="openInspect(tItem)"
                  >
                    {{ t('common.inspect') }}
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

    <!-- 受限 Looking Glass 排障台 -->
    <section class="section-block">
      <div class="section-head">
        <div>
          <h2>{{ t('probe.lgTitle') }}</h2>
          <p class="muted">
            {{ t('probe.lgSubtitle') }}
          </p>
        </div>
      </div>

      <form class="lg-form" @submit.prevent="runLookingGlass">
        <div class="lg-grid">
          <div class="field">
            <label class="field-label" for="lg-node">{{ t('probe.lgEdgeNode') }}</label>
            <select id="lg-node" v-model.number="lgForm.nodeId" class="input" required>
              <option :value="0" disabled>{{ t('probe.selectNode') }}</option>
              <option v-for="n in nodeMetrics" :key="n.nodeId" :value="n.nodeId">
                {{ n.name }} ({{ n.region }})
              </option>
            </select>
          </div>

          <div class="field">
            <label class="field-label" for="lg-cmd">{{ t('probe.lgCommand') }}</label>
            <select id="lg-cmd" v-model="lgForm.command" class="input">
              <option value="ping">ping</option>
              <option value="traceroute">traceroute</option>
              <option value="route">{{ t('probe.lgCmdRoute') }}</option>
            </select>
          </div>

          <div class="field lg-target-field">
            <label class="field-label" for="lg-target">{{ t('probe.lgTarget') }}</label>
            <input
              id="lg-target"
              v-model.trim="lgForm.target"
              class="input mono"
              :placeholder="t('probe.lgTargetPlaceholder')"
              required
            />
          </div>

          <div class="lg-submit">
            <button type="submit" class="btn btn-primary" :disabled="lgRunning || !lgForm.nodeId">
              {{ lgRunning ? t('probe.running') : t('probe.runQuery') }}
            </button>
          </div>
        </div>
      </form>

      <div v-if="lgError" class="notice notice-error block-gap" role="alert">
        {{ lgError }}
      </div>

      <div v-if="lgResult" class="lg-output-wrap">
        <div class="code-bar">
          <span class="mono muted">{{ t('probe.executedAt', { time: formatTime(lgResult.executedAt) }) }}</span>
          <button
            type="button"
            class="btn btn-secondary btn-compact"
            @click="copyOutput"
          >
            {{ t('probe.copyOutput') }}
          </button>
        </div>
        <pre class="code-plate mono">{{ lgResult.rawOutput }}</pre>
      </div>
    </section>

    <!-- Peer 实时 BIRD / WireGuard 接口详情检视弹窗 -->
    <BaseDialog
      :model-value="Boolean(inspectTarget)"
      :title="inspectTitle"
      :subtitle="inspectSubtitle"
      max-width="980px"
      @update:model-value="handleInspectDialogChange"
    >
      <div v-if="inspectTarget" class="dialog-ops-bar">
        <button
          type="button"
          class="btn btn-secondary btn-compact"
          :disabled="inspectLoading"
          @click="fetchInspect(inspectTarget.peerId)"
        >
          {{ inspectLoading ? t('common.refreshing') : t('common.refresh') }}
        </button>
        <span v-if="inspectDetail?.executedAt" class="muted mono inspect-meta">
          {{ t('probe.executedAt', { time: formatTime(inspectDetail.executedAt) }) }}
        </span>
      </div>

      <div v-if="inspectError" class="notice notice-error block-gap" role="alert">
        {{ inspectError }}
      </div>
      <div v-else-if="inspectLoading && !inspectDetail" class="muted">
        {{ t('probe.inspectLoading') }}
      </div>

      <div v-if="inspectDetail" class="inspect-stack">
        <div class="inspect-grid">
          <div class="code-block-wrap">
            <div class="code-bar">
              <span class="mono">{{ inspectDetail.birdCommand || 'birdc show protocols all' }}</span>
              <button
                type="button"
                class="btn btn-secondary btn-compact"
                :disabled="!inspectDetail.birdOutput"
                @click="copyText(inspectDetail.birdOutput, t('probe.birdOutputCopied'))"
              >
                {{ t('common.copy') }}
              </button>
            </div>
            <pre class="code-plate mono">{{ inspectDetail.birdOutput || t('probe.noBirdOutput') }}</pre>
          </div>

          <div class="code-block-wrap">
            <div class="code-bar">
              <span class="mono">{{ inspectDetail.wgCommand || 'wg show' }}</span>
              <button
                type="button"
                class="btn btn-secondary btn-compact"
                :disabled="!inspectDetail.wgOutput"
                @click="copyText(inspectDetail.wgOutput, t('probe.wgOutputCopied'))"
              >
                {{ t('common.copy') }}
              </button>
            </div>
            <pre class="code-plate mono">{{ inspectDetail.wgOutput || t('probe.noWgOutput') }}</pre>
          </div>
        </div>

        <div v-if="inspectDetail.ipOutput" class="code-block-wrap">
          <div class="code-bar">
            <span class="mono">{{ inspectDetail.ipCommand || 'ip addr show' }}</span>
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              @click="copyText(inspectDetail.ipOutput, t('probe.ipOutputCopied'))"
            >
              {{ t('common.copy') }}
            </button>
          </div>
          <pre class="code-plate mono">{{ inspectDetail.ipOutput }}</pre>
        </div>
      </div>
    </BaseDialog>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import BaseDialog from '../components/BaseDialog.vue'
import { probeApi } from '../api/probe.js'
import { pushToast } from '../utils/toast.js'

const { t } = useI18n()

const nodeMetrics = ref([])
const bgpSessions = ref([])
const wgTunnels = ref([])
const loading = ref(false)
const errorMsg = ref('')
const activeTab = ref('bgp')

const nodeById = computed(() => {
  const map = new Map()
  for (const item of nodeMetrics.value) {
    map.set(item.nodeId, item)
  }
  return map
})

function resolveNodeName(entry) {
  if (entry.nodeName) return entry.nodeName
  const matched = nodeById.value.get(entry.nodeId)
  if (matched?.name) return matched.name
  return entry.nodeId ? t('probe.nodeFallback', { id: entry.nodeId }) : '-'
}

function resolveNodeRegion(entry) {
  if (entry.nodeRegion) return entry.nodeRegion
  const matched = nodeById.value.get(entry.nodeId)
  return matched?.region || ''
}

const lgForm = reactive({
  nodeId: 0,
  command: 'ping',
  target: ''
})
const lgRunning = ref(false)
const lgError = ref('')
const lgResult = ref(null)

const inspectTarget = ref(null)
const inspectLoading = ref(false)
const inspectError = ref('')
const inspectDetail = ref(null)
let inspectRequestSeq = 0

const inspectTitle = computed(() => {
  if (!inspectTarget.value) return ''
  return t('probe.inspectTitle', { asn: inspectTarget.value.asn, ifName: inspectTarget.value.ifName })
})

const inspectSubtitle = computed(() => {
  if (!inspectTarget.value) return ''
  const name = resolveNodeName(inspectTarget.value)
  const region = resolveNodeRegion(inspectTarget.value)
  const nodeLabel = region ? `${name} (${region})` : name
  return t('probe.inspectSubtitle', { node: nodeLabel })
})

function formatLoad(item) {
  if (!item.isUp || item.load1 === undefined) return '-'
  return `${Number(item.load1).toFixed(2)} / ${Number(item.load5 || 0).toFixed(2)} / ${Number(item.load15 || 0).toFixed(2)}`
}

function formatUptime(sec) {
  if (!sec || sec <= 0) return '-'
  const days = Math.floor(sec / 86400)
  const hours = Math.floor((sec % 86400) / 3600)
  if (days > 0) return `${days}d ${hours}h`
  const mins = Math.floor((sec % 3600) / 60)
  return `${hours}h ${mins}m`
}

function formatBytes(bytes) {
  const num = Number(bytes || 0)
  if (num < 1024) return `${num} B`
  const units = ['KB', 'MB', 'GB', 'TB']
  let val = num / 1024
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val.toFixed(1)} ${units[idx]}`
}

function formatTime(iso) {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}

// 并行拉取节点、BGP 会话与 WireGuard 隧道探针数据.
async function loadTelemetry() {
  loading.value = true
  errorMsg.value = ''
  try {
    const [nodesRes, peersRes, wgRes] = await Promise.all([
      probeApi.nodes(),
      probeApi.peers(),
      probeApi.wireguard()
    ])
    nodeMetrics.value = nodesRes.data?.metrics || []
    bgpSessions.value = peersRes.data?.bgpSessions || []
    wgTunnels.value = wgRes.data?.wgTunnels || []

    if (!lgForm.nodeId && nodeMetrics.value.length > 0) {
      lgForm.nodeId = nodeMetrics.value[0].nodeId
    }
  } catch (err) {
    errorMsg.value = err.message || t('probe.loadFailed')
  } finally {
    loading.value = false
  }
}

async function runLookingGlass() {
  lgRunning.value = true
  lgError.value = ''
  lgResult.value = null
  try {
    const res = await probeApi.lookingGlass({
      nodeId: Number(lgForm.nodeId),
      command: lgForm.command,
      target: lgForm.target
    })
    lgResult.value = res.data
    pushToast(t('probe.lgCompletedToast'), 'ok')
  } catch (err) {
    lgError.value = err.message || t('probe.lgFailed')
  } finally {
    lgRunning.value = false
  }
}

async function copyOutput() {
  if (!lgResult.value?.rawOutput) return
  await copyText(lgResult.value.rawOutput, t('probe.outputCopied'))
}

async function copyText(text, successMsg) {
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
    pushToast(successMsg || t('common.copied'), 'ok')
  } catch {
    pushToast(t('common.clipboardCopyFailed'), 'error')
  }
}

// 打开目标 Peer 的实时 BIRD / WireGuard 检视弹窗并拉取最新命令输出.
async function openInspect(entry) {
  inspectTarget.value = entry
  inspectDetail.value = null
  inspectError.value = ''
  await fetchInspect(entry.peerId)
}

async function fetchInspect(peerId) {
  const seq = ++inspectRequestSeq
  inspectLoading.value = true
  inspectError.value = ''
  try {
    const res = await probeApi.inspect(peerId)
    if (seq !== inspectRequestSeq) return
    inspectDetail.value = res.data || null
  } catch (err) {
    if (seq !== inspectRequestSeq) return
    inspectError.value = err.message || t('probe.inspectFailed')
  } finally {
    if (seq === inspectRequestSeq) {
      inspectLoading.value = false
    }
  }
}

function handleInspectDialogChange(open) {
  if (!open) {
    inspectRequestSeq += 1
    inspectTarget.value = null
    inspectDetail.value = null
    inspectError.value = ''
    inspectLoading.value = false
  }
}

onMounted(loadTelemetry)
</script>

<style scoped>
.block-gap {
  margin-bottom: 16px;
}

.strong-cell {
  font-weight: 600;
}

.sub-cell {
  font-size: 0.8125rem;
}

.badge-danger {
  border-color: #f3c4c0;
  background-color: var(--danger-soft);
  color: var(--danger);
}

.empty-state {
  padding: 28px 0;
  border-top: 1px solid var(--line);
  border-bottom: 1px solid var(--line);
}

.empty-title {
  font-weight: 600;
  margin-bottom: 4px;
}

.sub-tabs {
  display: flex;
  gap: 4px;
  border-bottom: 1px solid var(--line);
  margin-bottom: 16px;
}

.sub-tab {
  padding: 8px 14px;
  background: none;
  border: none;
  border-bottom: 2px solid transparent;
  color: var(--muted);
  font-weight: 500;
  cursor: pointer;
}

.sub-tab.active {
  color: var(--signal);
  border-bottom-color: var(--signal);
}

.lg-form {
  margin-bottom: 16px;
}

.lg-grid {
  display: grid;
  grid-template-columns: 200px 160px 1fr auto;
  gap: 12px;
  align-items: end;
}

.lg-output-wrap {
  border: 1px solid var(--line);
  border-radius: var(--radius);
  overflow: hidden;
}

.code-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 12px;
  background-color: var(--paper);
  border-bottom: 1px solid var(--line);
  font-size: 0.825rem;
}

.code-plate {
  margin: 0;
  padding: 14px;
  background-color: var(--plate);
  color: var(--plate-text);
  font-size: 0.82rem;
  line-height: 1.5;
  overflow-x: auto;
  white-space: pre-wrap;
}

.btn-compact {
  min-height: 32px;
  padding: 0 10px;
  font-size: 0.825rem;
}

.dialog-ops-bar {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 16px;
}

.inspect-meta {
  font-size: 0.82rem;
}

.inspect-stack {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.inspect-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

.code-block-wrap {
  border: 1px solid var(--line);
  border-radius: var(--radius);
  overflow: hidden;
  display: flex;
  flex-direction: column;
}

.code-block-wrap .code-plate {
  flex: 1;
}

@media (max-width: 820px) {
  .lg-grid,
  .inspect-grid {
    grid-template-columns: 1fr;
  }
}
</style>

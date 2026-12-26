<!-- 本页面实现实时节点探针指标、BGP 会话/WireGuard 隧道状态监控以及受限 DN42 Looking Glass 排障工具. -->
<template>
  <div class="page-stack">
    <!-- 节点探针状态表 -->
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>Probe and Looking Glass</h1>
          <p class="muted">
            Live node reachability, BGP session counters, WireGuard handshakes, and DN42 network diagnostics.
          </p>
        </div>
        <button
          type="button"
          class="btn btn-secondary"
          :disabled="loading"
          @click="loadTelemetry"
        >
          {{ loading ? 'Refreshing...' : 'Refresh telemetry' }}
        </button>
      </div>

      <div v-if="errorMsg" class="notice notice-error block-gap" role="alert">
        {{ errorMsg }}
      </div>

      <div v-if="!loading && nodeMetrics.length === 0" class="empty-state">
        <p class="empty-title">No node telemetry available</p>
        <p class="muted">
          Add an online edge node and wait for the probe cycle to record live health snapshots.
        </p>
      </div>

      <div v-else-if="nodeMetrics.length > 0" class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Node</th>
              <th>Reachability</th>
              <th>SSH latency</th>
              <th>Load average</th>
              <th>Memory</th>
              <th>Peers</th>
              <th>Uptime</th>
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
                  {{ item.isUp ? 'Up' : 'Down' }}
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
          <h2>Session telemetry</h2>
          <p class="muted">
            Scoped to your peers (or all peers for administrators).
          </p>
        </div>
      </div>

      <nav class="sub-tabs" aria-label="Telemetry view">
        <button
          type="button"
          class="sub-tab"
          :class="{ active: activeTab === 'bgp' }"
          @click="activeTab = 'bgp'"
        >
          BGP sessions ({{ bgpSessions.length }})
        </button>
        <button
          type="button"
          class="sub-tab"
          :class="{ active: activeTab === 'wg' }"
          @click="activeTab = 'wg'"
        >
          WireGuard tunnels ({{ wgTunnels.length }})
        </button>
      </nav>

      <!-- BGP 会话表 -->
      <div v-if="activeTab === 'bgp'">
        <div v-if="bgpSessions.length === 0" class="empty-state">
          <p class="empty-title">No BGP sessions recorded</p>
          <p class="muted">Create a peer to inspect BIRD 2 protocol state and prefix counts here.</p>
        </div>
        <div v-else class="data-table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>ASN / Interface</th>
                <th>Node</th>
                <th>State</th>
                <th>Imported</th>
                <th>Exported</th>
                <th>Since</th>
                <th>Last error</th>
                <th>Actions</th>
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
                    {{ s.state || 'Unknown' }}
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
                    Inspect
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
          <p class="empty-title">No WireGuard tunnels recorded</p>
          <p class="muted">Handshake timestamps and traffic counters appear after the probe polls your edge nodes.</p>
        </div>
        <div v-else class="data-table-wrap">
          <table class="data-table">
            <thead>
              <tr>
                <th>ASN / Interface</th>
                <th>Node</th>
                <th>Link</th>
                <th>Latest handshake</th>
                <th>RX / TX</th>
                <th>Endpoint</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="t in wgTunnels" :key="t.peerId">
                <td>
                  <div class="mono strong-cell">AS{{ t.asn }}</div>
                  <div class="mono muted sub-cell">{{ t.ifName }}</div>
                </td>
                <td>
                  <div class="strong-cell">{{ resolveNodeName(t) }}</div>
                  <div v-if="resolveNodeRegion(t)" class="muted sub-cell">{{ resolveNodeRegion(t) }}</div>
                </td>
                <td>
                  <span class="badge" :class="t.isUp ? 'badge-ok' : ''">
                    {{ t.isUp ? 'Active' : 'Idle' }}
                  </span>
                </td>
                <td class="mono muted">{{ formatTime(t.latestHandshake) }}</td>
                <td class="mono">{{ formatBytes(t.rxBytes) }} / {{ formatBytes(t.txBytes) }}</td>
                <td class="mono muted">{{ t.endpoint || '-' }}</td>
                <td>
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="openInspect(t)"
                  >
                    Inspect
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
          <h2>Looking Glass</h2>
          <p class="muted">
            Run restricted ping, traceroute, or BIRD route lookups from an edge node toward DN42 targets only.
          </p>
        </div>
      </div>

      <form class="lg-form" @submit.prevent="runLookingGlass">
        <div class="lg-grid">
          <div class="field">
            <label class="field-label" for="lg-node">Edge node</label>
            <select id="lg-node" v-model.number="lgForm.nodeId" class="input" required>
              <option :value="0" disabled>Select a node</option>
              <option v-for="n in nodeMetrics" :key="n.nodeId" :value="n.nodeId">
                {{ n.name }} ({{ n.region }})
              </option>
            </select>
          </div>

          <div class="field">
            <label class="field-label" for="lg-cmd">Command</label>
            <select id="lg-cmd" v-model="lgForm.command" class="input">
              <option value="ping">ping</option>
              <option value="traceroute">traceroute</option>
              <option value="route">route (BIRD 2)</option>
            </select>
          </div>

          <div class="field lg-target-field">
            <label class="field-label" for="lg-target">DN42 target</label>
            <input
              id="lg-target"
              v-model.trim="lgForm.target"
              class="input mono"
              placeholder="172.22.0.1 or fd42::/48"
              required
            />
          </div>

          <div class="lg-submit">
            <button type="submit" class="btn btn-primary" :disabled="lgRunning || !lgForm.nodeId">
              {{ lgRunning ? 'Running...' : 'Run query' }}
            </button>
          </div>
        </div>
      </form>

      <div v-if="lgError" class="notice notice-error block-gap" role="alert">
        {{ lgError }}
      </div>

      <div v-if="lgResult" class="lg-output-wrap">
        <div class="code-bar">
          <span class="mono muted">Executed at {{ formatTime(lgResult.executedAt) }}</span>
          <button
            type="button"
            class="btn btn-secondary btn-compact"
            @click="copyOutput"
          >
            Copy output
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
          {{ inspectLoading ? 'Refreshing...' : 'Refresh' }}
        </button>
        <span v-if="inspectDetail?.executedAt" class="muted mono inspect-meta">
          Executed at {{ formatTime(inspectDetail.executedAt) }}
        </span>
      </div>

      <div v-if="inspectError" class="notice notice-error block-gap" role="alert">
        {{ inspectError }}
      </div>
      <div v-else-if="inspectLoading && !inspectDetail" class="muted">
        Running BIRD 2 and WireGuard inspection commands on the edge node...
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
                @click="copyText(inspectDetail.birdOutput, 'BIRD output copied')"
              >
                Copy
              </button>
            </div>
            <pre class="code-plate mono">{{ inspectDetail.birdOutput || 'No matching BIRD 2 protocol output.' }}</pre>
          </div>

          <div class="code-block-wrap">
            <div class="code-bar">
              <span class="mono">{{ inspectDetail.wgCommand || 'wg show' }}</span>
              <button
                type="button"
                class="btn btn-secondary btn-compact"
                :disabled="!inspectDetail.wgOutput"
                @click="copyText(inspectDetail.wgOutput, 'WireGuard output copied')"
              >
                Copy
              </button>
            </div>
            <pre class="code-plate mono">{{ inspectDetail.wgOutput || 'Interface is down or has no WireGuard output.' }}</pre>
          </div>
        </div>

        <div v-if="inspectDetail.ipOutput" class="code-block-wrap">
          <div class="code-bar">
            <span class="mono">{{ inspectDetail.ipCommand || 'ip addr show' }}</span>
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              @click="copyText(inspectDetail.ipOutput, 'Interface output copied')"
            >
              Copy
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
import BaseDialog from '../components/BaseDialog.vue'
import { probeApi } from '../api/probe.js'
import { pushToast } from '../utils/toast.js'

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
  return entry.nodeId ? `Node #${entry.nodeId}` : '-'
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
  return `Inspect AS${inspectTarget.value.asn} (${inspectTarget.value.ifName})`
})

const inspectSubtitle = computed(() => {
  if (!inspectTarget.value) return ''
  const name = resolveNodeName(inspectTarget.value)
  const region = resolveNodeRegion(inspectTarget.value)
  const nodeLabel = region ? `${name} (${region})` : name
  return `Live BIRD 2 protocol and WireGuard interface status on ${nodeLabel}.`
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
    errorMsg.value = err.message || 'Failed to load telemetry'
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
    pushToast('Query completed', 'ok')
  } catch (err) {
    lgError.value = err.message || 'Looking Glass query failed'
  } finally {
    lgRunning.value = false
  }
}

async function copyOutput() {
  if (!lgResult.value?.rawOutput) return
  await copyText(lgResult.value.rawOutput, 'Output copied')
}

async function copyText(text, successMsg) {
  if (!text) return
  try {
    await navigator.clipboard.writeText(text)
    pushToast(successMsg || 'Copied', 'ok')
  } catch {
    pushToast('Clipboard copy failed', 'error')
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
    inspectError.value = err.message || 'Failed to inspect peer on edge node'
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

<!-- 本页面展示边缘路由节点台账与接入参数详情, 并为管理员提供节点增删改、SSH 探针与 BIRD 2 原子初始化操作. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>Edge nodes</h1>
          <p class="muted">
            DN42 routing nodes available for WireGuard and BGP peering.
          </p>
        </div>
        <div class="head-actions">
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="loading"
            @click="loadNodes"
          >
            {{ loading ? 'Refreshing...' : 'Refresh' }}
          </button>
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-primary"
            @click="openAddForm"
          >
            Add node
          </button>
        </div>
      </div>

      <div v-if="errorMessage" class="notice notice-error block-gap" role="alert">
        {{ errorMessage }}
      </div>

      <div v-if="!loading && nodes.length === 0" class="empty-state">
        <p class="empty-title">No edge nodes configured</p>
        <p class="muted">
          {{
            isAdmin
              ? 'Add your first edge router using a managed SSH key to initialize BIRD 2 and accept peers.'
              : 'No peering nodes are published yet. Contact the network administrator.'
          }}
        </p>
      </div>

      <div v-else-if="nodes.length > 0" class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Node</th>
              <th>Region</th>
              <th v-if="isAdmin">System</th>
              <th>DN42 ASN</th>
              <th>Capacity</th>
              <th>BIRD 2</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="node in nodes" :key="node.id">
              <td class="mono strong-cell">{{ node.name }}</td>
              <td class="mono">{{ node.region }}</td>
              <td v-if="isAdmin">
                <template v-if="node.systemInfo && (node.systemInfo.osDistro || node.systemInfo.kernelVersion)">
                  <div class="sys-distro">{{ node.systemInfo.osDistro || 'Linux' }}</div>
                  <div class="sys-meta">
                    <span class="badge badge-signal">{{ node.systemInfo.initSystem || 'unknown' }}</span>
                    <span class="mono muted">{{ node.systemInfo.kernelVersion }}</span>
                  </div>
                </template>
                <span v-else class="muted">Not probed</span>
              </td>
              <td class="mono">AS{{ node.dn42Asn }}</td>
              <td class="mono">{{ node.peerCount }} / {{ node.maxPeers }}</td>
              <td>
                <span class="badge" :class="node.birdInitialized ? 'badge-ok' : ''">
                  {{ node.birdInitialized ? 'Initialized' : 'Pending' }}
                </span>
              </td>
              <td>
                <span class="badge" :class="statusBadgeClass(node.status)">
                  {{ node.status }}
                </span>
              </td>
              <td>
                <div class="row-actions">
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="inspectNode(node.id)"
                  >
                    Inspect
                  </button>
                  <button
                    v-if="isAdmin"
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="openEditForm(node.id)"
                  >
                    Edit
                  </button>
                  <button
                    v-if="isAdmin"
                    type="button"
                    class="btn btn-ghost-danger"
                    @click="openDeleteConfirm(node)"
                  >
                    Delete
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- 新增边缘节点三步向导弹出对话框 -->
    <BaseDialog
      v-model="addWizardVisible"
      title="Add edge node"
      subtitle="Verify SSH reachability, configure or import DN42 BIRD settings, and initialize the edge router."
      max-width="880px"
      @close="closeAddWizard"
    >
      <NodeAddWizard
        v-if="addWizardVisible"
        @node-created="handleWizardNodeCreated"
        @finished="handleWizardFinished"
        @cancel="closeAddWizard"
      />
    </BaseDialog>

    <!-- 编辑边缘节点弹出对话框 -->
    <BaseDialog
      v-model="formVisible"
      :title="editingNode ? `Edit node: ${editingNode.name}` : 'Edit edge node'"
      subtitle="SSH connections use public-key authentication only. Select a managed key configured in SSH Key Configuration."
      max-width="880px"
      @close="closeForm"
    >
      <NodeFormPanel
        v-if="formVisible && editingNode"
        :key="editingNode.id"
        :initial-node="editingNode"
        in-dialog
        @saved="handleFormSaved"
        @cancel="closeForm"
      />
    </BaseDialog>

    <!-- 节点接入详情与管理员 SSH / BIRD 2 运维弹出对话框 -->
    <BaseDialog
      :model-value="Boolean(selectedNode)"
      :title="selectedNode ? `Node details: ${selectedNode.name}` : ''"
      subtitle="BGP and WireGuard peering parameters (private keys are never returned)."
      max-width="880px"
      @update:model-value="handleInspectDialogChange"
    >
      <template v-if="selectedNode">
        <div v-if="isAdmin" class="dialog-ops-bar">
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="testingSsh"
            @click="runTestSsh(selectedNode.id)"
          >
            {{ testingSsh ? 'Testing SSH...' : 'Test SSH' }}
          </button>
          <button
            type="button"
            class="btn btn-primary"
            :disabled="initializingBird"
            @click="runInitBird(selectedNode.id)"
          >
            {{ initializingBird ? 'Initializing BIRD 2...' : 'Initialize BIRD 2' }}
          </button>
        </div>

        <div v-if="opOutput" class="notice block-gap" :class="opError ? 'notice-error' : 'notice-ok'">
          <div class="op-title">{{ opTitle }}</div>
          <pre class="mono op-pre">{{ opOutput }}</pre>
        </div>

        <dl class="kv-list">
          <div class="kv-row">
            <dt>DN42 ASN / Router ID</dt>
            <dd class="mono">AS{{ selectedNode.dn42Asn }} / {{ selectedNode.routerId }}</dd>
          </div>
          <div class="kv-row">
            <dt>Default public address</dt>
            <dd class="mono">{{ selectedNode.defaultPublicAddress || '—' }}</dd>
          </div>
          <div class="kv-row">
            <dt>Public IPv4 / IPv6 addresses</dt>
            <dd class="mono">
              {{ [selectedNode.publicIpv4, selectedNode.publicIpv6].filter(Boolean).join(', ') || '—' }}
            </dd>
          </div>
          <div class="kv-row">
            <dt>Local DN42 addresses</dt>
            <dd class="mono">{{ selectedNode.localDn42Ipv4 }} , {{ selectedNode.localDn42Ipv6 }}</dd>
          </div>
          <div class="kv-row">
            <dt>Link-Local IPv6</dt>
            <dd class="mono">{{ selectedNode.localLinkLocal }}</dd>
          </div>
          <div class="kv-row">
            <dt>WireGuard public key</dt>
            <dd class="mono break-all">{{ selectedNode.wgPubKey }}</dd>
          </div>
          <div class="kv-row">
            <dt>WireGuard port pool</dt>
            <dd class="mono">{{ selectedNode.portRangeStart }} – {{ selectedNode.portRangeEnd }}</dd>
          </div>
          <template v-if="isAdmin">
            <div class="kv-row">
              <dt>SSH target</dt>
              <dd class="mono">
                {{ selectedNode.sshUser }}@{{ selectedNode.sshHost }}:{{ selectedNode.sshPort }}
                <span v-if="selectedNode.sshKeyAlgo">({{ selectedNode.sshKeyAlgo }})</span>
                <span v-else class="badge">No SSH key</span>
              </dd>
            </div>
            <div class="kv-row">
              <dt>SSH public key</dt>
              <dd v-if="selectedNode.sshPublicKey" class="mono break-all">{{ selectedNode.sshPublicKey }}</dd>
              <dd v-else class="muted">Not configured. Edit this node to assign a managed SSH key.</dd>
            </div>
            <div class="kv-row">
              <dt>Announced DN42 CIDRs</dt>
              <dd class="mono">
                {{ [...(selectedNode.dn42OwnNetsV4 || []), ...(selectedNode.dn42OwnNetsV6 || [])].join(', ') || '—' }}
              </dd>
            </div>
            <div class="kv-row">
              <dt>Protected intranet CIDRs</dt>
              <dd class="mono">
                {{ [...(selectedNode.intraNetsV4 || []), ...(selectedNode.intraNetsV6 || [])].join(', ') || 'None' }}
              </dd>
            </div>
            <div class="kv-row">
              <dt>RPKI RTR servers</dt>
              <dd class="mono">
                {{ (selectedNode.rpkiServers || []).join(', ') || 'System defaults' }}
              </dd>
            </div>
          </template>
        </dl>

        <!-- 管理员专属: 节点操作系统、内核、Init System 与硬件规格信息 -->
        <div v-if="isAdmin" class="sys-profile">
          <div class="sys-profile-head">
            <h3>Host system profile</h3>
            <span v-if="selectedNode.systemInfo?.collectedAt" class="mono muted sys-time">
              Probed {{ formatTime(selectedNode.systemInfo.collectedAt) }}
            </span>
          </div>

          <div
            v-if="!selectedNode.systemInfo || (!selectedNode.systemInfo.osDistro && !selectedNode.systemInfo.kernelVersion)"
            class="notice"
          >
            Host system information has not been collected yet. Click Test SSH above to probe distribution, kernel, init system, and hardware specs.
          </div>

          <dl v-else class="kv-list">
            <div class="kv-row">
              <dt>OS distribution</dt>
              <dd>
                <span>{{ selectedNode.systemInfo.osDistro || '-' }}</span>
                <span v-if="selectedNode.systemInfo.architecture" class="mono muted arch-tag">
                  ({{ selectedNode.systemInfo.architecture }})
                </span>
              </dd>
            </div>
            <div class="kv-row">
              <dt>Kernel version</dt>
              <dd class="mono">{{ selectedNode.systemInfo.kernelVersion || '-' }}</dd>
            </div>
            <div class="kv-row">
              <dt>Init system</dt>
              <dd class="init-row">
                <span class="badge badge-signal">{{ selectedNode.systemInfo.initSystem || 'unknown' }}</span>
                <span class="mono muted">
                  BIRD service: {{ selectedNode.systemInfo.birdService || 'bird' }}
                </span>
              </dd>
            </div>
            <div class="kv-row">
              <dt>CPU</dt>
              <dd class="mono">
                {{ formatCpu(selectedNode.systemInfo) }}
              </dd>
            </div>
            <div class="kv-row">
              <dt>Memory / Root disk</dt>
              <dd class="mono">
                {{ formatMemoryDisk(selectedNode.systemInfo) }}
              </dd>
            </div>
            <div class="kv-row">
              <dt>BIRD / WireGuard</dt>
              <dd class="mono sub-lines">
                <div>{{ selectedNode.systemInfo.birdVersion || 'BIRD version not detected' }}</div>
                <div>{{ selectedNode.systemInfo.wgVersion || 'WireGuard tools not detected' }}</div>
              </dd>
            </div>
          </dl>
        </div>
      </template>
    </BaseDialog>

    <!-- 删除节点二次确认对话框 -->
    <ConfirmDialog
      v-model="deleteDialog.open"
      :title="deleteDialog.node ? `Delete node ${deleteDialog.node.name}` : 'Delete node'"
      :message="deleteDialog.node ? `Permanently delete edge node ${deleteDialog.node.name} (${deleteDialog.node.region}) and its local BIRD configuration mirror? Managed SSH keys remain stored in SSH Key Configuration.` : ''"
      confirm-text="Delete node"
      loading-text="Deleting..."
      variant="danger"
      :loading="deleteDialog.loading"
      :error="deleteDialog.error"
      @confirm="executeDeleteNode"
      @cancel="resetDeleteDialog"
    />
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import BaseDialog from '../components/BaseDialog.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import NodeAddWizard from '../components/NodeAddWizard.vue'
import NodeFormPanel from '../components/NodeFormPanel.vue'
import { nodesApi } from '../api/nodes.js'
import { isAdmin } from '../utils/auth.js'
import { pushToast } from '../utils/toast.js'

const nodes = ref([])
const loading = ref(false)
const errorMessage = ref('')
const selectedNode = ref(null)

const addWizardVisible = ref(false)
const wizardCreatedNodeId = ref(0)
const formVisible = ref(false)
const editingNode = ref(null)

const deleteDialog = reactive({
  open: false,
  node: null,
  loading: false,
  error: ''
})

const testingSsh = ref(false)
const initializingBird = ref(false)
const opTitle = ref('')
const opOutput = ref('')
const opError = ref(false)

onMounted(() => {
  loadNodes()
})

// 返回节点状态对应的标签样式类.
function statusBadgeClass(status) {
  if (status === 'online') return 'badge-ok'
  if (status === 'maintenance') return 'badge-signal'
  return ''
}

function formatTime(iso) {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}

function formatCpu(info) {
  const model = info?.cpuModel || ''
  const cores = Number(info?.cpuCores || 0)
  if (model && cores > 0) return `${model} (${cores} vCPU)`
  if (model) return model
  if (cores > 0) return `${cores} vCPU`
  return '-'
}

function formatMemoryDisk(info) {
  const mem = Number(info?.memoryTotalMb || 0)
  const disk = Number(info?.diskTotalGb || 0)
  const memStr = mem > 0 ? (mem >= 1024 ? `${(mem / 1024).toFixed(1)} GB RAM (${mem} MB)` : `${mem} MB RAM`) : 'RAM unknown'
  const diskStr = disk > 0 ? `${disk} GB root disk` : 'Disk unknown'
  return `${memStr} / ${diskStr}`
}

// 加载全部边缘节点公开列表.
async function loadNodes() {
  loading.value = true
  errorMessage.value = ''
  try {
    const res = await nodesApi.list()
    nodes.value = Array.isArray(res.data?.nodes) ? res.data.nodes : []
  } catch (err) {
    errorMessage.value = err.message || 'Failed to load edge nodes'
  } finally {
    loading.value = false
  }
}

// 查询并弹出指定节点的详细接入参数对话框.
async function inspectNode(nodeId) {
  opOutput.value = ''
  try {
    const res = await nodesApi.getInfo(nodeId)
    selectedNode.value = res.data?.nodeInfo || null
  } catch (err) {
    pushToast(err.message || 'Failed to load node details', 'error')
  }
}

function handleInspectDialogChange(open) {
  if (!open) {
    selectedNode.value = null
    opOutput.value = ''
    opTitle.value = ''
    opError.value = false
  }
}

// 打开三步式新增节点向导对话框.
function openAddForm() {
  wizardCreatedNodeId.value = 0
  addWizardVisible.value = true
}

function handleWizardNodeCreated(nodeId) {
  wizardCreatedNodeId.value = nodeId || 0
}

async function closeAddWizard() {
  const hadCreated = wizardCreatedNodeId.value > 0
  addWizardVisible.value = false
  wizardCreatedNodeId.value = 0
  if (hadCreated) {
    await loadNodes()
  }
}

async function handleWizardFinished() {
  addWizardVisible.value = false
  wizardCreatedNodeId.value = 0
  await loadNodes()
}

// 加载节点完整信息并打开编辑表单.
async function openEditForm(nodeId) {
  try {
    const res = await nodesApi.getInfo(nodeId)
    editingNode.value = res.data?.nodeInfo || null
    formVisible.value = true
  } catch (err) {
    pushToast(err.message || 'Failed to load node for editing', 'error')
  }
}

// 关闭编辑表单.
function closeForm() {
  formVisible.value = false
  editingNode.value = null
}

// 保存节点编辑后刷新列表, 若触发了 BIRD 同步结果则在详情弹窗中展示.
async function handleFormSaved(saveData) {
  closeForm()
  await loadNodes()
  const targetId = saveData?.nodeId || selectedNode.value?.id
  if (targetId && (saveData?.birdSyncError || saveData?.birdSynced || selectedNode.value)) {
    await inspectNode(targetId)
    if (saveData?.birdSyncError) {
      opTitle.value = 'BIRD 2 config sync failed (rolled back)'
      opOutput.value = saveData.birdSyncError
      opError.value = true
    } else if (saveData?.birdSynced) {
      const files = Array.isArray(saveData.updatedFiles) ? saveData.updatedFiles.join(', ') : ''
      opTitle.value = 'BIRD 2 configuration synced'
      opOutput.value = `Updated files: ${files || 'none'}\nPre-check: ${saveData.birdCheckOutput || 'passed'}`
      opError.value = false
    }
  }
}

// 执行仅公钥认证的 SSH 连通性与环境探针测试.
async function runTestSsh(nodeId) {
  testingSsh.value = true
  opOutput.value = ''
  opError.value = false
  try {
    const res = await nodesApi.testSsh(nodeId)
    const d = res.data || {}
    const si = d.systemInfo
    const lines = [
      `BIRD: ${d.birdVersion}`,
      `WireGuard installed: ${d.wgInstalled}`,
      `/etc/bird writable: ${d.birdDirWritable}`,
      `Latency: ${d.latencyMs} ms`
    ]
    if (si) {
      lines.push(`OS: ${si.osDistro || '-'} (${si.kernelVersion || '-'})`)
      lines.push(`Init system: ${si.initSystem || 'unknown'} (BIRD service: ${si.birdService || 'bird'})`)
      if (selectedNode.value && selectedNode.value.id === nodeId) {
        selectedNode.value = { ...selectedNode.value, systemInfo: si }
      }
      await loadNodes()
    }
    opTitle.value = 'SSH connectivity test passed'
    opOutput.value = lines.join('\n')
    pushToast('SSH connectivity verified', 'ok')
  } catch (err) {
    opTitle.value = 'SSH connectivity test failed'
    opOutput.value = err.message || 'SSH connection failed'
    opError.value = true
  } finally {
    testingSsh.value = false
  }
}

// 执行节点 BIRD 2 模板原子渲染、备份、预检与热重载.
async function runInitBird(nodeId) {
  initializingBird.value = true
  opOutput.value = ''
  opError.value = false
  try {
    const res = await nodesApi.initBird(nodeId, true)
    const d = res.data || {}
    opTitle.value = 'BIRD 2 initialized'
    opOutput.value = `Backup path: ${d.backupPath || 'none (fresh install)'}\nPre-check: ${d.birdCheckOutput || 'passed'}`
    pushToast('BIRD 2 initialized', 'ok')
    await loadNodes()
    await inspectNode(nodeId)
  } catch (err) {
    opTitle.value = 'BIRD 2 initialization failed (rolled back)'
    opOutput.value = err.message || 'BIRD initialization failed'
    opError.value = true
  } finally {
    initializingBird.value = false
  }
}

function openDeleteConfirm(node) {
  deleteDialog.node = node
  deleteDialog.error = ''
  deleteDialog.loading = false
  deleteDialog.open = true
}

function resetDeleteDialog() {
  if (deleteDialog.loading) return
  deleteDialog.open = false
  deleteDialog.node = null
  deleteDialog.error = ''
}

// 删除节点记录并清理其本地 BIRD 镜像.
async function executeDeleteNode() {
  const target = deleteDialog.node
  if (!target) return
  deleteDialog.loading = true
  deleteDialog.error = ''
  try {
    await nodesApi.remove(target.id)
    if (selectedNode.value?.id === target.id) {
      selectedNode.value = null
    }
    pushToast('Node deleted', 'ok')
    await loadNodes()
    deleteDialog.loading = false
    resetDeleteDialog()
  } catch (err) {
    deleteDialog.error = err.message || 'Failed to delete node'
    deleteDialog.loading = false
  }
}
</script>

<style scoped>
.block-gap {
  margin-bottom: 18px;
}

.head-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.dialog-ops-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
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
}

.strong-cell {
  font-weight: 500;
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

.op-title {
  font-weight: 600;
  margin-bottom: 6px;
}

.op-pre {
  margin: 0;
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 0.82rem;
}

.kv-list {
  margin: 0;
  border-top: 1px solid var(--line-strong);
  border-bottom: 1px solid var(--line);
}

.kv-row {
  display: grid;
  grid-template-columns: 200px 1fr;
  gap: 16px;
  padding: 11px 4px;
  border-bottom: 1px solid var(--line);
  align-items: start;
}

.kv-row:last-child {
  border-bottom: none;
}

.kv-row dt {
  font-size: 0.86rem;
  color: var(--muted);
}

.kv-row dd {
  margin: 0;
  font-size: 0.88rem;
}

.break-all {
  word-break: break-all;
}

.sys-distro {
  font-size: 0.86rem;
  font-weight: 500;
}

.sys-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-top: 3px;
  font-size: 0.78rem;
}

.sys-profile {
  margin-top: 24px;
}

.sys-profile-head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 12px;
}

.sys-time {
  font-size: 0.8rem;
}

.arch-tag {
  margin-left: 6px;
  font-size: 0.82rem;
}

.init-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
}

.sub-lines {
  display: flex;
  flex-direction: column;
  gap: 3px;
  font-size: 0.84rem;
}

@media (max-width: 640px) {
  .kv-row {
    grid-template-columns: 1fr;
    gap: 4px;
  }
}
</style>

<!-- 本页面展示边缘路由节点台账与接入参数详情, 并为管理员提供节点增删改、SSH 探针与 BIRD 2 原子初始化操作. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>{{ t('nodes.title') }}</h1>
          <p class="muted">
            {{ t('nodes.subtitle') }}
          </p>
        </div>
        <div class="head-actions">
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="loading"
            @click="loadNodes"
          >
            {{ loading ? t('common.refreshing') : t('common.refresh') }}
          </button>
          <button
            v-if="isAdmin"
            type="button"
            class="btn btn-primary"
            @click="openAddForm"
          >
            {{ t('nodes.addNode') }}
          </button>
        </div>
      </div>

      <div v-if="errorMessage" class="notice notice-error block-gap" role="alert">
        {{ errorMessage }}
      </div>

      <div v-if="!loading && nodes.length === 0" class="empty-state">
        <p class="empty-title">{{ t('nodes.emptyTitle') }}</p>
        <p class="muted">
          {{
            isAdmin
              ? t('nodes.emptyAdmin')
              : t('nodes.emptyUser')
          }}
        </p>
      </div>

      <div v-else-if="nodes.length > 0" class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>{{ t('nodes.colNode') }}</th>
              <th>{{ t('nodes.colRegion') }}</th>
              <th v-if="isAdmin">{{ t('nodes.colSystem') }}</th>
              <th>{{ t('nodes.colDn42Asn') }}</th>
              <th>{{ t('nodes.colCapacity') }}</th>
              <th>{{ t('nodes.colBird2') }}</th>
              <th>{{ t('common.status') }}</th>
              <th>{{ t('common.actions') }}</th>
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
                    <span class="badge badge-signal">{{ node.systemInfo.initSystem || t('common.unknown') }}</span>
                    <span class="mono muted">{{ node.systemInfo.kernelVersion }}</span>
                  </div>
                </template>
                <span v-else class="muted">{{ t('nodes.notProbed') }}</span>
              </td>
              <td class="mono">AS{{ node.dn42Asn }}</td>
              <td class="mono">{{ node.peerCount }} / {{ node.maxPeers }}</td>
              <td>
                <span class="badge" :class="node.birdInitialized ? 'badge-ok' : ''">
                  {{ node.birdInitialized ? t('nodes.initialized') : t('nodes.pending') }}
                </span>
              </td>
              <td>
                <span class="badge" :class="statusBadgeClass(node.status)">
                  {{ formatNodeStatus(node.status) }}
                </span>
              </td>
              <td>
                <div class="row-actions">
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="inspectNode(node.id)"
                  >
                    {{ t('common.inspect') }}
                  </button>
                  <button
                    v-if="isAdmin"
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="openEditForm(node.id)"
                  >
                    {{ t('common.edit') }}
                  </button>
                  <button
                    v-if="isAdmin"
                    type="button"
                    class="btn btn-ghost-danger"
                    @click="openDeleteConfirm(node)"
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

    <!-- 新增边缘节点三步向导弹出对话框 -->
    <BaseDialog
      v-model="addWizardVisible"
      :title="t('nodes.addDialogTitle')"
      :subtitle="t('nodes.addDialogSubtitle')"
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
      :title="editingNode ? t('nodes.editDialogTitle', { name: editingNode.name }) : t('nodes.editDialogDefaultTitle')"
      :subtitle="t('nodes.editDialogSubtitle')"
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
      :title="selectedNode ? t('nodes.detailsDialogTitle', { name: selectedNode.name }) : ''"
      :subtitle="t('nodes.detailsDialogSubtitle')"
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
            {{ testingSsh ? t('nodes.testingSsh') : t('nodes.testSsh') }}
          </button>
          <button
            type="button"
            class="btn btn-primary"
            :disabled="initializingBird"
            @click="runInitBird(selectedNode.id)"
          >
            {{ initializingBird ? t('nodes.initializingBird') : t('nodes.initializeBird') }}
          </button>
        </div>

        <div v-if="opOutput" class="notice block-gap" :class="opError ? 'notice-error' : 'notice-ok'">
          <div class="op-title">{{ opTitle }}</div>
          <pre class="mono op-pre">{{ opOutput }}</pre>
        </div>

        <dl class="kv-list">
          <div class="kv-row">
            <dt>{{ t('nodes.asnRouterId') }}</dt>
            <dd class="mono">AS{{ selectedNode.dn42Asn }} / {{ selectedNode.routerId }}</dd>
          </div>
          <div class="kv-row">
            <dt>{{ t('nodes.defaultPublicAddress') }}</dt>
            <dd class="mono">{{ selectedNode.defaultPublicAddress || '—' }}</dd>
          </div>
          <div class="kv-row">
            <dt>{{ t('nodes.publicV4V6') }}</dt>
            <dd class="mono">
              {{ [selectedNode.publicIpv4, selectedNode.publicIpv6].filter(Boolean).join(', ') || '—' }}
            </dd>
          </div>
          <div class="kv-row">
            <dt>{{ t('nodes.localDn42Addresses') }}</dt>
            <dd class="mono">{{ selectedNode.localDn42Ipv4 }} , {{ selectedNode.localDn42Ipv6 }}</dd>
          </div>
          <div class="kv-row">
            <dt>{{ t('nodes.linkLocalIpv6') }}</dt>
            <dd class="mono">{{ selectedNode.localLinkLocal }}</dd>
          </div>
          <div class="kv-row">
            <dt>{{ t('nodes.wgPublicKey') }}</dt>
            <dd class="mono break-all">{{ selectedNode.wgPubKey }}</dd>
          </div>
          <div class="kv-row">
            <dt>{{ t('nodes.wgPortPool') }}</dt>
            <dd class="mono">{{ selectedNode.portRangeStart }} – {{ selectedNode.portRangeEnd }}</dd>
          </div>
          <template v-if="isAdmin">
            <div class="kv-row">
              <dt>{{ t('nodes.sshTarget') }}</dt>
              <dd class="mono">
                {{ selectedNode.sshUser }}@{{ selectedNode.sshHost }}:{{ selectedNode.sshPort }}
                <span v-if="selectedNode.sshKeyAlgo">({{ selectedNode.sshKeyAlgo }})</span>
                <span v-else class="badge">{{ t('nodes.noSshKeyBadge') }}</span>
              </dd>
            </div>
            <div class="kv-row">
              <dt>{{ t('nodes.sshPublicKey') }}</dt>
              <dd v-if="selectedNode.sshPublicKey" class="mono break-all">{{ selectedNode.sshPublicKey }}</dd>
              <dd v-else class="muted">{{ t('nodes.sshNotConfigured') }}</dd>
            </div>
            <div class="kv-row">
              <dt>{{ t('nodes.announcedCidrs') }}</dt>
              <dd class="mono">
                {{ [...(selectedNode.dn42OwnNetsV4 || []), ...(selectedNode.dn42OwnNetsV6 || [])].join(', ') || '—' }}
              </dd>
            </div>
            <div class="kv-row">
              <dt>{{ t('nodes.protectedCidrs') }}</dt>
              <dd class="mono">
                {{ [...(selectedNode.intraNetsV4 || []), ...(selectedNode.intraNetsV6 || [])].join(', ') || t('common.none') }}
              </dd>
            </div>
            <div class="kv-row">
              <dt>{{ t('nodes.rpkiServers') }}</dt>
              <dd class="mono">
                {{ (selectedNode.rpkiServers || []).join(', ') || t('nodes.systemDefaults') }}
              </dd>
            </div>
          </template>
        </dl>

        <!-- 管理员专属: 节点操作系统、内核、Init System 与硬件规格信息 -->
        <div v-if="isAdmin" class="sys-profile">
          <div class="sys-profile-head">
            <h3>{{ t('nodes.hostSystemProfile') }}</h3>
            <span v-if="selectedNode.systemInfo?.collectedAt" class="mono muted sys-time">
              {{ t('nodes.probedAt', { time: formatTime(selectedNode.systemInfo.collectedAt) }) }}
            </span>
          </div>

          <div
            v-if="!selectedNode.systemInfo || (!selectedNode.systemInfo.osDistro && !selectedNode.systemInfo.kernelVersion)"
            class="notice"
          >
            {{ t('nodes.hostNotProbed') }}
          </div>

          <dl v-else class="kv-list">
            <div class="kv-row">
              <dt>{{ t('nodes.osDistribution') }}</dt>
              <dd>
                <span>{{ selectedNode.systemInfo.osDistro || '-' }}</span>
                <span v-if="selectedNode.systemInfo.architecture" class="mono muted arch-tag">
                  ({{ selectedNode.systemInfo.architecture }})
                </span>
              </dd>
            </div>
            <div class="kv-row">
              <dt>{{ t('nodes.kernelVersion') }}</dt>
              <dd class="mono">{{ selectedNode.systemInfo.kernelVersion || '-' }}</dd>
            </div>
            <div class="kv-row">
              <dt>{{ t('nodes.initSystem') }}</dt>
              <dd class="init-row">
                <span class="badge badge-signal">{{ selectedNode.systemInfo.initSystem || t('common.unknown') }}</span>
                <span class="mono muted">
                  {{ t('nodes.birdServiceLabel', { service: selectedNode.systemInfo.birdService || 'bird' }) }}
                </span>
              </dd>
            </div>
            <div class="kv-row">
              <dt>{{ t('nodes.cpu') }}</dt>
              <dd class="mono">
                {{ formatCpu(selectedNode.systemInfo) }}
              </dd>
            </div>
            <div class="kv-row">
              <dt>{{ t('nodes.memoryRootDisk') }}</dt>
              <dd class="mono">
                {{ formatMemoryDisk(selectedNode.systemInfo) }}
              </dd>
            </div>
            <div class="kv-row">
              <dt>{{ t('nodes.birdWireguard') }}</dt>
              <dd class="mono sub-lines">
                <div>{{ selectedNode.systemInfo.birdVersion || t('nodes.birdNotDetected') }}</div>
                <div>{{ selectedNode.systemInfo.wgVersion || t('nodes.wgNotDetected') }}</div>
              </dd>
            </div>
          </dl>
        </div>
      </template>
    </BaseDialog>

    <!-- 删除节点二次确认对话框 -->
    <ConfirmDialog
      v-model="deleteDialog.open"
      :title="deleteDialog.node ? t('nodes.deleteDialogTitle', { name: deleteDialog.node.name }) : t('nodes.deleteDialogDefaultTitle')"
      :message="deleteDialog.node ? t('nodes.deleteDialogMessage', { name: deleteDialog.node.name, region: deleteDialog.node.region }) : ''"
      :confirm-text="t('nodes.deleteConfirmText')"
      :loading-text="t('common.deleting')"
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
import { useI18n } from 'vue-i18n'
import BaseDialog from '../components/BaseDialog.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import NodeAddWizard from '../components/NodeAddWizard.vue'
import NodeFormPanel from '../components/NodeFormPanel.vue'
import { nodesApi } from '../api/nodes.js'
import { isAdmin } from '../utils/auth.js'
import { pushToast } from '../utils/toast.js'

const { t } = useI18n()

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

function formatNodeStatus(status) {
  if (status === 'online') return t('common.nodeStatus.online')
  if (status === 'maintenance') return t('common.nodeStatus.maintenance')
  if (status === 'offline') return t('common.nodeStatus.offline')
  return status || ''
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
  const memStr = mem > 0 ? (mem >= 1024 ? `${(mem / 1024).toFixed(1)} GB RAM (${mem} MB)` : `${mem} MB RAM`) : t('nodes.ramUnknown')
  const diskStr = disk > 0 ? t('nodes.rootDiskFormat', { disk }) : t('nodes.diskUnknown')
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
    errorMessage.value = err.message || t('nodes.loadFailed')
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
    pushToast(err.message || t('nodes.loadDetailsFailed'), 'error')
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
    pushToast(err.message || t('nodes.loadEditFailed'), 'error')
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
      opTitle.value = t('nodes.birdSyncFailedTitle')
      opOutput.value = saveData.birdSyncError
      opError.value = true
    } else if (saveData?.birdSynced) {
      const files = Array.isArray(saveData.updatedFiles) ? saveData.updatedFiles.join(', ') : ''
      opTitle.value = t('nodes.birdSyncedTitle')
      opOutput.value = `${t('nodes.updatedFilesLine', { files: files || t('common.none') })}\n${t('nodes.preCheckLine', { output: saveData.birdCheckOutput || t('nodes.passed') })}`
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
    opTitle.value = t('nodes.sshTestPassedTitle')
    opOutput.value = lines.join('\n')
    pushToast(t('nodes.sshVerifiedToast'), 'ok')
  } catch (err) {
    opTitle.value = t('nodes.sshTestFailedTitle')
    opOutput.value = err.message || t('nodes.sshFailedFallback')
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
    opTitle.value = t('nodes.birdInitializedTitle')
    opOutput.value = `${t('nodes.backupPathLine', { path: d.backupPath || t('nodes.freshInstall') })}\n${t('nodes.preCheckLine', { output: d.birdCheckOutput || t('nodes.passed') })}`
    pushToast(t('nodes.birdInitializedToast'), 'ok')
    await loadNodes()
    await inspectNode(nodeId)
  } catch (err) {
    opTitle.value = t('nodes.birdInitFailedTitle')
    opOutput.value = err.message || t('nodes.birdInitFailedFallback')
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
    pushToast(t('nodes.nodeDeletedToast'), 'ok')
    await loadNodes()
    deleteDialog.loading = false
    resetDeleteDialog()
  } catch (err) {
    deleteDialog.error = err.message || t('nodes.nodeDeleteFailed')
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

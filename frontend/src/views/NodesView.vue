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

      <NodeFormPanel
        v-if="formVisible"
        :key="editingNode ? editingNode.id : 'new'"
        :initial-node="editingNode"
        class="block-gap"
        @saved="handleFormSaved"
        @cancel="closeForm"
      />

      <div v-if="!loading && nodes.length === 0" class="empty-state">
        <p class="empty-title">No edge nodes configured</p>
        <p class="muted">
          {{
            isAdmin
              ? 'Add your first Debian 13 edge router using an SSH key to initialize BIRD 2 and accept peers.'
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
                    v-if="isAdmin && pendingDeleteId !== node.id"
                    type="button"
                    class="btn btn-ghost-danger"
                    @click="pendingDeleteId = node.id"
                  >
                    Delete
                  </button>
                  <template v-if="isAdmin && pendingDeleteId === node.id">
                    <button
                      type="button"
                      class="btn btn-danger btn-compact"
                      :disabled="deletingId === node.id"
                      @click="confirmDelete(node.id)"
                    >
                      {{ deletingId === node.id ? 'Deleting...' : 'Confirm' }}
                    </button>
                    <button
                      type="button"
                      class="btn btn-secondary btn-compact"
                      @click="pendingDeleteId = null"
                    >
                      Cancel
                    </button>
                  </template>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- 节点接入详情与管理员 SSH / BIRD 2 运维操作 -->
    <section v-if="selectedNode" class="section-block">
      <div class="section-head">
        <div>
          <h2>Node details: <span class="mono">{{ selectedNode.name }}</span></h2>
          <p class="muted">
            BGP and WireGuard peering parameters (private keys are never returned).
          </p>
        </div>
        <div v-if="isAdmin" class="head-actions">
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
          <dt>Public endpoints</dt>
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
            <dd class="mono">{{ selectedNode.sshUser }}@{{ selectedNode.sshHost }}:{{ selectedNode.sshPort }} ({{ selectedNode.sshKeyAlgo }})</dd>
          </div>
          <div class="kv-row">
            <dt>SSH public key</dt>
            <dd class="mono break-all">{{ selectedNode.sshPublicKey }}</dd>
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
    </section>
  </div>
</template>

<script setup>
import { ref, onMounted } from 'vue'
import NodeFormPanel from '../components/NodeFormPanel.vue'
import { nodesApi } from '../api/nodes.js'
import { isAdmin } from '../utils/auth.js'
import { pushToast } from '../utils/toast.js'

const nodes = ref([])
const loading = ref(false)
const errorMessage = ref('')
const selectedNode = ref(null)

const formVisible = ref(false)
const editingNode = ref(null)
const pendingDeleteId = ref(null)
const deletingId = ref(null)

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

// 查询并展开指定节点的详细接入参数.
async function inspectNode(nodeId) {
  opOutput.value = ''
  try {
    const res = await nodesApi.getInfo(nodeId)
    selectedNode.value = res.data?.nodeInfo || null
  } catch (err) {
    pushToast(err.message || 'Failed to load node details', 'error')
  }
}

// 打开新增节点表单.
function openAddForm() {
  editingNode.value = null
  formVisible.value = true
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

// 关闭新增/编辑表单.
function closeForm() {
  formVisible.value = false
  editingNode.value = null
}

// 保存节点后刷新列表, 若新增返回 BIRD 检查输出则展示详情.
async function handleFormSaved(addData) {
  closeForm()
  await loadNodes()
  if (addData?.nodeId) {
    await inspectNode(addData.nodeId)
    if (addData.birdCheckOutput) {
      opTitle.value = addData.birdInitialized ? 'BIRD 2 auto-init output' : 'BIRD 2 auto-init warning'
      opOutput.value = addData.birdCheckOutput
      opError.value = !addData.birdInitialized
    }
  } else if (selectedNode.value) {
    await inspectNode(selectedNode.value.id)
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
    opTitle.value = 'SSH connectivity test passed'
    opOutput.value = `BIRD: ${d.birdVersion}\nWireGuard installed: ${d.wgInstalled}\n/etc/bird writable: ${d.birdDirWritable}\nLatency: ${d.latencyMs} ms`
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

// 删除节点记录并清理其托管 SSH 私钥文件.
async function confirmDelete(nodeId) {
  deletingId.value = nodeId
  try {
    await nodesApi.remove(nodeId)
    pendingDeleteId.value = null
    if (selectedNode.value?.id === nodeId) {
      selectedNode.value = null
    }
    pushToast('Node deleted', 'ok')
    await loadNodes()
  } catch (err) {
    pushToast(err.message || 'Failed to delete node', 'error')
  } finally {
    deletingId.value = null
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

@media (max-width: 640px) {
  .kv-row {
    grid-template-columns: 1fr;
    gap: 4px;
  }
}
</style>

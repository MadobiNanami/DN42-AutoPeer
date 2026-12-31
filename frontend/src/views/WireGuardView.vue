<!-- 本页面为管理员专属 WireGuard 接口运维页, 支持按节点查看接口列表、检视配置与运行态、创建/编辑、热重载与删除接口. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>{{ t('wg.title') }}</h1>
          <p class="muted">
            {{ t('wg.subtitle') }}
          </p>
        </div>
        <div class="head-actions">
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="loading || !selectedNodeId"
            @click="loadInterfaces"
          >
            {{ loading ? t('common.refreshing') : t('common.refresh') }}
          </button>
          <button
            type="button"
            class="btn btn-primary"
            :disabled="!selectedNodeId"
            @click="openCreateForm"
          >
            {{ t('wg.createInterface') }}
          </button>
        </div>
      </div>

      <div class="node-selector">
        <div class="field selector-field">
          <label class="field-label" for="wg-node-select">{{ t('wg.targetEdgeNode') }}</label>
          <select
            id="wg-node-select"
            v-model.number="selectedNodeId"
            class="input"
            @change="handleNodeChange"
          >
            <option :value="0" disabled>{{ t('wg.selectNode') }}</option>
            <option v-for="n in nodes" :key="n.id" :value="n.id">
              {{ n.name }} ({{ n.region }}, {{ formatNodeStatus(n.status) }})
            </option>
          </select>
        </div>
      </div>

      <div v-if="tableError" class="notice notice-error block-gap" role="alert">
        {{ tableError }}
      </div>

      <!-- 接口列表 -->
      <div v-if="!selectedNodeId && !loading" class="empty-state">
        <p class="empty-title">{{ t('wg.emptySelectTitle') }}</p>
        <p class="muted">{{ t('wg.emptySelectDesc') }}</p>
      </div>

      <div v-else-if="!loading && interfaces.length === 0" class="empty-state">
        <p class="empty-title">{{ t('wg.emptyListTitle') }}</p>
        <p class="muted">{{ t('wg.emptyListDesc') }}</p>
      </div>

      <div v-else-if="interfaces.length > 0" class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>{{ t('wg.colInterface') }}</th>
              <th>{{ t('wg.colListenPort') }}</th>
              <th>{{ t('wg.colLinkedAsn') }}</th>
              <th>{{ t('wg.colPeerPubKey') }}</th>
              <th>{{ t('common.status') }}</th>
              <th>{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="iface in interfaces" :key="iface.ifName">
              <td class="mono strong-cell">{{ iface.ifName }}</td>
              <td class="mono">{{ iface.listenPort || '-' }}</td>
              <td class="mono">
                {{ iface.peerAsn ? `AS${iface.peerAsn}` : '-' }}
              </td>
              <td class="mono key-cell">{{ iface.peerPubKey || '-' }}</td>
              <td>
                <span class="badge" :class="iface.status === 'up' ? 'badge-ok' : ''">
                  {{ formatWgStatus(iface.status) }}
                </span>
              </td>
              <td>
                <div class="row-actions">
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="inspectInterface(iface.ifName)"
                  >
                    {{ t('common.inspect') }}
                  </button>
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="openEditForm(iface)"
                  >
                    {{ t('common.edit') }}
                  </button>
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="openWgActionConfirm('reload', iface.ifName)"
                  >
                    {{ t('common.reload') }}
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost-danger"
                    @click="openWgActionConfirm('delete', iface.ifName)"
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

    <!-- 创建 / 编辑 WireGuard 接口弹出对话框 -->
    <BaseDialog
      v-model="showForm"
      :title="formMode === 'create' ? t('wg.createDialogTitle') : t('wg.editDialogTitle', { ifName: form.ifName })"
      :subtitle="selectedNodeLabel ? t('wg.targetNodeSubtitle', { node: selectedNodeLabel }) : ''"
      max-width="720px"
      @close="closeForm"
    >
      <form class="dialog-form" @submit.prevent="submitForm">
        <div v-if="formError" class="notice notice-error" role="alert">
          {{ formError }}
        </div>

        <div class="grid-2">
          <div class="field">
            <label class="field-label" for="wg-ifname">{{ t('wg.interfaceName') }}</label>
            <input
              id="wg-ifname"
              v-model.trim="form.ifName"
              class="input mono"
              placeholder="wg_custom1"
              :disabled="formMode === 'edit'"
              required
            />
          </div>
          <div class="field">
            <label class="field-label" for="wg-port">{{ t('wg.listenPortUdp') }}</label>
            <input
              id="wg-port"
              v-model.number="form.listenPort"
              type="number"
              min="1"
              max="65535"
              class="input mono"
              placeholder="25000"
              :required="formMode === 'create'"
            />
          </div>
        </div>

        <div v-if="formMode === 'create'" class="grid-2">
          <div class="field">
            <label class="field-label" for="wg-priv">{{ t('wg.interfacePrivKey') }}</label>
            <input
              id="wg-priv"
              v-model.trim="form.privateKey"
              class="input mono"
              :placeholder="t('wg.interfacePrivKeyPlaceholder')"
              required
            />
          </div>
          <div class="field">
            <label class="field-label" for="wg-addr">{{ t('wg.localInterfaceAddr') }}</label>
            <input
              id="wg-addr"
              v-model.trim="form.address"
              class="input mono"
              placeholder="172.22.100.1/32, fe80::1/64"
            />
          </div>
        </div>

        <div class="grid-2">
          <div v-if="formMode === 'create'" class="field">
            <label class="field-label" for="wg-peer-pub">{{ t('wg.peerPubKey') }}</label>
            <input
              id="wg-peer-pub"
              v-model.trim="form.peerPubKey"
              class="input mono"
              :placeholder="t('wg.peerPubKeyPlaceholder')"
              required
            />
          </div>
          <div class="field">
            <label class="field-label" for="wg-peer-ep">{{ t('wg.peerEndpoint') }}</label>
            <input
              id="wg-peer-ep"
              v-model.trim="form.peerEndpoint"
              class="input mono"
              placeholder="198.51.100.30:51820"
            />
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label class="field-label" for="wg-allowed">{{ t('wg.allowedIps') }}</label>
            <input
              id="wg-allowed"
              v-model.trim="form.allowedIps"
              class="input mono"
              placeholder="10.0.0.0/8, 172.20.0.0/14, fd00::/8, fe80::/64"
            />
          </div>
          <div class="field">
            <label class="field-label" for="wg-mtu">{{ t('wg.mtuOptional') }}</label>
            <input
              id="wg-mtu"
              v-model.number="form.mtu"
              type="number"
              min="0"
              max="9000"
              class="input mono"
              :placeholder="formMode === 'create' ? t('wg.mtuCreatePlaceholder') : t('wg.mtuEditPlaceholder')"
            />
          </div>
        </div>

        <div class="form-actions">
          <button type="submit" class="btn btn-primary" :disabled="submitting">
            {{ submitting ? t('wg.applying') : formMode === 'create' ? t('wg.createInterface') : t('wg.saveAndReload') }}
          </button>
          <button type="button" class="btn btn-secondary" :disabled="submitting" @click="closeForm">
            {{ t('common.cancel') }}
          </button>
        </div>
      </form>
    </BaseDialog>

    <!-- 接口配置与运行态检视弹出对话框 -->
    <BaseDialog
      :model-value="Boolean(inspectIfName)"
      :title="inspectIfName ? t('wg.inspectDialogTitle', { ifName: inspectIfName }) : ''"
      :subtitle="t('wg.inspectDialogSubtitle')"
      max-width="960px"
      @update:model-value="handleInspectDialogChange"
    >
      <div v-if="inspectIfName" class="dialog-ops-bar">
        <button
          type="button"
          class="btn btn-secondary btn-compact"
          :disabled="inspectLoading"
          @click="inspectInterface(inspectIfName)"
        >
          {{ inspectLoading ? t('common.refreshing') : t('common.refresh') }}
        </button>
        <button
          type="button"
          class="btn btn-secondary btn-compact"
          @click="openWgActionConfirm('reload', inspectIfName)"
        >
          {{ t('wg.reloadInterface') }}
        </button>
      </div>

      <div v-if="inspectError" class="notice notice-error" role="alert">
        {{ inspectError }}
      </div>
      <div v-else-if="inspectLoading" class="muted">{{ t('wg.loadingDetails') }}</div>
      <div v-else-if="inspectDetail" class="inspect-grid">
        <div class="code-block-wrap">
          <div class="code-bar"><span>/etc/wireguard/{{ inspectIfName }}.conf</span></div>
          <pre class="code-plate mono">{{ inspectDetail.configContent }}</pre>
        </div>
        <div class="code-block-wrap">
          <div class="code-bar"><span>wg show {{ inspectIfName }}</span></div>
          <pre class="code-plate mono">{{ inspectDetail.runtimeDump || t('wg.noRuntimeOutput') }}</pre>
        </div>
      </div>
    </BaseDialog>

    <!-- WireGuard 接口热重载 / 删除二次确认对话框 -->
    <ConfirmDialog
      v-model="confirmDialog.open"
      :title="confirmDialog.title"
      :message="confirmDialog.message"
      :confirm-text="confirmDialog.confirmText"
      :loading-text="confirmDialog.loadingText"
      :variant="confirmDialog.variant"
      :loading="confirmDialog.loading"
      :error="confirmDialog.error"
      @confirm="executeWgAction"
      @cancel="resetWgConfirm"
    />
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import BaseDialog from '../components/BaseDialog.vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { nodesApi } from '../api/nodes.js'
import { wgApi } from '../api/wg.js'
import { pushToast } from '../utils/toast.js'

const { t } = useI18n()

function formatNodeStatus(status) {
  if (status === 'online') return t('common.nodeStatus.online')
  if (status === 'maintenance') return t('common.nodeStatus.maintenance')
  if (status === 'offline') return t('common.nodeStatus.offline')
  return status || ''
}

function formatWgStatus(status) {
  if (status === 'up') return t('common.wgStatus.up')
  if (status === 'down') return t('common.wgStatus.down')
  return status || ''
}

const nodes = ref([])
const selectedNodeId = ref(0)
const interfaces = ref([])
const loading = ref(false)
const tableError = ref('')

const showForm = ref(false)
const formMode = ref('create')
const submitting = ref(false)
const formError = ref('')
const form = reactive({
  ifName: '',
  listenPort: 25000,
  mtu: 1420,
  privateKey: '',
  address: '',
  peerPubKey: '',
  peerEndpoint: '',
  allowedIps: '10.0.0.0/8, 172.20.0.0/14, fd00::/8, fe80::/64'
})

const confirmDialog = reactive({
  open: false,
  action: '',
  ifName: '',
  title: '',
  message: '',
  confirmText: '',
  loadingText: '',
  variant: 'primary',
  loading: false,
  error: ''
})

const inspectIfName = ref('')
const inspectLoading = ref(false)
const inspectError = ref('')
const inspectDetail = ref(null)

const selectedNodeLabel = computed(() => {
  const n = nodes.value.find((item) => item.id === selectedNodeId.value)
  return n ? `${n.name} (${n.region})` : ''
})

async function initNodes() {
  try {
    const res = await nodesApi.list()
    nodes.value = res.data?.nodes || []
    if (nodes.value.length > 0) {
      selectedNodeId.value = nodes.value[0].id
      await loadInterfaces()
    }
  } catch (err) {
    tableError.value = err.message || t('wg.loadNodesFailed')
  }
}

async function handleNodeChange() {
  inspectIfName.value = ''
  closeForm()
  await loadInterfaces()
}

async function loadInterfaces() {
  if (!selectedNodeId.value) return
  loading.value = true
  tableError.value = ''
  try {
    const res = await wgApi.list(selectedNodeId.value)
    interfaces.value = res.data?.interfaces || []
  } catch (err) {
    interfaces.value = []
    tableError.value = err.message || t('wg.loadInterfacesFailed')
  } finally {
    loading.value = false
  }
}

function openCreateForm() {
  formMode.value = 'create'
  formError.value = ''
  form.ifName = ''
  form.listenPort = 25000
  form.mtu = 1420
  form.privateKey = ''
  form.address = ''
  form.peerPubKey = ''
  form.peerEndpoint = ''
  form.allowedIps = '10.0.0.0/8, 172.20.0.0/14, fd00::/8, fe80::/64'
  showForm.value = true
}

function openEditForm(iface) {
  formMode.value = 'edit'
  formError.value = ''
  form.ifName = iface.ifName
  form.listenPort = iface.listenPort || 0
  form.mtu = 0
  form.peerEndpoint = ''
  form.allowedIps = ''
  showForm.value = true
}

function closeForm() {
  showForm.value = false
  formError.value = ''
}

async function submitForm() {
  formError.value = ''
  submitting.value = true
  try {
    if (formMode.value === 'create') {
      await wgApi.create({
        nodeId: Number(selectedNodeId.value),
        ifName: form.ifName,
        listenPort: Number(form.listenPort),
        mtu: Number(form.mtu || 0),
        privateKey: form.privateKey,
        address: form.address,
        peerPubKey: form.peerPubKey,
        peerEndpoint: form.peerEndpoint,
        allowedIps: form.allowedIps
      })
      pushToast(t('wg.createdToast'), 'ok')
    } else {
      await wgApi.edit({
        nodeId: Number(selectedNodeId.value),
        ifName: form.ifName,
        listenPort: Number(form.listenPort || 0),
        mtu: Number(form.mtu || 0),
        peerEndpoint: form.peerEndpoint,
        allowedIps: form.allowedIps
      })
      pushToast(t('wg.updatedToast'), 'ok')
    }
    closeForm()
    await loadInterfaces()
  } catch (err) {
    formError.value = err.message || t('wg.opFailed')
  } finally {
    submitting.value = false
  }
}

async function inspectInterface(ifName) {
  inspectIfName.value = ifName
  inspectLoading.value = true
  inspectError.value = ''
  inspectDetail.value = null
  try {
    const res = await wgApi.getInfo(selectedNodeId.value, ifName)
    inspectDetail.value = res.data
  } catch (err) {
    inspectError.value = err.message || t('wg.inspectFailed')
  } finally {
    inspectLoading.value = false
  }
}

function handleInspectDialogChange(open) {
  if (!open) {
    inspectIfName.value = ''
    inspectError.value = ''
    inspectDetail.value = null
  }
}

function openWgActionConfirm(action, ifName) {
  confirmDialog.action = action
  confirmDialog.ifName = ifName
  confirmDialog.error = ''
  confirmDialog.loading = false

  const nodeDesc = selectedNodeLabel.value || t('wg.nodeFallback', { id: selectedNodeId.value })
  if (action === 'reload') {
    confirmDialog.title = t('wg.confirmReloadTitle', { ifName })
    confirmDialog.message = t('wg.confirmReloadMessage', { ifName, node: nodeDesc })
    confirmDialog.confirmText = t('wg.reloadInterface')
    confirmDialog.loadingText = t('common.reloading')
    confirmDialog.variant = 'primary'
  } else {
    confirmDialog.title = t('wg.confirmDeleteTitle', { ifName })
    confirmDialog.message = t('wg.confirmDeleteMessage', { ifName, node: nodeDesc })
    confirmDialog.confirmText = t('wg.confirmDeleteBtn')
    confirmDialog.loadingText = t('common.deleting')
    confirmDialog.variant = 'danger'
  }
  confirmDialog.open = true
}

function resetWgConfirm() {
  if (confirmDialog.loading) return
  confirmDialog.open = false
  confirmDialog.action = ''
  confirmDialog.ifName = ''
  confirmDialog.error = ''
}

async function executeWgAction() {
  const ifName = confirmDialog.ifName
  const action = confirmDialog.action
  if (!ifName || !action) return

  confirmDialog.loading = true
  confirmDialog.error = ''
  tableError.value = ''
  try {
    if (action === 'reload') {
      await wgApi.reload(selectedNodeId.value, ifName)
      pushToast(t('wg.reloadedToast', { ifName }), 'ok')
      if (inspectIfName.value === ifName) {
        await inspectInterface(ifName)
      }
    } else if (action === 'delete') {
      await wgApi.remove(selectedNodeId.value, ifName)
      if (inspectIfName.value === ifName) {
        inspectIfName.value = ''
        inspectDetail.value = null
      }
      pushToast(t('wg.deletedToast', { ifName }), 'ok')
      await loadInterfaces()
    }
    confirmDialog.loading = false
    resetWgConfirm()
  } catch (err) {
    confirmDialog.error = err.message || t('wg.opFailed')
    confirmDialog.loading = false
  }
}

onMounted(initNodes)
</script>

<style scoped>
.head-actions,
.row-actions,
.form-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}

.node-selector {
  margin-bottom: 18px;
}

.selector-field {
  max-width: 340px;
}

.dialog-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.dialog-ops-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 16px;
}

.grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.block-gap {
  margin-bottom: 16px;
}

.strong-cell {
  font-weight: 600;
}

.key-cell {
  font-size: 0.8rem;
  max-width: 240px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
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
  margin-bottom: 4px;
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

.code-bar {
  padding: 8px 12px;
  background-color: var(--paper);
  border-bottom: 1px solid var(--line);
  font-size: 0.85rem;
  font-weight: 500;
}

.code-plate {
  margin: 0;
  padding: 14px;
  background-color: var(--plate);
  color: var(--plate-text);
  font-size: 0.82rem;
  line-height: 1.5;
  overflow-x: auto;
  flex: 1;
}

@media (max-width: 820px) {
  .grid-2,
  .inspect-grid {
    grid-template-columns: 1fr;
  }
}
</style>

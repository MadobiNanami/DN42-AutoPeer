<!-- 本页面为管理员专属 SSH Key Configuration 页面, 用于管理已有托管 SSH 密钥、生成新密钥对或导入外部私钥. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>SSH Key Configuration</h1>
          <p class="muted">
            Manage public-key credentials stored on the server with 0600 permissions for edge router access.
          </p>
        </div>
        <button
          type="button"
          class="btn btn-secondary"
          :disabled="loading"
          @click="loadKeys"
        >
          {{ loading ? 'Refreshing...' : 'Refresh' }}
        </button>
      </div>

      <div v-if="tableError" class="notice notice-error block-gap" role="alert">
        {{ tableError }}
      </div>

      <div v-if="!loading && keys.length === 0" class="empty-state">
        <p class="empty-title">No managed SSH keys yet</p>
        <p class="muted">
          Generate a new OpenSSH key pair or import an existing private key below, then deploy its public key to your router before adding the node.
        </p>
      </div>

      <div v-else-if="keys.length > 0" class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Label / Key ID</th>
              <th>Algorithm</th>
              <th>Fingerprint</th>
              <th>Referenced by</th>
              <th>Created at</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in keys" :key="item.sshKeyId">
              <td>
                <div class="key-label">{{ item.comment || 'Unnamed key' }}</div>
                <div class="mono muted key-id-sub">{{ item.sshKeyId }}</div>
              </td>
              <td class="mono">{{ item.algorithm }}</td>
              <td class="mono fingerprint-cell">{{ item.fingerprint }}</td>
              <td>
                <div v-if="item.nodeNames && item.nodeNames.length > 0" class="ref-badges">
                  <span
                    v-for="name in item.nodeNames"
                    :key="name"
                    class="badge badge-signal"
                  >
                    {{ name }}
                  </span>
                </div>
                <span v-else class="badge">Unused</span>
              </td>
              <td class="mono muted">{{ formatTime(item.createdAt) }}</td>
              <td>
                <div class="row-actions">
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="copyPublicKey(item.publicKey)"
                  >
                    Copy public key
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost-danger"
                    @click="openDeleteConfirm(item)"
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

    <section class="section-block">
      <div class="section-head">
        <div>
          <h2>Create or import SSH key</h2>
          <p class="muted">
            Supported algorithms: ed25519, ecdsa (P256 / P384 / P521), and rsa (2048 / 3072 / 4096 bits).
          </p>
        </div>
      </div>

      <nav class="sub-tabs" aria-label="SSH key action">
        <button
          type="button"
          class="sub-tab"
          :class="{ active: activeTab === 'generate' }"
          @click="switchTab('generate')"
        >
          Generate new key
        </button>
        <button
          type="button"
          class="sub-tab"
          :class="{ active: activeTab === 'import' }"
          @click="switchTab('import')"
        >
          Import private key
        </button>
      </nav>

      <div v-if="formError" class="notice notice-error block-gap" role="alert">
        {{ formError }}
      </div>

      <!-- 生成新 SSH 密钥对 -->
      <form v-if="activeTab === 'generate'" class="key-form" @submit.prevent="submitGenerate">
        <div class="grid-3">
          <div class="field">
            <label class="field-label" for="sk-algo">Algorithm</label>
            <select id="sk-algo" v-model="genForm.algorithm" class="input">
              <option v-for="alg in algorithms" :key="alg.name" :value="alg.name">
                {{ alg.name }}
              </option>
            </select>
          </div>

          <div v-if="genForm.algorithm === 'ecdsa'" class="field">
            <label class="field-label" for="sk-curve">Curve</label>
            <select id="sk-curve" v-model="genForm.curve" class="input">
              <option value="P256">P256</option>
              <option value="P384">P384</option>
              <option value="P521">P521</option>
            </select>
          </div>

          <div v-if="genForm.algorithm === 'rsa'" class="field">
            <label class="field-label" for="sk-bits">Key size (bits)</label>
            <select id="sk-bits" v-model.number="genForm.bits" class="input">
              <option :value="2048">2048</option>
              <option :value="3072">3072</option>
              <option :value="4096">4096</option>
            </select>
          </div>

          <div class="field">
            <label class="field-label" for="sk-comment">Comment (optional)</label>
            <input
              id="sk-comment"
              v-model.trim="genForm.comment"
              class="input mono"
              placeholder="hk-edge-01"
            />
          </div>
        </div>

        <label class="check-row">
          <input v-model="genForm.saveAsManaged" type="checkbox" />
          <span>Save private key on server as a managed key (recommended for node assignment)</span>
        </label>

        <div class="form-actions">
          <button type="submit" class="btn btn-primary" :disabled="submitting">
            {{ submitting ? 'Generating...' : 'Generate key pair' }}
          </button>
        </div>
      </form>

      <!-- 导入现有 OpenSSH / PEM 私钥 -->
      <form v-if="activeTab === 'import'" class="key-form" @submit.prevent="submitImport">
        <div class="field narrow-field">
          <label class="field-label" for="imp-comment">Label / Comment (optional)</label>
          <input
            id="imp-comment"
            v-model.trim="importForm.comment"
            class="input mono"
            placeholder="router-prod-key"
          />
        </div>

        <div class="field">
          <label class="field-label" for="imp-priv">OpenSSH or PEM private key</label>
          <textarea
            id="imp-priv"
            v-model="importForm.privateKey"
            rows="6"
            class="input textarea mono"
            placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
            required
          ></textarea>
          <span class="field-hint">
            Passphrase-encrypted keys, DSA keys, and RSA keys smaller than 2048 bits are rejected.
          </span>
        </div>

        <div v-if="validatedPreview" class="notice notice-ok">
          Valid <span class="mono">{{ validatedPreview.algorithm }}</span> key (<span class="mono">{{ validatedPreview.fingerprint }}</span>).
        </div>

        <div class="inline-actions">
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="validating || !importForm.privateKey.trim()"
            @click="runValidate"
          >
            {{ validating ? 'Validating...' : 'Validate key' }}
          </button>
          <button type="submit" class="btn btn-primary" :disabled="submitting">
            {{ submitting ? 'Importing...' : 'Import key' }}
          </button>
        </div>
      </form>

      <!-- 新生成或导入密钥的公钥展示区 -->
      <div v-if="lastResult" class="result-panel">
        <div class="result-head">
          <div>
            <h3>{{ lastResult.title }}</h3>
            <p class="mono muted">{{ lastResult.algorithm }} / {{ lastResult.fingerprint }}</p>
          </div>
          <button
            type="button"
            class="btn btn-secondary btn-compact"
            @click="copyPublicKey(lastResult.publicKey)"
          >
            Copy public key
          </button>
        </div>
        <p class="field-hint">
          Add this public key to <span class="mono">~/.ssh/authorized_keys</span> on your router:
        </p>
        <pre class="mono key-pre">{{ lastResult.publicKey }}</pre>

        <template v-if="lastResult.privateKey">
          <div class="result-head priv-head">
            <span class="field-label">Private key (shown once, not saved on server)</span>
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              @click="copyPublicKey(lastResult.privateKey)"
            >
              Copy private key
            </button>
          </div>
          <pre class="mono key-pre">{{ lastResult.privateKey }}</pre>
        </template>
      </div>
    </section>

    <!-- 删除托管 SSH 密钥二次确认对话框 -->
    <ConfirmDialog
      v-model="deleteDialog.open"
      title="Delete managed SSH key"
      :message="deleteDialog.key ? `Permanently delete SSH key ${deleteDialog.key.comment || deleteDialog.key.sshKeyId} (${deleteDialog.key.algorithm}) from the server?` : ''"
      confirm-text="Delete key"
      loading-text="Deleting..."
      variant="danger"
      :loading="deleteDialog.loading"
      :error="deleteDialog.error"
      @confirm="executeDeleteKey"
      @cancel="resetDeleteDialog"
    >
      <div v-if="deleteDialog.key?.nodeNames?.length > 0" class="notice notice-warn">
        This key is currently referenced by {{ deleteDialog.key.nodeNames.length }} node(s):
        <span class="mono">{{ deleteDialog.key.nodeNames.join(', ') }}</span>.
        Deleting it will clear the SSH key configuration on those nodes while keeping the node records intact.
      </div>
    </ConfirmDialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { sshKeyApi } from '../api/utils.js'
import { pushToast } from '../utils/toast.js'

const keys = ref([])
const algorithms = ref([{ name: 'ed25519' }, { name: 'ecdsa' }, { name: 'rsa' }])
const loading = ref(false)
const submitting = ref(false)
const validating = ref(false)
const tableError = ref('')
const formError = ref('')
const activeTab = ref('generate')

const deleteDialog = reactive({
  open: false,
  key: null,
  loading: false,
  error: ''
})
const validatedPreview = ref(null)
const lastResult = ref(null)

const genForm = reactive({
  algorithm: 'ed25519',
  curve: 'P256',
  bits: 4096,
  comment: '',
  saveAsManaged: true
})

const importForm = reactive({
  comment: '',
  privateKey: ''
})

onMounted(async () => {
  await Promise.all([loadAlgorithms(), loadKeys()])
})

// 切换创建/导入子标签页并清空错误提示.
function switchTab(tab) {
  activeTab.value = tab
  formError.value = ''
  validatedPreview.value = null
}

// 格式化 UTC 创建时间.
function formatTime(iso) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}

// 拉取服务端支持的 SSH 密钥算法列表.
async function loadAlgorithms() {
  try {
    const res = await sshKeyApi.algorithms()
    if (Array.isArray(res.data?.algorithms) && res.data.algorithms.length) {
      algorithms.value = res.data.algorithms
    }
    if (res.data?.defaultAlgorithm) {
      genForm.algorithm = res.data.defaultAlgorithm
    }
  } catch {
    // 保持内置默认列表.
  }
}

// 拉取全部托管 SSH 密钥列表.
async function loadKeys() {
  loading.value = true
  tableError.value = ''
  try {
    const res = await sshKeyApi.list()
    keys.value = Array.isArray(res.data?.keys) ? res.data.keys : []
  } catch (err) {
    tableError.value = err.message || 'Failed to load managed SSH keys'
  } finally {
    loading.value = false
  }
}

// 复制公钥或私钥到剪贴板.
async function copyPublicKey(text) {
  try {
    await navigator.clipboard.writeText(text)
    pushToast('Copied to clipboard', 'info')
  } catch {
    pushToast('Unable to access clipboard', 'error')
  }
}

// 提交生成新 SSH 密钥对请求.
async function submitGenerate() {
  formError.value = ''
  lastResult.value = null
  submitting.value = true
  try {
    const payload = {
      algorithm: genForm.algorithm,
      comment: genForm.comment,
      saveAsManaged: genForm.saveAsManaged
    }
    if (genForm.algorithm === 'ecdsa') payload.curve = genForm.curve
    if (genForm.algorithm === 'rsa') payload.bits = genForm.bits

    const res = await sshKeyApi.generate(payload)
    const d = res.data || {}
    lastResult.value = {
      title: genForm.saveAsManaged
        ? `Managed key created (${d.sshKeyId})`
        : 'Key pair generated (not saved)',
      algorithm: d.algorithm,
      fingerprint: d.fingerprint,
      publicKey: d.publicKey,
      privateKey: d.privateKey || ''
    }
    genForm.comment = ''
    pushToast(genForm.saveAsManaged ? 'Managed SSH key created' : 'Key pair generated', 'ok')
    if (genForm.saveAsManaged) {
      await loadKeys()
    }
  } catch (err) {
    formError.value = err.message || 'Failed to generate SSH key pair'
  } finally {
    submitting.value = false
  }
}

// 预校验待导入的私钥格式与算法强度.
async function runValidate() {
  formError.value = ''
  validatedPreview.value = null
  validating.value = true
  try {
    const res = await sshKeyApi.validate(importForm.privateKey)
    validatedPreview.value = res.data
    pushToast('Private key is valid', 'ok')
  } catch (err) {
    formError.value = err.message || 'Invalid SSH private key'
  } finally {
    validating.value = false
  }
}

// 将外部私钥导入并托管保存至服务器.
async function submitImport() {
  formError.value = ''
  lastResult.value = null
  submitting.value = true
  try {
    const res = await sshKeyApi.importKey({
      privateKey: importForm.privateKey,
      comment: importForm.comment
    })
    const d = res.data || {}
    lastResult.value = {
      title: `Managed key imported (${d.sshKeyId})`,
      algorithm: d.algorithm,
      fingerprint: d.fingerprint,
      publicKey: d.publicKey,
      privateKey: ''
    }
    importForm.privateKey = ''
    importForm.comment = ''
    validatedPreview.value = null
    pushToast('SSH key imported', 'ok')
    await loadKeys()
  } catch (err) {
    formError.value = err.message || 'Failed to import SSH key'
  } finally {
    submitting.value = false
  }
}

function openDeleteConfirm(item) {
  deleteDialog.key = item
  deleteDialog.error = ''
  deleteDialog.loading = false
  deleteDialog.open = true
}

function resetDeleteDialog() {
  if (deleteDialog.loading) return
  deleteDialog.open = false
  deleteDialog.key = null
  deleteDialog.error = ''
}

// 删除托管 SSH 密钥 (若正被节点引用, 后端会自动清空对应节点的 SSH Key 配置而保留节点本身).
async function executeDeleteKey() {
  const target = deleteDialog.key
  if (!target) return
  deleteDialog.loading = true
  deleteDialog.error = ''
  tableError.value = ''
  try {
    const res = await sshKeyApi.remove(target.sshKeyId)
    const detached = Number(res.data?.detachedNodes || 0)
    pushToast(
      detached > 0
        ? `SSH key deleted (cleared from ${detached} node(s))`
        : 'SSH key deleted',
      'ok'
    )
    await loadKeys()
    deleteDialog.loading = false
    resetDeleteDialog()
  } catch (err) {
    deleteDialog.error = err.message || 'Failed to delete SSH key'
    deleteDialog.loading = false
  }
}
</script>

<style scoped>
.block-gap {
  margin-bottom: 16px;
}

.ref-badges {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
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

.key-label {
  font-weight: 500;
}

.key-id-sub {
  font-size: 0.76rem;
}

.fingerprint-cell {
  font-size: 0.8rem;
  word-break: break-all;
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

.sub-tabs {
  display: flex;
  gap: 20px;
  border-bottom: 1px solid var(--line);
  margin-bottom: 18px;
}

.sub-tab {
  position: relative;
  padding: 9px 0;
  border: none;
  background: transparent;
  color: var(--muted);
  font-size: 0.92rem;
  font-weight: 500;
  cursor: pointer;
}

.sub-tab:hover {
  color: var(--ink);
}

.sub-tab.active {
  color: var(--signal);
}

.sub-tab.active::after {
  content: '';
  position: absolute;
  left: 0;
  right: 0;
  bottom: -1px;
  height: 2px;
  background-color: var(--signal);
}

.key-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
  max-width: 680px;
}

.grid-3 {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
}

.narrow-field {
  max-width: 320px;
}

.textarea {
  min-height: 128px;
  resize: vertical;
}

.check-row {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 0.9rem;
  cursor: pointer;
}

.inline-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}

.result-panel {
  margin-top: 22px;
  padding: 16px;
  border: 1px solid var(--line-strong);
  border-left: 3px solid var(--ok);
  border-radius: var(--radius);
  background-color: var(--paper);
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.result-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}

.priv-head {
  margin-top: 8px;
}

.key-pre {
  margin: 0;
  padding: 10px 12px;
  background-color: var(--surface);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  font-size: 0.78rem;
  white-space: pre-wrap;
  word-break: break-all;
}

@media (max-width: 680px) {
  .grid-3 {
    grid-template-columns: 1fr;
  }

  .narrow-field {
    max-width: none;
  }
}
</style>

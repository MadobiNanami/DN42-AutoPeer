<!-- 本页面为管理员专属 SSH Key Configuration 页面, 用于管理已有托管 SSH 密钥、生成新密钥对或导入外部私钥. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>{{ t('sshKeys.title') }}</h1>
          <p class="muted">
            {{ t('sshKeys.subtitle') }}
          </p>
        </div>
        <button
          type="button"
          class="btn btn-secondary"
          :disabled="loading"
          @click="loadKeys"
        >
          {{ loading ? t('common.refreshing') : t('common.refresh') }}
        </button>
      </div>

      <div v-if="tableError" class="notice notice-error block-gap" role="alert">
        {{ tableError }}
      </div>

      <div v-if="!loading && keys.length === 0" class="empty-state">
        <p class="empty-title">{{ t('sshKeys.emptyTitle') }}</p>
        <p class="muted">
          {{ t('sshKeys.emptyDesc') }}
        </p>
      </div>

      <div v-else-if="keys.length > 0" class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>{{ t('sshKeys.colLabelId') }}</th>
              <th>{{ t('sshKeys.colAlgorithm') }}</th>
              <th>{{ t('sshKeys.colFingerprint') }}</th>
              <th>{{ t('sshKeys.colReferencedBy') }}</th>
              <th>{{ t('sshKeys.colCreatedAt') }}</th>
              <th>{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in keys" :key="item.sshKeyId">
              <td>
                <div class="key-label">{{ item.comment || t('sshKeys.unnamedKey') }}</div>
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
                <span v-else class="badge">{{ t('sshKeys.unused') }}</span>
              </td>
              <td class="mono muted">{{ formatTime(item.createdAt) }}</td>
              <td>
                <div class="row-actions">
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    @click="copyPublicKey(item.publicKey)"
                  >
                    {{ t('sshKeys.copyPublicKey') }}
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost-danger"
                    @click="openDeleteConfirm(item)"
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

    <section class="section-block">
      <div class="section-head">
        <div>
          <h2>{{ t('sshKeys.createOrImportTitle') }}</h2>
          <p class="muted">
            {{ t('sshKeys.createOrImportDesc') }}
          </p>
        </div>
      </div>

      <nav class="sub-tabs" :aria-label="t('sshKeys.actionAria')">
        <button
          type="button"
          class="sub-tab"
          :class="{ active: activeTab === 'generate' }"
          @click="switchTab('generate')"
        >
          {{ t('sshKeys.tabGenerate') }}
        </button>
        <button
          type="button"
          class="sub-tab"
          :class="{ active: activeTab === 'import' }"
          @click="switchTab('import')"
        >
          {{ t('sshKeys.tabImport') }}
        </button>
      </nav>

      <div v-if="formError" class="notice notice-error block-gap" role="alert">
        {{ formError }}
      </div>

      <!-- 生成新 SSH 密钥对 -->
      <form v-if="activeTab === 'generate'" class="key-form" @submit.prevent="submitGenerate">
        <div class="grid-3">
          <div class="field">
            <label class="field-label" for="sk-algo">{{ t('sshKeys.algorithm') }}</label>
            <select id="sk-algo" v-model="genForm.algorithm" class="input">
              <option v-for="alg in algorithms" :key="alg.name" :value="alg.name">
                {{ alg.name }}
              </option>
            </select>
          </div>

          <div v-if="genForm.algorithm === 'ecdsa'" class="field">
            <label class="field-label" for="sk-curve">{{ t('sshKeys.curve') }}</label>
            <select id="sk-curve" v-model="genForm.curve" class="input">
              <option value="P256">P256</option>
              <option value="P384">P384</option>
              <option value="P521">P521</option>
            </select>
          </div>

          <div v-if="genForm.algorithm === 'rsa'" class="field">
            <label class="field-label" for="sk-bits">{{ t('sshKeys.keySize') }}</label>
            <select id="sk-bits" v-model.number="genForm.bits" class="input">
              <option :value="2048">2048</option>
              <option :value="3072">3072</option>
              <option :value="4096">4096</option>
            </select>
          </div>

          <div class="field">
            <label class="field-label" for="sk-comment">{{ t('sshKeys.commentOptional') }}</label>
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
          <span>{{ t('sshKeys.saveAsManaged') }}</span>
        </label>

        <div class="form-actions">
          <button type="submit" class="btn btn-primary" :disabled="submitting">
            {{ submitting ? t('sshKeys.generating') : t('sshKeys.generateKeyPair') }}
          </button>
        </div>
      </form>

      <!-- 导入现有 OpenSSH / PEM 私钥 -->
      <form v-if="activeTab === 'import'" class="key-form" @submit.prevent="submitImport">
        <div class="field narrow-field">
          <label class="field-label" for="imp-comment">{{ t('sshKeys.labelCommentOptional') }}</label>
          <input
            id="imp-comment"
            v-model.trim="importForm.comment"
            class="input mono"
            placeholder="router-prod-key"
          />
        </div>

        <div class="field">
          <label class="field-label" for="imp-priv">{{ t('sshKeys.privateKeyLabel') }}</label>
          <textarea
            id="imp-priv"
            v-model="importForm.privateKey"
            rows="6"
            class="input textarea mono"
            placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
            required
          ></textarea>
          <span class="field-hint">
            {{ t('sshKeys.privateKeyHint') }}
          </span>
        </div>

        <div v-if="validatedPreview" class="notice notice-ok">
          {{ t('sshKeys.validKeyBefore') }} <span class="mono">{{ validatedPreview.algorithm }}</span> {{ t('sshKeys.validKeyMid') }} (<span class="mono">{{ validatedPreview.fingerprint }}</span>).
        </div>

        <div class="inline-actions">
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="validating || !importForm.privateKey.trim()"
            @click="runValidate"
          >
            {{ validating ? t('sshKeys.validating') : t('sshKeys.validateKey') }}
          </button>
          <button type="submit" class="btn btn-primary" :disabled="submitting">
            {{ submitting ? t('sshKeys.importing') : t('sshKeys.importKey') }}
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
            {{ t('sshKeys.copyPublicKey') }}
          </button>
        </div>
        <p class="field-hint">
          {{ t('sshKeys.addToAuthorizedKeysBefore') }} <span class="mono">~/.ssh/authorized_keys</span> {{ t('sshKeys.addToAuthorizedKeysAfter') }}
        </p>
        <pre class="mono key-pre">{{ lastResult.publicKey }}</pre>

        <template v-if="lastResult.privateKey">
          <div class="result-head priv-head">
            <span class="field-label">{{ t('sshKeys.privateKeyOnceLabel') }}</span>
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              @click="copyPublicKey(lastResult.privateKey)"
            >
              {{ t('sshKeys.copyPrivateKey') }}
            </button>
          </div>
          <pre class="mono key-pre">{{ lastResult.privateKey }}</pre>
        </template>
      </div>
    </section>

    <!-- 删除托管 SSH 密钥二次确认对话框 -->
    <ConfirmDialog
      v-model="deleteDialog.open"
      :title="t('sshKeys.deleteDialogTitle')"
      :message="deleteDialog.key ? t('sshKeys.deleteDialogMessage', { name: deleteDialog.key.comment || deleteDialog.key.sshKeyId, algorithm: deleteDialog.key.algorithm }) : ''"
      :confirm-text="t('sshKeys.deleteConfirmText')"
      :loading-text="t('common.deleting')"
      variant="danger"
      :loading="deleteDialog.loading"
      :error="deleteDialog.error"
      @confirm="executeDeleteKey"
      @cancel="resetDeleteDialog"
    >
      <div v-if="deleteDialog.key?.nodeNames?.length > 0" class="notice notice-warn">
        {{ t('sshKeys.deleteReferencedWarnBefore', { count: deleteDialog.key.nodeNames.length }) }}
        <span class="mono">{{ deleteDialog.key.nodeNames.join(', ') }}</span>.
        {{ t('sshKeys.deleteReferencedWarnAfter') }}
      </div>
    </ConfirmDialog>
  </div>
</template>

<script setup>
import { ref, reactive, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { sshKeyApi } from '../api/utils.js'
import { pushToast } from '../utils/toast.js'

const { t } = useI18n()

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
    tableError.value = err.message || t('sshKeys.loadFailed')
  } finally {
    loading.value = false
  }
}

// 复制公钥或私钥到剪贴板.
async function copyPublicKey(text) {
  try {
    await navigator.clipboard.writeText(text)
    pushToast(t('common.copiedToClipboard'), 'info')
  } catch {
    pushToast(t('common.clipboardError'), 'error')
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
        ? t('sshKeys.createdTitle', { id: d.sshKeyId })
        : t('sshKeys.generatedNotSavedTitle'),
      algorithm: d.algorithm,
      fingerprint: d.fingerprint,
      publicKey: d.publicKey,
      privateKey: d.privateKey || ''
    }
    genForm.comment = ''
    pushToast(genForm.saveAsManaged ? t('sshKeys.createdToast') : t('sshKeys.generatedToast'), 'ok')
    if (genForm.saveAsManaged) {
      await loadKeys()
    }
  } catch (err) {
    formError.value = err.message || t('sshKeys.generateFailed')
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
    pushToast(t('sshKeys.validToast'), 'ok')
  } catch (err) {
    formError.value = err.message || t('sshKeys.invalidKey')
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
      title: t('sshKeys.importedTitle', { id: d.sshKeyId }),
      algorithm: d.algorithm,
      fingerprint: d.fingerprint,
      publicKey: d.publicKey,
      privateKey: ''
    }
    importForm.privateKey = ''
    importForm.comment = ''
    validatedPreview.value = null
    pushToast(t('sshKeys.importedToast'), 'ok')
    await loadKeys()
  } catch (err) {
    formError.value = err.message || t('sshKeys.importFailed')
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
        ? t('sshKeys.deletedDetachedToast', { count: detached })
        : t('sshKeys.deletedToast'),
      'ok'
    )
    await loadKeys()
    deleteDialog.loading = false
    resetDeleteDialog()
  } catch (err) {
    deleteDialog.error = err.message || t('sshKeys.deleteFailed')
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

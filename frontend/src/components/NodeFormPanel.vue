<!-- 本组件实现管理员新增与编辑边缘节点的表单面板, 强制仅使用 SSH 公私钥认证并内置托管密钥生成与私钥在线校验. -->
<template>
  <form class="node-form" @submit.prevent="handleSubmit">
    <div class="form-top">
      <div>
        <h2>{{ isEdit ? `Edit node: ${initialNode.name}` : 'Add edge node' }}</h2>
        <p class="muted">
          SSH connections use public-key authentication only. Password login is disabled.
        </p>
      </div>
      <button type="button" class="btn btn-secondary" @click="$emit('cancel')">
        Cancel
      </button>
    </div>

    <div v-if="errorMessage" class="notice notice-error" role="alert">
      {{ errorMessage }}
    </div>

    <!-- 基础与 SSH 连接参数 -->
    <div class="group-block">
      <h3>Node identity and SSH</h3>
      <div class="grid-3">
        <div class="field">
          <label class="field-label" for="nf-name">Node name</label>
          <input id="nf-name" v-model.trim="form.name" class="input mono" placeholder="hk-edge-01" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-region">Region code</label>
          <input id="nf-region" v-model.trim="form.region" class="input mono" placeholder="AP-HK" required />
        </div>
        <div v-if="isEdit" class="field">
          <label class="field-label" for="nf-status">Status</label>
          <select id="nf-status" v-model="form.status" class="input">
            <option value="online">online</option>
            <option value="maintenance">maintenance</option>
            <option value="offline">offline</option>
          </select>
        </div>
      </div>

      <div class="grid-3">
        <div class="field">
          <label class="field-label" for="nf-ssh-host">SSH host</label>
          <input id="nf-ssh-host" v-model.trim="form.sshHost" class="input mono" placeholder="203.0.113.10" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-ssh-port">SSH port</label>
          <input id="nf-ssh-port" v-model.number="form.sshPort" type="number" min="1" max="65535" class="input mono" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-ssh-user">SSH user</label>
          <input id="nf-ssh-user" v-model.trim="form.sshUser" class="input mono" placeholder="root" required />
        </div>
      </div>
    </div>

    <!-- 仅公钥 SSH 认证配置 -->
    <div class="group-block">
      <h3>SSH key authentication {{ isEdit ? '(leave unchanged to keep current key)' : '' }}</h3>
      <div class="key-mode-bar">
        <button
          v-if="isEdit"
          type="button"
          class="btn btn-compact"
          :class="keyMode === 'keep' ? 'btn-primary' : 'btn-secondary'"
          @click="keyMode = 'keep'"
        >
          Keep current key
        </button>
        <button
          type="button"
          class="btn btn-compact"
          :class="keyMode === 'managed' ? 'btn-primary' : 'btn-secondary'"
          @click="keyMode = 'managed'"
        >
          Managed SSH key
        </button>
        <button
          type="button"
          class="btn btn-compact"
          :class="keyMode === 'custom' ? 'btn-primary' : 'btn-secondary'"
          @click="keyMode = 'custom'"
        >
          Custom private key
        </button>
      </div>

      <div v-if="keyMode === 'managed'" class="key-subbox">
        <div class="grid-3">
          <div class="field">
            <label class="field-label" for="nf-key-algo">Algorithm</label>
            <select id="nf-key-algo" v-model="genForm.algorithm" class="input">
              <option v-for="alg in algorithms" :key="alg.name" :value="alg.name">
                {{ alg.name }}
              </option>
            </select>
          </div>
          <div v-if="genForm.algorithm === 'ecdsa'" class="field">
            <label class="field-label" for="nf-key-curve">Curve</label>
            <select id="nf-key-curve" v-model="genForm.curve" class="input">
              <option value="P256">P256</option>
              <option value="P384">P384</option>
              <option value="P521">P521</option>
            </select>
          </div>
          <div v-if="genForm.algorithm === 'rsa'" class="field">
            <label class="field-label" for="nf-key-bits">Key size (bits)</label>
            <select id="nf-key-bits" v-model.number="genForm.bits" class="input">
              <option :value="2048">2048</option>
              <option :value="3072">3072</option>
              <option :value="4096">4096</option>
            </select>
          </div>
          <div class="field align-end">
            <button
              type="button"
              class="btn btn-secondary"
              :disabled="generatingKey"
              @click="generateManagedKey"
            >
              {{ generatingKey ? 'Generating...' : 'Generate managed key' }}
            </button>
          </div>
        </div>

        <div class="field">
          <label class="field-label" for="nf-ssh-key-id">Managed key ID</label>
          <input
            id="nf-ssh-key-id"
            v-model.trim="form.sshKeyId"
            class="input mono"
            placeholder="Generate a key above or paste an existing managed sshKeyId"
          />
        </div>

        <div v-if="generatedPubKey" class="notice notice-ok key-preview">
          <div>
            <strong>Deploy this public key to ~/.ssh/authorized_keys on the node before saving:</strong>
          </div>
          <code class="mono pubkey-text">{{ generatedPubKey }}</code>
          <div class="key-meta">
            <span class="mono">{{ generatedFingerprint }}</span>
            <button type="button" class="btn btn-secondary btn-compact" @click="copyText(generatedPubKey)">
              Copy public key
            </button>
          </div>
        </div>
      </div>

      <div v-if="keyMode === 'custom'" class="key-subbox">
        <div class="field">
          <label class="field-label" for="nf-priv-key">OpenSSH or PEM private key</label>
          <textarea
            id="nf-priv-key"
            v-model="form.sshPrivateKey"
            rows="5"
            class="input textarea mono"
            placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
          ></textarea>
          <span class="field-hint">
            Allowed: ed25519, ecdsa (P256/P384/P521), rsa (&gt;= 2048 bits). Stored on disk with 0600 permissions.
          </span>
        </div>
        <div class="inline-row">
          <button
            type="button"
            class="btn btn-secondary btn-compact"
            :disabled="validatingKey || !form.sshPrivateKey.trim()"
            @click="validateCustomKey"
          >
            {{ validatingKey ? 'Validating...' : 'Validate private key' }}
          </button>
          <span v-if="validatedInfo" class="mono muted">
            Valid {{ validatedInfo.algorithm }} ({{ validatedInfo.fingerprint }})
          </span>
        </div>
      </div>
    </div>

    <!-- DN42 BGP 与地址配置 -->
    <div class="group-block">
      <h3>DN42 routing and addresses</h3>
      <div class="grid-3">
        <div class="field">
          <label class="field-label" for="nf-asn">Node DN42 ASN</label>
          <input id="nf-asn" v-model.trim="form.dn42Asn" class="input mono" placeholder="AS4242421234" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-router-id">BIRD router ID (optional)</label>
          <input id="nf-router-id" v-model.trim="form.routerId" class="input mono" placeholder="Defaults to DN42 IPv4" />
        </div>
        <div class="field">
          <label class="field-label" for="nf-ll">Link-Local IPv6</label>
          <input id="nf-ll" v-model.trim="form.localLinkLocal" class="input mono" placeholder="fe80::1" required />
        </div>
      </div>

      <div class="grid-2">
        <div class="field">
          <label class="field-label" for="nf-dn42-v4">Local DN42 IPv4</label>
          <input id="nf-dn42-v4" v-model.trim="form.localDn42Ipv4" class="input mono" placeholder="172.22.100.1" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-dn42-v6">Local DN42 IPv6</label>
          <input id="nf-dn42-v6" v-model.trim="form.localDn42Ipv6" class="input mono" placeholder="fd42:4242:1234::1" required />
        </div>
      </div>

      <div class="grid-2">
        <div class="field">
          <label class="field-label" for="nf-pub-v4">Public IPv4 endpoint (optional)</label>
          <input id="nf-pub-v4" v-model.trim="form.publicIpv4" class="input mono" placeholder="203.0.113.10" />
        </div>
        <div class="field">
          <label class="field-label" for="nf-pub-v6">Public IPv6 endpoint (optional)</label>
          <input id="nf-pub-v6" v-model.trim="form.publicIpv6" class="input mono" placeholder="2001:db8::10" />
        </div>
      </div>

      <div class="grid-2">
        <div class="field">
          <label class="field-label" for="nf-own-v4">Announced DN42 IPv4 CIDRs (comma separated)</label>
          <input id="nf-own-v4" v-model.trim="form.dn42OwnNetsV4Text" class="input mono" placeholder="172.22.100.0/24" />
        </div>
        <div class="field">
          <label class="field-label" for="nf-own-v6">Announced DN42 IPv6 CIDRs (comma separated)</label>
          <input id="nf-own-v6" v-model.trim="form.dn42OwnNetsV6Text" class="input mono" placeholder="fd42:4242:1234::/48" />
        </div>
      </div>

      <div class="grid-2">
        <div class="field">
          <label class="field-label" for="nf-intra-v4">Protected intranet IPv4 CIDRs (optional)</label>
          <input id="nf-intra-v4" v-model.trim="form.intraNetsV4Text" class="input mono" placeholder="192.168.0.0/16, 10.10.0.0/16" />
        </div>
        <div class="field">
          <label class="field-label" for="nf-intra-v6">Protected intranet IPv6 CIDRs (optional)</label>
          <input id="nf-intra-v6" v-model.trim="form.intraNetsV6Text" class="input mono" placeholder="fd10:1234::/48" />
        </div>
      </div>

      <div class="field">
        <label class="field-label" for="nf-rpki">RPKI RTR servers (optional, comma separated host:port)</label>
        <input id="nf-rpki" v-model.trim="form.rpkiServersText" class="input mono" placeholder="rpki1.dn42.us:8082, rpki2.dn42.us:8082" />
      </div>
    </div>

    <!-- WireGuard 与容量配置 -->
    <div class="group-block">
      <h3>WireGuard and capacity</h3>
      <div class="grid-2">
        <div class="field">
          <label class="field-label" for="nf-wg-pub">Node WireGuard public key</label>
          <input id="nf-wg-pub" v-model.trim="form.wgPubKey" class="input mono" placeholder="44-char base64 public key" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-wg-priv">
            Node WireGuard private key {{ isEdit ? '(leave blank to keep current)' : '' }}
          </label>
          <input
            id="nf-wg-priv"
            v-model.trim="form.wgPrivKey"
            type="password"
            class="input mono"
            placeholder="44-char base64 private key"
            :required="!isEdit"
          />
        </div>
      </div>

      <div class="grid-3">
        <div class="field">
          <label class="field-label" for="nf-port-start">WG port start</label>
          <input id="nf-port-start" v-model.number="form.portRangeStart" type="number" min="1024" max="65535" class="input mono" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-port-end">WG port end</label>
          <input id="nf-port-end" v-model.number="form.portRangeEnd" type="number" min="1024" max="65535" class="input mono" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-max-peers">Max peers</label>
          <input id="nf-max-peers" v-model.number="form.maxPeers" type="number" min="1" max="10000" class="input mono" required />
        </div>
      </div>

      <label v-if="!isEdit" class="check-row">
        <input v-model="form.autoInitBird" type="checkbox" />
        <span>Initialize BIRD 2 configuration immediately after creating the node</span>
      </label>
    </div>

    <div class="form-footer">
      <button type="submit" class="btn btn-primary" :disabled="submitting">
        {{ submitting ? 'Saving...' : isEdit ? 'Save node changes' : 'Add node' }}
      </button>
    </div>
  </form>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { nodesApi } from '../api/nodes.js'
import { sshKeyApi } from '../api/utils.js'
import { pushToast } from '../utils/toast.js'

const props = defineProps({
  initialNode: {
    type: Object,
    default: null
  }
})

const emit = defineEmits(['saved', 'cancel'])

const isEdit = computed(() => Boolean(props.initialNode))
const keyMode = ref(isEdit.value ? 'keep' : 'managed')
const submitting = ref(false)
const generatingKey = ref(false)
const validatingKey = ref(false)
const errorMessage = ref('')

const algorithms = ref([
  { name: 'ed25519' },
  { name: 'ecdsa' },
  { name: 'rsa' }
])

const genForm = reactive({
  algorithm: 'ed25519',
  curve: 'P256',
  bits: 4096
})

const generatedPubKey = ref('')
const generatedFingerprint = ref('')
const validatedInfo = ref(null)

const n = props.initialNode || {}
const form = reactive({
  name: n.name || '',
  region: n.region || '',
  status: n.status || 'online',
  sshHost: n.sshHost || '',
  sshPort: n.sshPort || 22,
  sshUser: n.sshUser || 'root',
  sshKeyId: '',
  sshPrivateKey: '',
  dn42Asn: n.dn42Asn ? String(n.dn42Asn) : '',
  routerId: n.routerId || '',
  localDn42Ipv4: n.localDn42Ipv4 || '',
  localDn42Ipv6: n.localDn42Ipv6 || '',
  localLinkLocal: n.localLinkLocal || '',
  publicIpv4: n.publicIpv4 || '',
  publicIpv6: n.publicIpv6 || '',
  dn42OwnNetsV4Text: (n.dn42OwnNetsV4 || []).join(', '),
  dn42OwnNetsV6Text: (n.dn42OwnNetsV6 || []).join(', '),
  intraNetsV4Text: (n.intraNetsV4 || []).join(', '),
  intraNetsV6Text: (n.intraNetsV6 || []).join(', '),
  rpkiServersText: (n.rpkiServers || []).join(', '),
  wgPubKey: n.wgPubKey || '',
  wgPrivKey: '',
  portRangeStart: n.portRangeStart || 20000,
  portRangeEnd: n.portRangeEnd || 29999,
  maxPeers: n.maxPeers || 100,
  autoInitBird: true
})

onMounted(async () => {
  try {
    const res = await sshKeyApi.algorithms()
    if (Array.isArray(res.data?.algorithms) && res.data.algorithms.length) {
      algorithms.value = res.data.algorithms
    }
    if (res.data?.defaultAlgorithm) {
      genForm.algorithm = res.data.defaultAlgorithm
    }
  } catch {
    // 使用内置默认算法列表兜底.
  }
})

// 按逗号拆分可选文本列表并去除空项.
function splitCSV(text) {
  return String(text || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

// 复制文本至剪贴板.
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text)
    pushToast('Public key copied', 'info')
  } catch {
    pushToast('Unable to access clipboard', 'error')
  }
}

// 调用服务端生成托管 SSH 密钥并自动填充 sshKeyId.
async function generateManagedKey() {
  errorMessage.value = ''
  generatingKey.value = true
  try {
    const payload = {
      algorithm: genForm.algorithm,
      comment: form.name ? `autopeer-${form.name}` : 'dn42-autopeer',
      saveAsManaged: true
    }
    if (genForm.algorithm === 'ecdsa') payload.curve = genForm.curve
    if (genForm.algorithm === 'rsa') payload.bits = genForm.bits

    const res = await sshKeyApi.generate(payload)
    form.sshKeyId = res.data.sshKeyId
    generatedPubKey.value = res.data.publicKey
    generatedFingerprint.value = res.data.fingerprint
    pushToast('Managed SSH key generated', 'ok')
  } catch (err) {
    errorMessage.value = err.message || 'Failed to generate managed SSH key'
  } finally {
    generatingKey.value = false
  }
}

// 在线校验管理员粘贴的自定义私钥格式与强度.
async function validateCustomKey() {
  errorMessage.value = ''
  validatedInfo.value = null
  validatingKey.value = true
  try {
    const res = await sshKeyApi.validate(form.sshPrivateKey)
    validatedInfo.value = res.data
    pushToast('Private key is valid', 'ok')
  } catch (err) {
    errorMessage.value = err.message || 'Invalid SSH private key'
  } finally {
    validatingKey.value = false
  }
}

// 提交新增或编辑边缘节点请求.
async function handleSubmit() {
  errorMessage.value = ''
  const payload = {
    name: form.name,
    region: form.region,
    sshHost: form.sshHost,
    sshPort: Number(form.sshPort),
    sshUser: form.sshUser,
    dn42Asn: form.dn42Asn,
    routerId: form.routerId || form.localDn42Ipv4,
    localDn42Ipv4: form.localDn42Ipv4,
    localDn42Ipv6: form.localDn42Ipv6,
    localLinkLocal: form.localLinkLocal,
    publicIpv4: form.publicIpv4,
    publicIpv6: form.publicIpv6,
    dn42OwnNetsV4: splitCSV(form.dn42OwnNetsV4Text),
    dn42OwnNetsV6: splitCSV(form.dn42OwnNetsV6Text),
    intraNetsV4: splitCSV(form.intraNetsV4Text),
    intraNetsV6: splitCSV(form.intraNetsV6Text),
    rpkiServers: splitCSV(form.rpkiServersText),
    wgPubKey: form.wgPubKey,
    portRangeStart: Number(form.portRangeStart),
    portRangeEnd: Number(form.portRangeEnd),
    maxPeers: Number(form.maxPeers)
  }

  if (keyMode.value === 'managed') {
    if (!form.sshKeyId) {
      errorMessage.value = 'Generate or enter a managed sshKeyId.'
      return
    }
    payload.sshKeyId = form.sshKeyId
  } else if (keyMode.value === 'custom') {
    if (!form.sshPrivateKey.trim()) {
      errorMessage.value = 'Paste a valid OpenSSH or PEM private key.'
      return
    }
    payload.sshPrivateKey = form.sshPrivateKey
  }

  submitting.value = true
  try {
    if (isEdit.value) {
      payload.nodeId = props.initialNode.id
      payload.status = form.status
      if (form.wgPrivKey) {
        payload.wgPrivKey = form.wgPrivKey
      }
      await nodesApi.edit(payload)
      pushToast('Node changes saved', 'ok')
      emit('saved', null)
    } else {
      payload.wgPrivKey = form.wgPrivKey
      payload.autoInitBird = form.autoInitBird
      const res = await nodesApi.add(payload)
      const data = res.data || {}
      if (form.autoInitBird && !data.birdInitialized) {
        pushToast('Node added, but automatic BIRD 2 init failed. Check node details.', 'error', 5000)
      } else {
        pushToast('Node added', 'ok')
      }
      emit('saved', data)
    }
  } catch (err) {
    errorMessage.value = err.message || 'Failed to save node'
  } finally {
    submitting.value = false
  }
}
</script>

<style scoped>
.node-form {
  display: flex;
  flex-direction: column;
  gap: 24px;
  padding: 24px 0;
  border-top: 1px solid var(--line-strong);
  border-bottom: 1px solid var(--line-strong);
}

.form-top {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
}

.group-block {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding-top: 16px;
  border-top: 1px solid var(--line);
}

.grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}

.grid-3 {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 14px;
}

.align-end {
  justify-content: flex-end;
}

.key-mode-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.key-subbox {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 14px;
  background-color: var(--paper);
  border: 1px solid var(--line);
  border-radius: var(--radius);
}

.key-preview {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.pubkey-text {
  display: block;
  word-break: break-all;
  font-size: 0.78rem;
  color: var(--ink);
}

.key-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 0.8rem;
}

.textarea {
  min-height: 112px;
  resize: vertical;
}

.inline-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
}

.check-row {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 0.9rem;
  cursor: pointer;
}

.btn-compact {
  min-height: 34px;
  padding: 0 12px;
  font-size: 0.84rem;
}

.form-footer {
  padding-top: 4px;
}

@media (max-width: 720px) {
  .grid-2,
  .grid-3 {
    grid-template-columns: 1fr;
  }
}
</style>

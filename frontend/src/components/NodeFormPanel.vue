<!-- 本组件实现管理员新增与编辑边缘节点的表单面板, 直接从 SSH Key Configuration 中选择已有托管 SSH 密钥. -->
<template>
  <form class="node-form" :class="{ 'in-dialog': inDialog }" @submit.prevent="handleSubmit">
    <div v-if="!inDialog" class="form-top">
      <div>
        <h2>{{ isEdit ? `Edit node: ${initialNode.name}` : 'Add edge node' }}</h2>
        <p class="muted">
          SSH connections use public-key authentication only. Select a managed key configured in SSH Key Configuration.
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

      <div v-if="isEdit && !props.initialNode?.sshPublicKey" class="notice notice-warn">
        This node currently has no SSH key configured (its previous key was removed). Select a managed SSH key below to restore SSH connectivity.
      </div>

      <div class="field">
        <label class="field-label" for="nf-ssh-key">
          Managed SSH key {{ isEdit ? '(optional, leave unchanged to keep current key)' : '' }}
        </label>
        <select
          id="nf-ssh-key"
          v-model="form.sshKeyId"
          class="input mono"
          :required="!isEdit"
        >
          <option value="">
            {{
              isEdit
                ? props.initialNode?.sshPublicKey
                  ? 'Keep current SSH key'
                  : 'Select a managed SSH key'
                : 'Select a managed SSH key'
            }}
          </option>
          <option v-for="k in availableKeys" :key="k.sshKeyId" :value="k.sshKeyId">
            {{ formatKeyOption(k) }}
          </option>
        </select>
        <span class="field-hint">
          Need a new key? Create or import one in
          <router-link to="/ssh-keys" @click="$emit('cancel')">SSH Key Configuration</router-link>.
        </span>
      </div>

      <div v-if="selectedKeyObj" class="notice key-preview">
        <div class="key-preview-head">
          <span class="mono">{{ selectedKeyObj.algorithm }} / {{ selectedKeyObj.fingerprint }}</span>
          <button type="button" class="btn btn-secondary btn-compact" @click="copyPublicKey(selectedKeyObj.publicKey)">
            Copy public key
          </button>
        </div>
        <code class="mono pubkey-text">{{ selectedKeyObj.publicKey }}</code>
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
      <button type="button" class="btn btn-secondary" :disabled="submitting" @click="$emit('cancel')">
        Cancel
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
  },
  inDialog: {
    type: Boolean,
    default: false
  }
})

const emit = defineEmits(['saved', 'cancel'])

const isEdit = computed(() => Boolean(props.initialNode))
const submitting = ref(false)
const errorMessage = ref('')
const managedKeys = ref([])

const n = props.initialNode || {}
const form = reactive({
  name: n.name || '',
  region: n.region || '',
  status: n.status || 'online',
  sshHost: n.sshHost || '',
  sshPort: n.sshPort || 22,
  sshUser: n.sshUser || 'root',
  sshKeyId: '',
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

// SSH Key 与节点完全解耦, 全部托管密钥均可供任意节点选用.
const availableKeys = computed(() => managedKeys.value)

const selectedKeyObj = computed(() => {
  if (!form.sshKeyId) return null
  return managedKeys.value.find((k) => k.sshKeyId === form.sshKeyId) || null
})

onMounted(async () => {
  try {
    const res = await sshKeyApi.list()
    managedKeys.value = Array.isArray(res.data?.keys) ? res.data.keys : []
  } catch (err) {
    errorMessage.value = err.message || 'Failed to load managed SSH keys'
  }
})

// 格式化下拉列表中的托管密钥展示项.
function formatKeyOption(k) {
  const label = k.comment ? `${k.comment} (${k.algorithm})` : `${k.sshKeyId.slice(0, 8)} (${k.algorithm})`
  return `${label} — ${k.fingerprint}`
}

// 按逗号拆分可选文本列表并去除空项.
function splitCSV(text) {
  return String(text || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

// 复制公钥到剪贴板.
async function copyPublicKey(text) {
  try {
    await navigator.clipboard.writeText(text)
    pushToast('Public key copied', 'info')
  } catch {
    pushToast('Unable to access clipboard', 'error')
  }
}

// 提交新增或编辑边缘节点请求.
async function handleSubmit() {
  errorMessage.value = ''
  if (!isEdit.value && !form.sshKeyId) {
    errorMessage.value = 'Select a managed SSH key before adding the node.'
    return
  }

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

  if (form.sshKeyId) {
    payload.sshKeyId = form.sshKeyId
  }

  submitting.value = true
  try {
    if (isEdit.value) {
      payload.nodeId = props.initialNode.id
      payload.status = form.status
      if (form.wgPrivKey) {
        payload.wgPrivKey = form.wgPrivKey
      }
      const res = await nodesApi.edit(payload)
      const data = res.data || {}
      if (data.birdSyncError) {
        pushToast('Node saved, but BIRD 2 config sync failed. Check node details.', 'error', 5000)
      } else if (data.birdSynced) {
        pushToast('Node changes saved and BIRD 2 synced', 'ok')
      } else {
        pushToast('Node changes saved', 'ok')
      }
      emit('saved', { ...data, isEdit: true })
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

.node-form.in-dialog {
  padding: 0;
  border-top: none;
  border-bottom: none;
  gap: 20px;
}

.node-form.in-dialog .group-block:first-of-type {
  padding-top: 0;
  border-top: none;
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

.key-preview {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.key-preview-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 0.82rem;
}

.pubkey-text {
  display: block;
  word-break: break-all;
  font-size: 0.78rem;
  color: var(--ink);
}

.check-row {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 0.9rem;
  cursor: pointer;
}

.btn-compact {
  min-height: 30px;
  padding: 0 10px;
  font-size: 0.8rem;
}

.form-footer {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  padding-top: 4px;
}

@media (max-width: 720px) {
  .grid-2,
  .grid-3 {
    grid-template-columns: 1fr;
  }
}
</style>

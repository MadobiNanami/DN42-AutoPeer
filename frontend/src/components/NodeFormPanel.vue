<!-- 本组件实现管理员编辑边缘节点的表单面板, 直接从 SSH Key Configuration 中选择已有托管 SSH 密钥. -->
<template>
  <form class="node-form" :class="{ 'in-dialog': inDialog }" @submit.prevent="handleSubmit">
    <div v-if="!inDialog" class="form-top">
      <div>
        <h2>{{ t('nodes.editDialogTitle', { name: initialNode.name }) }}</h2>
        <p class="muted">
          {{ t('nodes.editDialogSubtitle') }}
        </p>
      </div>
      <button type="button" class="btn btn-secondary" @click="$emit('cancel')">
        {{ t('common.cancel') }}
      </button>
    </div>

    <div v-if="errorMessage" class="notice notice-error" role="alert">
      {{ errorMessage }}
    </div>

    <!-- 基础与 SSH 连接参数 -->
    <div class="group-block">
      <h3>{{ t('nodes.form.identityAndSsh') }}</h3>
      <div class="grid-3">
        <div class="field">
          <label class="field-label" for="nf-name">{{ t('nodes.form.nodeName') }}</label>
          <input id="nf-name" v-model.trim="form.name" class="input mono" placeholder="hk-edge-01" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-region">{{ t('nodes.form.regionCode') }}</label>
          <input id="nf-region" v-model.trim="form.region" class="input mono" placeholder="AP-HK" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-status">{{ t('common.status') }}</label>
          <select id="nf-status" v-model="form.status" class="input">
            <option value="online">{{ t('common.nodeStatus.online') }}</option>
            <option value="maintenance">{{ t('common.nodeStatus.maintenance') }}</option>
            <option value="offline">{{ t('common.nodeStatus.offline') }}</option>
          </select>
        </div>
      </div>

      <div class="grid-3">
        <div class="field">
          <label class="field-label" for="nf-ssh-host">{{ t('nodes.form.sshHost') }}</label>
          <input id="nf-ssh-host" v-model.trim="form.sshHost" class="input mono" placeholder="203.0.113.10" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-ssh-port">{{ t('nodes.form.sshPort') }}</label>
          <input id="nf-ssh-port" v-model.number="form.sshPort" type="number" min="1" max="65535" class="input mono" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-ssh-user">{{ t('nodes.form.sshUser') }}</label>
          <input id="nf-ssh-user" v-model.trim="form.sshUser" class="input mono" placeholder="root" required />
        </div>
      </div>

      <div v-if="!props.initialNode?.sshPublicKey" class="notice notice-warn">
        {{ t('nodes.form.missingSshKeyWarn') }}
      </div>

      <div class="field">
        <label class="field-label" for="nf-ssh-key">
          {{ t('nodes.form.managedSshKeyOptional') }}
        </label>
        <select
          id="nf-ssh-key"
          v-model="form.sshKeyId"
          class="input mono"
        >
          <option value="">
            {{ props.initialNode?.sshPublicKey ? t('nodes.form.keepCurrentSshKey') : t('nodes.form.selectManagedSshKey') }}
          </option>
          <option v-for="k in availableKeys" :key="k.sshKeyId" :value="k.sshKeyId">
            {{ formatKeyOption(k) }}
          </option>
        </select>
        <span class="field-hint">
          {{ t('nodes.form.needNewKeyHintBefore') }}
          <router-link to="/ssh-keys" @click="$emit('cancel')">{{ t('nav.sshKeys') }}</router-link>.
        </span>
      </div>

      <div v-if="selectedKeyObj" class="notice key-preview">
        <div class="key-preview-head">
          <span class="mono">{{ selectedKeyObj.algorithm }} / {{ selectedKeyObj.fingerprint }}</span>
          <button type="button" class="btn btn-secondary btn-compact" @click="copyPublicKey(selectedKeyObj.publicKey)">
            {{ t('nodes.form.copyPublicKey') }}
          </button>
        </div>
        <code class="mono pubkey-text">{{ selectedKeyObj.publicKey }}</code>
      </div>
    </div>

    <!-- DN42 BGP 与地址配置 -->
    <div class="group-block">
      <h3>{{ t('nodes.form.dn42RoutingAndAddresses') }}</h3>
      <div class="grid-3">
        <div class="field">
          <label class="field-label" for="nf-asn">{{ t('nodes.form.nodeDn42Asn') }}</label>
          <input id="nf-asn" v-model.trim="form.dn42Asn" class="input mono" placeholder="AS4242421234" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-router-id">{{ t('nodes.form.birdRouterIdOptional') }}</label>
          <input id="nf-router-id" v-model.trim="form.routerId" class="input mono" :placeholder="t('nodes.form.defaultsToDn42Ipv4')" />
        </div>
        <div class="field">
          <label class="field-label" for="nf-ll">{{ t('nodes.form.linkLocalIpv6') }}</label>
          <input id="nf-ll" v-model.trim="form.localLinkLocal" class="input mono" placeholder="fe80::1" required />
        </div>
      </div>

      <div class="grid-2">
        <div class="field">
          <label class="field-label" for="nf-dn42-v4">{{ t('nodes.form.localDn42Ipv4') }}</label>
          <input id="nf-dn42-v4" v-model.trim="form.localDn42Ipv4" class="input mono" placeholder="172.22.100.1" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-dn42-v6">{{ t('nodes.form.localDn42Ipv6') }}</label>
          <input id="nf-dn42-v6" v-model.trim="form.localDn42Ipv6" class="input mono" placeholder="fd42:4242:1234::1" required />
        </div>
      </div>

      <div class="field">
        <label class="field-label" for="nf-pub-default">{{ t('nodes.form.defaultPublicAddressOptional') }}</label>
        <input
          id="nf-pub-default"
          v-model.trim="form.defaultPublicAddress"
          class="input mono"
          :placeholder="t('nodes.form.defaultPublicAddressPlaceholder')"
        />
        <span class="field-hint">
          {{ t('nodes.form.defaultPublicAddressHint') }}
        </span>
      </div>

      <div class="grid-2">
        <div class="field">
          <label class="field-label" for="nf-pub-v4">{{ t('nodes.form.publicIpv4Optional') }}</label>
          <input id="nf-pub-v4" v-model.trim="form.publicIpv4" class="input mono" :placeholder="t('nodes.form.publicIpv4Placeholder')" />
        </div>
        <div class="field">
          <label class="field-label" for="nf-pub-v6">{{ t('nodes.form.publicIpv6Optional') }}</label>
          <input id="nf-pub-v6" v-model.trim="form.publicIpv6" class="input mono" :placeholder="t('nodes.form.publicIpv6Placeholder')" />
        </div>
      </div>

      <div class="grid-2">
        <div class="field">
          <label class="field-label" for="nf-own-v4">{{ t('nodes.form.announcedIpv4') }}</label>
          <input id="nf-own-v4" v-model.trim="form.dn42OwnNetsV4Text" class="input mono" placeholder="172.22.100.0/24" />
        </div>
        <div class="field">
          <label class="field-label" for="nf-own-v6">{{ t('nodes.form.announcedIpv6') }}</label>
          <input id="nf-own-v6" v-model.trim="form.dn42OwnNetsV6Text" class="input mono" placeholder="fd42:4242:1234::/48" />
        </div>
      </div>

      <div class="grid-2">
        <div class="field">
          <label class="field-label" for="nf-intra-v4">{{ t('nodes.form.intranetIpv4') }}</label>
          <input id="nf-intra-v4" v-model.trim="form.intraNetsV4Text" class="input mono" placeholder="192.168.0.0/16, 10.10.0.0/16" />
        </div>
        <div class="field">
          <label class="field-label" for="nf-intra-v6">{{ t('nodes.form.intranetIpv6') }}</label>
          <input id="nf-intra-v6" v-model.trim="form.intraNetsV6Text" class="input mono" placeholder="fd10:1234::/48" />
        </div>
      </div>

      <div class="field">
        <label class="field-label" for="nf-rpki">{{ t('nodes.form.rpkiOptional') }}</label>
        <input id="nf-rpki" v-model.trim="form.rpkiServersText" class="input mono" placeholder="rpki1.dn42.us:8082, rpki2.dn42.us:8082" />
      </div>
    </div>

    <!-- WireGuard 与容量配置 -->
    <div class="group-block">
      <h3>{{ t('nodes.form.wgAndCapacity') }}</h3>
      <div class="grid-2">
        <div class="field">
          <label class="field-label" for="nf-wg-pub">{{ t('nodes.form.wgPubKey') }}</label>
          <input id="nf-wg-pub" v-model.trim="form.wgPubKey" class="input mono" :placeholder="t('nodes.form.wgPubKeyPlaceholder')" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-wg-priv">
            {{ t('nodes.form.wgPrivKeyKeep') }}
          </label>
          <input
            id="nf-wg-priv"
            v-model.trim="form.wgPrivKey"
            type="password"
            class="input mono"
            :placeholder="t('nodes.form.wgPrivKeyPlaceholder')"
          />
        </div>
      </div>

      <div class="grid-3">
        <div class="field">
          <label class="field-label" for="nf-port-start">{{ t('nodes.form.wgPortStart') }}</label>
          <input id="nf-port-start" v-model.number="form.portRangeStart" type="number" min="1024" max="65535" class="input mono" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-port-end">{{ t('nodes.form.wgPortEnd') }}</label>
          <input id="nf-port-end" v-model.number="form.portRangeEnd" type="number" min="1024" max="65535" class="input mono" required />
        </div>
        <div class="field">
          <label class="field-label" for="nf-max-peers">{{ t('nodes.form.maxPeers') }}</label>
          <input id="nf-max-peers" v-model.number="form.maxPeers" type="number" min="1" max="10000" class="input mono" required />
        </div>
      </div>
    </div>

    <div class="form-footer">
      <button type="submit" class="btn btn-primary" :disabled="submitting">
        {{ submitting ? t('common.saving') : t('nodes.form.saveNodeChanges') }}
      </button>
      <button type="button" class="btn btn-secondary" :disabled="submitting" @click="$emit('cancel')">
        {{ t('common.cancel') }}
      </button>
    </div>
  </form>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { nodesApi } from '../api/nodes.js'
import { sshKeyApi } from '../api/utils.js'
import { pushToast } from '../utils/toast.js'

const { t } = useI18n()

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
  defaultPublicAddress: n.defaultPublicAddress || '',
  dn42OwnNetsV4Text: (n.dn42OwnNetsV4 || []).join(', '),
  dn42OwnNetsV6Text: (n.dn42OwnNetsV6 || []).join(', '),
  intraNetsV4Text: (n.intraNetsV4 || []).join(', '),
  intraNetsV6Text: (n.intraNetsV6 || []).join(', '),
  rpkiServersText: (n.rpkiServers || []).join(', '),
  wgPubKey: n.wgPubKey || '',
  wgPrivKey: '',
  portRangeStart: n.portRangeStart || 20000,
  portRangeEnd: n.portRangeEnd || 29999,
  maxPeers: n.maxPeers || 100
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
    errorMessage.value = err.message || t('sshKeys.loadFailed')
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
    pushToast(t('nodes.form.publicKeyCopied'), 'info')
  } catch {
    pushToast(t('common.clipboardError'), 'error')
  }
}

// 提交编辑边缘节点请求.
async function handleSubmit() {
  errorMessage.value = ''

  const payload = {
    nodeId: props.initialNode.id,
    name: form.name,
    region: form.region,
    status: form.status,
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
    defaultPublicAddress: form.defaultPublicAddress,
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
  if (form.wgPrivKey) {
    payload.wgPrivKey = form.wgPrivKey
  }

  submitting.value = true
  try {
    const res = await nodesApi.edit(payload)
    const data = res.data || {}
    if (data.birdSyncError) {
      pushToast(t('nodes.form.savedBirdSyncFailedToast'), 'error', 5000)
    } else if (data.birdSynced) {
      pushToast(t('nodes.form.savedBirdSyncedToast'), 'ok')
    } else {
      pushToast(t('nodes.form.savedToast'), 'ok')
    }
    emit('saved', { ...data, nodeId: props.initialNode.id })
  } catch (err) {
    errorMessage.value = err.message || t('nodes.form.saveFailed')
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

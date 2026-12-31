<!-- 本组件实现三步式新增边缘节点向导: 1. SSH 连通性检测 -> 2. DN42 路由配置与模板/Peer 探测导入 -> 3. 目录探测、备份确认与初始化. -->
<template>
  <div class="wizard-root">
    <!-- 顶部三步进度条 -->
    <ol class="wizard-steps" :aria-label="t('nodes.wizard.stepsAria')">
      <li
        v-for="item in stepItems"
        :key="item.num"
        class="wizard-step"
        :class="{
          active: currentStep === item.num,
          done: currentStep > item.num || (item.num === 3 && initialized)
        }"
      >
        <span class="step-index mono">{{ item.num }}</span>
        <span class="step-label">{{ item.label }}</span>
      </li>
    </ol>

    <div v-if="errorMessage" class="notice notice-error" role="alert">
      {{ errorMessage }}
    </div>

    <!-- Step 1: Node identity and SSH -->
    <form v-if="currentStep === 1" class="wizard-form" @submit.prevent="handleStep1Next">
      <div class="group-block">
        <h3>{{ t('nodes.form.identityAndSsh') }}</h3>
        <div class="grid-2">
          <div class="field">
            <label class="field-label" for="nw-name">{{ t('nodes.form.nodeName') }}</label>
            <input
              id="nw-name"
              v-model.trim="form.name"
              class="input mono"
              placeholder="hk-edge-01"
              required
            />
          </div>
          <div class="field">
            <label class="field-label" for="nw-region">{{ t('nodes.form.regionCode') }}</label>
            <input
              id="nw-region"
              v-model.trim="form.region"
              class="input mono"
              placeholder="AP-HK"
              required
            />
          </div>
        </div>

        <div class="grid-3">
          <div class="field">
            <label class="field-label" for="nw-ssh-host">{{ t('nodes.form.sshHost') }}</label>
            <input
              id="nw-ssh-host"
              v-model.trim="form.sshHost"
              class="input mono"
              placeholder="203.0.113.10"
              required
            />
          </div>
          <div class="field">
            <label class="field-label" for="nw-ssh-port">{{ t('nodes.form.sshPort') }}</label>
            <input
              id="nw-ssh-port"
              v-model.number="form.sshPort"
              type="number"
              min="1"
              max="65535"
              class="input mono"
              required
            />
          </div>
          <div class="field">
            <label class="field-label" for="nw-ssh-user">{{ t('nodes.form.sshUser') }}</label>
            <input
              id="nw-ssh-user"
              v-model.trim="form.sshUser"
              class="input mono"
              placeholder="root"
              required
            />
          </div>
        </div>

        <div class="field">
          <label class="field-label" for="nw-ssh-key">{{ t('nodes.form.managedSshKey') }}</label>
          <select id="nw-ssh-key" v-model="form.sshKeyId" class="input mono" required>
            <option value="">{{ t('nodes.form.selectManagedSshKey') }}</option>
            <option v-for="k in managedKeys" :key="k.sshKeyId" :value="k.sshKeyId">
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
            <button
              type="button"
              class="btn btn-secondary btn-compact"
              @click="copyPublicKey(selectedKeyObj.publicKey)"
            >
              {{ t('nodes.form.copyPublicKey') }}
            </button>
          </div>
          <code class="mono pubkey-text">{{ selectedKeyObj.publicKey }}</code>
        </div>
      </div>

      <div class="wizard-actions">
        <button type="button" class="btn btn-secondary" :disabled="probingSsh" @click="$emit('cancel')">
          {{ t('common.cancel') }}
        </button>
        <button type="submit" class="btn btn-primary" :disabled="probingSsh">
          {{ probingSsh ? t('nodes.testingSsh') : t('common.next') }}
        </button>
      </div>
    </form>

    <!-- Step 2: DN42 routing and addresses (+ Import + WireGuard & capacity) -->
    <form v-else-if="currentStep === 2" class="wizard-form" @submit.prevent="handleStep2Next">
      <div v-if="sshProbeResult" class="notice notice-ok ssh-banner">
        <div class="ssh-banner-main">
          <strong>{{ t('nodes.wizard.sshReachable') }}</strong>
          <span class="mono">({{ sshProbeResult.latencyMs }} ms)</span>
          <span v-if="sshProbeResult.systemInfo?.osDistro">
            · {{ sshProbeResult.systemInfo.osDistro }}
          </span>
          <span v-if="sshProbeResult.systemInfo?.initSystem" class="badge badge-signal">
            {{ sshProbeResult.systemInfo.initSystem }}
          </span>
        </div>
        <div class="mono muted ssh-banner-sub">
          BIRD: {{ sshProbeResult.birdVersion || t('common.notDetected') }} · WireGuard:
          {{ sshProbeResult.wgInstalled ? t('common.installed') : t('common.notDetected') }}
        </div>
      </div>

      <!-- 模板配置与既有 Peer 探测导入栏 -->
      <div class="import-box">
        <div class="import-box-head">
          <div>
            <span class="field-label">{{ t('nodes.wizard.importTitle') }}</span>
            <span class="field-hint">
              {{ t('nodes.wizard.importHintBefore') }} <span class="mono">/etc/bird</span> {{ t('nodes.wizard.importHintMid') }} <span class="mono">/etc/wireguard</span> {{ t('nodes.wizard.importHintAfter') }}
              <br>
              <strong>{{ t('nodes.wizard.importWarning') }}</strong>
            </span>
          </div>
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="probingBird"
            @click="handleImportBirdConfig"
          >
            {{ probingBird ? t('nodes.wizard.probing') : t('nodes.wizard.importButton') }}
          </button>
        </div>

        <div
          v-if="importNotice"
          class="notice"
          :class="importNoticeType === 'ok' ? 'notice-ok' : importNoticeType === 'warn' ? 'notice-warn' : ''"
        >
          {{ importNotice }}
        </div>

        <!-- 若探测到已有 DN42 Peer, 向用户确认是否一并导入 -->
        <div v-if="detectedPeers.length > 0" class="peer-confirm-box">
          <div class="peer-confirm-head">
            <strong>{{ t('nodes.wizard.detectedPeersTitle', { count: detectedPeers.length }) }}</strong>
            <span class="field-hint">
              {{ t('nodes.wizard.detectedPeersHint') }}
            </span>
          </div>

          <ul class="detected-peer-list mono">
            <li v-for="p in detectedPeers" :key="`${p.asn}-${p.ifName}`">
              <span class="peer-asn">AS{{ p.asn }}</span>
              <span class="muted">{{ p.ifName }}</span>
              <span v-if="p.localWgPort" class="muted">UDP {{ p.localWgPort }}</span>
              <span class="muted">
                {{ [p.peerLinkLocal, p.peerIpv4, p.peerIpv6].filter(Boolean).join(', ') }}
              </span>
            </li>
          </ul>

          <div class="choice-row">
            <label class="choice-option">
              <input v-model="importExistingPeers" type="radio" :value="true" />
              <span>{{ t('nodes.wizard.importPeersYes') }}</span>
            </label>
            <label class="choice-option">
              <input v-model="importExistingPeers" type="radio" :value="false" />
              <span>{{ t('nodes.wizard.importPeersNo') }}</span>
            </label>
          </div>
        </div>
      </div>

      <!-- DN42 路由与地址配置 -->
      <div class="group-block">
        <h3>{{ t('nodes.form.dn42RoutingAndAddresses') }}</h3>
        <div class="grid-3">
          <div class="field">
            <label class="field-label" for="nw-asn">{{ t('nodes.form.nodeDn42Asn') }}</label>
            <input id="nw-asn" v-model.trim="form.dn42Asn" class="input mono" placeholder="AS4242421234" required />
          </div>
          <div class="field">
            <label class="field-label" for="nw-router-id">{{ t('nodes.form.birdRouterIdOptional') }}</label>
            <input id="nw-router-id" v-model.trim="form.routerId" class="input mono" :placeholder="t('nodes.form.defaultsToDn42Ipv4')" />
          </div>
          <div class="field">
            <label class="field-label" for="nw-ll">{{ t('nodes.form.linkLocalIpv6') }}</label>
            <input id="nw-ll" v-model.trim="form.localLinkLocal" class="input mono" placeholder="fe80::1" required />
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label class="field-label" for="nw-dn42-v4">{{ t('nodes.form.localDn42Ipv4') }}</label>
            <input id="nw-dn42-v4" v-model.trim="form.localDn42Ipv4" class="input mono" placeholder="172.22.100.1" required />
          </div>
          <div class="field">
            <label class="field-label" for="nw-dn42-v6">{{ t('nodes.form.localDn42Ipv6') }}</label>
            <input id="nw-dn42-v6" v-model.trim="form.localDn42Ipv6" class="input mono" placeholder="fd42:4242:1234::1" required />
          </div>
        </div>

        <div class="field">
          <label class="field-label" for="nw-pub-default">{{ t('nodes.form.defaultPublicAddressOptional') }}</label>
          <input
            id="nw-pub-default"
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
            <label class="field-label" for="nw-pub-v4">{{ t('nodes.form.publicIpv4Optional') }}</label>
            <input id="nw-pub-v4" v-model.trim="form.publicIpv4" class="input mono" :placeholder="t('nodes.form.publicIpv4Placeholder')" />
          </div>
          <div class="field">
            <label class="field-label" for="nw-pub-v6">{{ t('nodes.form.publicIpv6Optional') }}</label>
            <input id="nw-pub-v6" v-model.trim="form.publicIpv6" class="input mono" :placeholder="t('nodes.form.publicIpv6Placeholder')" />
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label class="field-label" for="nw-own-v4">{{ t('nodes.form.announcedIpv4') }}</label>
            <input id="nw-own-v4" v-model.trim="form.dn42OwnNetsV4Text" class="input mono" placeholder="172.22.100.0/24" />
          </div>
          <div class="field">
            <label class="field-label" for="nw-own-v6">{{ t('nodes.form.announcedIpv6') }}</label>
            <input id="nw-own-v6" v-model.trim="form.dn42OwnNetsV6Text" class="input mono" placeholder="fd42:4242:1234::/48" />
          </div>
        </div>

        <div class="grid-2">
          <div class="field">
            <label class="field-label" for="nw-intra-v4">{{ t('nodes.form.intranetIpv4') }}</label>
            <input id="nw-intra-v4" v-model.trim="form.intraNetsV4Text" class="input mono" placeholder="192.168.0.0/16, 10.10.0.0/16" />
          </div>
          <div class="field">
            <label class="field-label" for="nw-intra-v6">{{ t('nodes.form.intranetIpv6') }}</label>
            <input id="nw-intra-v6" v-model.trim="form.intraNetsV6Text" class="input mono" placeholder="fd10:1234::/48" />
          </div>
        </div>

        <div class="field">
          <label class="field-label" for="nw-rpki">{{ t('nodes.form.rpkiOptional') }}</label>
          <input id="nw-rpki" v-model.trim="form.rpkiServersText" class="input mono" placeholder="rpki1.dn42.us:8082, rpki2.dn42.us:8082" />
        </div>
      </div>

      <!-- WireGuard 与容量配置 -->
      <div class="group-block">
        <h3>{{ t('nodes.form.wgAndCapacity') }}</h3>
        <div class="grid-2">
          <div class="field">
            <label class="field-label" for="nw-wg-pub">{{ t('nodes.form.wgPubKey') }}</label>
            <input id="nw-wg-pub" v-model.trim="form.wgPubKey" class="input mono" :placeholder="t('nodes.form.wgPubKeyPlaceholder')" required />
          </div>
          <div class="field">
            <label class="field-label" for="nw-wg-priv">{{ t('nodes.form.wgPrivKey') }}</label>
            <input id="nw-wg-priv" v-model.trim="form.wgPrivKey" type="password" class="input mono" :placeholder="t('nodes.form.wgPrivKeyPlaceholder')" required />
          </div>
        </div>

        <div class="grid-3">
          <div class="field">
            <label class="field-label" for="nw-port-start">{{ t('nodes.form.wgPortStart') }}</label>
            <input id="nw-port-start" v-model.number="form.portRangeStart" type="number" min="1024" max="65535" class="input mono" required />
          </div>
          <div class="field">
            <label class="field-label" for="nw-port-end">{{ t('nodes.form.wgPortEnd') }}</label>
            <input id="nw-port-end" v-model.number="form.portRangeEnd" type="number" min="1024" max="65535" class="input mono" required />
          </div>
          <div class="field">
            <label class="field-label" for="nw-max-peers">{{ t('nodes.form.maxPeers') }}</label>
            <input id="nw-max-peers" v-model.number="form.maxPeers" type="number" min="1" max="10000" class="input mono" required />
          </div>
        </div>
      </div>

      <div class="wizard-actions">
        <button type="button" class="btn btn-secondary" :disabled="probingBird" @click="goBackToStep1">
          {{ t('common.back') }}
        </button>
        <button type="submit" class="btn btn-primary" :disabled="probingBird">
          {{ t('common.next') }}
        </button>
      </div>
    </form>

    <!-- Step 3: Initialize node -->
    <div v-else class="wizard-form">
      <div class="group-block">
        <div class="step3-head">
          <h3>{{ t('nodes.wizard.dirInspectionTitle') }}</h3>
          <button
            v-if="!initialized"
            type="button"
            class="btn btn-secondary btn-compact"
            :disabled="probingDirs || initializing"
            @click="probeConfigDirectories"
          >
            {{ probingDirs ? t('nodes.wizard.scanning') : t('nodes.wizard.rescanDirs') }}
          </button>
        </div>

        <div v-if="probingDirs" class="notice">
          {{ t('nodes.wizard.inspectingDirsBefore') }} <span class="mono">/etc/bird</span> {{ t('nodes.wizard.inspectingDirsMid') }} <span class="mono">/etc/wireguard</span> {{ t('nodes.wizard.inspectingDirsAfter') }}
        </div>

        <template v-else-if="dirsProbe">
          <div class="dir-grid">
            <div class="dir-card">
              <div class="dir-card-head">
                <span class="mono strong-text">{{ dirsProbe.bird.path }}</span>
                <span class="badge" :class="dirsProbe.bird.nonEmpty ? 'badge-warn' : 'badge-ok'">
                  {{ dirsProbe.bird.nonEmpty ? t('nodes.wizard.nonEmptyBadge', { count: dirsProbe.bird.fileCount }) : t('nodes.wizard.emptyBadge') }}
                </span>
              </div>
              <div v-if="dirsProbe.bird.nonEmpty" class="mono muted dir-files">
                {{ dirsProbe.bird.sampleFiles.join(', ') }}
              </div>
              <div v-else class="field-hint">{{ t('nodes.wizard.noBirdFiles') }}</div>
            </div>

            <div class="dir-card">
              <div class="dir-card-head">
                <span class="mono strong-text">{{ dirsProbe.wireguard.path }}</span>
                <span class="badge" :class="dirsProbe.wireguard.nonEmpty ? 'badge-warn' : 'badge-ok'">
                  {{ dirsProbe.wireguard.nonEmpty ? t('nodes.wizard.nonEmptyBadge', { count: dirsProbe.wireguard.fileCount }) : t('nodes.wizard.emptyBadge') }}
                </span>
              </div>
              <div v-if="dirsProbe.wireguard.nonEmpty" class="mono muted dir-files">
                {{ dirsProbe.wireguard.sampleFiles.join(', ') }}
              </div>
              <div v-else class="field-hint">{{ t('nodes.wizard.noWgFiles') }}</div>
            </div>
          </div>

          <!-- 目录非空时询问是否备份至 /etc/{name}.bak -->
          <div v-if="dirsProbe.hasExisting" class="backup-confirm-box">
            <div class="backup-confirm-head">
              <strong>{{ t('nodes.wizard.existingFilesDetected') }}</strong>
              <span class="field-hint">
                {{ t('nodes.wizard.backupQuestionBefore') }}
                <span class="mono">{{ backupTargetList }}</span>
                {{ t('nodes.wizard.backupQuestionAfter') }}
              </span>
            </div>
            <div class="choice-row">
              <label class="choice-option">
                <input v-model="backupExistingConfig" type="radio" :value="true" :disabled="initializing || initialized" />
                <span>{{ t('nodes.wizard.backupYesBefore') }} <span class="mono">{{ backupTargetList }}</span></span>
              </label>
              <label class="choice-option">
                <input v-model="backupExistingConfig" type="radio" :value="false" :disabled="initializing || initialized" />
                <span>{{ t('nodes.wizard.backupNo') }}</span>
              </label>
            </div>
          </div>

          <div v-else class="notice notice-ok">
            {{ t('nodes.wizard.cleanInitNoticeBefore') }} <span class="mono">/etc/bird</span> {{ t('nodes.wizard.cleanInitNoticeMid') }} <span class="mono">/etc/wireguard</span> {{ t('nodes.wizard.cleanInitNoticeAfter') }}
          </div>
        </template>
      </div>

      <!-- 初始化前确认摘要 (含 Peer 导入确认状态) -->
      <div class="group-block">
        <h3>{{ t('nodes.wizard.initSummaryTitle') }}</h3>
        <dl class="summary-list">
          <div class="summary-row">
            <dt>{{ t('nodes.wizard.summaryNodeRegion') }}</dt>
            <dd class="mono">{{ form.name }} ({{ form.region }})</dd>
          </div>
          <div class="summary-row">
            <dt>{{ t('nodes.sshTarget') }}</dt>
            <dd class="mono">{{ form.sshUser }}@{{ form.sshHost }}:{{ form.sshPort }}</dd>
          </div>
          <div class="summary-row">
            <dt>{{ t('nodes.asnRouterId') }}</dt>
            <dd class="mono">{{ displayAsn }} / {{ form.routerId || form.localDn42Ipv4 }}</dd>
          </div>
          <div class="summary-row">
            <dt>{{ t('nodes.wizard.summaryLocalIps') }}</dt>
            <dd class="mono">{{ form.localDn42Ipv4 }} , {{ form.localDn42Ipv6 }} , {{ form.localLinkLocal }}</dd>
          </div>
          <div class="summary-row">
            <dt>{{ t('nodes.wgPortPool') }}</dt>
            <dd class="mono">{{ t('nodes.wizard.summaryPortPoolMax', { start: form.portRangeStart, end: form.portRangeEnd, max: form.maxPeers }) }}</dd>
          </div>
          <div class="summary-row">
            <dt>{{ t('nodes.wizard.summaryBackupConfig') }}</dt>
            <dd>
              <span class="badge" :class="backupExistingConfig ? 'badge-signal' : ''">
                {{ backupExistingConfig ? t('nodes.wizard.backupEnabled', { targets: backupTargetList || '/etc/{name}.bak' }) : t('nodes.wizard.backupDisabled') }}
              </span>
            </dd>
          </div>
          <div v-if="detectedPeers.length > 0" class="summary-row">
            <dt>{{ t('nodes.wizard.summaryImportPeers') }}</dt>
            <dd class="peer-toggle-inline">
              <label class="check-row">
                <input v-model="importExistingPeers" type="checkbox" :disabled="initializing || initialized" />
                <span>
                  {{ importExistingPeers ? t('nodes.wizard.summaryImportYes', { count: detectedPeers.length }) : t('nodes.wizard.summaryImportNo') }}
                </span>
              </label>
            </dd>
          </div>
        </dl>
      </div>

      <!-- 初始化完成结果回显 -->
      <div v-if="initResult" class="notice notice-ok">
        <div class="result-title">{{ t('nodes.wizard.initSuccessTitle') }}</div>
        <div v-if="initResult.birdBackupPath || initResult.wgBackupPath" class="mono result-line">
          {{ t('nodes.wizard.backupsCreated') }}
          {{ [initResult.birdBackupPath, initResult.wgBackupPath].filter(Boolean).join(', ') }}
        </div>
        <div v-if="initResult.importedPeersCount > 0 || initResult.skippedPeersCount > 0" class="mono result-line">
          {{ t('nodes.wizard.peersImported', { count: initResult.importedPeersCount }) }}
          <span v-if="initResult.skippedPeersCount > 0"> {{ t('nodes.wizard.peersSkipped', { count: initResult.skippedPeersCount }) }}</span>
        </div>
        <div v-if="initResult.peerImportWarning" class="result-line">
          {{ t('nodes.wizard.warningPrefix', { msg: initResult.peerImportWarning }) }}
        </div>
        <pre v-if="initResult.birdCheckOutput" class="mono result-pre">{{ initResult.birdCheckOutput }}</pre>
      </div>

      <div class="wizard-actions">
        <button
          v-if="!initialized"
          type="button"
          class="btn btn-secondary"
          :disabled="initializing"
          @click="goBackToStep2"
        >
          {{ t('common.back') }}
        </button>
        <button
          v-if="!initialized"
          type="button"
          class="btn btn-primary"
          :disabled="probingDirs || initializing"
          @click="handleInitialize"
        >
          {{ initializing ? t('nodes.wizard.initializing') : t('nodes.wizard.initializeButton') }}
        </button>
        <button
          v-else
          type="button"
          class="btn btn-primary"
          @click="handleFinish"
        >
          {{ t('common.finish') }}
        </button>
      </div>
    </div>
  </div>
</template>

<script setup>
import { ref, reactive, computed, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { nodesApi } from '../api/nodes.js'
import { sshKeyApi } from '../api/utils.js'
import { pushToast } from '../utils/toast.js'

const { t } = useI18n()
const emit = defineEmits(['finished', 'cancel', 'node-created'])

const stepItems = computed(() => [
  { num: 1, label: t('nodes.wizard.step1') },
  { num: 2, label: t('nodes.wizard.step2') },
  { num: 3, label: t('nodes.wizard.step3') }
])

const currentStep = ref(1)
const errorMessage = ref('')
const managedKeys = ref([])

// Step 1 state
const probingSsh = ref(false)
const sshProbeResult = ref(null)

// Step 2 state
const probingBird = ref(false)
const importNotice = ref('')
const importNoticeType = ref('info')
const detectedPeers = ref([])
const importExistingPeers = ref(false)

// Step 3 state
const probingDirs = ref(false)
const dirsProbe = ref(null)
const backupExistingConfig = ref(false)
const initializing = ref(false)
const initialized = ref(false)
const createdNodeId = ref(0)
const initResult = ref(null)

const form = reactive({
  name: '',
  region: '',
  sshHost: '',
  sshPort: 22,
  sshUser: 'root',
  sshKeyId: '',
  dn42Asn: '',
  routerId: '',
  localDn42Ipv4: '',
  localDn42Ipv6: '',
  localLinkLocal: '',
  publicIpv4: '',
  publicIpv6: '',
  defaultPublicAddress: '',
  dn42OwnNetsV4Text: '',
  dn42OwnNetsV6Text: '',
  intraNetsV4Text: '',
  intraNetsV6Text: '',
  rpkiServersText: '',
  wgPubKey: '',
  wgPrivKey: '',
  portRangeStart: 20000,
  portRangeEnd: 29999,
  maxPeers: 100
})

const selectedKeyObj = computed(() => {
  if (!form.sshKeyId) return null
  return managedKeys.value.find((k) => k.sshKeyId === form.sshKeyId) || null
})

const displayAsn = computed(() => {
  const raw = String(form.dn42Asn || '').trim().toUpperCase()
  if (!raw) return '-'
  return raw.startsWith('AS') ? raw : `AS${raw}`
})

const backupTargetList = computed(() => {
  if (!dirsProbe.value) return ''
  const targets = []
  if (dirsProbe.value.bird?.nonEmpty) targets.push(dirsProbe.value.bird.backupPath || '/etc/bird.bak')
  if (dirsProbe.value.wireguard?.nonEmpty) targets.push(dirsProbe.value.wireguard.backupPath || '/etc/wireguard.bak')
  return targets.join(' & ')
})

onMounted(async () => {
  try {
    const res = await sshKeyApi.list()
    managedKeys.value = Array.isArray(res.data?.keys) ? res.data.keys : []
  } catch (err) {
    errorMessage.value = err.message || t('sshKeys.loadFailed')
  }
})

function formatKeyOption(k) {
  const label = k.comment ? `${k.comment} (${k.algorithm})` : `${k.sshKeyId.slice(0, 8)} (${k.algorithm})`
  return `${label} — ${k.fingerprint}`
}

function splitCSV(text) {
  return String(text || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

async function copyPublicKey(text) {
  try {
    await navigator.clipboard.writeText(text)
    pushToast(t('nodes.form.publicKeyCopied'), 'info')
  } catch {
    pushToast(t('common.clipboardError'), 'error')
  }
}

function sshCredentialsPayload() {
  return {
    sshHost: form.sshHost,
    sshPort: Number(form.sshPort),
    sshUser: form.sshUser,
    sshKeyId: form.sshKeyId
  }
}

// Step 1 -> 测试 SSH 可达性, 通过后进入 Step 2.
async function handleStep1Next() {
  errorMessage.value = ''
  if (!form.sshKeyId) {
    errorMessage.value = t('nodes.wizard.selectSshKeyError')
    return
  }
  probingSsh.value = true
  try {
    const res = await nodesApi.probeSsh(sshCredentialsPayload())
    sshProbeResult.value = res.data || { reachable: true }
    pushToast(t('nodes.sshVerifiedToast'), 'ok')
    currentStep.value = 2
  } catch (err) {
    errorMessage.value = err.message || t('nodes.wizard.sshUnreachable')
  } finally {
    probingSsh.value = false
  }
}

// Step 2 Import -> 按服务端 BIRD 模板键值探测并一键回填输入框, 同时探测已有 DN42 Peer.
async function handleImportBirdConfig() {
  errorMessage.value = ''
  importNotice.value = ''
  probingBird.value = true
  try {
    const res = await nodesApi.probeBird(sshCredentialsPayload())
    const data = res.data || {}
    const filled = []

    if (data.dn42Asn) {
      form.dn42Asn = `AS${data.dn42Asn}`
      filled.push('DN42 ASN')
    }
    if (data.routerId) {
      form.routerId = data.routerId
      filled.push('Router ID')
    }
    if (data.localDn42Ipv4) {
      form.localDn42Ipv4 = data.localDn42Ipv4
      filled.push('Local DN42 IPv4')
    }
    if (data.localDn42Ipv6) {
      form.localDn42Ipv6 = data.localDn42Ipv6
      filled.push('Local DN42 IPv6')
    }
    if (data.localLinkLocal) {
      form.localLinkLocal = data.localLinkLocal
      filled.push('Link-Local IPv6')
    }
    if (Array.isArray(data.dn42OwnNetsV4) && data.dn42OwnNetsV4.length > 0) {
      form.dn42OwnNetsV4Text = data.dn42OwnNetsV4.join(', ')
      filled.push('Own IPv4 CIDRs')
    }
    if (Array.isArray(data.dn42OwnNetsV6) && data.dn42OwnNetsV6.length > 0) {
      form.dn42OwnNetsV6Text = data.dn42OwnNetsV6.join(', ')
      filled.push('Own IPv6 CIDRs')
    }
    if (Array.isArray(data.intraNetsV4) && data.intraNetsV4.length > 0) {
      form.intraNetsV4Text = data.intraNetsV4.join(', ')
      filled.push('Intranet IPv4')
    }
    if (Array.isArray(data.intraNetsV6) && data.intraNetsV6.length > 0) {
      form.intraNetsV6Text = data.intraNetsV6.join(', ')
      filled.push('Intranet IPv6')
    }
    if (Array.isArray(data.rpkiServers) && data.rpkiServers.length > 0) {
      form.rpkiServersText = data.rpkiServers.join(', ')
      filled.push('RPKI servers')
    }
    if (data.wgPubKey) {
      form.wgPubKey = data.wgPubKey
      filled.push('WG public key')
    }
    if (data.wgPrivKey) {
      form.wgPrivKey = data.wgPrivKey
      filled.push('WG private key')
    }

    const peers = Array.isArray(data.detectedPeers) ? data.detectedPeers : []
    detectedPeers.value = peers
    importExistingPeers.value = peers.length > 0

    if (data.templateMatched && filled.length > 0) {
      importNoticeType.value = 'ok'
      importNotice.value = t('nodes.wizard.birdImportedFull', {
        fields: filled.join(', '),
        files: (data.matchedFiles || []).join(', ')
      })
      pushToast(t('nodes.wizard.birdImportedToast', { count: filled.length }), 'ok')
    } else if (filled.length > 0) {
      importNoticeType.value = 'info'
      importNotice.value = t('nodes.wizard.birdImportedPartial', { fields: filled.join(', ') })
      pushToast(t('nodes.wizard.fieldsImportedToast', { count: filled.length }), 'info')
    } else if (peers.length > 0) {
      importNoticeType.value = 'warn'
      importNotice.value = t('nodes.wizard.birdNoKeysPeersFound', { count: peers.length })
    } else {
      importNoticeType.value = 'warn'
      importNotice.value = t('nodes.wizard.birdNoneFound')
    }
  } catch (err) {
    errorMessage.value = err.message || t('nodes.wizard.birdProbeFailed')
  } finally {
    probingBird.value = false
  }
}

function goBackToStep1() {
  errorMessage.value = ''
  currentStep.value = 1
}

function goBackToStep2() {
  errorMessage.value = ''
  currentStep.value = 2
}

// Step 2 -> 进入 Step 3 并自动探测 /etc/bird 与 /etc/wireguard 配置目录.
async function handleStep2Next() {
  errorMessage.value = ''
  if (Number(form.portRangeStart) > Number(form.portRangeEnd)) {
    errorMessage.value = t('nodes.wizard.portRangeError')
    return
  }
  currentStep.value = 3
  await probeConfigDirectories()
}

async function probeConfigDirectories() {
  errorMessage.value = ''
  probingDirs.value = true
  try {
    const payload = createdNodeId.value > 0 ? { nodeId: createdNodeId.value } : sshCredentialsPayload()
    const res = await nodesApi.probeDirs(payload)
    dirsProbe.value = res.data || null
    backupExistingConfig.value = Boolean(dirsProbe.value?.hasExisting)
  } catch (err) {
    errorMessage.value = err.message || t('nodes.wizard.dirProbeFailed')
  } finally {
    probingDirs.value = false
  }
}

// Step 3 Initialize -> 先确保节点记录已入库, 再携 backupExistingConfig 与 importExistingPeers 状态参数调用初始化接口.
async function handleInitialize() {
  errorMessage.value = ''
  initializing.value = true
  try {
    if (!createdNodeId.value) {
      const addRes = await nodesApi.add({
        name: form.name,
        region: form.region,
        sshHost: form.sshHost,
        sshPort: Number(form.sshPort),
        sshUser: form.sshUser,
        sshKeyId: form.sshKeyId,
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
        wgPrivKey: form.wgPrivKey,
        portRangeStart: Number(form.portRangeStart),
        portRangeEnd: Number(form.portRangeEnd),
        maxPeers: Number(form.maxPeers),
        autoInitBird: false
      })
      createdNodeId.value = addRes.data?.nodeId || 0
      emit('node-created', createdNodeId.value)
    }

    const res = await nodesApi.initBird(createdNodeId.value, {
      backupExistingConfig: backupExistingConfig.value,
      importExistingPeers: detectedPeers.value.length > 0 && importExistingPeers.value
    })
    initResult.value = res.data || { birdInitialized: true }
    initialized.value = true
    pushToast(t('nodes.wizard.initSuccessTitle'), 'ok')
  } catch (err) {
    errorMessage.value = err.message || t('nodes.wizard.initFailed')
  } finally {
    initializing.value = false
  }
}

function handleFinish() {
  emit('finished', {
    nodeId: createdNodeId.value,
    ...(initResult.value || {})
  })
}
</script>

<style scoped>
.wizard-root {
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.wizard-steps {
  list-style: none;
  margin: 0;
  padding: 0;
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
}

.wizard-step {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 9px 12px;
  border: 1px solid var(--line);
  border-radius: var(--radius);
  background-color: var(--paper);
  color: var(--muted);
  font-size: 0.85rem;
}

.wizard-step.active {
  border-color: var(--signal);
  background-color: var(--signal-soft);
  color: var(--ink);
  font-weight: 500;
}

.wizard-step.done {
  border-color: #b7dfc9;
  background-color: var(--ok-soft);
  color: var(--ok);
}

.step-index {
  width: 22px;
  height: 22px;
  border-radius: 50%;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 0.78rem;
  font-weight: 600;
  background-color: var(--surface);
  border: 1px solid var(--line-strong);
  flex-shrink: 0;
}

.wizard-step.active .step-index {
  background-color: var(--signal);
  border-color: var(--signal);
  color: #ffffff;
}

.wizard-step.done .step-index {
  background-color: var(--ok);
  border-color: var(--ok);
  color: #ffffff;
}

.wizard-form {
  display: flex;
  flex-direction: column;
  gap: 20px;
}

.group-block {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding-top: 16px;
  border-top: 1px solid var(--line);
}

.wizard-form > .group-block:first-child {
  padding-top: 0;
  border-top: none;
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

.ssh-banner {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.ssh-banner-main {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.ssh-banner-sub {
  font-size: 0.8rem;
}

.import-box {
  display: flex;
  flex-direction: column;
  gap: 12px;
  padding: 14px 16px;
  background-color: var(--paper);
  border: 1px dashed var(--line-strong);
  border-radius: var(--radius);
}

.import-box-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.import-box-head > div {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.peer-confirm-box,
.backup-confirm-box {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 14px;
  background-color: var(--surface);
  border: 1px solid var(--line-strong);
  border-left: 3px solid var(--warn);
  border-radius: var(--radius);
}

.peer-confirm-head,
.backup-confirm-head {
  display: flex;
  flex-direction: column;
  gap: 3px;
}

.detected-peer-list {
  list-style: none;
  margin: 0;
  padding: 8px 10px;
  background-color: var(--paper);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: 0.82rem;
  max-height: 160px;
  overflow-y: auto;
}

.detected-peer-list li {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
}

.peer-asn {
  font-weight: 600;
  color: var(--ink);
}

.choice-row {
  display: flex;
  flex-wrap: wrap;
  gap: 18px;
}

.choice-option,
.check-row {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 0.88rem;
  cursor: pointer;
}

.step3-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.dir-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}

.dir-card {
  padding: 12px 14px;
  background-color: var(--paper);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.dir-card-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.strong-text {
  font-weight: 600;
  font-size: 0.88rem;
}

.dir-files {
  font-size: 0.78rem;
  word-break: break-word;
}

.badge-warn {
  border-color: #ebd0a3;
  background-color: var(--warn-soft);
  color: var(--warn);
}

.summary-list {
  margin: 0;
  border-top: 1px solid var(--line-strong);
  border-bottom: 1px solid var(--line);
}

.summary-row {
  display: grid;
  grid-template-columns: 190px 1fr;
  gap: 12px;
  padding: 9px 4px;
  border-bottom: 1px solid var(--line);
  align-items: center;
}

.summary-row:last-child {
  border-bottom: none;
}

.summary-row dt {
  font-size: 0.85rem;
  color: var(--muted);
}

.summary-row dd {
  margin: 0;
  font-size: 0.86rem;
}

.result-title {
  font-weight: 600;
  margin-bottom: 4px;
}

.result-line {
  font-size: 0.82rem;
  margin-top: 4px;
}

.result-pre {
  margin: 8px 0 0;
  padding: 8px 10px;
  background-color: var(--surface);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  font-size: 0.8rem;
  white-space: pre-wrap;
  word-break: break-word;
}

.wizard-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: flex-end;
  gap: 10px;
  padding-top: 8px;
  border-top: 1px solid var(--line);
}

.btn-compact {
  min-height: 30px;
  padding: 0 10px;
  font-size: 0.8rem;
}

@media (max-width: 720px) {
  .wizard-steps,
  .grid-2,
  .grid-3,
  .dir-grid,
  .summary-row {
    grid-template-columns: 1fr;
  }
}
</style>

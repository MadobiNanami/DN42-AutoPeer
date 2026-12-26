<!-- 本页面为管理员专属系统运维页, 通过标签页切换 General、SMTP、WireGuard 与 Maintenance 子页面. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>System settings</h1>
          <p class="muted">
            Manage global portal configuration, email delivery, WireGuard defaults, and maintenance operations.
          </p>
        </div>
        <button
          type="button"
          class="btn btn-secondary"
          :disabled="loadingSettings"
          @click="loadSettings"
        >
          {{ loadingSettings ? 'Reloading...' : 'Reload' }}
        </button>
      </div>

      <nav class="sub-tabs" aria-label="Settings section">
        <button
          type="button"
          class="sub-tab"
          :class="{ active: activeSection === 'general' }"
          @click="selectSection('general')"
        >
          General
        </button>
        <button
          type="button"
          class="sub-tab"
          :class="{ active: activeSection === 'smtp' }"
          @click="selectSection('smtp')"
        >
          SMTP
        </button>
        <button
          type="button"
          class="sub-tab"
          :class="{ active: activeSection === 'wireguard' }"
          @click="selectSection('wireguard')"
        >
          WireGuard
        </button>
        <button
          type="button"
          class="sub-tab"
          :class="{ active: activeSection === 'maintenance' }"
          @click="selectSection('maintenance')"
        >
          Maintenance
        </button>
      </nav>

      <div v-if="loadError" class="notice notice-error block-gap" role="alert">
        {{ loadError }}
      </div>

      <!-- General 常规与全局设置 -->
      <div v-if="activeSection === 'general'" class="tab-panel">
        <div class="section-head">
          <div>
            <h2>General</h2>
            <p class="muted">
              Configure the site name, public domain, zombie peer cleanup threshold, WHOIS server, default RPKI servers, and Kioubit OAuth credentials.
            </p>
          </div>
        </div>

        <div v-if="settingsError" class="notice notice-error block-gap" role="alert">
          {{ settingsError }}
        </div>

        <form class="settings-form" @submit.prevent="saveSettings">
          <div class="grid-3">
            <div class="field">
              <label class="field-label" for="sys-sitename">Site name</label>
              <input
                id="sys-sitename"
                v-model.trim="settingsForm.siteName"
                class="input"
                maxlength="64"
                placeholder="DN42-AutoPeer"
                required
              />
              <span class="field-hint">Displayed across the portal header, page title, and outbound emails.</span>
            </div>

            <div class="field">
              <label class="field-label" for="sys-domain">Public domain</label>
              <input
                id="sys-domain"
                v-model.trim="settingsForm.domain"
                class="input mono"
                placeholder="https://autopeer.example.com"
              />
              <span class="field-hint">
                OAuth callback URL: <span class="mono">{{ derivedCallbackUrl }}</span>
              </span>
            </div>

            <div class="field">
              <label class="field-label" for="sys-zombie">Zombie cleanup threshold (days)</label>
              <input
                id="sys-zombie"
                v-model.number="settingsForm.zombieDays"
                type="number"
                min="1"
                max="365"
                class="input mono"
                required
              />
              <span class="field-hint">Active peers inactive beyond this threshold are suspended and have ports released.</span>
            </div>
          </div>

          <div class="field">
            <label class="field-label" for="sys-whois">DN42 WHOIS server (host or host:port)</label>
            <input
              id="sys-whois"
              v-model.trim="settingsForm.whoisServer"
              class="input mono"
              placeholder="whois.dn42.dev:43"
            />
            <span class="field-hint">
              Used for Registry E-Mail and PGP ASN ownership lookups when no local DN42 registry cache is present (defaults to port 43 if omitted).
            </span>
          </div>

          <div class="field">
            <label class="field-label" for="sys-rpki">Default RPKI servers (one host:port per line or comma-separated)</label>
            <textarea
              id="sys-rpki"
              v-model="settingsForm.rpkiText"
              class="input mono textarea"
              rows="3"
              placeholder="rpki1.dn42.us:8082"
            ></textarea>
          </div>

          <div class="grid-2">
            <div class="field">
              <label class="field-label" for="sys-oauth-id">Kioubit OAuth client ID</label>
              <input
                id="sys-oauth-id"
                v-model.trim="settingsForm.kioubitClientId"
                class="input mono"
                placeholder="client-id"
              />
            </div>

            <div class="field">
              <label class="field-label" for="sys-oauth-secret">Kioubit OAuth client secret</label>
              <input
                id="sys-oauth-secret"
                v-model.trim="settingsForm.kioubitClientSecret"
                type="password"
                class="input mono"
                :placeholder="secretConfigured ? 'Configured (leave blank to keep current)' : 'Enter client secret'"
              />
            </div>
          </div>

          <div class="grid-3">
            <div class="field">
              <label class="field-label" for="sys-auth-url">Kioubit authorize URL</label>
              <input id="sys-auth-url" v-model.trim="settingsForm.kioubitAuthUrl" class="input mono" />
            </div>
            <div class="field">
              <label class="field-label" for="sys-token-url">Kioubit token URL</label>
              <input id="sys-token-url" v-model.trim="settingsForm.kioubitTokenUrl" class="input mono" />
            </div>
            <div class="field">
              <label class="field-label" for="sys-userinfo-url">Kioubit userinfo URL</label>
              <input id="sys-userinfo-url" v-model.trim="settingsForm.kioubitUserInfoUrl" class="input mono" />
            </div>
          </div>

          <div class="form-actions">
            <button type="submit" class="btn btn-primary" :disabled="savingSettings">
              {{ savingSettings ? 'Saving...' : 'Save settings' }}
            </button>
          </div>
        </form>
      </div>

      <!-- SMTP 邮件服务配置 -->
      <div v-else-if="activeSection === 'smtp'" class="tab-panel">
        <div class="section-head">
          <div>
            <h2>SMTP email delivery</h2>
            <p class="muted">
              Configure outbound SMTP credentials for registration email verification and DN42 Registry ASN email challenges.
            </p>
          </div>
        </div>

        <div v-if="smtpError" class="notice notice-error block-gap" role="alert">
          {{ smtpError }}
        </div>
        <div v-if="smtpSuccess" class="notice notice-ok block-gap">
          {{ smtpSuccess }}
        </div>

        <form class="settings-form" @submit.prevent="saveSmtpSettings">
          <div class="check-group">
            <label class="check-row">
              <input v-model="smtpForm.enabled" type="checkbox" />
              <span>Enable SMTP email delivery</span>
            </label>
            <label class="check-row">
              <input v-model="smtpForm.skipTlsVerify" type="checkbox" />
              <span>Skip TLS certificate verification</span>
            </label>
          </div>

          <div class="grid-3">
            <div class="field">
              <label class="field-label" for="smtp-host">SMTP host</label>
              <input
                id="smtp-host"
                v-model.trim="smtpForm.host"
                class="input mono"
                placeholder="smtp.example.com"
              />
            </div>
            <div class="field">
              <label class="field-label" for="smtp-port">Port</label>
              <input
                id="smtp-port"
                v-model.number="smtpForm.port"
                type="number"
                min="1"
                max="65535"
                class="input mono"
                placeholder="587"
              />
            </div>
            <div class="field">
              <label class="field-label" for="smtp-enc">Encryption</label>
              <select id="smtp-enc" v-model="smtpForm.encryption" class="input">
                <option value="starttls">STARTTLS (587)</option>
                <option value="tls">Implicit TLS (465)</option>
                <option value="none">None (plain relay)</option>
              </select>
            </div>
          </div>

          <div class="grid-2">
            <div class="field">
              <label class="field-label" for="smtp-user">Username (optional)</label>
              <input
                id="smtp-user"
                v-model.trim="smtpForm.username"
                class="input mono"
                placeholder="noreply@example.com"
              />
            </div>
            <div class="field">
              <label class="field-label" for="smtp-pass">Password (optional)</label>
              <input
                id="smtp-pass"
                v-model="smtpForm.password"
                type="password"
                class="input mono"
                :placeholder="smtpPasswordConfigured ? 'Configured (leave blank to keep current)' : 'Enter SMTP password'"
              />
            </div>
          </div>

          <div class="field">
            <label class="field-label" for="smtp-from-addr">From address</label>
            <input
              id="smtp-from-addr"
              v-model.trim="smtpForm.fromAddress"
              type="email"
              class="input mono"
              placeholder="noreply@example.com"
            />
            <span class="field-hint">Outbound messages use your configured Site name as the sender display name.</span>
          </div>

          <div class="smtp-features-block">
            <div class="smtp-features-head">
              <h3>SMTP notifications</h3>
              <p class="muted smtp-features-desc">
                {{
                  isSmtpEnabled
                    ? 'Configure optional automated email notifications powered by SMTP.'
                    : 'Enable SMTP email delivery above before enabling any SMTP notification features.'
                }}
              </p>
            </div>

            <div class="check-group">
              <label class="check-row" :class="{ 'check-row-disabled': !isSmtpEnabled }">
                <input
                  v-model="smtpForm.notifyNewPeerRequest"
                  type="checkbox"
                  :disabled="!isSmtpEnabled"
                />
                <span>Notify administrator by email on new peer requests</span>
              </label>
            </div>

            <div class="field">
              <label class="field-label" for="smtp-notify-peer-email">New peer request notification email</label>
              <input
                id="smtp-notify-peer-email"
                v-model.trim="smtpForm.notifyNewPeerEmail"
                type="email"
                class="input mono"
                placeholder="admin@example.com"
                :disabled="!isSmtpEnabled || !smtpForm.notifyNewPeerRequest"
                :required="isSmtpEnabled && smtpForm.notifyNewPeerRequest"
              />
              <span class="field-hint">
                Receives an email with the submitted peer details whenever a user submits a new peer request for review.
              </span>
            </div>
          </div>

          <div class="form-actions">
            <button type="submit" class="btn btn-primary" :disabled="savingSmtp">
              {{ savingSmtp ? 'Saving...' : 'Save SMTP settings' }}
            </button>
            <button
              type="button"
              class="btn btn-secondary"
              :disabled="testingSmtp || !smtpForm.host"
              @click="testSmtpConnection"
            >
              {{ testingSmtp ? 'Testing...' : 'Test SMTP connection' }}
            </button>
          </div>
        </form>

        <form class="test-email-row" @submit.prevent="sendTestEmail">
          <div class="field test-email-field">
            <label class="field-label" for="smtp-test-to">Test recipient email</label>
            <input
              id="smtp-test-to"
              v-model.trim="testEmailTo"
              type="email"
              class="input mono"
              placeholder="admin@example.com"
              required
            />
          </div>
          <button type="submit" class="btn btn-secondary" :disabled="sendingTest || !testEmailTo">
            {{ sendingTest ? 'Sending...' : 'Send test email' }}
          </button>
        </form>
      </div>

      <!-- WireGuard 全局 Peer 默认参数 -->
      <div v-else-if="activeSection === 'wireguard'" class="tab-panel">
        <div class="section-head">
          <div>
            <h2>WireGuard peer defaults</h2>
            <p class="muted">
              Global AllowedIPs and extra PostUp/PostDown hooks automatically written into every peer WireGuard configuration file.
            </p>
          </div>
        </div>

        <div v-if="wgError" class="notice notice-error block-gap" role="alert">
          {{ wgError }}
        </div>
        <div v-if="wgSuccess" class="notice notice-ok block-gap">
          {{ wgSuccess }}
        </div>

        <form class="settings-form" @submit.prevent="saveWgDefaults">
          <div class="field">
            <label class="field-label" for="wg-allowed-ips">Global AllowedIPs (comma-separated CIDRs)</label>
            <input
              id="wg-allowed-ips"
              v-model.trim="wgForm.allowedIps"
              class="input mono"
              placeholder="10.0.0.0/8, 172.20.0.0/14, 172.31.0.0/16, fd00::/8, fe80::/64"
              required
            />
            <span class="field-hint">Written to the [Peer] AllowedIPs directive when deploying peers or creating WireGuard interfaces.</span>
          </div>

          <div class="grid-2">
            <div class="field">
              <label class="field-label" for="wg-postup">Global PostUp commands (one per line, optional)</label>
              <textarea
                id="wg-postup"
                v-model="wgForm.postUpText"
                class="input mono textarea"
                rows="4"
                placeholder="ip link set dev %i mtu 1420"
              ></textarea>
              <span class="field-hint">Appended as PostUp = ... under [Interface]. Use %i for the interface name.</span>
            </div>

            <div class="field">
              <label class="field-label" for="wg-postdown">Global PostDown commands (one per line, optional)</label>
              <textarea
                id="wg-postdown"
                v-model="wgForm.postDownText"
                class="input mono textarea"
                rows="4"
                placeholder="ip link delete dev %i || true"
              ></textarea>
              <span class="field-hint">Appended as PostDown = ... under [Interface].</span>
            </div>
          </div>

          <div class="form-actions">
            <button type="submit" class="btn btn-primary" :disabled="savingWg">
              {{ savingWg ? 'Saving...' : 'Save WireGuard defaults' }}
            </button>
          </div>
        </form>
      </div>

      <!-- Maintenance 运维清理 -->
      <div v-else-if="activeSection === 'maintenance'" class="tab-panel">
        <div class="section-head">
          <div>
            <h2>Zombie peer cleanup</h2>
            <p class="muted">
              Preview or suspend active peers whose WireGuard handshake and BGP session have been stale for more than {{ settingsForm.zombieDays }} days.
            </p>
          </div>
          <div class="head-actions">
            <button
              type="button"
              class="btn btn-secondary"
              :disabled="dryScanRunning || suspendDialog.loading"
              @click="runDryScan"
            >
              {{ dryScanRunning ? 'Scanning...' : 'Run dry scan' }}
            </button>
            <button
              type="button"
              class="btn btn-danger"
              :disabled="dryScanRunning || suspendDialog.loading"
              @click="openSuspendConfirm"
            >
              Suspend stale peers
            </button>
          </div>
        </div>

        <div v-if="cleanupError" class="notice notice-error block-gap" role="alert">
          {{ cleanupError }}
        </div>

        <div v-if="cleanupResult" class="block-gap">
          <div class="notice" :class="cleanupResult.affectedCount > 0 ? 'notice-warn' : 'notice-ok'">
            {{ cleanupResult.dryRun ? 'Dry scan complete' : 'Cleanup complete' }}:
            {{ cleanupResult.affectedCount }} stale peer(s) matched (threshold: {{ cleanupResult.thresholdDays }} days).
          </div>

          <div v-if="cleanupResult.affectedPeers?.length > 0" class="data-table-wrap table-top-gap">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Peer ID</th>
                  <th>ASN</th>
                  <th>Interface</th>
                  <th>Last active</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="p in cleanupResult.affectedPeers" :key="p.peerId">
                  <td class="mono">#{{ p.peerId }}</td>
                  <td class="mono">AS{{ p.asn }}</td>
                  <td class="mono">{{ p.ifName }}</td>
                  <td class="mono muted">{{ formatTime(p.lastActiveAt) }}</td>
                  <td><span class="badge">{{ p.action }}</span></td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- 僵尸 Peer 挂起二次确认对话框 -->
    <ConfirmDialog
      v-model="suspendDialog.open"
      title="Suspend stale peers"
      :message="`Suspend all active peers that have been inactive for more than ${settingsForm.zombieDays} days? Their remote WireGuard tunnels and BIRD 2 configs will be removed and their UDP ports released.`"
      confirm-text="Suspend stale peers"
      loading-text="Suspending..."
      variant="danger"
      :loading="suspendDialog.loading"
      :error="suspendDialog.error"
      @confirm="executeSuspendStalePeers"
      @cancel="resetSuspendConfirm"
    >
      <div v-if="cleanupResult && cleanupResult.dryRun" class="notice notice-warn">
        Last dry scan matched {{ cleanupResult.affectedCount }} stale peer(s) (threshold: {{ cleanupResult.thresholdDays }} days).
      </div>
    </ConfirmDialog>
  </div>
</template>

<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import ConfirmDialog from '../components/ConfirmDialog.vue'
import { systemApi } from '../api/system.js'
import { setSiteName, loadSiteInfo } from '../utils/site.js'
import { pushToast } from '../utils/toast.js'

const VALID_SECTIONS = new Set(['general', 'smtp', 'wireguard', 'maintenance'])

function normalizeSection(raw) {
  const value = String(raw || '').trim().toLowerCase()
  return VALID_SECTIONS.has(value) ? value : 'general'
}

const route = useRoute()
const router = useRouter()
const activeSection = ref(normalizeSection(route.query.section))

watch(
  () => route.query.section,
  (next) => {
    const normalized = normalizeSection(next)
    if (normalized !== activeSection.value) {
      activeSection.value = normalized
    }
  }
)

function selectSection(section) {
  const next = normalizeSection(section)
  activeSection.value = next
  if (route.query.section !== next) {
    router.replace({ query: { ...route.query, section: next } })
  }
}

const loadingSettings = ref(false)
const loadError = ref('')
const savingSettings = ref(false)
const settingsError = ref('')
const secretConfigured = ref(false)

const savingSmtp = ref(false)
const testingSmtp = ref(false)
const smtpError = ref('')
const smtpSuccess = ref('')
const smtpPasswordConfigured = ref(false)
const testEmailTo = ref('')
const sendingTest = ref(false)

const savingWg = ref(false)
const wgError = ref('')
const wgSuccess = ref('')
const wgForm = reactive({
  allowedIps: '10.0.0.0/8, 172.20.0.0/14, 172.31.0.0/16, fd00::/8, fe80::/64',
  postUpText: '',
  postDownText: ''
})

const smtpForm = reactive({
  enabled: false,
  host: '',
  port: 587,
  username: '',
  password: '',
  fromAddress: '',
  encryption: 'starttls',
  skipTlsVerify: false,
  notifyNewPeerRequest: false,
  notifyNewPeerEmail: ''
})

// 统一判断 SMTP 功能是否启用; 后续在 SMTP 页面新增的所有扩展功能均直接引用此参数判断是否可启用.
const isSmtpEnabled = computed(() => Boolean(smtpForm.enabled))

watch(isSmtpEnabled, (enabled) => {
  if (!enabled) {
    smtpForm.notifyNewPeerRequest = false
  }
})

const settingsForm = reactive({
  siteName: 'DN42-AutoPeer',
  domain: '',
  zombieDays: 30,
  whoisServer: 'whois.dn42.dev:43',
  rpkiText: '',
  kioubitClientId: '',
  kioubitClientSecret: '',
  kioubitAuthUrl: '',
  kioubitTokenUrl: '',
  kioubitUserInfoUrl: ''
})

const dryScanRunning = ref(false)
const cleanupError = ref('')
const cleanupResult = ref(null)
const suspendDialog = reactive({
  open: false,
  loading: false,
  error: ''
})

const derivedCallbackUrl = computed(() => {
  const raw = settingsForm.domain.trim().replace(/\/+$/, '')
  if (!raw) return '/oauth/callback'
  const base = raw.includes('://') ? raw : `https://${raw}`
  return `${base}/oauth/callback`
})

function formatTime(iso) {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toISOString().replace('T', ' ').slice(0, 19)
}

async function loadSettings() {
  loadingSettings.value = true
  loadError.value = ''
  try {
    const res = await systemApi.getSettings()
    const s = res.data?.settings || {}
    settingsForm.siteName = s.siteName || 'DN42-AutoPeer'
    settingsForm.domain = s.domain || ''
    settingsForm.zombieDays = s.zombieDays || 30
    settingsForm.whoisServer = s.whoisServer || 'whois.dn42.dev:43'
    settingsForm.rpkiText = (s.defaultRpkiServers || []).join('\n')
    settingsForm.kioubitClientId = s.kioubitClientId || ''
    settingsForm.kioubitClientSecret = ''
    settingsForm.kioubitAuthUrl = s.kioubitAuthUrl || ''
    settingsForm.kioubitTokenUrl = s.kioubitTokenUrl || ''
    settingsForm.kioubitUserInfoUrl = s.kioubitUserInfoUrl || ''
    secretConfigured.value = Boolean(s.kioubitClientSecretConfigured)

    const sm = s.smtp || {}
    smtpForm.enabled = Boolean(sm.enabled)
    smtpForm.host = sm.host || ''
    smtpForm.port = sm.port || 587
    smtpForm.username = sm.username || ''
    smtpForm.password = ''
    smtpForm.fromAddress = sm.fromAddress || ''
    smtpForm.encryption = sm.encryption || 'starttls'
    smtpForm.skipTlsVerify = Boolean(sm.skipTlsVerify)
    smtpForm.notifyNewPeerRequest = Boolean(sm.enabled && sm.notifyNewPeerRequest)
    smtpForm.notifyNewPeerEmail = sm.notifyNewPeerEmail || ''
    smtpPasswordConfigured.value = Boolean(sm.passwordConfigured)

    const wg = s.wireguard || {}
    wgForm.allowedIps = wg.allowedIps || '10.0.0.0/8, 172.20.0.0/14, 172.31.0.0/16, fd00::/8, fe80::/64'
    wgForm.postUpText = (wg.postUp || []).join('\n')
    wgForm.postDownText = (wg.postDown || []).join('\n')
  } catch (err) {
    loadError.value = err.message || 'Failed to load system settings'
  } finally {
    loadingSettings.value = false
  }
}

async function saveSettings() {
  savingSettings.value = true
  settingsError.value = ''
  try {
    const rpkiServers = settingsForm.rpkiText
      .split(/[\n,]/)
      .map((item) => item.trim())
      .filter(Boolean)

    const payload = {
      siteName: settingsForm.siteName,
      domain: settingsForm.domain,
      zombieDays: Number(settingsForm.zombieDays),
      whoisServer: settingsForm.whoisServer,
      defaultRpkiServers: rpkiServers,
      kioubitClientId: settingsForm.kioubitClientId,
      kioubitAuthUrl: settingsForm.kioubitAuthUrl,
      kioubitTokenUrl: settingsForm.kioubitTokenUrl,
      kioubitUserInfoUrl: settingsForm.kioubitUserInfoUrl
    }
    if (settingsForm.kioubitClientSecret) {
      payload.kioubitClientSecret = settingsForm.kioubitClientSecret
    }

    const res = await systemApi.updateSettings(payload)
    const s = res.data?.settings || {}
    if (s.siteName) {
      setSiteName(s.siteName)
    }
    if (s.whoisServer) {
      settingsForm.whoisServer = s.whoisServer
    }
    secretConfigured.value = Boolean(s.kioubitClientSecretConfigured)
    settingsForm.kioubitClientSecret = ''
    pushToast('Settings saved', 'ok')
    await loadSiteInfo()
  } catch (err) {
    settingsError.value = err.message || 'Failed to save settings'
  } finally {
    savingSettings.value = false
  }
}

function buildSmtpPayload() {
  const smtpPayload = {
    enabled: Boolean(smtpForm.enabled),
    host: smtpForm.host,
    port: Number(smtpForm.port || 587),
    username: smtpForm.username,
    fromAddress: smtpForm.fromAddress,
    encryption: smtpForm.encryption,
    skipTlsVerify: Boolean(smtpForm.skipTlsVerify),
    notifyNewPeerRequest: isSmtpEnabled.value ? Boolean(smtpForm.notifyNewPeerRequest) : false,
    notifyNewPeerEmail: smtpForm.notifyNewPeerEmail
  }
  if (smtpForm.password) {
    smtpPayload.password = smtpForm.password
  }
  return smtpPayload
}

async function saveSmtpSettings() {
  savingSmtp.value = true
  smtpError.value = ''
  smtpSuccess.value = ''
  try {
    const res = await systemApi.updateSettings({ smtp: buildSmtpPayload() })
    const sm = res.data?.settings?.smtp || {}
    smtpForm.notifyNewPeerRequest = Boolean(sm.enabled && sm.notifyNewPeerRequest)
    smtpForm.notifyNewPeerEmail = sm.notifyNewPeerEmail || ''
    smtpPasswordConfigured.value = Boolean(sm.passwordConfigured)
    smtpForm.password = ''
    smtpSuccess.value = 'SMTP settings saved.'
    pushToast('SMTP settings saved', 'ok')
    await loadSiteInfo()
  } catch (err) {
    smtpError.value = err.message || 'Failed to save SMTP settings'
  } finally {
    savingSmtp.value = false
  }
}

// 实时测试当前填写的 SMTP 服务器连接、TLS 握手与认证配置是否有效.
async function testSmtpConnection() {
  testingSmtp.value = true
  smtpError.value = ''
  smtpSuccess.value = ''
  try {
    const res = await systemApi.testSmtp(buildSmtpPayload())
    const d = res.data || {}
    smtpSuccess.value = `SMTP connection verified (${d.host || smtpForm.host}:${d.port || smtpForm.port}, ${d.encryption || smtpForm.encryption}).`
    pushToast('SMTP connection verified', 'ok')
  } catch (err) {
    smtpError.value = err.message || 'SMTP connection test failed'
  } finally {
    testingSmtp.value = false
  }
}

async function sendTestEmail() {
  sendingTest.value = true
  smtpError.value = ''
  smtpSuccess.value = ''
  try {
    await systemApi.testEmail(testEmailTo.value)
    smtpSuccess.value = `Test email sent to ${testEmailTo.value}.`
    pushToast('Test email sent', 'ok')
  } catch (err) {
    smtpError.value = err.message || 'Failed to send test email'
  } finally {
    sendingTest.value = false
  }
}

// 保存全局 WireGuard Peer 默认 AllowedIPs 与 PostUp/PostDown 钩子命令.
async function saveWgDefaults() {
  savingWg.value = true
  wgError.value = ''
  wgSuccess.value = ''
  try {
    const splitLines = (text) =>
      String(text || '')
        .split('\n')
        .map((line) => line.trim())
        .filter(Boolean)

    const res = await systemApi.updateSettings({
      wireguard: {
        allowedIps: wgForm.allowedIps,
        postUp: splitLines(wgForm.postUpText),
        postDown: splitLines(wgForm.postDownText)
      }
    })
    const wg = res.data?.settings?.wireguard || {}
    wgForm.allowedIps = wg.allowedIps || wgForm.allowedIps
    wgForm.postUpText = (wg.postUp || []).join('\n')
    wgForm.postDownText = (wg.postDown || []).join('\n')
    wgSuccess.value = 'WireGuard peer defaults saved.'
    pushToast('WireGuard defaults saved', 'ok')
  } catch (err) {
    wgError.value = err.message || 'Failed to save WireGuard defaults'
  } finally {
    savingWg.value = false
  }
}

async function runDryScan() {
  dryScanRunning.value = true
  cleanupError.value = ''
  try {
    const res = await systemApi.cleanupZombies(true)
    cleanupResult.value = res.data
    pushToast('Dry scan completed', 'ok')
  } catch (err) {
    cleanupError.value = err.message || 'Zombie cleanup dry scan failed'
  } finally {
    dryScanRunning.value = false
  }
}

function openSuspendConfirm() {
  suspendDialog.error = ''
  suspendDialog.loading = false
  suspendDialog.open = true
}

function resetSuspendConfirm() {
  if (suspendDialog.loading) return
  suspendDialog.open = false
  suspendDialog.error = ''
}

async function executeSuspendStalePeers() {
  suspendDialog.loading = true
  suspendDialog.error = ''
  cleanupError.value = ''
  try {
    const res = await systemApi.cleanupZombies(false)
    cleanupResult.value = res.data
    pushToast('Stale peers suspended', 'ok')
    suspendDialog.loading = false
    resetSuspendConfirm()
  } catch (err) {
    suspendDialog.error = err.message || 'Zombie cleanup failed'
    suspendDialog.loading = false
  }
}

onMounted(() => {
  loadSettings()
})
</script>

<style scoped>
.head-actions,
.form-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}

.sub-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
  border-bottom: 1px solid var(--line);
  margin-bottom: 18px;
}

.sub-tab {
  padding: 8px 14px;
  background: none;
  border: none;
  border-bottom: 2px solid transparent;
  color: var(--muted);
  font-weight: 500;
  cursor: pointer;
}

.sub-tab:hover {
  color: var(--ink);
}

.sub-tab.active {
  color: var(--signal);
  border-bottom-color: var(--signal);
}

.tab-panel {
  padding-top: 4px;
}

.settings-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.check-group {
  display: flex;
  flex-wrap: wrap;
  gap: 18px;
}

.check-row {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: 0.9rem;
  cursor: pointer;
}

.check-row-disabled {
  color: var(--muted);
  cursor: not-allowed;
}

.smtp-features-block {
  margin-top: 6px;
  padding-top: 18px;
  border-top: 1px solid var(--line);
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.smtp-features-head {
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.smtp-features-desc {
  font-size: 0.875rem;
}

.test-email-row {
  margin-top: 20px;
  padding-top: 18px;
  border-top: 1px solid var(--line);
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 12px;
}

.test-email-field {
  flex: 1 1 260px;
  max-width: 360px;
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

.textarea {
  min-height: 78px;
  resize: vertical;
  font-size: 0.85rem;
}

.block-gap {
  margin-bottom: 16px;
}

.table-top-gap {
  margin-top: 12px;
}

@media (max-width: 820px) {
  .grid-2,
  .grid-3 {
    grid-template-columns: 1fr;
  }
}
</style>

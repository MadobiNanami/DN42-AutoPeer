<!-- 本页面实现多 DN42 ASN 绑定台账管理, 无论管理员还是普通用户均强制通过 Kioubit OAuth、DN42 Registry E-Mail 或 PGP 签名完成所有权验证. -->
<template>
  <div class="page-stack">
    <section class="section-block">
      <div class="section-head">
        <div>
          <h1>{{ t('asns.title') }}</h1>
          <p class="muted">
            {{ t('asns.subtitle') }}
          </p>
        </div>
        <button
          type="button"
          class="btn btn-secondary"
          :disabled="reloading"
          @click="reloadList"
        >
          {{ reloading ? t('common.refreshing') : t('asns.refreshList') }}
        </button>
      </div>

      <div v-if="tableError" class="notice notice-error block-gap" role="alert">
        {{ tableError }}
      </div>

      <div v-if="authState.asns.length === 0" class="empty-state">
        <p class="empty-title">{{ t('asns.emptyTitle') }}</p>
        <p class="muted">
          {{
            siteState.smtpEnabled
              ? t('asns.emptyDescSmtp')
              : t('asns.emptyDescNoSmtp')
          }}
        </p>
      </div>

      <div v-else class="data-table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>{{ t('asns.colAsn') }}</th>
              <th>{{ t('asns.colMaintainer') }}</th>
              <th>{{ t('asns.colVerification') }}</th>
              <th>{{ t('asns.colBoundAt') }}</th>
              <th>{{ t('common.action') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="item in authState.asns" :key="item.asn">
              <td class="mono asn-cell">AS{{ item.asn }}</td>
              <td class="mono">{{ item.mntner || '-' }}</td>
              <td>
                <span class="badge badge-ok">
                  {{ formatVerification(item.verifiedBy) }}
                </span>
              </td>
              <td class="mono muted">{{ formatTime(item.createdAt) }}</td>
              <td>
                <div v-if="pendingUnbind === item.asn" class="confirm-inline">
                  <button
                    type="button"
                    class="btn btn-danger btn-compact"
                    :disabled="unbindingAsn === item.asn"
                    @click="confirmUnbind(item.asn)"
                  >
                    {{ unbindingAsn === item.asn ? t('asns.unbinding') : t('asns.confirmUnbind') }}
                  </button>
                  <button
                    type="button"
                    class="btn btn-secondary btn-compact"
                    :disabled="unbindingAsn === item.asn"
                    @click="pendingUnbind = null"
                  >
                    {{ t('common.cancel') }}
                  </button>
                </div>
                <button
                  v-else
                  type="button"
                  class="btn btn-ghost-danger"
                  @click="pendingUnbind = item.asn"
                >
                  {{ t('asns.unbind') }}
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="section-block">
      <div class="section-head">
        <div>
          <h2>{{ t('asns.verifyTitle') }}</h2>
          <p class="muted">
            {{
              siteState.smtpEnabled
                ? t('asns.verifyDescSmtp')
                : t('asns.verifyDescNoSmtp')
            }}
          </p>
        </div>
      </div>

      <nav class="sub-tabs" :aria-label="t('asns.methodAria')">
        <button
          type="button"
          class="sub-tab"
          :class="{ active: verifyMethod === 'oauth' }"
          @click="selectMethod('oauth')"
        >
          {{ t('asns.tabOAuth') }}
        </button>
        <button
          v-if="siteState.smtpEnabled"
          type="button"
          class="sub-tab"
          :class="{ active: verifyMethod === 'email' }"
          @click="selectMethod('email')"
        >
          {{ t('asns.tabEmail') }}
        </button>
        <button
          type="button"
          class="sub-tab"
          :class="{ active: verifyMethod === 'pgp' }"
          @click="selectMethod('pgp')"
        >
          {{ t('asns.tabPgp') }}
        </button>
      </nav>

      <div v-if="formError" class="notice notice-error block-gap" role="alert">
        {{ formError }}
      </div>
      <div v-if="formInfo" class="notice notice-ok block-gap">
        {{ formInfo }}
      </div>

      <!-- 方式 1: Kioubit OAuth 一键跳转授权 -->
      <form v-if="verifyMethod === 'oauth'" class="asn-form" @submit.prevent="submitOAuthBind">
        <div class="notice">
          {{ t('asns.oauthNotice') }}
        </div>

        <div v-if="siteState.loaded && !kioubitOAuth.enabled" class="notice notice-warn">
          {{
            siteState.smtpEnabled
              ? t('asns.oauthNotConfiguredSmtp')
              : t('asns.oauthNotConfiguredNoSmtp')
          }}
        </div>

        <div class="form-grid">
          <div class="field">
            <label class="field-label" for="oauth-asn">{{ t('asns.asnOptional') }}</label>
            <input
              id="oauth-asn"
              v-model.trim="oauthForm.asn"
              type="text"
              class="input mono"
              :placeholder="t('asns.asnOptionalPlaceholder')"
              :disabled="redirectingOAuth"
            />
          </div>
          <div class="field">
            <label class="field-label" for="oauth-mntner">{{ t('asns.mntnerOptional') }}</label>
            <input
              id="oauth-mntner"
              v-model.trim="oauthForm.mntner"
              type="text"
              class="input mono"
              :placeholder="t('asns.mntnerOptionalPlaceholder')"
              :disabled="redirectingOAuth"
            />
          </div>
        </div>

        <div class="form-actions">
          <button
            type="submit"
            class="btn btn-primary"
            :disabled="redirectingOAuth || !kioubitOAuth.enabled"
          >
            {{
              redirectingOAuth
                ? t('asns.oauthRedirecting')
                : oauthForm.asn
                  ? t('asns.oauthBindButton')
                  : t('asns.oauthSyncButton')
            }}
          </button>
        </div>

        <span v-if="kioubitOAuth.enabled" class="field-hint">
          {{ t('auth.oauthRedirectHintBefore') }} <span class="mono">{{ kioubitOAuth.authUrl }}</span> {{ t('auth.oauthRedirectHintMid') }}
          <span class="mono">{{ kioubitOAuth.redirectUri }}</span>.
        </span>
      </form>

      <!-- 方式 2: DN42 Registry E-Mail 验证码 (仅在 SMTP 开启时展示) -->
      <div v-else-if="siteState.smtpEnabled && verifyMethod === 'email'" class="asn-form">
        <div class="lookup-row">
          <div class="field lookup-input">
            <label class="field-label" for="email-asn">{{ t('asns.asnLabel') }}</label>
            <input
              id="email-asn"
              v-model.trim="registryAsn"
              type="text"
              class="input mono"
              :placeholder="t('asns.asnPlaceholder')"
            />
          </div>
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="lookingUp || !registryAsn"
            @click="lookupRegistry"
          >
            {{ lookingUp ? t('asns.lookingUp') : t('asns.lookupRegistry') }}
          </button>
        </div>

        <div v-if="registryInfo" class="registry-summary">
          <div>
            <span class="muted">{{ t('asns.maintainerLabel') }}</span>
            <span class="mono">{{ registryInfo.mntners?.join(', ') || t('asns.noneFound') }}</span>
          </div>
          <div v-if="registryInfo.registryError" class="notice notice-warn">
            {{ registryInfo.registryError }}
          </div>
          <div v-else-if="!registryInfo.smtpEnabled" class="notice notice-warn">
            {{ t('asns.smtpDisabledNotice') }}
          </div>
          <div v-else-if="registryInfo.emails?.length === 0" class="notice notice-warn">
            {{ t('asns.noContactEmail', { asn: registryInfo.asn }) }}
          </div>
        </div>

        <div v-if="registryInfo?.emails?.length > 0 && registryInfo.smtpEnabled" class="step-box">
          <div class="lookup-row">
            <div class="field lookup-input">
              <label class="field-label" for="reg-email-select">{{ t('asns.registryEmailLabel') }}</label>
              <select id="reg-email-select" v-model="selectedRegistryEmail" class="input mono">
                <option v-for="em in registryInfo.emails" :key="em" :value="em">
                  {{ em }}
                </option>
              </select>
            </div>
            <button
              type="button"
              class="btn btn-secondary"
              :disabled="issuingChallenge || !selectedRegistryEmail"
              @click="requestEmailChallenge"
            >
              {{ issuingChallenge ? t('asns.sending') : t('asns.sendCode') }}
            </button>
          </div>
        </div>

        <form v-if="emailChallenge" class="step-box" @submit.prevent="submitEmailBind">
          <div class="field">
            <label class="field-label" for="asn-email-code">
              {{ t('asns.codeSentToLabel') }} <span class="mono">{{ emailChallenge.sentTo }}</span>
            </label>
            <input
              id="asn-email-code"
              v-model.trim="emailVerifyCode"
              type="text"
              inputmode="numeric"
              class="input mono"
              :placeholder="t('asns.enterCodePlaceholder')"
              required
            />
          </div>
          <div class="form-actions">
            <button type="submit" class="btn btn-primary" :disabled="binding">
              {{ binding ? t('asns.verifying') : t('asns.verifyAndBind') }}
            </button>
          </div>
        </form>
      </div>

      <!-- 方式 3: OpenPGP 签名挑战 -->
      <div v-else class="asn-form">
        <div class="lookup-row">
          <div class="field lookup-input">
            <label class="field-label" for="pgp-asn">{{ t('asns.asnLabel') }}</label>
            <input
              id="pgp-asn"
              v-model.trim="registryAsn"
              type="text"
              class="input mono"
              :placeholder="t('asns.asnPlaceholder')"
            />
          </div>
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="lookingUp || !registryAsn"
            @click="lookupRegistry"
          >
            {{ lookingUp ? t('asns.lookingUp') : t('asns.lookupRegistry') }}
          </button>
        </div>

        <div v-if="registryInfo" class="registry-summary">
          <div>
            <span class="muted">{{ t('asns.maintainerLabel') }}</span>
            <span class="mono">{{ registryInfo.mntners?.join(', ') || t('asns.noneFound') }}</span>
          </div>
          <div v-if="registryInfo.pgpFingerprints?.length > 0">
            <span class="muted">{{ t('asns.registeredPgpLabel') }}</span>
            <div v-for="fp in registryInfo.pgpFingerprints" :key="fp" class="mono fp-line">
              {{ fp }}
            </div>
          </div>
          <div v-else class="notice notice-warn">
            {{ registryInfo.registryError || t('asns.noPgpFingerprint') }}
          </div>
        </div>

        <div v-if="registryInfo?.pgpFingerprints?.length > 0" class="form-actions">
          <button
            type="button"
            class="btn btn-secondary"
            :disabled="issuingChallenge"
            @click="requestPgpChallenge"
          >
            {{ issuingChallenge ? t('asns.generating') : pgpChallenge ? t('asns.regenerateChallenge') : t('asns.generateChallenge') }}
          </button>
        </div>

        <form v-if="pgpChallenge" class="step-box" @submit.prevent="submitPgpBind">
          <div class="code-block-wrap">
            <div class="code-bar">
              <span>{{ t('asns.challengeTitle') }}</span>
              <button
                type="button"
                class="btn btn-secondary btn-compact"
                @click="copyText(pgpChallenge.challengeText, t('asns.challengeCopied'))"
              >
                {{ t('asns.copyChallenge') }}
              </button>
            </div>
            <pre class="code-plate mono">{{ pgpChallenge.challengeText }}</pre>
          </div>

          <span class="field-hint">
            {{ t('asns.pgpExampleBefore') }} <span class="mono">gpg --clearsign</span> {{ t('asns.pgpExampleMid') }} <span class="mono">gpg --armor --detach-sign</span>.
          </span>

          <div class="field">
            <label class="field-label" for="pgp-sig">{{ t('asns.pgpSigLabel') }}</label>
            <textarea
              id="pgp-sig"
              v-model.trim="pgpForm.signature"
              rows="6"
              class="input mono textarea"
              placeholder="-----BEGIN PGP SIGNED MESSAGE-----"
              required
            ></textarea>
          </div>

          <div class="field">
            <label class="field-label" for="pgp-pub">{{ t('asns.pgpPubLabel') }}</label>
            <textarea
              id="pgp-pub"
              v-model.trim="pgpForm.publicKey"
              rows="5"
              class="input mono textarea"
              placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----"
            ></textarea>
          </div>

          <div class="form-actions">
            <button type="submit" class="btn btn-primary" :disabled="binding">
              {{ binding ? t('asns.verifyingSig') : t('asns.verifyAndBind') }}
            </button>
          </div>
        </form>
      </div>
    </section>
  </div>
</template>

<script setup>
import { computed, ref, reactive, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { userApi } from '../api/user.js'
import { authState, fetchCurrentUser, updateBoundAsns } from '../utils/auth.js'
import { getKioubitOAuthConfig, startKioubitOAuth } from '../utils/oauth.js'
import { siteState } from '../utils/site.js'
import { pushToast } from '../utils/toast.js'

const { t } = useI18n()

const reloading = ref(false)
const binding = ref(false)
const redirectingOAuth = ref(false)
const lookingUp = ref(false)
const issuingChallenge = ref(false)
const tableError = ref('')
const formError = ref('')
const formInfo = ref('')
const pendingUnbind = ref(null)
const unbindingAsn = ref(null)

const verifyMethod = ref('oauth')
const registryAsn = ref('')
const registryInfo = ref(null)
const selectedRegistryEmail = ref('')

const emailChallenge = ref(null)
const emailVerifyCode = ref('')

const pgpChallenge = ref(null)
const pgpForm = reactive({
  signature: '',
  publicKey: ''
})

const oauthForm = reactive({
  asn: '',
  mntner: ''
})

const kioubitOAuth = computed(() => getKioubitOAuthConfig())

watch(
  () => siteState.smtpEnabled,
  (enabled) => {
    if (!enabled && verifyMethod.value === 'email') {
      verifyMethod.value = 'oauth'
      emailChallenge.value = null
      emailVerifyCode.value = ''
    }
  }
)

function selectMethod(method) {
  verifyMethod.value = method
  formError.value = ''
  formInfo.value = ''
}

function formatVerification(verifiedBy) {
  if (verifiedBy === 'kioubit_oauth') return t('asns.verifiedBy.kioubitOAuth')
  if (verifiedBy === 'email') return t('asns.verifiedBy.email')
  if (verifiedBy === 'pgp') return t('asns.verifiedBy.pgp')
  if (verifiedBy === 'admin') return t('asns.verifiedBy.adminLegacy')
  return verifiedBy || t('asns.verifiedBy.verified')
}

function formatTime(iso) {
  if (!iso) return '-'
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return iso
  return date.toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
}

async function reloadList() {
  tableError.value = ''
  reloading.value = true
  try {
    await fetchCurrentUser()
    pushToast(t('asns.listRefreshed'), 'info')
  } catch (err) {
    tableError.value = err.message || t('asns.listRefreshFailed')
  } finally {
    reloading.value = false
  }
}

// 查询 DN42 Registry 获取该 ASN 的权威联系邮箱与 PGP 指纹.
async function lookupRegistry() {
  formError.value = ''
  formInfo.value = ''
  emailChallenge.value = null
  pgpChallenge.value = null
  lookingUp.value = true
  try {
    const res = await userApi.asnMethods(registryAsn.value)
    registryInfo.value = res.data
    selectedRegistryEmail.value = res.data?.emails?.[0] || ''
  } catch (err) {
    registryInfo.value = null
    formError.value = err.message || t('asns.lookupFailed')
  } finally {
    lookingUp.value = false
  }
}

// 跳转到 Kioubit OAuth 登录授权页, 授权后由 GET 回调 /oauth/callback 自动完成 ASN 绑定或全量同步.
function submitOAuthBind() {
  formError.value = ''
  formInfo.value = ''
  redirectingOAuth.value = true
  try {
    startKioubitOAuth({
      mode: 'bind_asn',
      asn: oauthForm.asn,
      mntner: oauthForm.mntner,
      returnTo: '/asns'
    })
  } catch (err) {
    redirectingOAuth.value = false
    formError.value = err.message || t('asns.oauthStartFailed')
  }
}

// 向 DN42 Registry 权威联系邮箱发送 6 位 ASN 验证码.
async function requestEmailChallenge() {
  formError.value = ''
  formInfo.value = ''
  issuingChallenge.value = true
  try {
    const res = await userApi.asnChallenge({
      asn: registryAsn.value,
      method: 'email',
      email: selectedRegistryEmail.value
    })
    emailChallenge.value = res.data
    emailVerifyCode.value = ''
    formInfo.value = t('asns.emailChallengeInfo', {
      sentTo: res.data.sentTo,
      minutes: res.data.expireMinutes
    })
    pushToast(t('auth.codeSentToast'), 'ok')
  } catch (err) {
    formError.value = err.message || t('asns.emailChallengeFailed')
  } finally {
    issuingChallenge.value = false
  }
}

// 提交邮箱验证码完成 ASN 绑定.
async function submitEmailBind() {
  if (!emailChallenge.value) return
  formError.value = ''
  binding.value = true
  try {
    const res = await userApi.bindAsn({
      asn: emailChallenge.value.asn,
      method: 'email',
      challengeId: emailChallenge.value.challengeId,
      verificationCode: emailVerifyCode.value
    })
    updateBoundAsns(res.data?.asns || [])
    pushToast(t('asns.asnBoundToast', { asn: emailChallenge.value.asn }), 'ok')
    emailChallenge.value = null
    emailVerifyCode.value = ''
    formInfo.value = ''
  } catch (err) {
    formError.value = err.message || t('asns.emailVerifyFailed')
  } finally {
    binding.value = false
  }
}

// 生成一次性 PGP 签名挑战文本.
async function requestPgpChallenge() {
  formError.value = ''
  formInfo.value = ''
  issuingChallenge.value = true
  try {
    const res = await userApi.asnChallenge({
      asn: registryAsn.value,
      method: 'pgp'
    })
    pgpChallenge.value = res.data
    pgpForm.signature = ''
    pushToast(t('asns.pgpChallengeGenerated'), 'info')
  } catch (err) {
    formError.value = err.message || t('asns.pgpChallengeFailed')
  } finally {
    issuingChallenge.value = false
  }
}

// 提交 PGP 签名校验并完成 ASN 绑定.
async function submitPgpBind() {
  if (!pgpChallenge.value) return
  formError.value = ''
  binding.value = true
  try {
    const res = await userApi.bindAsn({
      asn: pgpChallenge.value.asn,
      method: 'pgp',
      challengeId: pgpChallenge.value.challengeId,
      pgpSignature: pgpForm.signature,
      pgpPublicKey: pgpForm.publicKey
    })
    updateBoundAsns(res.data?.asns || [])
    pushToast(t('asns.pgpBoundToast', { asn: pgpChallenge.value.asn }), 'ok')
    pgpChallenge.value = null
    pgpForm.signature = ''
    pgpForm.publicKey = ''
  } catch (err) {
    formError.value = err.message || t('asns.pgpVerifyFailed')
  } finally {
    binding.value = false
  }
}

async function confirmUnbind(asn) {
  tableError.value = ''
  unbindingAsn.value = asn
  try {
    const res = await userApi.bindAsn({ asn, action: 'unbind' })
    updateBoundAsns(res.data?.asns || [])
    pendingUnbind.value = null
    pushToast(t('asns.asnUnboundToast', { asn }), 'ok')
  } catch (err) {
    tableError.value = err.message || t('asns.unbindFailed')
  } finally {
    unbindingAsn.value = null
  }
}

async function copyText(text, successMsg) {
  try {
    await navigator.clipboard.writeText(text)
    pushToast(successMsg, 'ok')
  } catch {
    pushToast(t('common.clipboardCopyFailed'), 'error')
  }
}
</script>

<style scoped>
.block-gap {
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
  color: var(--ink);
}

.asn-cell {
  font-weight: 500;
}

.confirm-inline {
  display: inline-flex;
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

.sub-tab.active {
  color: var(--signal);
  border-bottom-color: var(--signal);
}

.asn-form {
  display: flex;
  flex-direction: column;
  gap: 16px;
  max-width: 720px;
}

.form-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}

.lookup-row {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-end;
  gap: 12px;
}

.lookup-input {
  flex: 1 1 260px;
}

.registry-summary {
  padding: 14px 16px;
  background-color: var(--paper);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  display: flex;
  flex-direction: column;
  gap: 8px;
  font-size: 0.88rem;
}

.fp-line {
  font-size: 0.82rem;
  word-break: break-all;
}

.step-box {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.code-block-wrap {
  border: 1px solid var(--line);
  border-radius: var(--radius);
  overflow: hidden;
}

.code-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 8px 12px;
  background-color: var(--paper);
  border-bottom: 1px solid var(--line);
  font-size: 0.84rem;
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
  white-space: pre-wrap;
}

.textarea {
  min-height: 96px;
  resize: vertical;
  font-size: 0.82rem;
}

.form-actions {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  padding-top: 4px;
}

@media (max-width: 640px) {
  .form-grid {
    grid-template-columns: 1fr;
  }
}
</style>

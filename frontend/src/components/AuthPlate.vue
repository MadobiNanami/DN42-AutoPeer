<!-- 本组件渲染鉴权页左侧的深岩蓝 DN42 拓扑视觉主面板, 展示系统定位与协议适用范围. -->
<template>
  <aside class="auth-plate">
    <div class="plate-header">
      <div class="brand-mark">
        <img :src="logoUrl" alt="" class="brand-logo" aria-hidden="true" />
        <span class="brand-name">{{ siteState.siteName }}</span>
      </div>
      <p class="plate-lead">
        {{ t('authPlate.lead') }}
      </p>
    </div>

    <div class="plate-diagram" aria-hidden="true">
      <svg viewBox="0 0 360 200" fill="none" xmlns="http://www.w3.org/2000/svg" class="topology-svg">
        <line x1="48" y1="54" x2="168" y2="38" stroke="#2b4254" stroke-width="1.25" />
        <line x1="168" y1="38" x2="302" y2="70" stroke="#0b5cad" stroke-width="1.75" />
        <line x1="48" y1="54" x2="112" y2="146" stroke="#2b4254" stroke-width="1.25" />
        <line x1="168" y1="38" x2="210" y2="128" stroke="#0b5cad" stroke-width="1.75" />
        <line x1="112" y1="146" x2="210" y2="128" stroke="#2b4254" stroke-width="1.25" />
        <line x1="210" y1="128" x2="302" y2="70" stroke="#2b4254" stroke-width="1.25" />
        <line x1="210" y1="128" x2="312" y2="164" stroke="#2b4254" stroke-width="1.25" />

        <circle cx="48" cy="54" r="5" fill="#14212b" stroke="#9db0c0" stroke-width="1.5" />
        <circle cx="168" cy="38" r="6" fill="#0b5cad" stroke="#eef3f7" stroke-width="1.5" />
        <circle cx="302" cy="70" r="5" fill="#14212b" stroke="#eef3f7" stroke-width="1.5" />
        <circle cx="112" cy="146" r="5" fill="#14212b" stroke="#9db0c0" stroke-width="1.5" />
        <circle cx="210" cy="128" r="6" fill="#0b5cad" stroke="#eef3f7" stroke-width="1.5" />
        <circle cx="312" cy="164" r="4.5" fill="#14212b" stroke="#9db0c0" stroke-width="1.5" />

        <text x="16" y="38" fill="#9db0c0" font-family="IBM Plex Mono, monospace" font-size="10">AS4242420100</text>
        <text x="142" y="22" fill="#eef3f7" font-family="IBM Plex Mono, monospace" font-size="10">AS4242421234</text>
        <text x="234" y="54" fill="#eef3f7" font-family="IBM Plex Mono, monospace" font-size="10">edge-hk-01</text>
        <text x="164" y="156" fill="#9db0c0" font-family="IBM Plex Mono, monospace" font-size="10">WireGuard + MP-BGP</text>
      </svg>
    </div>

    <dl class="plate-specs">
      <div class="spec-row">
        <dt>{{ t('authPlate.asnRange') }}</dt>
        <dd class="mono">AS4242420000 – AS4242429999</dd>
      </div>
      <div class="spec-row">
        <dt>{{ t('authPlate.authentication') }}</dt>
        <dd>{{ t('authPlate.authenticationValue') }}</dd>
      </div>
      <div class="spec-row">
        <dt>{{ t('authPlate.multiAsn') }}</dt>
        <dd>{{ t('authPlate.multiAsnValue') }}</dd>
      </div>
    </dl>

    <footer v-if="siteState.softwareInfo.name" class="plate-meta">
      <div class="plate-meta-title">
        <span>{{ siteState.softwareInfo.name }}</span>
        <span class="mono plate-meta-ver">
          v{{ siteState.softwareInfo.version }}<span v-if="siteState.softwareInfo.buildVer > 0"> {{ t('authPlate.buildVer', { buildVer: siteState.softwareInfo.buildVer }) }}</span>
        </span>
      </div>
      <div v-if="siteState.softwareInfo.notes" class="plate-meta-notes">
        {{ siteState.softwareInfo.notes }}
      </div>
      <div class="plate-meta-copy">
        <span>&copy; {{ currentYear }} {{ siteState.softwareInfo.developer || siteState.softwareInfo.name }}</span>
        <span v-if="siteState.server.hoster"> &middot; {{ t('authPlate.hostedBy', { hoster: siteState.server.hoster }) }}</span>
      </div>
      <div class="plate-meta-links">
        <a
          href="https://github.com/MadobiNanami/DN42-AutoPeer"
          target="_blank"
          rel="noopener noreferrer"
        >GitHub</a>
        <span aria-hidden="true">&middot;</span>
        <a
          href="https://gitea.nanami.tech/NanamiAdmin/DN42-AutoPeer"
          target="_blank"
          rel="noopener noreferrer"
        >Gitea</a>
      </div>
    </footer>
  </aside>
</template>

<script setup>
import { useI18n } from 'vue-i18n'
import logoUrl from '../assets/logo.svg'
import { siteState } from '../utils/site.js'

const { t } = useI18n()
const currentYear = new Date().getFullYear()
</script>

<style scoped>
.auth-plate {
  height: 100%;
  min-height: 0;
  overflow-y: auto;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 32px;
  padding: 40px 36px;
  background-color: var(--plate);
  color: var(--plate-text);
  border-right: 1px solid var(--plate-line);
}

.plate-header {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.brand-mark {
  display: inline-flex;
  align-items: center;
  gap: 10px;
}

.brand-logo {
  width: 28px;
  height: 28px;
  flex-shrink: 0;
  display: block;
  border-radius: 6px;
}

.brand-name {
  font-size: 1.05rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.plate-lead {
  color: var(--plate-muted);
  font-size: 0.95rem;
  line-height: 1.6;
}

.plate-diagram {
  padding: 16px 0;
  border-top: 1px solid var(--plate-line);
  border-bottom: 1px solid var(--plate-line);
}

.topology-svg {
  display: block;
  width: 100%;
  height: auto;
}

.plate-specs {
  margin: 0;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.spec-row {
  display: flex;
  flex-direction: column;
  gap: 2px;
}

.spec-row dt {
  font-size: 0.8rem;
  color: var(--plate-muted);
}

.spec-row dd {
  margin: 0;
  font-size: 0.88rem;
  color: var(--plate-text);
}

.plate-meta {
  display: flex;
  flex-direction: column;
  gap: 4px;
  padding-top: 16px;
  border-top: 1px solid var(--plate-line);
  font-size: 0.78rem;
  line-height: 1.5;
  color: var(--plate-muted);
}

.plate-meta-title {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 8px;
  color: var(--plate-text);
  font-weight: 500;
}

.plate-meta-ver {
  font-size: 0.74rem;
  color: var(--plate-muted);
}

.plate-meta-notes {
  font-size: 0.76rem;
}

.plate-meta-copy {
  font-size: 0.75rem;
}

.plate-meta-links {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-top: 2px;
  font-size: 0.75rem;
}

.plate-meta-links a {
  color: var(--plate-muted);
  text-decoration: none;
}

.plate-meta-links a:hover {
  color: var(--plate-text);
  text-decoration: underline;
}

@media (max-width: 860px) {
  .auth-plate {
    height: auto;
    overflow: visible;
    padding: 28px 20px;
    gap: 20px;
    border-right: none;
    border-bottom: 1px solid var(--plate-line);
  }

  .plate-diagram {
    display: none;
  }
}
</style>

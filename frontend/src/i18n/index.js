// 本文件初始化 vue-i18n 实例并管理浏览器语言持久化 (localStorage) 与 HTML lang 属性同步, 支持 en-us / zh-cn / zh-tw.
import { computed } from 'vue'
import { createI18n } from 'vue-i18n'
import enUs from './locales/en-us.js'
import zhCn from './locales/zh-cn.js'
import zhTw from './locales/zh-tw.js'

export const STORAGE_LOCALE_KEY = 'dn42_autopeer_locale'
export const DEFAULT_LOCALE = 'en-us'

export const SUPPORTED_LOCALES = [
  { code: 'en-us', htmlLang: 'en-US', label: 'English (US)' },
  { code: 'zh-cn', htmlLang: 'zh-CN', label: '简体中文' },
  { code: 'zh-tw', htmlLang: 'zh-TW', label: '繁體中文' }
]

const VALID_LOCALE_CODES = new Set(SUPPORTED_LOCALES.map((item) => item.code))

// 将任意浏览器或存储语言标识归一化为受支持的 locale 键 (en-us / zh-cn / zh-tw).
export function normalizeLocale(raw) {
  if (!raw || typeof raw !== 'string') {
    return DEFAULT_LOCALE
  }
  const lower = raw.trim().toLowerCase().replace(/_/g, '-')
  if (VALID_LOCALE_CODES.has(lower)) {
    return lower
  }
  if (lower.startsWith('zh')) {
    if (
      lower.includes('hant') ||
      lower.includes('-tw') ||
      lower.includes('-hk') ||
      lower.includes('-mo')
    ) {
      return 'zh-tw'
    }
    return 'zh-cn'
  }
  if (lower.startsWith('en')) {
    return 'en-us'
  }
  return DEFAULT_LOCALE
}

function readStoredLocale() {
  if (typeof window === 'undefined') {
    return ''
  }
  try {
    const saved = window.localStorage.getItem(STORAGE_LOCALE_KEY)
    if (saved && VALID_LOCALE_CODES.has(saved.trim().toLowerCase())) {
      return saved.trim().toLowerCase()
    }
  } catch {
    // 忽略隐私模式下 localStorage 不可用异常.
  }
  return ''
}

function detectBrowserLocale() {
  if (typeof navigator === 'undefined') {
    return DEFAULT_LOCALE
  }
  const candidates =
    Array.isArray(navigator.languages) && navigator.languages.length > 0
      ? navigator.languages
      : [navigator.language]
  for (const lang of candidates) {
    if (!lang) continue
    const normalized = normalizeLocale(lang)
    if (normalized) {
      return normalized
    }
  }
  return DEFAULT_LOCALE
}

function syncHtmlLang(localeCode) {
  if (typeof document === 'undefined') {
    return
  }
  const matched = SUPPORTED_LOCALES.find((item) => item.code === localeCode)
  document.documentElement.lang = matched ? matched.htmlLang : 'en-US'
}

const initialLocale = readStoredLocale() || detectBrowserLocale()
syncHtmlLang(initialLocale)

export const i18n = createI18n({
  legacy: false,
  globalInjection: true,
  locale: initialLocale,
  fallbackLocale: DEFAULT_LOCALE,
  messages: {
    'en-us': enUs,
    'zh-cn': zhCn,
    'zh-tw': zhTw
  }
})

export const currentLocale = computed(() => i18n.global.locale.value)

// 切换当前界面语言并持久化到浏览器 localStorage.
export function setLocale(code) {
  const next = normalizeLocale(code)
  i18n.global.locale.value = next
  syncHtmlLang(next)
  if (typeof window !== 'undefined') {
    try {
      window.localStorage.setItem(STORAGE_LOCALE_KEY, next)
    } catch {
      // 忽略隐私模式下 localStorage 写入失败.
    }
  }
  return next
}

// 供非 Vue 组件模块 (拦截器、工具函数等) 直接调用的翻译方法.
export function translate(key, params) {
  return params ? i18n.global.t(key, params) : i18n.global.t(key)
}

export default i18n

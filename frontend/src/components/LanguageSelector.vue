<!-- 本组件提供可复用的语言切换选择器, 支持即时切换 en-us / zh-cn / zh-tw 并持久化至浏览器 localStorage. -->
<template>
  <div class="lang-selector" :class="{ 'lang-selector-compact': compact }">
    <label v-if="showLabel" class="lang-label" :for="selectId">
      {{ labelText }}
    </label>
    <select
      :id="selectId"
      :value="currentLocale"
      class="input lang-select"
      :class="{ 'lang-select-compact': compact }"
      :aria-label="t('common.languageSelectAria')"
      @change="onLanguageChange"
    >
      <option
        v-for="item in SUPPORTED_LOCALES"
        :key="item.code"
        :value="item.code"
      >
        {{ item.label }}
      </option>
    </select>
  </div>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { SUPPORTED_LOCALES, currentLocale, setLocale } from '../i18n/index.js'
import { pushToast } from '../utils/toast.js'

const props = defineProps({
  id: {
    type: String,
    default: ''
  },
  compact: {
    type: Boolean,
    default: false
  },
  showLabel: {
    type: Boolean,
    default: true
  },
  notify: {
    type: Boolean,
    default: false
  }
})

const { t } = useI18n()
const selectId = props.id || `lang-select-${Math.random().toString(36).slice(2, 9)}`
const labelText = computed(() => (props.compact ? t('common.language') : t('common.languageLabel')))

function onLanguageChange(event) {
  const next = setLocale(event.target.value)
  if (props.notify) {
    const matched = SUPPORTED_LOCALES.find((item) => item.code === next)
    pushToast(t('common.languageChanged', { language: matched ? matched.label : next }), 'info')
  }
}
</script>

<style scoped>
.lang-selector {
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.lang-selector-compact {
  flex-direction: row;
  align-items: center;
  gap: 8px;
}

.lang-label {
  font-size: 0.875rem;
  font-weight: 500;
  color: var(--ink);
  white-space: nowrap;
}

.lang-selector-compact .lang-label {
  font-size: 0.82rem;
  color: var(--muted);
}

.lang-select {
  min-width: 150px;
}

.lang-select-compact {
  width: auto;
  min-width: 136px;
  min-height: 32px;
  padding: 4px 10px;
  font-size: 0.84rem;
}
</style>

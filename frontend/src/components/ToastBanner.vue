<!-- 本组件负责在页面右上角渲染轻量级操作反馈通知条. -->
<template>
  <div v-if="toastState.items.length" class="toast-stack" role="status" aria-live="polite">
    <div
      v-for="item in toastState.items"
      :key="item.id"
      class="toast-item"
      :class="`toast-${item.type}`"
    >
      <span>{{ item.message }}</span>
      <button
        type="button"
        class="toast-close"
        :aria-label="t('common.dismissNotification')"
        @click="dismissToast(item.id)"
      >
        {{ t('common.dismiss') }}
      </button>
    </div>
  </div>
</template>

<script setup>
import { useI18n } from 'vue-i18n'
import { toastState, dismissToast } from '../utils/toast.js'

const { t } = useI18n()
</script>

<style scoped>
.toast-stack {
  position: fixed;
  top: 16px;
  right: 16px;
  z-index: 1000;
  display: flex;
  flex-direction: column;
  gap: 8px;
  max-width: 380px;
  width: calc(100vw - 32px);
}

.toast-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 14px;
  background-color: var(--surface);
  border: 1px solid var(--line-strong);
  border-left-width: 3px;
  border-radius: var(--radius);
  font-size: 0.875rem;
}

.toast-ok {
  border-left-color: var(--ok);
}

.toast-error {
  border-left-color: var(--danger);
}

.toast-info {
  border-left-color: var(--signal);
}

.toast-close {
  border: none;
  background: transparent;
  color: var(--muted);
  font-size: 0.8rem;
  cursor: pointer;
  padding: 2px 4px;
}

.toast-close:hover {
  color: var(--ink);
}
</style>

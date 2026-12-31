<!-- 本组件提供可复用的通用模态对话框框体, 弹出时背景变暗并模糊, 具体内容通过插槽由调用方自由定制. -->
<template>
  <Teleport to="body">
    <Transition name="dialog-fade">
      <div
        v-if="modelValue"
        class="dialog-backdrop"
        @click.self="handleBackdropClick"
      >
        <div
          class="dialog-panel"
          :style="{ maxWidth }"
          role="dialog"
          aria-modal="true"
          :aria-labelledby="title ? titleId : undefined"
        >
          <header v-if="hasHeader" class="dialog-header">
            <slot name="header">
              <div class="dialog-heading">
                <h2 v-if="title" :id="titleId" class="dialog-title">{{ title }}</h2>
                <p v-if="subtitle" class="dialog-subtitle muted">{{ subtitle }}</p>
              </div>
              <button
                v-if="showClose && !persistent"
                type="button"
                class="dialog-close"
                :aria-label="t('common.closeDialog')"
                @click="requestClose"
              >
                <span aria-hidden="true">&times;</span>
              </button>
            </slot>
          </header>

          <div class="dialog-body">
            <slot />
          </div>

          <footer v-if="$slots.footer" class="dialog-footer">
            <slot name="footer" />
          </footer>
        </div>
      </div>
    </Transition>
  </Teleport>
</template>

<script>
// 模块级弹窗计数, 避免连续切换或嵌套弹窗时提前解除 body 滚动锁定.
let openDialogCount = 0
let savedBodyOverflow = ''
</script>

<script setup>
import { computed, useSlots, watch, onBeforeUnmount } from 'vue'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()

const props = defineProps({
  modelValue: {
    type: Boolean,
    default: false
  },
  title: {
    type: String,
    default: ''
  },
  subtitle: {
    type: String,
    default: ''
  },
  maxWidth: {
    type: String,
    default: '460px'
  },
  closeOnBackdrop: {
    type: Boolean,
    default: true
  },
  closeOnEsc: {
    type: Boolean,
    default: true
  },
  showClose: {
    type: Boolean,
    default: true
  },
  persistent: {
    type: Boolean,
    default: false
  }
})

const emit = defineEmits(['update:modelValue', 'close'])

const slots = useSlots()
const titleId = `dialog-title-${Math.random().toString(36).slice(2, 9)}`

const hasHeader = computed(() => {
  return Boolean(slots.header || props.title || props.subtitle || (props.showClose && !props.persistent))
})

function requestClose() {
  if (props.persistent) {
    return
  }
  emit('update:modelValue', false)
  emit('close')
}

function handleBackdropClick() {
  if (props.closeOnBackdrop && !props.persistent) {
    requestClose()
  }
}

function handleKeydown(event) {
  if (event.key === 'Escape' && props.closeOnEsc && !props.persistent) {
    requestClose()
  }
}

let lockedBodyScroll = false

function lockScroll() {
  if (typeof document === 'undefined' || lockedBodyScroll) {
    return
  }
  if (openDialogCount === 0) {
    savedBodyOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
  }
  openDialogCount += 1
  lockedBodyScroll = true
}

function unlockScroll() {
  if (typeof document === 'undefined' || !lockedBodyScroll) {
    return
  }
  lockedBodyScroll = false
  openDialogCount = Math.max(0, openDialogCount - 1)
  if (openDialogCount === 0) {
    document.body.style.overflow = savedBodyOverflow
  }
}

watch(
  () => props.modelValue,
  (open) => {
    if (typeof window === 'undefined') {
      return
    }
    if (open) {
      lockScroll()
      window.addEventListener('keydown', handleKeydown)
    } else {
      unlockScroll()
      window.removeEventListener('keydown', handleKeydown)
    }
  },
  { immediate: true }
)

onBeforeUnmount(() => {
  unlockScroll()
  if (typeof window !== 'undefined') {
    window.removeEventListener('keydown', handleKeydown)
  }
})
</script>

<style scoped>
.dialog-backdrop {
  position: fixed;
  inset: 0;
  z-index: 900;
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 24px 16px;
  background-color: rgba(20, 33, 43, 0.56);
  backdrop-filter: blur(6px);
  -webkit-backdrop-filter: blur(6px);
  overflow-y: auto;
}

.dialog-panel {
  width: 100%;
  background-color: var(--surface);
  border: 1px solid var(--line-strong);
  border-radius: var(--radius);
  box-shadow: 0 20px 48px rgba(20, 33, 43, 0.24);
  display: flex;
  flex-direction: column;
  max-height: calc(100vh - 48px);
  overflow: hidden;
}

.dialog-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  padding: 20px 24px 16px;
  border-bottom: 1px solid var(--line);
}

.dialog-heading {
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}

.dialog-title {
  font-size: 1.15rem;
  font-weight: 600;
  line-height: 1.35;
  color: var(--ink);
}

.dialog-subtitle {
  font-size: 0.875rem;
  line-height: 1.5;
}

.dialog-close {
  flex-shrink: 0;
  width: 32px;
  height: 32px;
  margin: -4px -6px 0 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: transparent;
  border: 1px solid transparent;
  border-radius: var(--radius);
  color: var(--muted);
  font-size: 1.35rem;
  line-height: 1;
  cursor: pointer;
}

.dialog-close:hover {
  color: var(--ink);
  background-color: var(--paper);
  border-color: var(--line);
}

.dialog-body {
  padding: 20px 24px 24px;
  overflow-y: auto;
}

.dialog-footer {
  padding: 14px 24px;
  border-top: 1px solid var(--line);
  background-color: var(--paper);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: flex-end;
  gap: 10px;
}

.dialog-fade-enter-active,
.dialog-fade-leave-active {
  transition: opacity 0.16s ease;
}

.dialog-fade-enter-active .dialog-panel,
.dialog-fade-leave-active .dialog-panel {
  transition: transform 0.16s ease, opacity 0.16s ease;
}

.dialog-fade-enter-from,
.dialog-fade-leave-to {
  opacity: 0;
}

.dialog-fade-enter-from .dialog-panel,
.dialog-fade-leave-to .dialog-panel {
  opacity: 0;
  transform: translateY(8px) scale(0.98);
}

@media (max-width: 540px) {
  .dialog-header {
    padding: 16px 18px 14px;
  }

  .dialog-body {
    padding: 16px 18px 20px;
  }

  .dialog-footer {
    padding: 12px 18px;
  }
}
</style>

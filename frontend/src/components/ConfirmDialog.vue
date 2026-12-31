<!-- 本组件基于 BaseDialog 封装通用二次确认对话框: 点击确认后禁用按钮并锁定弹窗等待异步结果, 失败时在弹窗内展示错误. -->
<template>
  <BaseDialog
    :model-value="modelValue"
    :title="resolvedTitle"
    :subtitle="subtitle"
    :max-width="maxWidth"
    :persistent="loading"
    @update:model-value="handleModelUpdate"
    @close="emit('cancel')"
  >
    <div class="confirm-body">
      <div v-if="error" class="notice notice-error" role="alert">
        {{ error }}
      </div>

      <p v-if="message" class="confirm-message">
        {{ message }}
      </p>

      <slot />
    </div>

    <template #footer>
      <button
        type="button"
        class="btn btn-secondary"
        :disabled="loading"
        @click="handleCancel"
      >
        {{ resolvedCancelText }}
      </button>
      <button
        type="button"
        class="btn"
        :class="variant === 'danger' ? 'btn-danger' : 'btn-primary'"
        :disabled="loading || confirmDisabled"
        @click="emit('confirm')"
      >
        {{ loading ? resolvedLoadingText : resolvedConfirmText }}
      </button>
    </template>
  </BaseDialog>
</template>

<script setup>
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import BaseDialog from './BaseDialog.vue'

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
  message: {
    type: String,
    default: ''
  },
  confirmText: {
    type: String,
    default: ''
  },
  loadingText: {
    type: String,
    default: ''
  },
  cancelText: {
    type: String,
    default: ''
  },
  variant: {
    type: String,
    default: 'primary'
  },
  loading: {
    type: Boolean,
    default: false
  },
  confirmDisabled: {
    type: Boolean,
    default: false
  },
  error: {
    type: String,
    default: ''
  },
  maxWidth: {
    type: String,
    default: '480px'
  }
})

const resolvedTitle = computed(() => props.title || t('common.confirmAction'))
const resolvedConfirmText = computed(() => props.confirmText || t('common.confirm'))
const resolvedLoadingText = computed(() => props.loadingText || t('common.processing'))
const resolvedCancelText = computed(() => props.cancelText || t('common.cancel'))

const emit = defineEmits(['update:modelValue', 'confirm', 'cancel'])

function handleModelUpdate(val) {
  if (!val && props.loading) {
    return
  }
  emit('update:modelValue', val)
}

function handleCancel() {
  if (props.loading) {
    return
  }
  emit('update:modelValue', false)
  emit('cancel')
}
</script>

<style scoped>
.confirm-body {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.confirm-message {
  font-size: 0.92rem;
  color: var(--ink);
  line-height: 1.55;
}
</style>

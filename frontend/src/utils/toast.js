// 本文件提供轻量级全局操作反馈通知队列, 用于呈现明确的成功与错误提示.
import { reactive } from 'vue'

let seq = 1

export const toastState = reactive({
  items: []
})

// 推送一条顶部操作通知, durationMs 为自动关闭毫秒数.
export function pushToast(message, type = 'info', durationMs = 3600) {
  const id = seq++
  toastState.items.push({ id, message, type })
  if (durationMs > 0) {
    setTimeout(() => dismissToast(id), durationMs)
  }
}

// 移除指定 ID 的通知条目.
export function dismissToast(id) {
  const idx = toastState.items.findIndex((item) => item.id === id)
  if (idx !== -1) {
    toastState.items.splice(idx, 1)
  }
}

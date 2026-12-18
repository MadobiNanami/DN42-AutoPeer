// 本文件封装后端 /api/v1/system 命名空间下的全局设置、审计日志与僵尸 Peer 清理接口调用.
import api from './index.js'

export const systemApi = {
  health: () => api.get('/health'),
  info: () => api.get('/system/info'),
  getSettings: () => api.get('/system/settings'),
  updateSettings: (payload) => api.put('/system/settings', payload),
  testSmtp: (payload) => api.post('/system/testSmtp', payload, { timeout: 25000 }),
  testEmail: (to) => api.post('/system/testEmail', { to }, { timeout: 25000 }),
  auditLog: (params = {}) => api.get('/system/auditLog', { params }),
  cleanupZombies: (dryRun = false) =>
    api.post('/system/cleanupZombies', { dryRun }, { timeout: 95000 })
}

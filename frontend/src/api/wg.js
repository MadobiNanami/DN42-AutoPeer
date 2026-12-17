// 本文件封装后端 /api/v1/wg 命名空间下的管理员 WireGuard 接口直接运维调用.
import api from './index.js'

export const wgApi = {
  list: (nodeId) => api.get('/wg/list', { params: { nodeId }, timeout: 25000 }),
  getInfo: (nodeId, ifName) =>
    api.get('/wg/getInfo', { params: { nodeId, ifName }, timeout: 25000 }),
  create: (payload) => api.post('/wg/create', payload, { timeout: 30000 }),
  edit: (payload) => api.put('/wg/edit', payload, { timeout: 30000 }),
  remove: (nodeId, ifName) =>
    api.delete('/wg/delete', { data: { nodeId, ifName }, timeout: 30000 }),
  reload: (nodeId, ifName) =>
    api.post('/wg/reload', { nodeId, ifName }, { timeout: 25000 })
}

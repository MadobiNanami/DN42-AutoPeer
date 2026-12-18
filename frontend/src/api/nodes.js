// 本文件封装后端 /api/v1/nodes 命名空间下的全部边缘节点管理与添加向导探测接口调用.
import api from './index.js'

export const nodesApi = {
  list: () => api.get('/nodes/list'),
  getInfo: (nodeId) => api.get('/nodes/getInfo', { params: { nodeId } }),
  add: (payload) => api.post('/nodes/add', payload),
  edit: (payload) => api.put('/nodes/edit', payload),
  remove: (nodeId) => api.delete('/nodes/delete', { data: { nodeId } }),
  testSsh: (nodeId) => api.post('/nodes/testSsh', { nodeId }),
  probeSsh: (payload) => api.post('/nodes/probeSsh', payload, { timeout: 25000 }),
  probeBird: (payload) => api.post('/nodes/probeBird', payload, { timeout: 30000 }),
  probeDirs: (payload) => api.post('/nodes/probeDirs', payload, { timeout: 25000 }),
  initBird: (nodeId, options = true) => {
    if (typeof options === 'boolean') {
      return api.post('/nodes/initBird', { nodeId, forceBackup: options }, { timeout: 65000 })
    }
    return api.post('/nodes/initBird', { nodeId, ...options }, { timeout: 65000 })
  }
}

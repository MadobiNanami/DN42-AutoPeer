// 本文件封装后端 /api/v1/nodes 命名空间下的全部边缘节点管理接口调用.
import api from './index.js'

export const nodesApi = {
  list: () => api.get('/nodes/list'),
  getInfo: (nodeId) => api.get('/nodes/getInfo', { params: { nodeId } }),
  add: (payload) => api.post('/nodes/add', payload),
  edit: (payload) => api.put('/nodes/edit', payload),
  remove: (nodeId) => api.delete('/nodes/delete', { data: { nodeId } }),
  testSsh: (nodeId) => api.post('/nodes/testSsh', { nodeId }),
  initBird: (nodeId, forceBackup = true) =>
    api.post('/nodes/initBird', { nodeId, forceBackup })
}

// 本文件封装后端 /api/v1/peers 命名空间下的全部 Peer 申请、编辑、同步、启停与配置生成接口调用.
import api from './index.js'

export const peersApi = {
  list: (params = {}) => api.get('/peers/list', { params }),
  getInfo: (peerId) => api.get('/peers/getInfo', { params: { peerId } }),
  add: (payload) => api.post('/peers/add', payload, { timeout: 35000 }),
  edit: (payload) => api.put('/peers/edit', payload, { timeout: 35000 }),
  remove: (peerId) => api.delete('/peers/delete', { data: { peerId }, timeout: 25000 }),
  sync: (peerId) => api.post('/peers/sync', { peerId }, { timeout: 35000 }),
  pass: (peerId) => api.post('/peers/pass', { peerId }, { timeout: 35000 }),
  toggle: (peerId, action) => api.post('/peers/toggle', { peerId, action }, { timeout: 35000 }),
  generateConfig: (peerId, routerType = 'bird2') =>
    api.get('/peers/generateConfig', { params: { peerId, routerType } })
}

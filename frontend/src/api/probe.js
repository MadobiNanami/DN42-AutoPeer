// 本文件封装后端 /api/v1/probe 命名空间下的节点探针、BGP 会话、WireGuard 隧道与 Looking Glass 接口调用.
import api from './index.js'

export const probeApi = {
  nodes: () => api.get('/probe/nodes'),
  peers: (peerId) => api.get('/probe/peers', { params: peerId ? { peerId } : {} }),
  wireguard: (peerId) => api.get('/probe/wireguard', { params: peerId ? { peerId } : {} }),
  inspect: (peerId) => api.get('/probe/inspect', { params: { peerId }, timeout: 30000 }),
  lookingGlass: (payload) => api.post('/probe/lookingGlass', payload, { timeout: 30000 })
}

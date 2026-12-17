// 本文件封装后端 /api/v1/utils/sshKey 命名空间下的多算法 SSH 密钥工具接口.
import api from './index.js'

export const sshKeyApi = {
  algorithms: () => api.get('/utils/sshKey/algorithms'),
  generate: (payload) => api.post('/utils/sshKey/generate', payload),
  validate: (privateKey) => api.post('/utils/sshKey/validate', { privateKey })
}

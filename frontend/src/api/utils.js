// 本文件封装后端 /api/v1/utils/sshKey 命名空间下的多算法 SSH 密钥生成、导入、校验、查询与删除接口.
import api from './index.js'

export const sshKeyApi = {
  algorithms: () => api.get('/utils/sshKey/algorithms'),
  list: () => api.get('/utils/sshKey/list'),
  generate: (payload) => api.post('/utils/sshKey/generate', payload),
  importKey: (payload) => api.post('/utils/sshKey/import', payload),
  validate: (privateKey) => api.post('/utils/sshKey/validate', { privateKey }),
  remove: (sshKeyId) => api.delete('/utils/sshKey/delete', { data: { sshKeyId } })
}

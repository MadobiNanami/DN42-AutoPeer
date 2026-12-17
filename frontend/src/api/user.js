// 本文件封装后端 /api/v1/user 命名空间下的全部用户与鉴权接口调用.
import api from './index.js'

export const userApi = {
  // 本地用户注册 (首用户自动成为 admin).
  register: (payload) => api.post('/user/register', payload),

  // 本地账号密码登录.
  login: (payload) => api.post('/user/login', payload),

  // Kioubit DN42 OAuth2 回调登录并同步名下 ASN.
  oauthLogin: (payload) => api.post('/user/oauthLogin', payload),

  // 注销当前 Bearer Token.
  logout: () => api.post('/user/logout'),

  // 获取当前登录用户信息及已绑定 ASN 列表.
  getInfo: () => api.get('/user/getInfo'),

  // 修改当前用户邮箱或密码.
  edit: (payload) => api.put('/user/edit', payload),

  // 绑定、刷新或解绑名下 DN42 ASN.
  bindAsn: (payload) => api.post('/user/bindAsn', payload),

  // 校验密码后永久注销账号并清理名下关联数据.
  destroy: (payload) => api.delete('/user/destroy', { data: payload })
}

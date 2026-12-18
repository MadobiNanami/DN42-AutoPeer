// 本文件封装后端 /api/v1/user 命名空间下的全部用户与鉴权接口调用.
import api from './index.js'

export const userApi = {
  // 本地用户注册 (首用户自动成为 admin, 需完成邮箱验证码校验).
  register: (payload) => api.post('/user/register', payload, { timeout: 25000 }),

  // 提交注册邮箱验证码以激活登录权限.
  verifyEmail: (payload) => api.post('/user/verifyEmail', payload),

  // 重新发送注册邮箱验证码.
  resendVerifyEmail: (payload) => api.post('/user/resendVerifyEmail', payload, { timeout: 25000 }),

  // 本地账号密码登录.
  login: (payload) => api.post('/user/login', payload),

  // Kioubit DN42 OAuth2 回调登录并同步名下 ASN.
  oauthLogin: (payload) => api.post('/user/oauthLogin', payload),

  // 注销当前 Bearer Token.
  logout: () => api.post('/user/logout'),

  // 获取当前登录用户信息及已绑定 ASN 列表.
  getInfo: () => api.get('/user/getInfo'),

  // 获取全部系统用户及绑定 ASN 列表 (仅管理员).
  list: () => api.get('/user/list'),

  // 修改当前用户邮箱或密码 (修改邮箱需附带 emailCode).
  edit: (payload) => api.put('/user/edit', payload),

  // 向新邮箱发送 6 位修改邮箱验证码.
  emailChangeChallenge: (email) =>
    api.post('/user/emailChangeChallenge', { email }, { timeout: 25000 }),

  // 查询目标 ASN 可用的验证方式 (OAuth / DN42 Registry E-Mail / PGP).
  asnMethods: (asn) => api.get('/user/asnMethods', { params: { asn }, timeout: 20000 }),

  // 为目标 ASN 发起 E-Mail 或 PGP 验证挑战.
  asnChallenge: (payload) => api.post('/user/asnChallenge', payload, { timeout: 25000 }),

  // 绑定、刷新或解绑名下 DN42 ASN.
  bindAsn: (payload) => api.post('/user/bindAsn', payload, { timeout: 25000 }),

  // 校验密码后永久注销账号并清理名下关联数据.
  destroy: (payload) => api.delete('/user/destroy', { data: payload })
}

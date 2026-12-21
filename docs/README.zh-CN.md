<div align="center">
  <img src="../frontend/src/assets/logo.svg" alt="DN42-AutoPeer Logo" width="112" height="112" />
  <h1>DN42-AutoPeer</h1>
  <p><sub>面向 DN42 网络的自动化 BGP 与 WireGuard 对等互联（Peering）管理平台。</sub></p>
  <p>
    <a href="../README.md">English</a> | <strong>简体中文</strong>
  </p>
  <p>
    <a href="https://autopeer-dn42.products.nanami.tech">项目官网与文档</a>
    &middot;
    <a href="../LICENSE">Apache-2.0 开源协议</a>
  </p>
</div>

---

## 项目官网与文档

项目的完整功能介绍、部署教程（二进制部署、Docker 部署、配置文件说明、节点初始化向导）以及详细操作指南均已托管在项目官网，请前往查阅：

👉 **<https://autopeer-dn42.products.nanami.tech>**

---

## 项目特色

- **BIRD 与 WireGuard 自动化下发** — 通过 SSH / SFTP 远程渲染、下发并热重载边缘节点的 BIRD（MP-BGP / Extended Next Hop）与 WireGuard（支持自定义 `ListenPort`、`MTU`）配置。
- **自助申请与人工审核流** — 普通用户基于已验证的 DN42 ASN 自助提交 Peer 申请，管理员在控制台审核通过后才会自动写入边缘节点配置。
- **多方式 ASN 归属验证** — 支持 **Kioubit DN42 OAuth2**（一键登录、自动创建账号、绑定已有账号）、**DN42 Registry 邮箱验证码**以及 **PGP 签名**校验，支持单账号管理多个 ASN。
- **向导式边缘节点接入** — 内置节点添加向导，支持 SSH 连通性测试、自动探测并一键导入现有 BIRD / WireGuard 配置与 Peer，以及初始化前自动备份原有配置。
- **一体化运维与可观测性** — 内置 Probe 与 Looking Glass、WireGuard 接口管理、SSH 密钥库、用户管理、定时健康巡检与僵尸 Peer 清理。
- **单二进制部署与多架构构建** — Vue 3 前端通过 `embed.FS` 编译内嵌至纯 Go（`CGO_ENABLED=0`）静态二进制文件，支持 **SQLite** 与 **MySQL**，内置 Linux、Windows 与 Docker 多架构构建脚本。

---

## 源码架构

DN42-AutoPeer 采用 **Go 后端 + 内嵌 Vue 3 单页应用** 的一体化架构。编译时会将 `frontend/` 构建产物同步至 `web/dist` 并嵌入 Go 可执行文件，实现后端 API 与 Web 控制台的开箱即用。

```text
DN42-AutoPeer/
├── main.go                 # 程序入口、依赖装配与 HTTP 服务启动
├── auth/                   # 会话鉴权、Kioubit OAuth2、Registry 邮箱与 PGP 校验
├── config/                 # JSON 配置文件加载、校验与运行时更新
├── database/               # 统一数据库抽象层、数据模型与 SQLite / MySQL 实现
├── deployer/               # 远端 BIRD / WireGuard 配置渲染、探测导入、备份与下发
├── email/                  # SMTP 发信与邮件通知模板
├── frontend/               # Vue 3 + Vite Web 控制台源码
├── global/                 # 软件元信息、版本号与编译期注入信息
├── monitor/                # 后台 BGP / WireGuard 状态巡检与僵尸 Peer 清理
├── postLog/                # 日志模块
├── security/               # 输入校验、密码哈希与权限审查
├── server/                 # HTTP / WebSocket 接口处理（Peers、节点、WG、SSH 密钥、用户、Probe）
├── sshclient/              # SSH / SFTP 客户端与密钥对管理
├── template/               # BIRD 与 WireGuard 配置模板
├── web/                    # 内嵌前端静态资源（web/dist）与 SPA 路由服务
├── Dockerfile              # 零 QEMU 多架构 Alpine Docker 镜像构建文件
└── build_*.sh              # Linux、Windows 与 Docker 多架构构建脚本
```

---

## 友情链接

- **项目官网**：<https://autopeer-dn42.products.nanami.tech>
- **开发者官网**：<https://nanami.tech>
- **开发者博客**：<https://blog.nanami.tech>

---

## 版权与许可

本项目基于 **Apache License 2.0** 协议开源，详情请参阅 [LICENSE](../LICENSE)。

> **附加禁止声明：**
> 严格禁止 **Anthropic** 及其任何附属公司、子公司、产品或模型使用、复制、索引、训练或以任何形式纳入本项目的任何部分。

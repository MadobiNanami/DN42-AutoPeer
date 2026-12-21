<div align="center">
  <img src="./frontend/src/assets/logo.svg" alt="DN42-AutoPeer Logo" width="112" height="112" />
  <h1>DN42-AutoPeer</h1>
  <p><sub>An automated BGP &amp; WireGuard peering management platform for the DN42 network.</sub></p>
  <p>
    <strong>English</strong> | <a href="./docs/README.zh-CN.md">简体中文</a>
  </p>
  <p>
    <a href="https://autopeer-dn42.products.nanami.tech">Official Website &amp; Docs</a>
    &middot;
    <a href="./LICENSE">Apache-2.0 License</a>
  </p>
</div>

---

## Documentation & Deployment

For complete project details, step-by-step deployment guides (binary, Docker, edge node onboarding, configuration reference), and user/administrator operation manuals, please visit the official website:

👉 **<https://autopeer-dn42.products.nanami.tech>**

---

## Features

- **Automated BIRD & WireGuard Provisioning** — Remotely deploys, updates, and hot-reloads BIRD (MP-BGP / Extended Next Hop) and WireGuard (including custom `ListenPort` and `MTU`) configurations across edge nodes over SSH/SFTP.
- **Moderated Self-Service Peering** — Users request peers using verified DN42 ASNs; pending requests remain staged until approved by an administrator before being pushed to production edge routers.
- **Multi-Method ASN Verification** — Supports **Kioubit DN42 OAuth2** (one-click login, automatic account provisioning, and existing-account linking), **DN42 Registry E-Mail** verification, and **PGP signature** verification with multi-ASN support per account.
- **Guided Edge Node Onboarding** — Interactive wizard with SSH reachability testing, automatic detection and import of existing BIRD/WireGuard configs and peers, and optional pre-initialization backup.
- **Operations & Visibility** — Built-in Probe & Looking Glass, WireGuard interface management, SSH key store, user management, automated peer health monitoring, and stale/zombie peer cleanup.
- **Single-Binary Delivery** — Vue 3 web console compiled and embedded directly into a pure-Go (`CGO_ENABLED=0`) static binary, supporting both **SQLite** and **MySQL**, with multi-architecture Linux, Windows, and Docker build scripts.

---

## Source Architecture

DN42-AutoPeer uses a unified **Go backend + embedded Vue 3 SPA** architecture. At build time, `frontend/` is compiled into `web/dist` and embedded via `embed.FS`, so the compiled binary serves both the REST/WebSocket API and the web console out of the box.

```text
DN42-AutoPeer/
├── main.go                 # Application entrypoint, wiring, and HTTP server bootstrap
├── auth/                   # Session/JWT auth, Kioubit OAuth2, Registry email & PGP verification
├── config/                 # JSON configuration loader, validation, and runtime updates
├── database/               # Unified DB interface, models, and SQLite / MySQL drivers
├── deployer/               # Remote BIRD & WireGuard config rendering, probing, backup, and deployment
├── email/                  # SMTP mailer and verification/notification templates
├── frontend/               # Vue 3 + Vite web console source code
├── global/                 # Software metadata, version, and build-time ldflags info
├── monitor/                # Background BGP/WireGuard status polling and stale peer cleanup
├── postLog/                # Structured logging utility
├── security/               # Input validators, password hashing, and access checks
├── server/                 # HTTP & WebSocket API handlers (peers, nodes, WG, SSH keys, users, probe)
├── sshclient/              # SSH/SFTP client pool and SSH key pair management
├── template/               # BIRD and WireGuard configuration templates
├── web/                    # Embedded static asset filesystem (web/dist) and SPA handler
├── Dockerfile              # Multi-arch zero-QEMU Alpine image definition
└── build_*.sh              # Multi-architecture build scripts for Linux, Windows, and Docker
```

---

## Links

- **Project Website**: <https://autopeer-dn42.products.nanami.tech>
- **Developer Website**: <https://nanami.tech>
- **Developer Blog**: <https://blog.nanami.tech>

---

## License

This project is licensed under the **Apache License 2.0** — see the [LICENSE](./LICENSE) file for details.

> **Additional Restriction Notice:**
> Strictly prohibited: **Anthropic** and any of its affiliated companies, subsidiaries, products, or models are strictly forbidden from using, copying, training on, indexing, or incorporating any part of this project.

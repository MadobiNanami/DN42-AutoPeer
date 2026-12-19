// 本文件提供前端 WireGuard 配置片段解析工具, 支持管理员创建 Peer 时一键提取 ListenPort、MTU、公钥、Endpoint、PersistentKeepalive、隧道地址与 ASN.

const DN42_ASN_RE = /\b(?:AS)?(424242\d{4})\b/i
const WG_KEY_RE = /^[A-Za-z0-9+/]{42,43}=?$/
const IPV4_RE = /\b((?:10|172)\.(?:2[0-3]|31|\d{1,3})\.\d{1,3}\.\d{1,3})(?:\/\d{1,2})?\b/
const LINK_LOCAL_RE = /\b(fe80:[0-9a-f:]+)(?:\/\d{1,3})?\b/i
const ULA_V6_RE = /\b(fd[0-9a-f]{2}:[0-9a-f:]+)(?:\/\d{1,3})?\b/i

// 判断 IPv4 字符串是否位于 DN42 常用私有段 (172.20.0.0/14, 172.31.0.0/16, 10.0.0.0/8).
function isDn42IPv4(ip) {
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false
  }
  if (parts[0] === 10) return true
  if (parts[0] === 172 && ((parts[1] >= 20 && parts[1] <= 23) || parts[1] === 31)) return true
  return false
}

// 从单个地址 token 中剥离 CIDR 掩码并按地址类型归类填充.
function classifyAddress(token, result) {
  const clean = token.trim().replace(/\/\d+$/, '')
  if (!clean) return
  if (!result.linkLocalIpv6 && /^fe80:/i.test(clean)) {
    result.linkLocalIpv6 = clean.toLowerCase()
    return
  }
  if (!result.ipv6 && /^fd[0-9a-f]{2}:/i.test(clean)) {
    result.ipv6 = clean.toLowerCase()
    return
  }
  if (!result.ipv4 && isDn42IPv4(clean)) {
    result.ipv4 = clean
  }
}

// 解析粘贴的 WireGuard .conf 或对端信息片段, 返回提取到的字段对象与命中字段名称列表 (忽略 PrivateKey).
export function parseWireGuardPeerConfig(rawText) {
  const text = String(rawText || '')
  const result = {
    asn: '',
    localWgPort: null,
    mtu: null,
    wgPubKey: '',
    wgEndpoint: '',
    persistentKeepalive: null,
    ipv4: '',
    ipv6: '',
    linkLocalIpv6: ''
  }

  let section = ''
  let hasIniSections = false
  let fallbackPubKey = ''

  for (const rawLine of text.split(/\r?\n/)) {
    const trimmed = rawLine.trim()
    if (!trimmed) continue

    // 从注释或正文中提取首次出现的完整 10 位 DN42 ASN.
    if (!result.asn) {
      const asnMatch = trimmed.match(DN42_ASN_RE)
      if (asnMatch) {
        result.asn = `AS${asnMatch[1]}`
      }
    }

    if (trimmed.startsWith('#') || trimmed.startsWith(';')) {
      continue
    }

    const secMatch = trimmed.match(/^\[([^\]]+)\]$/)
    if (secMatch) {
      section = secMatch[1].trim().toLowerCase()
      if (section === 'interface' || section === 'peer') {
        hasIniSections = true
      }
      continue
    }

    // 解析 key = value (兼容 key: value 写法, 避免被 Base64 尾部等号或 IPv6 冒号误切).
    let key = ''
    let value = ''
    const eqMatch = trimmed.match(/^([A-Za-z][A-Za-z0-9 _-]{1,24})\s*=\s*(.+)$/)
    if (eqMatch) {
      key = eqMatch[1].trim().toLowerCase()
      value = eqMatch[2].trim()
    } else {
      const colonMatch = trimmed.match(/^([A-Za-z][A-Za-z0-9 _-]{1,24})\s*:\s*(.+)$/)
      if (colonMatch) {
        key = colonMatch[1].trim().toLowerCase()
        value = colonMatch[2].trim()
      }
    }

    if (!key || !value) continue

    // 去除行尾注释.
    value = value.replace(/\s+#.*$/, '').trim()

    switch (key) {
      case 'listenport':
      case 'listen port':
      case 'local wg port':
      case 'local port': {
        const n = Number.parseInt(value, 10)
        if (Number.isInteger(n) && n >= 1 && n <= 65535) {
          result.localWgPort = n
        }
        break
      }

      case 'mtu':
      case 'wg mtu':
      case 'wireguard mtu': {
        const n = Number.parseInt(value, 10)
        if (Number.isInteger(n) && (n === 0 || (n >= 1280 && n <= 9000))) {
          result.mtu = n
        }
        break
      }

      case 'publickey':
      case 'public key':
      case 'pubkey':
      case 'wg pubkey':
      case 'wireguard public key':
        if (WG_KEY_RE.test(value)) {
          if (section === 'peer' || !section) {
            result.wgPubKey = value
          } else if (!fallbackPubKey) {
            fallbackPubKey = value
          }
        }
        break

      case 'endpoint':
      case 'wg endpoint':
        if (section === 'peer' || !section || !result.wgEndpoint) {
          result.wgEndpoint = value
        }
        break

      case 'persistentkeepalive':
      case 'persistent keepalive':
      case 'keepalive': {
        const n = Number.parseInt(value, 10)
        if (Number.isInteger(n) && n >= 0 && n <= 65535) {
          result.persistentKeepalive = n
        }
        break
      }

      case 'address':
        // [Interface] 段下的 Address 是本端边缘节点接口地址, 严禁误解析为对端 Peer 地址.
        if (section === 'interface') {
          break
        }
        for (const token of value.split(/[,\s]+/)) {
          classifyAddress(token, result)
        }
        break

      case 'ipv4':
      case 'ipv6':
      case 'dn42 ipv4':
      case 'dn42 ipv6':
      case 'link-local':
      case 'link-local ipv6':
      case 'linklocal':
        if (section === 'interface') {
          break
        }
        for (const token of value.split(/[,\s]+/)) {
          classifyAddress(token, result)
        }
        break

      case 'postup': {
        // 仅提取 ip addr add/replace <local> peer <remote> dev %i 中紧跟 peer 之后的对端地址, 避免误抓本端地址.
        const peerV4Match = value.match(/\bpeer\s+(\d+\.\d+\.\d+\.\d+)(?:\/\d{1,2})?\b/i)
        if (peerV4Match) {
          classifyAddress(peerV4Match[1], result)
        }
        const peerLLMatch = value.match(/\bpeer\s+(fe80:[0-9a-f:]+)(?:\/\d{1,3})?\b/i)
        if (peerLLMatch) {
          classifyAddress(peerLLMatch[1], result)
        }
        const peerULAMatch = value.match(/\bpeer\s+(fd[0-9a-f]{2}:[0-9a-f:]+)(?:\/\d{1,3})?\b/i)
        if (peerULAMatch) {
          classifyAddress(peerULAMatch[1], result)
        }
        break
      }

      default:
        // 忽略 PrivateKey 与其他无关指令.
        break
    }
  }

  if (!result.wgPubKey && fallbackPubKey) {
    result.wgPubKey = fallbackPubKey
  }

  // 仅当粘贴内容不是标准 [Interface]/[Peer] INI 配置 (例如纯文本对端信息片段) 且未通过键值命中地址时, 才做全文地址兜底识别.
  if (!hasIniSections && !result.ipv4 && !result.ipv6 && !result.linkLocalIpv6) {
    const ll = text.match(LINK_LOCAL_RE)
    if (ll) classifyAddress(ll[1], result)
    const ula = text.match(ULA_V6_RE)
    if (ula) classifyAddress(ula[1], result)
    const v4 = text.match(IPV4_RE)
    if (v4) classifyAddress(v4[1], result)
  }

  const matchedFields = []
  if (result.asn) matchedFields.push('ASN')
  if (result.localWgPort !== null) matchedFields.push('ListenPort')
  if (result.mtu !== null) matchedFields.push('MTU')
  if (result.wgPubKey) matchedFields.push('PublicKey')
  if (result.wgEndpoint) matchedFields.push('Endpoint')
  if (result.persistentKeepalive !== null) matchedFields.push('PersistentKeepalive')
  if (result.linkLocalIpv6) matchedFields.push('Link-local IPv6')
  if (result.ipv4) matchedFields.push('DN42 IPv4')
  if (result.ipv6) matchedFields.push('DN42 IPv6')

  return { parsed: result, matchedFields }
}

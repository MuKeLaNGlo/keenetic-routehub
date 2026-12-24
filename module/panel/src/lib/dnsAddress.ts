import type { DnsServer } from '@/api/contract'

const URL_PREFIX = /^(?:[a-z][a-z0-9+.-]*:)?\/\//i

export function serverHost(address: string): string {
  const value = address.trim()
  if (URL_PREFIX.test(value)) {
    try {
      return new URL(value, 'https://localhost').host || '—'
    } catch {
      return '—'
    }
  }
  return value.split(/[/?#\\]/, 1)[0].split('@').at(-1) || '—'
}

/** An authenticated or tokenized endpoint must be replaced explicitly. */
export function editableDnsAddress(address: string): string {
  if (/[@?#]/.test(address)) return ''
  if (!/^https:\/\//i.test(address)) return address
  try {
    const { pathname } = new URL(address)
    return pathname === '/' || pathname === '/dns-query' ? address : ''
  } catch {
    return ''
  }
}

function isValidPort(port: string): boolean {
  if (!/^\d+$/.test(port)) return false
  const n = Number(port)
  return Number.isInteger(n) && n >= 1 && n <= 65535
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  const nums = parts.map((p) => (/^(?:0|[1-9]\d{0,2})$/.test(p) ? Number(p) : -1))
  if (nums.some((n) => n < 0 || n > 255)) return null
  return nums as [number, number, number, number]
}

function isUnspecifiedOrMulticastV4(nums: [number, number, number, number]): boolean {
  return nums.every((n) => n === 0) || (nums[0] >= 224 && nums[0] <= 239)
}

function isLoopbackV4(nums: [number, number, number, number]): boolean {
  return nums[0] === 127
}

function isLinkLocalV4(nums: [number, number, number, number]): boolean {
  return nums[0] === 169 && nums[1] === 254
}

function canonicalIpv6(ip: string): string | null {
  if (!ip.includes(':') || ip.includes('[')) return null
  try {
    const url = new URL(`http://[${ip}]`)
    if (!url.hostname.startsWith('[')) return null
    return url.hostname.slice(1, -1).toLowerCase()
  } catch {
    return null
  }
}

function mappedIpv4FromCanonicalV6(host: string): [number, number, number, number] | null {
  const match = host.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/)
  if (!match) return null
  const hi = Number.parseInt(match[1], 16)
  const lo = Number.parseInt(match[2], 16)
  return [(hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff]
}

function isValidIpv4(ip: string): boolean {
  const nums = parseIpv4Octets(ip)
  return nums !== null && !isUnspecifiedOrMulticastV4(nums)
}

function isValidIpv6(ip: string): boolean {
  const host = canonicalIpv6(ip)
  if (!host || host === '::' || /^ff[0-9a-f]{2}(?::|$)/.test(host)) return false
  const mapped = mappedIpv4FromCanonicalV6(host)
  if (mapped && isUnspecifiedOrMulticastV4(mapped)) return false
  return true
}

function isLoopbackHost(host: string, isIpv6: boolean): boolean {
  if (!isIpv6) {
    const v4 = parseIpv4Octets(host)
    return v4 !== null && isLoopbackV4(v4)
  }
  const canon = canonicalIpv6(host)
  if (!canon) return false
  if (canon === '::1') return true
  const mapped = mappedIpv4FromCanonicalV6(canon)
  return mapped !== null && isLoopbackV4(mapped)
}

function isLinkLocalHost(host: string, isIpv6: boolean): boolean {
  if (!isIpv6) {
    const v4 = parseIpv4Octets(host)
    return v4 !== null && isLinkLocalV4(v4)
  }
  const canon = canonicalIpv6(host)
  if (!canon) return false
  if (/^fe[89ab][0-9a-f](?::|$)/.test(canon)) return true
  const mapped = mappedIpv4FromCanonicalV6(canon)
  return mapped !== null && isLinkLocalV4(mapped)
}

function isLocalhostDomain(host: string): boolean {
  const clean = host.replace(/\.$/, '').toLowerCase()
  return clean === 'localhost' || clean.endsWith('.localhost')
}

export function isValidIpAddress(ip: string): boolean {
  const value = ip.trim()
  if (!value) return false
  return parseIpv4Octets(value) !== null || canonicalIpv6(value) !== null
}

export function isValidDomain(host: string): boolean {
  const clean = host.replace(/\.$/, '').toLowerCase()
  if (!clean || clean.length > 253 || !clean.includes('.')) return false
  const labels = clean.split('.')
  if (!/[a-z]/.test(labels[labels.length - 1])) return false
  return labels.every((label) =>
    /^[a-z\d](?:[a-z\d-]*[a-z\d])?$/.test(label) && label.length <= 63,
  )
}

function parseHostPort(endpoint: string): { host: string; port?: string; isIpv6: boolean } | null {
  if (!endpoint || /[/?#@\\\s]/.test(endpoint)) return null
  if (endpoint.startsWith('[')) {
    const match = endpoint.match(/^\[([^\]]+)\](?::(\d+))?$/)
    if (!match) return null
    if (match[2] !== undefined && !isValidPort(match[2])) return null
    return isValidIpv6(match[1]) ? { host: match[1], port: match[2], isIpv6: true } : null
  }
  const firstColon = endpoint.indexOf(':')
  const lastColon = endpoint.lastIndexOf(':')
  if (firstColon !== -1 && firstColon !== lastColon) {
    return isValidIpv6(endpoint) ? { host: endpoint, isIpv6: true } : null
  }
  if (firstColon !== -1) {
    const host = endpoint.slice(0, firstColon)
    const port = endpoint.slice(firstColon + 1)
    if (!host || !isValidPort(port)) return null
    return { host, port, isIpv6: false }
  }
  return { host: endpoint, isIpv6: false }
}

export function validDnsAddress(protocol: DnsServer['protocol'], address: string): boolean {
  const value = address.trim()
  if (!value || value.length > 1000 || /\s/.test(value)) return false

  if (protocol === 'doh') {
    if (!/^https:\/\/[^/?#@\\]+\//i.test(value) || /[?#\\]/.test(value)) return false
    try {
      const url = new URL(value)
      if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.port === '0') {
        return false
      }
      if (!url.hostname) return false
      if (url.hostname.startsWith('[')) {
        const ipv6 = url.hostname.slice(1, -1)
        return isValidIpv6(ipv6) && !isLoopbackHost(ipv6, true) && !isLinkLocalHost(ipv6, true)
      }
      if (isLocalhostDomain(url.hostname)) return false
      if (parseIpv4Octets(url.hostname)) {
        return isValidIpv4(url.hostname) && !isLoopbackHost(url.hostname, false) && !isLinkLocalHost(url.hostname, false)
      }
      return isValidDomain(url.hostname)
    } catch {
      return false
    }
  }

  const endpoint = protocol === 'dot' ? value.replace(/^tls:\/\//i, '') : value
  const parsed = parseHostPort(endpoint)
  if (!parsed) return false
  if (protocol === 'udp') {
    if (!parsed.isIpv6 && !isValidIpv4(parsed.host)) return false
    if (parsed.port === '18955' && isLoopbackHost(parsed.host, parsed.isIpv6)) return false
    return true
  }
  if (parsed.isIpv6) {
    return !isLoopbackHost(parsed.host, true) && !isLinkLocalHost(parsed.host, true)
  }
  if (isLocalhostDomain(parsed.host)) return false
  if (parseIpv4Octets(parsed.host)) {
    return isValidIpv4(parsed.host) && !isLoopbackHost(parsed.host, false) && !isLinkLocalHost(parsed.host, false)
  }
  return isValidDomain(parsed.host)
}

export function sameDnsEndpoint(protocol: DnsServer['protocol'], left: string, right: string): boolean {
  const norm = (raw: string): string => {
    const value = raw.trim()
    if (!value) return ''
    if (protocol === 'doh') {
      try {
        const url = new URL(value)
        if (url.hostname.startsWith('[')) {
          const mapped = mappedIpv4FromCanonicalV6(url.hostname.slice(1, -1).toLowerCase())
          if (mapped) url.hostname = mapped.join('.')
        }
        return url.toString()
      } catch {
        return value.toLowerCase()
      }
    }
    const endpoint = protocol === 'dot' ? value.replace(/^tls:\/\//i, '') : value
    const parsed = parseHostPort(endpoint)
    if (!parsed) return endpoint.toLowerCase()
    const defaultPort = protocol === 'dot' ? '853' : '53'
    const port = parsed.port && parsed.port !== defaultPort ? `:${parsed.port}` : ''
    let host: string
    if (parsed.isIpv6) {
      const canon = canonicalIpv6(parsed.host)
      const mapped = canon ? mappedIpv4FromCanonicalV6(canon) : null
      host = mapped ? mapped.join('.') : `[${canon ?? parsed.host.toLowerCase()}]`
    } else {
      host = parsed.host.replace(/\.$/, '').toLowerCase()
    }
    return `${host}${port}`
  }
  const a = norm(left)
  const b = norm(right)
  return Boolean(a && b && a === b)
}

export function inferDirectUpstreamProtocol(address: string): DnsServer['protocol'] {
  const value = address.trim()
  if (/^https:\/\//i.test(value)) return 'doh'
  if (/^tls:\/\//i.test(value)) return 'dot'
  if (validDnsAddress('udp', value)) return 'udp'
  return 'dot'
}

export function validDirectUpstream(address: string): boolean {
  const value = address.trim()
  if (!value) return true
  if (/^https:\/\//i.test(value)) return validDnsAddress('doh', value)
  if (/^tls:\/\//i.test(value)) return validDnsAddress('dot', value)
  return validDnsAddress('udp', value) || validDnsAddress('dot', value)
}

export function normalizeDirectUpstream(address: string): string {
  const value = address.trim()
  if (!value) return ''
  if (/^https:\/\//i.test(value) || /^tls:\/\//i.test(value)) return value
  if (validDnsAddress('udp', value)) return value
  return `tls://${value}`
}

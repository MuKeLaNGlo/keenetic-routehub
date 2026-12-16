import type { Config, MatchType, NamedSet } from '@/api/contract'

export const ENTRY_PAGE_SIZE = 24
export const EDITOR_ENTRY_PAGE_SIZE = 12

export function entryPage(requested: number, total: number, pageSize = ENTRY_PAGE_SIZE) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  const page = Math.min(Math.max(0, requested), pages - 1)
  const start = page * pageSize
  return { page, pages, start, end: Math.min(start + pageSize, total), total }
}

export function parseEntryIndex(value: string | null) {
  if (value === null || !/^\d+$/.test(value)) return undefined
  const index = Number(value)
  return Number.isSafeInteger(index) ? index : undefined
}

export function matchingEntryIndexes<T>(entries: readonly T[], search: string, valueOf: (entry: T) => string) {
  const query = search.trim().toLowerCase()
  const indexes: number[] = []
  entries.forEach((entry, index) => {
    if (!query || valueOf(entry).toLowerCase().includes(query)) indexes.push(index)
  })
  return indexes
}

export const ENTRY_FILTERS = [
  { value: 'all', label: 'Все типы' }, { value: 'domain', label: 'Домены' }, { value: 'ip', label: 'IP-адреса' },
  { value: 'cidr', label: 'Подсети (CIDR)' }, { value: 'reference', label: 'Ссылки' }, { value: 'port', label: 'Порты' },
] as const

export type EntryFilter = (typeof ENTRY_FILTERS)[number]['value']
type EntryType = Exclude<EntryFilter, 'all'>

const MATCH_ENTRY_TYPE: Record<MatchType, EntryType> = {
  domain: 'domain', suffix: 'domain', ip: 'ip', cidr: 'cidr', set: 'reference', geosite: 'reference', geoip: 'reference', port: 'port',
}

/** Older demo snapshots use this label to mark entries absent from the model. */
export function isSetPreviewMarker(value: string) {
  return /^…\s*ещ[её]\s+\d[\d\s]*$/i.test(value.trim())
}

export function setEntryType(kind: NamedSet['kind'], value: string): 'domain' | 'cidr' | 'ip' {
  if (kind === 'domains') return 'domain'
  return value.includes('/') ? 'cidr' : 'ip'
}

type EntrySource =
  | { kind: 'rule'; id: string; name: string; scope: string; scopeId: string; enabled: boolean }
  | { kind: 'set'; id: string; name: string; fromUrl: boolean }

export interface RuleEntry {
  source: EntrySource
  index: number
  type: EntryType
  matchType?: MatchType
  value: string
  referenceName?: string
}

export function collectRuleEntries(config: Pick<Config, 'policies' | 'sets'>) {
  const records: RuleEntry[] = []
  const setNames = new Map(config.sets.map((set) => [set.id, set.name]))
  for (const policy of config.policies) {
    for (const rule of policy.rules) {
      const source: EntrySource = { kind: 'rule', id: rule.id, name: rule.name, scope: policy.name, scopeId: policy.id, enabled: rule.enabled }
      rule.matches.forEach(({ type, value }, index) => {
        records.push({ source, index, type: MATCH_ENTRY_TYPE[type], matchType: type, value, referenceName: type === 'set' ? setNames.get(value) : undefined })
      })
    }
  }
  for (const set of config.sets) {
    const source: EntrySource = { kind: 'set', id: set.id, name: set.name, fromUrl: set.source.type === 'url' }
    set.entries.forEach((value, index) => {
      if (!isSetPreviewMarker(value)) records.push({ source, index, type: setEntryType(set.kind, value), value })
    })
  }
  return records
}

export function filterRuleEntries(records: readonly RuleEntry[], type: EntryFilter, query: string) {
  const needle = query.trim().toLowerCase()
  return records.filter((entry) => (type === 'all' || entry.type === type) && (
    entry.value.toLowerCase().includes(needle) || entry.referenceName?.toLowerCase().includes(needle)
  ))
}

export const ENTRY_TYPE_LABEL = { domain: 'Домен', ip: 'IP-адрес', cidr: 'Подсеть (CIDR)', reference: 'Ссылка', port: 'Порт' } as const

function parseIpv4Bits(address: string): bigint | null {
  if (!/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(address)) return null
  const octets = address.split('.').map(Number)
  if (octets.some((part) => part > 255)) return null
  return (BigInt(octets[0]) << 24n) | (BigInt(octets[1]) << 16n) | (BigInt(octets[2]) << 8n) | BigInt(octets[3])
}

function parseIpv6Groups(part: string): number[] | null {
  if (!part) return []
  const items = part.split(':')
  const groups: number[] = []
  for (let i = 0; i < items.length; i++) {
    const item = items[i]
    if (item.includes('.')) {
      if (i !== items.length - 1) return null
      const v4 = parseIpv4Bits(item)
      if (v4 === null) return null
      groups.push(Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn))
    } else if (/^[0-9a-f]{1,4}$/i.test(item)) {
      groups.push(Number.parseInt(item, 16))
    } else {
      return null
    }
  }
  return groups
}

function parseIpAddress(address: string): { bits: 32 | 128; value: bigint } | null {
  const v4 = parseIpv4Bits(address)
  if (v4 !== null) return { bits: 32, value: v4 }
  if (!address.includes(':') || !/^[a-f\d:.]+$/i.test(address)) return null
  try {
    if (!new URL(`http://[${address}]/`).hostname.startsWith('[')) return null
  } catch {
    return null
  }
  const halves = address.split('::')
  if (halves.length > 2 || (halves.length === 2 && halves[0].includes('.'))) return null
  const left = parseIpv6Groups(halves[0])
  if (!left) return null
  let groups: number[]
  if (halves.length === 2) {
    const right = parseIpv6Groups(halves[1])
    if (!right) return null
    const fill = 8 - left.length - right.length
    if (fill < 1) return null
    groups = [...left, ...Array<number>(fill).fill(0), ...right]
  } else {
    if (left.length !== 8) return null
    groups = left
  }
  let value = 0n
  for (const group of groups) value = (value << 16n) | BigInt(group)
  return { bits: 128, value }
}

export function validateSetEntry(kind: NamedSet['kind'], input: string): { value: string } | { error: string } {
  const value = input.trim().toLowerCase()
  if (!value) return { error: 'Введите значение.' }
  if (kind === 'domains') {
    if (value.length > 253 || !/^(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z](?:[a-z\d-]{0,61}[a-z\d])?$/.test(value)) {
      return { error: 'Введите домен в формате example.com.' }
    }
    return { value }
  }
  const [address, prefix, ...rest] = value.split('/')
  const parsed = parseIpAddress(address)
  if (rest.length || !parsed) {
    return { error: 'Введите IP-адрес или подсеть в формате 192.0.2.0/24.' }
  }
  if (parsed.bits === 128 && (parsed.value >> 32n) === 0xffffn) {
    return { error: 'IPv4-адреса в формате ::ffff:… указывайте как обычный IPv4.' }
  }
  if (prefix !== undefined) {
    if (!/^(0|[1-9]\d{0,2})$/.test(prefix) || Number(prefix) > parsed.bits) {
      return { error: 'Введите IP-адрес или подсеть в формате 192.0.2.0/24.' }
    }
    const hostBits = BigInt(parsed.bits - Number(prefix))
    if (hostBits > 0n && (parsed.value & ((1n << hostBits) - 1n)) !== 0n) {
      return { error: 'Укажите адрес сети без битов хоста (например, 192.0.2.0/24).' }
    }
  }
  return { value }
}

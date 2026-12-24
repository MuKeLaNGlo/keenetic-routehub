import { useMemo, useState } from 'react'
import { ArrowRight, Plus, RefreshCw, Search, X } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { DnsPolicy, DnsRewrite, DnsRewriteMatch, Ipv6DnsMode, Ipv6GuardMode } from '@/api/contract'
import { isDemo } from '@/api/mode'
import { Input } from '@/components/ui/input'
import { SavingSwitch } from '@/components/ui/switch'
import { Mono, SimpleSelect, TimeAgo, WriteButton } from '@/components/rh/controls'
import { Notice, Panel, Rows } from '@/components/rh/layout'
import { StatusBadge } from '@/components/rh/status'
import { isValidDomain, isValidIpAddress } from '@/lib/dnsAddress'
import { bytes, plural } from '@/lib/format'
import { useDraft } from '@/state/draft'
import { useCanWrite, useCaps, useRuntime } from '@/state/resource'
import { cn } from '@/lib/utils'
import { DomainListEditor } from './DomainListEditor'

/** A boolean policy field with the line that explains what it changes. */
export function ToggleRow({
  label,
  hint,
  checked,
  disabled,
  disabledReason,
  compact = false,
  onChange,
}: {
  label: string
  hint?: string
  checked: boolean
  disabled?: boolean
  disabledReason?: string
  compact?: boolean
  onChange: (on: boolean) => Promise<boolean>
}) {
  const description = disabled && disabledReason ? disabledReason : hint
  return (
    <div className={cn('flex items-start justify-between gap-4 bg-card', compact ? 'px-4 py-3' : 'px-4 py-3.5')}>
      <div className="min-w-0 space-y-0.5">
        <div className="text-[13px] font-medium">{label}</div>
        {description && <p className="text-[12px] leading-relaxed text-muted-foreground">{description}</p>}
      </div>
      <SavingSwitch checked={checked} disabled={disabled} aria-label={label} onSave={onChange} />
    </div>
  )
}

function isKnownIso(iso?: string): iso is string {
  if (!iso || iso === '1970-01-01T00:00:00Z') return false
  const ms = Date.parse(iso)
  return Number.isFinite(ms) && ms > 0
}

const IPV6_GUARD_OPTIONS: { value: Ipv6GuardMode; label: string; hint: string }[] = [
  { value: 'off', label: 'Выключена', hint: 'IPv6-записи (AAAA) возвращаются без изменений.' },
  { value: 'vpn-only', label: 'Для VPN-доменов (рекомендуется)', hint: 'Скрывает IPv6-адреса (AAAA) для доменов, идущих через VPN, чтобы трафик не утекал через IPv6 провайдера.' },
  { value: 'all-external', label: 'Для всех внешних', hint: 'Скрывает IPv6-адреса (AAAA) для всех внешних доменов, оставляя локальные записи.' },
]

const IPV6_DNS_MODE_META: Record<Ipv6DnsMode, { label: string; tone: 'ok' | 'warn' | 'muted' }> = {
  nat6: { label: 'IPv6 DNS: перехват активен', tone: 'ok' },
  reject6: { label: 'IPv6 DNS: прямые запросы заблокированы', tone: 'warn' },
  unavailable: { label: 'IPv6 DNS: недоступен', tone: 'muted' },
}

const MAX_CUSTOM_BLACKLIST = 512

function usePolicyMutate(policy: DnsPolicy) {
  const { edit } = useDraft()
  return (label: string, update: (target: DnsPolicy) => void) =>
    edit(`DNS «${policy.name}»: ${label}`, (draft) => {
      const target = draft.dns.find(({ id }) => id === policy.id)
      if (target) update(target)
    })
}

/** Tab 1: Core DNS routing, LAN interception, cache, and IPv6 guard settings. */
export function DnsCoreSettings({ policy, disabled = false }: { policy: DnsPolicy; disabled?: boolean }) {
  const canWrite = useCanWrite()
  const { data: caps } = useCaps()
  const runtime = useRuntime()
  const mutate = usePolicyMutate(policy)
  const [savingIpv6Guard, setSavingIpv6Guard] = useState(false)

  const editable = canWrite && policy.managed && !disabled
  const dnsLAN = caps?.features?.dnsLAN
  const canDnsViaVpn = caps?.features?.dnsViaVpn?.available !== false
  const lanChecked = policy.lan ?? false
  const viaVpnChecked = Boolean(policy.viaVpn)
  const fallbackDirectChecked = policy.fallbackDirect ?? true
  const vpnFallbackCount = runtime.data?.dns[policy.id]?.vpnFallbackCount ?? 0
  const ipv6Guard: Ipv6GuardMode = policy.ipv6Guard ?? 'off'
  const ipv6DnsMode = runtime.data?.dns[policy.id]?.ipv6DnsMode

  return (
    <Panel className="overflow-hidden rounded-2xl">
      <div className="border-b border-border px-4 py-3">
        <h3 className="text-[14px] font-semibold">Обработка запросов</h3>
      </div>
      <Rows>
        {canDnsViaVpn && (
          <>
            <ToggleRow
              compact
              label="DNS через VPN"
              hint="Отправляет DNS-запросы к внешнему серверу через активный VPN-туннель."
              disabled={!editable}
              checked={viaVpnChecked}
              onChange={(on) => mutate(on ? 'DNS через VPN включён' : 'DNS через VPN выключен', (target) => {
                target.viaVpn = on
                if (target.fallbackDirect === undefined) target.fallbackDirect = true
              })}
            />
            {viaVpnChecked && (
              <ToggleRow
                compact
                label="Откат на прямой канал при сбое VPN"
                hint="Временно отправляет DNS напрямую через провайдера, если VPN недоступен."
                disabled={!editable}
                checked={fallbackDirectChecked}
                onChange={(on) => mutate(on ? 'разрешён откат DNS на прямой канал' : 'откат DNS на прямой канал запрещён', (target) => {
                  target.fallbackDirect = on
                })}
              />
            )}
            {vpnFallbackCount > 0 && (
              <div className="flex flex-wrap items-center gap-2 bg-card px-4 py-2.5">
                <StatusBadge tone="warn">
                  Откатов на прямой канал: {vpnFallbackCount.toLocaleString('ru-RU')}
                </StatusBadge>
                <span className="text-[12px] text-muted-foreground">
                  Часть DNS-запросов отправлялась напрямую из-за недоступности VPN.
                </span>
              </div>
            )}
          </>
        )}
        {!isDemo && (
          <ToggleRow
            compact
            label="Подключить домашнюю сеть"
            hint="Использовать резолвер RouteHub для DNS-запросов клиентов в управляемой сети."
            disabled={!editable || (!dnsLAN?.available && !lanChecked)}
            disabledReason={!dnsLAN?.available && !lanChecked ? dnsLAN?.reason : undefined}
            checked={lanChecked}
            onChange={(on) => mutate(on ? 'резолвер подключён к LAN' : 'резолвер отключён от LAN', (target) => { target.lan = on })}
          />
        )}
        <ToggleRow
          compact
          label="Кэш DNS"
          hint="Ускоряет повторные запросы. Отключение сбрасывает кэш."
          disabled={!editable}
          checked={policy.cache}
          onChange={(on) => mutate(on ? 'кэш включён' : 'кэш выключен', (target) => { target.cache = on })}
        />
        <div className="space-y-2 bg-card px-4 py-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-[13px] font-medium">Защита от утечек IPv6</div>
            <div className="flex flex-wrap items-center gap-1.5">
              {ipv6DnsMode && (
                <StatusBadge tone={IPV6_DNS_MODE_META[ipv6DnsMode].tone} className="h-5 px-2 text-[10.5px]">
                  {IPV6_DNS_MODE_META[ipv6DnsMode].label}
                </StatusBadge>
              )}
              {savingIpv6Guard && <span role="status" className="text-xs text-muted-foreground">Сохраняем…</span>}
            </div>
          </div>
          <p className="text-[12px] leading-relaxed text-muted-foreground">
            {IPV6_GUARD_OPTIONS.find((opt) => opt.value === ipv6Guard)?.hint}
          </p>
          <SimpleSelect
            aria-label="Защита от утечек IPv6"
            value={ipv6Guard}
            disabled={!editable || savingIpv6Guard}
            className="w-full max-w-md"
            options={IPV6_GUARD_OPTIONS}
            onChange={async (value) => {
              const next = value as Ipv6GuardMode
              if (next === ipv6Guard) return
              setSavingIpv6Guard(true)
              try {
                const label = IPV6_GUARD_OPTIONS.find((opt) => opt.value === next)?.label ?? next
                await mutate(`защита IPv6: ${label}`, (target) => {
                  if (next === 'off') delete target.ipv6Guard
                  else target.ipv6Guard = next
                })
              } finally {
                setSavingIpv6Guard(false)
              }
            }}
          />
        </div>
      </Rows>
    </Panel>
  )
}

/** Tab 2 top card: Adblock toggle, list preset selector, and 1-line status + refresh. */
export function DnsFilteringCard({ policy, disabled = false }: { policy: DnsPolicy; disabled?: boolean }) {
  const canWrite = useCanWrite()
  const runtime = useRuntime()
  const mutate = usePolicyMutate(policy)
  const [savingList, setSavingList] = useState(false)
  const [refreshingBlocklist, setRefreshingBlocklist] = useState(false)

  const editable = canWrite && policy.managed && !disabled
  const filteringEnabled = policy.filteringEnabled ?? policy.blocklists.length > 0
  const blocklist = runtime.data?.dns[policy.id]?.blocklist
  const blocklistBusy = refreshingBlocklist || Boolean(blocklist?.refreshing)

  const handleRefreshBlocklist = async () => {
    if (!api.refreshDnsBlocklist || !editable || blocklistBusy) return
    setRefreshingBlocklist(true)
    try {
      const updated = await api.refreshDnsBlocklist()
      if (updated.blocklistError) {
        toast.error('Не удалось обновить список блокировки', { description: updated.blocklistError })
      } else if (typeof updated.blocklistEntries === 'number' && updated.blocklistEntries > 0) {
        toast.success(`Список обновлён: ${updated.blocklistEntries.toLocaleString('ru-RU')} ${plural(updated.blocklistEntries, ['запись', 'записи', 'записей'])}`)
      } else {
        toast.success('Список блокировки обновлён')
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Нет ответа от роутера.'
      toast.error('Не удалось обновить список блокировки', { description: message })
    } finally {
      setRefreshingBlocklist(false)
      void runtime.refetch()
    }
  }

  return (
    <Panel className="overflow-hidden rounded-2xl">
      <Rows>
        <ToggleRow
          compact
          label="Блокировка рекламы через DNS"
          hint="Фильтрация рекламных и трекерных доменов с учётом списка исключений."
          checked={filteringEnabled}
          disabled={!editable}
          onChange={(on) => mutate(on ? 'DNS-фильтрация включена' : 'DNS-фильтрация выключена', (target) => { target.filteringEnabled = on })}
        />

        {filteringEnabled && (
          <div className="space-y-2.5 bg-card px-4 py-3">
            <div className="flex flex-wrap items-center justify-between gap-2.5">
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <span className="text-[13px] font-medium">Список фильтрации</span>
                <SimpleSelect
                  aria-label="Список блокировки"
                  size="sm"
                  className="min-w-[13rem] bg-background"
                  value={policy.blocklists[0] ?? 'normal'}
                  disabled={!editable || savingList}
                  options={[
                    { value: 'normal', label: 'HaGeZi Multi Normal' },
                    { value: 'pro', label: 'HaGeZi Multi Pro mini' },
                    { value: 'proplus', label: 'HaGeZi Multi Pro++ mini' },
                    ...(policy.blocklists[0] && !['normal', 'pro', 'proplus'].includes(policy.blocklists[0])
                      ? [{ value: policy.blocklists[0], label: policy.blocklists[0] }]
                      : []),
                  ]}
                  onChange={async (value) => {
                    setSavingList(true)
                    try {
                      await mutate('выбран список блокировок', (target) => { target.blocklists = [value] })
                    } finally {
                      setSavingList(false)
                    }
                  }}
                />
                {savingList && <span role="status" className="text-xs text-muted-foreground">Сохраняем…</span>}
              </div>

              {api.refreshDnsBlocklist && (
                <WriteButton
                  variant="outline"
                  size="sm"
                  disabled={!editable || blocklistBusy}
                  onClick={() => void handleRefreshBlocklist()}
                >
                  <RefreshCw className={cn(blocklistBusy && 'animate-spin')} aria-hidden="true" />
                  {blocklistBusy ? 'Обновляем…' : 'Обновить список'}
                </WriteButton>
              )}
            </div>

            {blocklist && (
              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] text-muted-foreground">
                {typeof blocklist.entries === 'number' && (
                  <span className="tabular font-medium text-foreground">
                    {blocklist.entries.toLocaleString('ru-RU')} {plural(blocklist.entries, ['запись', 'записи', 'записей'])}
                  </span>
                )}
                {typeof blocklist.sizeBytes === 'number' && blocklist.sizeBytes > 0 && (
                  <span className="tabular">· {bytes(blocklist.sizeBytes)}</span>
                )}
                {isKnownIso(blocklist.updatedAt) && (
                  <span>· обновлён <TimeAgo at={blocklist.updatedAt} /></span>
                )}
                {isKnownIso(blocklist.nextRefreshAt) && (
                  <span>· следующее <TimeAgo at={blocklist.nextRefreshAt} /></span>
                )}
              </div>
            )}

            {blocklist?.error && (
              <Notice tone="warn" title="Ошибка обновления списка">
                {blocklist.error}
              </Notice>
            )}
          </div>
        )}
      </Rows>
    </Panel>
  )
}

/** Tab 2 bottom card: Searchable, height-bounded local DNS rewrites editor. */
export function RewritesEditor({
  items,
  disabled,
  onAdd,
  onRemove,
}: {
  items: DnsRewrite[]
  disabled: boolean
  onAdd: (entry: DnsRewrite) => Promise<boolean>
  onRemove: (entry: DnsRewrite) => Promise<boolean>
}) {
  const [domain, setDomain] = useState('')
  const [match, setMatch] = useState<DnsRewriteMatch>('exact')
  const [ip, setIp] = useState('')
  const [search, setSearch] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q) return items
    return items.filter((item) => item.domain.toLowerCase().includes(q) || item.ip.toLowerCase().includes(q))
  }, [items, search])

  const handleAdd = async () => {
    if (saving || disabled) return
    const rawDomain = domain.trim()
    const rawIp = ip.trim()
    if (!rawDomain || !rawIp) return
    const strippedWildcard = rawDomain.startsWith('*.')
    const normalizedDomain = (strippedWildcard ? rawDomain.slice(2) : rawDomain).replace(/\.$/, '').toLowerCase()
    const effectiveMatch: DnsRewriteMatch = strippedWildcard ? 'suffix' : match

    if (!isValidDomain(normalizedDomain)) {
      setError('Укажите корректный домен, например proxmox.lan')
      return
    }
    if (!isValidIpAddress(rawIp)) {
      setError('Укажите корректный IPv4 или IPv6 адрес, например 192.168.10.100')
      return
    }
    if (items.some((item) => item.domain.toLowerCase() === normalizedDomain && item.match === effectiveMatch)) {
      setError('Запись для этого домена и режима уже есть в списке')
      return
    }

    setSaving(true)
    setError(null)
    try {
      const ok = await onAdd({ domain: normalizedDomain, match: effectiveMatch, ip: rawIp })
      if (ok) {
        setDomain('')
        setIp('')
        setMatch('exact')
      }
    } finally {
      setSaving(false)
    }
  }

  const handleRemove = async (entry: DnsRewrite) => {
    if (saving || disabled) return
    setSaving(true)
    try {
      await onRemove(entry)
    } finally {
      setSaving(false)
    }
  }

  return (
    <Panel className="space-y-3 rounded-2xl p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-[14px] font-semibold">Локальные DNS-записи</h3>
            <StatusBadge tone="muted" className="tabular h-5 px-2 text-[11px]">{items.length}</StatusBadge>
          </div>
          <p className="text-[12px] leading-relaxed text-muted-foreground">
            Возвращают заданный IPv4/IPv6 для локальных доменов и сервисов без обращения к внешнему DNS.
          </p>
        </div>
      </div>

      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          void handleAdd()
        }}
      >
        <Input
          value={domain}
          onChange={(e) => {
            setDomain(e.target.value)
            if (error) setError(null)
          }}
          placeholder="proxmox.lan"
          disabled={disabled || saving}
          autoComplete="off"
          spellCheck={false}
          aria-label="Домен локальной DNS-записи"
          className="h-9 min-w-[10rem] flex-1 bg-background font-mono text-[12.5px]"
        />
        <SimpleSelect
          aria-label="Режим совпадения домена"
          value={match}
          disabled={disabled || saving}
          size="sm"
          className="h-9 min-w-[10rem] bg-background text-[12px]"
          options={[
            { value: 'exact', label: 'Точно' },
            { value: 'suffix', label: 'Поддомены (*.domain)' },
          ]}
          onChange={(v) => {
            setMatch(v as DnsRewriteMatch)
            if (error) setError(null)
          }}
        />
        <Input
          value={ip}
          onChange={(e) => {
            setIp(e.target.value)
            if (error) setError(null)
          }}
          placeholder="192.168.10.100"
          disabled={disabled || saving}
          autoComplete="off"
          spellCheck={false}
          aria-label="IPv4 или IPv6 адрес"
          className="h-9 min-w-[9rem] flex-1 bg-background font-mono text-[12.5px]"
        />
        <WriteButton
          type="submit"
          variant="outline"
          size="sm"
          className="h-9"
          disabled={disabled || saving || !domain.trim() || !ip.trim()}
        >
          <Plus aria-hidden="true" />
          {saving ? 'Сохраняем…' : 'Добавить'}
        </WriteButton>
      </form>
      {error && <p role="alert" className="text-[12px] text-bad">{error}</p>}

      {items.length >= 6 && (
        <div className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Поиск по домену или IP…"
            aria-label="Поиск локальных DNS-записей"
            className="h-8 bg-background pr-8 pl-9 text-[12.5px]"
          />
          {search && (
            <button
              type="button"
              onClick={() => setSearch('')}
              aria-label="Очистить поиск"
              className="absolute top-1/2 right-2 inline-flex size-5 -translate-y-1/2 items-center justify-center rounded text-muted-foreground hover:text-foreground"
            >
              <X className="size-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      )}

      {items.length === 0 ? (
        <p className="rounded-lg border border-dashed border-border px-3 py-3 text-[12.5px] text-muted-foreground">
          Локальных DNS-записей пока нет.
        </p>
      ) : filtered.length === 0 ? (
        <p className="rounded-lg border border-dashed border-border px-3 py-3 text-[12.5px] text-muted-foreground">
          По запросу «{search}» записей не найдено.
        </p>
      ) : (
        <ul className="max-h-[280px] divide-y divide-border/80 overflow-y-auto rounded-lg border border-border/80 bg-muted/20">
          {filtered.map((item) => {
            const key = `${item.match}:${item.domain}:${item.ip}`
            return (
              <li
                key={key}
                className="flex flex-wrap items-center justify-between gap-x-2.5 gap-y-1 px-3 py-2 text-[12px]"
              >
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
                  <Mono className="min-w-0 font-medium text-foreground [overflow-wrap:anywhere]">
                    {item.domain}
                  </Mono>
                  <StatusBadge
                    tone={item.match === 'suffix' ? 'info' : 'muted'}
                    className="h-4.5 px-1.5 text-[10.5px]"
                  >
                    {item.match === 'suffix' ? '*.поддомены' : 'Точно'}
                  </StatusBadge>
                  <ArrowRight className="size-3 shrink-0 text-muted-foreground" aria-hidden="true" />
                  <Mono className="min-w-0 text-[12px] text-muted-foreground [overflow-wrap:anywhere]">{item.ip}</Mono>
                </div>
                <button
                  type="button"
                  disabled={disabled || saving}
                  onClick={() => void handleRemove(item)}
                  aria-label={`Удалить запись «${item.domain}»`}
                  className="pressable inline-flex size-6 shrink-0 items-center justify-center rounded-md text-muted-foreground outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 disabled:opacity-40"
                >
                  <X className="size-3.5" aria-hidden="true" />
                </button>
              </li>
            )
          })}
        </ul>
      )}
    </Panel>
  )
}

/** Tab 2 combined section: Filtering card + Exceptions + Blacklist + Rewrites. */
export function DnsFiltersTab({ policy, disabled = false }: { policy: DnsPolicy; disabled?: boolean }) {
  const canWrite = useCanWrite()
  const { data: caps } = useCaps()
  const mutate = usePolicyMutate(policy)

  const editable = canWrite && policy.managed && !disabled
  const canCustomBlacklist = caps?.features?.dnsCustomBlacklist?.available !== false

  return (
    <div className="space-y-3.5">
      <DnsFilteringCard policy={policy} disabled={disabled} />

      <DomainListEditor
        title="Исключения"
        hint="Домены, которые никогда не блокируются фильтрацией рекламы (банки, госуслуги, рабочие сайты)."
        items={policy.exceptions}
        placeholder="example.ru"
        tone="neutral"
        disabled={!editable}
        clearTitle="Очистить исключения DNS?"
        clearDescription="Все домены из списка исключений снова начнут проверяться фильтрами рекламы."
        onSave={(next, label) => mutate(label, (target) => { target.exceptions = next })}
      />

      {canCustomBlacklist && (
        <DomainListEditor
          title="Чёрный список доменов"
          hint="Домены и их поддомены, которые всегда блокируются на уровне DNS независимо от списков HaGeZi."
          items={policy.blockedDomains ?? []}
          maxItems={MAX_CUSTOM_BLACKLIST}
          placeholder="telemetry.example.com"
          tone="bad"
          disabled={!editable}
          clearTitle="Очистить чёрный список?"
          clearDescription="Блокировка указанных доменов прекратится. Общие списки фильтрации останутся без изменений."
          onSave={(next, label) => mutate(label, (target) => { target.blockedDomains = next })}
        />
      )}

      <RewritesEditor
        items={policy.rewrites ?? []}
        disabled={!editable}
        onAdd={(entry) => mutate(`добавлена локальная запись «${entry.domain}»`, (target) => {
          const list = target.rewrites ? [...target.rewrites] : []
          if (!list.some((item) => item.domain.toLowerCase() === entry.domain.toLowerCase() && item.match === entry.match)) {
            list.push(entry)
          }
          target.rewrites = list
        })}
        onRemove={(entry) => mutate(`удалена локальная запись «${entry.domain}»`, (target) => {
          target.rewrites = (target.rewrites ?? []).filter(
            (item) => !(item.domain.toLowerCase() === entry.domain.toLowerCase() && item.match === entry.match && item.ip === entry.ip),
          )
        })}
      />
    </div>
  )
}

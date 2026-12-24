import { useState } from 'react'
import { ArrowRight, Plus, RefreshCw, Trash2, X } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { DnsPolicy, DnsRewrite, DnsRewriteMatch, Ipv6DnsMode, Ipv6GuardMode } from '@/api/contract'
import { isDemo } from '@/api/mode'
import { Input } from '@/components/ui/input'
import { SavingSwitch } from '@/components/ui/switch'
import { Button } from '@/components/ui/button'
import { Textarea } from '@/components/ui/textarea'
import { Mono, SimpleSelect, TimeAgo, WriteButton } from '@/components/rh/controls'
import { Notice, Rows } from '@/components/rh/layout'
import { Modal } from '@/components/rh/sheet'
import { StatusBadge } from '@/components/rh/status'
import { isValidDomain, isValidIpAddress } from '@/lib/dnsAddress'
import { bytes, plural } from '@/lib/format'
import { useDraft } from '@/state/draft'
import { useCanWrite, useCaps, useRuntime } from '@/state/resource'
import { cn } from '@/lib/utils'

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
    <div className={cn('flex items-start justify-between gap-4 bg-card', compact ? 'px-3.5 py-2.5' : 'px-4 py-3')}>
      <div className="min-w-0 space-y-0.5">
        <div className="text-[13px] font-medium">{label}</div>
        {description && <p className="text-[12px] leading-relaxed text-muted-foreground">{description}</p>}
      </div>
      <SavingSwitch checked={checked} disabled={disabled} aria-label={label} onSave={onChange} />
    </div>
  )
}

/** Editable list of strings (blocklists, exceptions) with chips and one add field. */
export function ListEditor({
  label,
  hint,
  items,
  placeholder,
  disabled,
  normalize,
  validate,
  onAdd,
  onRemove,
  compact = false,
}: {
  label: string
  hint?: string
  items: string[]
  placeholder: string
  disabled: boolean
  normalize?: (value: string) => string
  validate?: (value: string) => string | null
  onAdd: (value: string) => Promise<boolean> | boolean | void
  onRemove: (value: string) => Promise<boolean> | boolean | void
  compact?: boolean
}) {
  const [value, setValue] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const add = async () => {
    const trimmed = value.trim()
    if (!trimmed || saving || disabled) return
    const next = normalize ? normalize(trimmed) : trimmed
    const validationError = validate?.(next)
    if (validationError) {
      setError(validationError)
      return
    }
    if (items.some((item) => item.toLowerCase() === next.toLowerCase())) {
      setError('Уже есть в списке')
      return
    }
    setSaving(true)
    setError(null)
    try {
      const ok = await onAdd(next)
      if (ok !== false) setValue('')
    } finally {
      setSaving(false)
    }
  }

  const remove = async (item: string) => {
    if (saving || disabled) return
    setSaving(true)
    try {
      await onRemove(item)
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className={cn('space-y-2 bg-card', compact ? 'px-3.5 py-2.5' : 'px-4 py-3')}>
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <span className="text-[13px] font-medium">{label}</span>
        <span className="tabular text-[11.5px] text-muted-foreground">{items.length ? `${items.length} в списке` : 'список пуст'}</span>
      </div>
      {hint && <p className="text-[12px] leading-relaxed text-muted-foreground">{hint}</p>}
      {items.length > 0 && (
        <ul className="flex flex-wrap gap-1.5">
          {items.map((item) => (
            <li key={item} className={compact ? 'min-w-0 max-w-full' : undefined}>
              <span className={cn('inline-flex items-center gap-1 rounded-full bg-muted pr-1 pl-3', compact ? 'min-h-7 max-w-full' : 'h-7')}>
                <Mono className={cn('text-[12px]', compact && 'min-w-0 [overflow-wrap:anywhere]')}>{item}</Mono>
                <button
                  type="button"
                  disabled={disabled || saving}
                  onClick={() => void remove(item)}
                  aria-label={`Убрать «${item}»`}
                  className={cn('pressable inline-flex size-5 items-center justify-center rounded-full text-muted-foreground outline-none hover:bg-background hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 disabled:opacity-40', compact && 'shrink-0')}
                >
                  <X className="size-3" />
                </button>
              </span>
            </li>
          ))}
        </ul>
      )}
      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          void add()
        }}
      >
        <Input
          value={value}
          onChange={(e) => {
            setValue(e.target.value)
            if (error) setError(null)
          }}
          placeholder={placeholder}
          disabled={disabled || saving}
          aria-invalid={error ? true : undefined}
          aria-label={`Добавить в «${label}»`}
          className="h-8 max-w-72"
        />
        <Button type="submit" variant="outline" size="sm" disabled={disabled || saving || !value.trim()}>
          {saving ? 'Сохраняем…' : 'Добавить'}
        </Button>
      </form>
      {error && <p role="alert" className="text-[12px] text-bad">{error}</p>}
    </div>
  )
}

function isKnownIso(iso?: string): iso is string {
  if (!iso || iso === '1970-01-01T00:00:00Z') return false
  const ms = Date.parse(iso)
  return Number.isFinite(ms) && ms > 0
}

function RewritesEditor({
  items,
  disabled,
  compact = false,
  onAdd,
  onRemove,
}: {
  items: DnsRewrite[]
  disabled: boolean
  compact?: boolean
  onAdd: (entry: DnsRewrite) => Promise<boolean>
  onRemove: (entry: DnsRewrite) => Promise<boolean>
}) {
  const [domain, setDomain] = useState('')
  const [match, setMatch] = useState<DnsRewriteMatch>('exact')
  const [ip, setIp] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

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
    <div className={cn('space-y-2.5 bg-card', compact ? 'px-3.5 py-2.5' : 'px-4 py-3')}>
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <span className="text-[13px] font-medium">Локальные DNS-записи</span>
        <span className="tabular text-[11.5px] text-muted-foreground">
          {items.length ? `${items.length} ${plural(items.length, ['запись', 'записи', 'записей'])}` : 'список пуст'}
        </span>
      </div>
      <p className="text-[12px] leading-relaxed text-muted-foreground">
        Возвращают заданный IPv4/IPv6 для локальных доменов и сервисов в домашней сети без обращения к внешнему DNS.
      </p>

      {items.length > 0 && (
        <ul className="divide-y divide-border/80 overflow-hidden rounded-lg border border-border/80 bg-muted/20">
          {items.map((item) => {
            const key = `${item.match}:${item.domain}:${item.ip}`
            return (
              <li
                key={key}
                className="flex flex-wrap items-center justify-between gap-x-2.5 gap-y-1.5 px-2.5 py-1.5 text-[12px]"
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
          className="h-8 min-w-[9rem] flex-1"
        />
        <SimpleSelect
          aria-label="Режим совпадения домена"
          value={match}
          disabled={disabled || saving}
          size="sm"
          className="h-8 min-w-[9.5rem] bg-card text-[12px]"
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
          className="h-8 min-w-[8.5rem] flex-1 font-mono text-[12px]"
        />
        <WriteButton
          type="submit"
          variant="outline"
          size="sm"
          disabled={disabled || saving || !domain.trim() || !ip.trim()}
        >
          <Plus aria-hidden="true" />
          {saving ? 'Сохраняем…' : 'Добавить'}
        </WriteButton>
      </form>
      {error && <p role="alert" className="text-[12px] text-bad">{error}</p>}
    </div>
  )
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

function normalizeBlockedDomain(raw: string): string {
  let value = raw.trim().toLowerCase()
  value = value.replace(/^[a-z]+:\/\//, '')
  value = value.split(/[/?#]/, 1)[0]
  value = value.replace(/^\*\./, '').replace(/\.$/, '')
  return value
}

function CustomBlacklistEditor({
  items,
  disabled,
  compact = false,
  onSave,
}: {
  items: string[]
  disabled: boolean
  compact?: boolean
  onSave: (next: string[], label: string) => Promise<boolean>
}) {
  const [draftInput, setDraftInput] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [expanded, setExpanded] = useState(false)
  const [confirmClearOpen, setConfirmClearOpen] = useState(false)

  const handleAdd = async () => {
    if (saving || disabled) return
    const tokens = draftInput
      .split(/[\n,;\s]+/)
      .map(normalizeBlockedDomain)
      .filter(Boolean)
    if (!tokens.length) return

    const invalid = tokens.filter((d) => !isValidDomain(d))
    if (invalid.length) {
      setError(`Некорректный домен: ${invalid.slice(0, 3).join(', ')}`)
      return
    }

    const existing = new Set(items.map((d) => d.toLowerCase()))
    const uniqueNew: string[] = []
    for (const token of tokens) {
      if (!existing.has(token)) {
        existing.add(token)
        uniqueNew.push(token)
      }
    }
    if (!uniqueNew.length) {
      setError('Указанные домены уже есть в чёрном списке')
      return
    }
    if (items.length + uniqueNew.length > MAX_CUSTOM_BLACKLIST) {
      setError(`Превышен лимит ${MAX_CUSTOM_BLACKLIST} доменов (доступно ещё ${Math.max(0, MAX_CUSTOM_BLACKLIST - items.length)}).`)
      return
    }

    setSaving(true)
    setError(null)
    try {
      const next = [...items, ...uniqueNew]
      const label = uniqueNew.length === 1
        ? `добавлен в чёрный список «${uniqueNew[0]}»`
        : `добавлено в чёрный список: ${uniqueNew.length}`
      const ok = await onSave(next, label)
      if (ok) setDraftInput('')
    } finally {
      setSaving(false)
    }
  }

  const handleRemove = async (domain: string) => {
    if (saving || disabled) return
    setSaving(true)
    setError(null)
    try {
      await onSave(
        items.filter((item) => item !== domain),
        `удалён из чёрного списка «${domain}»`,
      )
    } finally {
      setSaving(false)
    }
  }

  const handleClear = async () => {
    if (saving || disabled || !items.length) return
    setSaving(true)
    setError(null)
    try {
      const ok = await onSave([], 'очищен пользовательский чёрный список')
      if (ok) setConfirmClearOpen(false)
    } finally {
      setSaving(false)
    }
  }

  const visibleItems = expanded || items.length <= 24 ? items : items.slice(0, 24)

  return (
    <div className={cn('space-y-2.5 bg-card', compact ? 'px-3.5 py-2.5' : 'px-4 py-3')}>
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <span className="text-[13px] font-medium">Пользовательский чёрный список доменов</span>
        <div className="flex items-center gap-2">
          <span className={cn('tabular text-[11.5px]', items.length >= MAX_CUSTOM_BLACKLIST ? 'font-medium text-warn' : 'text-muted-foreground')}>
            {items.length} / {MAX_CUSTOM_BLACKLIST}
          </span>
          {items.length > 0 && (
            <button
              type="button"
              disabled={disabled || saving}
              onClick={() => setConfirmClearOpen(true)}
              className="inline-flex items-center gap-1 text-[11.5px] text-muted-foreground hover:text-foreground disabled:opacity-40"
            >
              <Trash2 className="size-3" aria-hidden="true" />
              Очистить
            </button>
          )}
        </div>
      </div>
      <p className="text-[12px] leading-relaxed text-muted-foreground">
        Указанные домены и их поддомены всегда блокируются на уровне DNS независимо от списков HaGeZi. Можно вставить несколько доменов через пробел, запятую или с новой строки.
      </p>

      {items.length > 0 && (
        <div className="space-y-1.5">
          <ul className="flex max-h-56 flex-wrap gap-1.5 overflow-y-auto pr-1">
            {visibleItems.map((domain) => (
              <li key={domain} className={compact ? 'min-w-0 max-w-full' : undefined}>
                <span className={cn('inline-flex items-center gap-1 rounded-full bg-bad/10 pr-1 pl-3 ring-1 ring-bad/20 ring-inset', compact ? 'min-h-7 max-w-full' : 'h-7')}>
                  <Mono className={cn('text-[12px]', compact && 'min-w-0 [overflow-wrap:anywhere]')}>{domain}</Mono>
                  <button
                    type="button"
                    disabled={disabled || saving}
                    onClick={() => void handleRemove(domain)}
                    aria-label={`Убрать «${domain}» из чёрного списка`}
                    className="pressable inline-flex size-5 shrink-0 items-center justify-center rounded-full text-muted-foreground outline-none hover:bg-background hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 disabled:opacity-40"
                  >
                    <X className="size-3" />
                  </button>
                </span>
              </li>
            ))}
          </ul>
          {items.length > 24 && (
            <button
              type="button"
              onClick={() => setExpanded((prev) => !prev)}
              className="text-[11.5px] font-medium text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
            >
              {expanded ? 'Свернуть список' : `Показать все (${items.length})`}
            </button>
          )}
        </div>
      )}

      <form
        className="space-y-2"
        onSubmit={(e) => {
          e.preventDefault()
          void handleAdd()
        }}
      >
        <Textarea
          value={draftInput}
          onChange={(e) => {
            setDraftInput(e.target.value)
            if (error) setError(null)
          }}
          rows={2}
          placeholder="telemetry.example.com&#10;ads.tracker.net"
          disabled={disabled || saving || items.length >= MAX_CUSTOM_BLACKLIST}
          aria-invalid={error ? true : undefined}
          aria-label="Домены для пользовательского чёрного списка"
          spellCheck={false}
          className="font-mono text-[12px]"
        />
        <div className="flex flex-wrap items-center justify-between gap-2">
          <WriteButton
            type="submit"
            variant="outline"
            size="sm"
            disabled={disabled || saving || !draftInput.trim() || items.length >= MAX_CUSTOM_BLACKLIST}
          >
            <Plus aria-hidden="true" />
            {saving ? 'Сохраняем…' : 'Добавить домены'}
          </WriteButton>
          {error && <p role="alert" className="text-[12px] text-bad">{error}</p>}
        </div>
      </form>

      <Modal
        open={confirmClearOpen}
        onClose={() => setConfirmClearOpen(false)}
        dismissible={!saving}
        size="sm"
        title="Очистить чёрный список?"
        description={`Все ${items.length} ${plural(items.length, ['домен', 'домена', 'доменов'])} будут удалены из пользовательского чёрного списка.`}
        footer={
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={saving}
              onClick={() => setConfirmClearOpen(false)}
            >
              Отмена
            </Button>
            <WriteButton
              type="button"
              variant="destructive"
              size="sm"
              disabled={disabled || saving || !items.length}
              onClick={() => void handleClear()}
            >
              {saving ? 'Очищаем…' : 'Очистить список'}
            </WriteButton>
          </div>
        }
      >
        <p className="text-[13px] leading-relaxed text-muted-foreground">
          Блокировка указанных доменов прекратится после сохранения настроек. Общие списки фильтрации останутся без изменений.
        </p>
      </Modal>
    </div>
  )
}

export function PolicySettings({ policy, compact = false, disabled = false }: { policy: DnsPolicy; compact?: boolean; disabled?: boolean }) {
  const { edit } = useDraft()
  const canWrite = useCanWrite()
  const { data: caps } = useCaps()
  const runtime = useRuntime()
  const [savingList, setSavingList] = useState(false)
  const [savingIpv6Guard, setSavingIpv6Guard] = useState(false)
  const [refreshingBlocklist, setRefreshingBlocklist] = useState(false)
  const editable = canWrite && policy.managed && !disabled
  const dnsLAN = caps?.features?.dnsLAN
  const canDnsViaVpn = caps?.features?.dnsViaVpn?.available !== false
  const canCustomBlacklist = caps?.features?.dnsCustomBlacklist?.available !== false
  const lanChecked = policy.lan ?? false
  const viaVpnChecked = Boolean(policy.viaVpn)
  const fallbackDirectChecked = policy.fallbackDirect ?? true
  const vpnFallbackCount = runtime.data?.dns[policy.id]?.vpnFallbackCount ?? 0
  const ipv6Guard: Ipv6GuardMode = policy.ipv6Guard ?? 'off'
  const ipv6DnsMode = runtime.data?.dns[policy.id]?.ipv6DnsMode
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

  const mutate = (label: string, update: (target: DnsPolicy) => void) =>
    edit(`DNS «${policy.name}»: ${label}`, (draft) => {
      const target = draft.dns.find(({ id }) => id === policy.id)
      if (target) update(target)
    })

  return (
    <Rows>
      {canDnsViaVpn && (
        <>
          <ToggleRow
            compact={compact}
            label="DNS через VPN"
            hint="Направляет DNS-запросы к внешнему серверу через активный VPN-туннель. Чтобы избежать сбоя при подключении к самому VPN, укажите IP-адрес DNS-сервера или выберите встроенного провайдера (Quad9, Cloudflare, Google, AdGuard, Yandex DoT)."
            disabled={!editable}
            checked={viaVpnChecked}
            onChange={(on) => mutate(on ? 'DNS через VPN включён' : 'DNS через VPN выключен', (target) => {
              target.viaVpn = on
              if (target.fallbackDirect === undefined) target.fallbackDirect = true
            })}
          />
          {viaVpnChecked && (
            <ToggleRow
              compact={compact}
              label="Откат на прямой канал при сбое VPN"
              hint="Если VPN-туннель недоступен, временно отправляет DNS-запросы напрямую через провайдера, чтобы сайты продолжали открываться."
              disabled={!editable}
              checked={fallbackDirectChecked}
              onChange={(on) => mutate(on ? 'разрешён откат DNS на прямой канал' : 'откат DNS на прямой канал запрещён', (target) => {
                target.fallbackDirect = on
              })}
            />
          )}
          {vpnFallbackCount > 0 && (
            <div className={cn('flex flex-wrap items-center gap-2 bg-card', compact ? 'px-3.5 py-2' : 'px-4 py-2.5')}>
              <StatusBadge tone="warn">
                Откатов на прямой канал: {vpnFallbackCount.toLocaleString('ru-RU')}
              </StatusBadge>
              <span className="text-[12px] text-muted-foreground">
                Часть DNS-запросов отправлялась напрямую из-за недоступности VPN-туннеля.
              </span>
            </div>
          )}
        </>
      )}
      {!isDemo && <ToggleRow
        compact={compact}
        label="Подключить домашнюю сеть"
        hint="Использовать резолвер RouteHub для DNS-запросов клиентов в управляемой сети."
        disabled={!editable || (!dnsLAN?.available && !lanChecked)}
        disabledReason={!dnsLAN?.available && !lanChecked ? dnsLAN?.reason : undefined}
        checked={lanChecked}
        onChange={(on) => mutate(on ? 'резолвер подключён к LAN' : 'резолвер отключён от LAN', (target) => { target.lan = on })}
      />}
      <ToggleRow
        compact={compact}
        label="Кэш DNS"
        hint={compact ? 'Ускоряет повторные запросы. Отключение сбрасывает кэш.' : 'Повторные запросы берутся из кэша роутера. Отключение сбрасывает кэш и увеличивает время ответа.'}
        disabled={!editable}
        checked={policy.cache}
        onChange={(on) => mutate(on ? 'кэш включён' : 'кэш выключен', (target) => { target.cache = on })}
      />
      <div className={cn('space-y-2 bg-card', compact ? 'px-3.5 py-2.5' : 'px-4 py-3')}>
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
          className="w-full"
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
      {compact && (
        <ToggleRow
          compact
          label="Блокировка рекламы через DNS"
          hint="Фильтрация доменов по спискам с учётом исключений."
          checked={filteringEnabled}
          disabled={!editable}
          onChange={(on) => mutate(on ? 'DNS-фильтрация включена' : 'DNS-фильтрация выключена', (target) => { target.filteringEnabled = on })}
        />
      )}
      {isDemo ? <ListEditor
        compact={compact}
        label="Списки блокировок"
        hint={compact ? undefined : 'Источники, по которым имена блокируются на уровне DNS. Список применяется к этой сети.'}
        items={policy.blocklists}
        placeholder="Название списка"
        disabled={!editable}
        onAdd={(value) => mutate(`добавлен список «${value}»`, (target) => {
          if (!target.blocklists.some((item) => item.toLowerCase() === value.toLowerCase())) target.blocklists.push(value)
        })}
        onRemove={(value) => mutate(`удалён список «${value}»`, (target) => { target.blocklists = target.blocklists.filter((item) => item !== value) })}
      /> : <div className={cn('space-y-2 bg-card', compact ? 'px-3.5 py-2.5' : 'px-4 py-3')}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-[13px] font-medium">Список блокировки</div>
          {savingList && <span role="status" className="text-xs text-muted-foreground">Сохраняем…</span>}
        </div>
        <SimpleSelect
          aria-label="Список блокировки"
          value={policy.blocklists[0] ?? 'normal'}
          disabled={!editable || !filteringEnabled || savingList}
          options={[
            { value: 'normal', label: 'HaGeZi Multi Normal' },
            { value: 'pro', label: 'HaGeZi Multi Pro mini' },
            { value: 'proplus', label: 'HaGeZi Multi Pro++ mini' },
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
        {!filteringEnabled && (
          <p className="text-[12px] text-muted-foreground">Включите блокировку рекламы выше, чтобы выбрать список.</p>
        )}
      </div>}
      {filteringEnabled && (blocklist || api.refreshDnsBlocklist) && (
        <div className={cn('space-y-2 bg-card', compact ? 'px-3.5 py-2.5' : 'px-4 py-3')}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0 space-y-0.5">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px]">
                <span className="font-medium">
                  {typeof blocklist?.entries === 'number'
                    ? `${blocklist.entries.toLocaleString('ru-RU')} ${plural(blocklist.entries, ['запись', 'записи', 'записей'])}`
                    : 'Список блокировки'}
                </span>
                {typeof blocklist?.sizeBytes === 'number' && blocklist.sizeBytes > 0 && (
                  <span className="tabular text-muted-foreground">· {bytes(blocklist.sizeBytes)}</span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px] text-muted-foreground">
                <span>
                  Обновлён: {isKnownIso(blocklist?.updatedAt) ? <TimeAgo at={blocklist.updatedAt} /> : '—'}
                </span>
                {isKnownIso(blocklist?.nextRefreshAt) && (
                  <span>· Автообновление: <TimeAgo at={blocklist.nextRefreshAt} /></span>
                )}
              </div>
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
          {blocklist?.error && (
            <Notice tone="warn" title="Ошибка обновления списка">
              {blocklist.error}
            </Notice>
          )}
        </div>
      )}
      <ListEditor
        compact={compact}
        label="Исключения"
        hint={compact ? 'Домены без фильтрации (например, банки и госуслуги).' : 'Имена, которые не блокируются и не перехватываются даже при включённых списках. Нужны для банков и госуслуг — иначе DNS блокирует сам себя.'}
        items={policy.exceptions}
        placeholder="example.ru"
        disabled={!editable}
        normalize={(v) => v.trim().replace(/\.$/, '').toLowerCase()}
        validate={(v) => isValidDomain(v) ? null : 'Укажите домен без схемы, звёздочки и пути, например example.ru'}
        onAdd={(value) => mutate(`добавлено исключение «${value}»`, (target) => {
          if (!target.exceptions.some((item) => item.toLowerCase() === value.toLowerCase())) target.exceptions.push(value)
        })}
        onRemove={(value) => mutate(`удалено исключение «${value}»`, (target) => { target.exceptions = target.exceptions.filter((item) => item !== value) })}
      />
      {canCustomBlacklist && (
        <CustomBlacklistEditor
          compact={compact}
          items={policy.blockedDomains ?? []}
          disabled={!editable}
          onSave={(next, label) => mutate(label, (target) => { target.blockedDomains = next })}
        />
      )}
      <RewritesEditor
        compact={compact}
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
    </Rows>
  )
}

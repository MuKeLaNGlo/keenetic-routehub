import { useId, useMemo, useState } from 'react'
import { ArrowDownUp, ChevronDown, Globe, Pencil, Plus, Trash2 } from 'lucide-react'
import type { Action, DnsPolicy, DnsServer, ProbeResult, UpstreamStatus } from '@/api/contract'
import { isDemo } from '@/api/mode'
import { ActionChip, ActionPicker } from '@/components/rh/action'
import { Mono, SimpleSelect } from '@/components/rh/controls'
import { Panel } from '@/components/rh/layout'
import { StatusBadge, type Tone } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { editableDnsAddress, inferDirectUpstreamProtocol, normalizeDirectUpstream, sameDnsEndpoint, serverHost, validDirectUpstream, validDnsAddress } from '@/lib/dnsAddress'
import { useDraft } from '@/state/draft'
import { useRuntime } from '@/state/resource'

type Role = 'primary' | 'fallback'
type EditTarget = Role | 'direct'
const slots: { role: Role; title: string }[] = [
  { role: 'primary', title: 'Основной сервер' },
  { role: 'fallback', title: 'Резервный сервер' },
]

const DIRECT_PRESETS: { label: string; value: string }[] = [
  { label: 'Яндекс DoH', value: 'https://common.dot.dns.yandex.net/dns-query' },
  { label: 'Яндекс DNS (77.88.88.8)', value: '77.88.88.8' },
  { label: 'Отключить', value: '' },
]

function directStatusBadge(probe: ProbeResult | null | undefined, status: UpstreamStatus | null | undefined): { tone: Tone; label: string; dashed?: boolean } {
  const rawMs = typeof status?.latencyMs === 'number' && Number.isFinite(status.latencyMs) ? status.latencyMs : probe?.medianMs
  const ms = rawMs != null ? Math.round(rawMs) : undefined
  if (probe?.state === 'probing') {
    return { tone: 'info', label: 'Проверяется' }
  }
  if (
    status?.state === 'failed'
    || status?.state === 'timeout'
    || status?.state === 'unavailable'
    || status?.state === 'down'
    || status?.state === 'error'
    || (status?.ok === false && status.state !== 'cooldown' && status.state !== 'unverified' && status.state !== 'degraded')
    || probe?.state === 'down'
  ) {
    return { tone: 'bad', label: 'Недоступен' }
  }
  if (status?.state === 'cooldown') {
    return { tone: 'warn', label: 'Пауза после сбоя' }
  }
  if (probe?.state === 'degraded' || status?.state === 'degraded' || status?.state === 'unverified') {
    return { tone: 'warn', label: ms != null ? `С перебоями · ${ms} мс` : 'С перебоями' }
  }
  if (status?.ok === true || probe?.state === 'ok') {
    return { tone: 'ok', label: ms != null ? `Работает · ${ms} мс` : 'Работает' }
  }
  return { tone: 'muted', label: 'Не проверен', dashed: true }
}

const protocols: Record<DnsServer['protocol'], { label: string; example: string; hint: string }> = {
  doh: { label: 'DoH (HTTPS)', example: 'https://dns.example/dns-query', hint: 'Введите HTTPS-адрес с путём без параметров запроса, например https://dns.example/dns-query.' },
  dot: { label: 'DoT (TLS)', example: 'dns.example:853', hint: 'Введите домен или IP (при необходимости :порт, по умолчанию 853).' },
  udp: { label: 'Обычный DNS (UDP)', example: '9.9.9.9', hint: 'Введите IPv4 или IPv6 (при необходимости :порт, по умолчанию 53).' },
}

function ResolverForm({ server, otherAddress, defaultVia, title, disabled, saving, forcedProtocol, replaceFallback, onCancel, onSave }: {
  server?: DnsServer
  otherAddress?: string
  defaultVia: Action
  title: string
  disabled: boolean
  saving: boolean
  forcedProtocol?: DnsServer['protocol']
  replaceFallback?: DnsServer | null
  onCancel: () => void
  onSave: (value: DnsServer, original: DnsServer | undefined, fallbackAddress?: string) => void
}) {
  const id = useId()
  const [protocol, setProtocol] = useState<DnsServer['protocol']>(forcedProtocol ?? server?.protocol ?? 'doh')
  const initialAddress = server ? editableDnsAddress(server.address) : ''
  const [address, setAddress] = useState(initialAddress)
  const [via, setVia] = useState(server?.via ?? defaultVia)
  const [invalid, setInvalid] = useState(false)
  const [duplicate, setDuplicate] = useState(false)
  const [fallbackAddress, setFallbackAddress] = useState('')
  const [invalidFallback, setInvalidFallback] = useState(false)
  const [duplicateFallback, setDuplicateFallback] = useState(false)

  const meta = protocols[protocol]
  const keepAddress = !!server && !initialAddress && !address.trim() && protocol === server.protocol
  const needsFallbackUpdate = replaceFallback && protocol !== replaceFallback.protocol

  return (
    <form
      aria-label={title}
      className="space-y-3 border-t bg-muted/30 px-3.5 py-3"
      onSubmit={(event) => {
        event.preventDefault()
        if (disabled) return
        const nextAddress = keepAddress ? server.address : address.trim()
        if (!keepAddress && !validDnsAddress(protocol, address)) {
          setInvalid(true)
          return
        }
        if (needsFallbackUpdate) {
          if (!validDnsAddress(protocol, fallbackAddress)) {
            setInvalidFallback(true)
            return
          }
          if (sameDnsEndpoint(protocol, nextAddress, fallbackAddress)) {
            setDuplicateFallback(true)
            return
          }
        } else if (otherAddress && sameDnsEndpoint(protocol, nextAddress, otherAddress)) {
          setDuplicate(true)
          return
        }
        onSave({ protocol, address: nextAddress, via }, server,
          needsFallbackUpdate ? fallbackAddress.trim() : undefined)
      }}
    >
      <div className="grid min-w-0 gap-2.5 @min-[480px]:grid-cols-[minmax(8.5rem,.6fr)_minmax(0,1fr)]">
        <div className="min-w-0 space-y-1 text-xs font-medium">
          <label className="block" htmlFor={`${id}-protocol`}>Протокол</label>
          <SimpleSelect
            id={`${id}-protocol`}
            className="w-full min-w-0 bg-card text-[13px] text-foreground data-[size=default]:h-9"
            value={protocol}
            disabled={disabled || !!forcedProtocol}
            options={Object.entries(protocols).map(([value, item]) => ({ value, label: item.label }))}
            onChange={(value) => {
              setProtocol(value as DnsServer['protocol'])
              setInvalid(false)
              setDuplicate(false)
              setInvalidFallback(false)
              setDuplicateFallback(false)
            }}
          />
        </div>
        <label className="min-w-0 space-y-1 text-xs font-medium">
          <span className="block">Адрес сервера</span>
          <Input
            className="h-9 bg-card"
            value={address}
            disabled={disabled}
            inputMode={protocol === 'doh' ? 'url' : 'text'}
            autoComplete="off"
            spellCheck={false}
            placeholder={meta.example}
            aria-invalid={invalid || duplicate || undefined}
            aria-describedby={`${id}-hint`}
            onChange={(event) => { setAddress(event.target.value); setInvalid(false); setDuplicate(false); setDuplicateFallback(false) }}
          />
          <span id={`${id}-hint`} className={invalid || duplicate ? 'block font-normal text-bad' : 'block font-normal text-muted-foreground'}>
            {duplicate
              ? 'Основной и резервный серверы должны различаться.'
              : invalid
                ? meta.hint
                : keepAddress
                  ? 'Текущий адрес скрыт. Введите новый для замены.'
                  : meta.hint}
          </span>
        </label>
      </div>

      {needsFallbackUpdate && (
        <label className="block space-y-1 text-xs font-medium">
          <span className="block">Адрес резервного сервера</span>
          <Input value={fallbackAddress} disabled={disabled} placeholder={meta.example} aria-invalid={invalidFallback || duplicateFallback || undefined}
            onChange={(event) => { setFallbackAddress(event.target.value); setInvalidFallback(false); setDuplicateFallback(false) }} />
          <span className={invalidFallback || duplicateFallback ? 'block font-normal text-bad' : 'block font-normal text-muted-foreground'}>
            {duplicateFallback
              ? 'Основной и резервный серверы должны различаться.'
              : `Для обоих серверов используется один протокол. ${invalidFallback ? meta.hint : 'Введите адрес резерва для выбранного протокола.'}`}
          </span>
        </label>
      )}
      {isDemo && <details className="group">
        <summary className="flex min-h-8 cursor-pointer list-none flex-wrap items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden">
          Маршрут до сервера <ActionChip action={via} /> <ChevronDown className="size-3.5 group-open:rotate-180" aria-hidden="true" />
        </summary>
        <div className="pt-2"><ActionPicker allow={['keenetic', 'direct', 'vpn']} value={via} onChange={setVia} disabled={disabled} /></div>
      </details>}

      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="ghost" size="sm" disabled={saving} onClick={onCancel}>Отмена</Button>
        <Button type="submit" size="sm" disabled={disabled || (!keepAddress && !address.trim())}>{saving ? 'Сохраняем…' : 'Сохранить'}</Button>
      </div>
    </form>
  )
}

function DirectUpstreamForm({
  currentValue,
  disabled,
  saving,
  onCancel,
  onSave,
}: {
  currentValue: string
  disabled: boolean
  saving: boolean
  onCancel: () => void
  onSave: (value: string) => void
}) {
  const id = useId()
  const [value, setValue] = useState(currentValue)
  const [invalid, setInvalid] = useState(false)

  const trimmed = value.trim()
  const unchanged = trimmed === currentValue

  return (
    <form
      aria-label="DNS для прямых доменов (РФ)"
      className="space-y-3 border-t bg-muted/30 px-3.5 py-3"
      onSubmit={(event) => {
        event.preventDefault()
        if (disabled || saving) return
        if (!validDirectUpstream(trimmed)) {
          setInvalid(true)
          return
        }
        onSave(normalizeDirectUpstream(trimmed))
      }}
    >
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="mr-1 text-[11.5px] font-medium text-muted-foreground">Быстрый выбор:</span>
        {DIRECT_PRESETS.map((preset) => {
          const isActive = currentValue === preset.value
          return (
            <Button
              key={preset.label}
              type="button"
              size="sm"
              variant={isActive ? 'secondary' : 'outline'}
              className="h-7 px-2.5 text-[12px]"
              disabled={disabled || saving || isActive}
              onClick={() => {
                setInvalid(false)
                setValue(preset.value)
                onSave(preset.value)
              }}
            >
              {preset.label}
            </Button>
          )
        })}
      </div>

      <label className="block space-y-1 text-xs font-medium">
        <span className="block">Свой DNS-сервер (DoH, DoT или IPv4/IPv6)</span>
        <Input
          className="h-9 bg-card font-mono text-[12.5px]"
          value={value}
          disabled={disabled || saving}
          autoComplete="off"
          spellCheck={false}
          placeholder="https://common.dot.dns.yandex.net/dns-query или 77.88.88.8"
          aria-invalid={invalid || undefined}
          aria-describedby={`${id}-hint`}
          onChange={(event) => {
            setValue(event.target.value)
            setInvalid(false)
          }}
        />
        <span id={`${id}-hint`} className={invalid ? 'block font-normal text-bad' : 'block font-normal text-muted-foreground'}>
          {invalid
            ? 'Укажите DoH URL (https://…), DoT (host:853) или IP-адрес (например 77.88.88.8). Оставьте пустым для отключения.'
            : 'Оставьте поле пустым и нажмите «Сохранить», чтобы отключить раздельный DNS.'}
        </span>
      </label>

      <div className="flex flex-wrap justify-end gap-2">
        <Button type="button" variant="ghost" size="sm" disabled={saving} onClick={onCancel}>Отмена</Button>
        <Button type="submit" size="sm" disabled={disabled || saving || unchanged}>
          {saving ? 'Сохраняем…' : 'Сохранить'}
        </Button>
      </div>
    </form>
  )
}

export function ResolverEditor({ policy, uplinkId, disabled }: { policy: DnsPolicy; uplinkId?: string; disabled: boolean }) {
  const [editing, setEditing] = useState<EditTarget | null>(null)
  const [saving, setSaving] = useState(false)
  const { edit } = useDraft()
  const runtime = useRuntime()
  const via = useMemo<Action>(
    () => (uplinkId ? { kind: 'direct', uplinkId } : policy.primary.via),
    [uplinkId, policy.primary.via],
  )
  const currentDirect = policy.directUpstream?.trim() ?? ''
  const dnsRt = runtime.data?.dns[policy.id]
  const directBadge = currentDirect ? directStatusBadge(dnsRt?.direct, dnsRt?.directStatus) : null
  const directProtoLabel = currentDirect ? protocols[inferDirectUpstreamProtocol(currentDirect)].label : null

  async function mutate(label: string, update: (target: DnsPolicy) => void) {
    if (disabled || saving) return false
    setSaving(true)
    try {
      return await edit(`DNS «${policy.name}»: ${label}`, (config) => {
        const target = config.dns.find((item) => item.id === policy.id && item.managed)
        if (!target) throw new Error('Эта политика DNS больше недоступна для редактирования.')
        update(target)
      })
    } finally {
      setSaving(false)
    }
  }

  function checkServer(current: DnsServer | null, previous: DnsServer | null) {
    if (JSON.stringify(current) !== JSON.stringify(previous)) {
      throw new Error('Настройки DNS-сервера изменились. Откройте их заново.')
    }
  }

  return (
    <Panel className="@container min-w-0 overflow-hidden rounded-2xl">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-3.5 py-3">
        <h3 className="text-sm font-semibold">DNS-серверы</h3>
        {saving && !editing && <span role="status" className="text-xs text-muted-foreground">Сохраняем…</span>}
        {policy.fallback && (
          <Button type="button" size="sm" variant="outline" disabled={disabled || saving || !!editing} onClick={() => void mutate('изменён порядок серверов', (target) => {
            checkServer(target.primary, policy.primary)
            checkServer(target.fallback, policy.fallback)
            if (!target.fallback) return
            ;[target.primary, target.fallback] = [target.fallback, target.primary]
          })}>
            <ArrowDownUp aria-hidden="true" /> Поменять местами
          </Button>
        )}
      </div>

      <ol className="divide-y divide-border">
        {slots.map(({ role, title }, index) => {
          const resolver = policy[role]
          return (
            <li key={role} className="min-w-0">
              <div className="flex flex-wrap items-start justify-between gap-x-2 gap-y-1 px-3.5 py-3">
                <div className="flex min-w-0 flex-1 items-start gap-2.5">
                  <span aria-hidden="true" className="grid size-6 shrink-0 place-items-center rounded-md bg-muted text-xs text-muted-foreground">{index + 1}</span>
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <h4 className="text-xs font-semibold">{title}</h4>
                      {resolver && <span className="rounded-md bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">{protocols[resolver.protocol].label}</span>}
                    </div>
                    {resolver ? (
                      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                        <Mono className="text-xs [overflow-wrap:anywhere]">{serverHost(resolver.address)}</Mono>
                        <ActionChip action={resolver.via} />
                      </div>
                    ) : <p className="text-xs text-muted-foreground">Не настроен</p>}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-0.5">
                  <Button
                    type="button"
                    variant="ghost"
                    size={resolver ? 'icon-sm' : 'sm'}
                    disabled={disabled || saving || !!editing}
                    aria-label={resolver ? `Изменить ${title.toLowerCase()}` : 'Добавить резервный сервер'}
                    onClick={() => setEditing(role)}
                  >
                    {resolver ? <Pencil aria-hidden="true" /> : <><Plus aria-hidden="true" /> Добавить</>}
                  </Button>
                  {role === 'fallback' && resolver && (
                    <Button
                      type="button"
                      size="icon-sm"
                      variant="ghost"
                      aria-label="Удалить резервный сервер"
                      disabled={disabled || saving || !!editing}
                      onClick={() => void mutate('удалён резервный сервер', (target) => {
                        checkServer(target.fallback, resolver)
                        target.fallback = null
                        target.fallbackDirectAllowed = false
                      })}
                    ><Trash2 aria-hidden="true" /></Button>
                  )}
                </div>
              </div>

              {editing === role && (
                <ResolverForm
                  key={`${role}-${resolver?.protocol ?? ''}-${resolver?.address ?? ''}`}
                  server={resolver ?? undefined}
                  otherAddress={role === 'fallback' ? policy.primary.address : policy.fallback?.address}
                  defaultVia={via}
                  title={title}
                  disabled={disabled || saving}
                  saving={saving}
                  forcedProtocol={!isDemo && role === 'fallback' ? policy.primary.protocol : undefined}
                  replaceFallback={!isDemo && role === 'primary' ? policy.fallback : null}
                  onCancel={() => setEditing(null)}
                  onSave={async (next, original, fallbackAddress) => {
                    if (await mutate(`изменён ${title.toLowerCase()}`, (target) => {
                      checkServer(target[role], original ?? null)
                      target[role] = next
                      if (fallbackAddress !== undefined && target.fallback) {
                        checkServer(target.fallback, policy.fallback)
                        target.fallback = { ...target.fallback, protocol: next.protocol, address: fallbackAddress }
                      }
                    })) setEditing(null)
                  }}
                />
              )}
            </li>
          )
        })}
      </ol>

      <div className="border-t border-border">
        <div className="flex flex-wrap items-start justify-between gap-x-2 gap-y-1 px-3.5 py-3">
          <div className="flex min-w-0 flex-1 items-start gap-2.5">
            <span aria-hidden="true" className="grid size-6 shrink-0 place-items-center rounded-md bg-muted text-muted-foreground">
              <Globe className="size-3.5" />
            </span>
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <h4 className="text-xs font-semibold">DNS для прямых доменов (РФ)</h4>
                {directProtoLabel && (
                  <span className="rounded-md bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">{directProtoLabel}</span>
                )}
                {directBadge && (
                  <StatusBadge tone={directBadge.tone} dashed={directBadge.dashed}>
                    {directBadge.label}
                  </StatusBadge>
                )}
              </div>
              <p className="text-[11.5px] leading-snug text-muted-foreground">
                Используется только для доменов, идущих напрямую (Авито, Ozon, банки), чтобы российские CDN выдавали ближайшие серверы. VPN-домены сюда не попадают.
              </p>
              {currentDirect ? (
                <div className="flex min-w-0 flex-wrap items-center gap-1.5" title={currentDirect}>
                  <Mono className="text-xs [overflow-wrap:anywhere]">{serverHost(currentDirect)}</Mono>
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">Отключён (используется основной)</p>
              )}
            </div>
          </div>
          <div className="flex shrink-0 items-center gap-0.5">
            <Button
              type="button"
              variant="ghost"
              size={currentDirect ? 'icon-sm' : 'sm'}
              disabled={disabled || saving || !!editing}
              aria-label={currentDirect ? 'Изменить DNS для прямых доменов (РФ)' : 'Настроить DNS для прямых доменов (РФ)'}
              onClick={() => setEditing('direct')}
            >
              {currentDirect ? <Pencil aria-hidden="true" /> : <><Plus aria-hidden="true" /> Настроить</>}
            </Button>
            {currentDirect && (
              <Button
                type="button"
                size="icon-sm"
                variant="ghost"
                aria-label="Отключить DNS для прямых доменов (РФ)"
                disabled={disabled || saving || !!editing}
                onClick={() => void mutate('отключён DNS для прямых доменов (РФ)', (target) => {
                  if ((target.directUpstream?.trim() ?? '') !== currentDirect) {
                    throw new Error('Настройки DNS изменились. Откройте их заново.')
                  }
                  delete target.directUpstream
                })}
              >
                <Trash2 aria-hidden="true" />
              </Button>
            )}
          </div>
        </div>

        {editing === 'direct' && (
          <DirectUpstreamForm
            key={`direct-${currentDirect}`}
            currentValue={currentDirect}
            disabled={disabled || saving}
            saving={saving}
            onCancel={() => setEditing(null)}
            onSave={async (next) => {
              const normalized = next.trim()
              if (await mutate(
                normalized ? 'изменён DNS для прямых доменов (РФ)' : 'отключён DNS для прямых доменов (РФ)',
                (target) => {
                  if ((target.directUpstream?.trim() ?? '') !== currentDirect) {
                    throw new Error('Настройки DNS изменились. Откройте их заново.')
                  }
                  if (normalized) target.directUpstream = normalized
                  else delete target.directUpstream
                },
              )) {
                setEditing(null)
              }
            }}
          />
        )}
      </div>
    </Panel>
  )
}

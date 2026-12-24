import { useCallback, useEffect, useRef, useState } from 'react'
import { Ban, Check, Globe, Loader2, MoreHorizontal, Plus, RefreshCw, Search, Shield, ShieldBan, Trash2, Waves, X } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { Action, DnsLogEntry, DnsLogOutcome, DnsLogResponse, DnsPolicy, QuickDomainAction } from '@/api/contract'
import { Mono, WriteButton } from '@/components/rh/controls'
import { EmptyState, Notice, Panel, SkeletonBlock } from '@/components/rh/layout'
import { StatusBadge, type Tone } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { isValidDomain } from '@/lib/dnsAddress'
import { newId } from '@/lib/entities'
import { dateTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { useDraft } from '@/state/draft'
import { refetch, useCanWrite, useCaps, useRuntime } from '@/state/resource'

const OUTCOME_META: Record<DnsLogOutcome, { label: string; tone: Tone }> = {
  blocked: { label: 'Заблокирован', tone: 'bad' },
  rewrite: { label: 'Локальная запись', tone: 'info' },
  'aaaa-suppressed': { label: 'IPv6 скрыт', tone: 'info' },
  cached: { label: 'Кэш', tone: 'muted' },
  allowed: { label: 'Разрешён', tone: 'ok' },
  native: { label: 'Локальный', tone: 'muted' },
  error: { label: 'Ошибка', tone: 'warn' },
}

const ROUTE_META: Record<string, { label: string; tone: Tone }> = {
  vpn: { label: 'VPN', tone: 'info' },
  direct: { label: 'Прямо', tone: 'ok' },
  zapret: { label: 'Zapret', tone: 'warn' },
  block: { label: 'Блок', tone: 'bad' },
}

const QUICK_ACTION_LABEL: Record<QuickDomainAction, string> = {
  vpn: 'VPN',
  direct: 'напрямую',
  zapret: 'Zapret',
  block: 'блок',
}

function clockSeconds(iso: string): string {
  const date = new Date(iso)
  if (!Number.isFinite(date.getTime())) return '—'
  return date.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

function normalizeDomain(domain: string): string {
  return domain.trim().replace(/\.$/, '').toLowerCase()
}

function isDomainInExceptions(domain: string, exceptions: string[]): boolean {
  const clean = normalizeDomain(domain)
  if (!clean) return false
  return exceptions.some((entry) => {
    const norm = entry.trim().replace(/\.$/, '').toLowerCase()
    if (!norm) return false
    if (norm === clean) return true
    if (norm.startsWith('*.')) {
      const base = norm.slice(2)
      return clean === base || clean.endsWith(`.${base}`)
    }
    return clean.endsWith(`.${norm}`)
  })
}

export function QueryLog({
  policy,
  disabled = false,
  active = true,
}: {
  policy?: DnsPolicy
  disabled?: boolean
  active?: boolean
}) {
  const { config, edit } = useDraft()
  const { data: caps } = useCaps()
  const { data: rt } = useRuntime()
  const canWrite = useCanWrite()
  const [data, setData] = useState<DnsLogResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [onlyBlocked, setOnlyBlocked] = useState(false)
  const [clearing, setClearing] = useState(false)
  const [mutatingKey, setMutatingKey] = useState<string | null>(null)
  const reqId = useRef(0)

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(search.trim()), 220)
    return () => window.clearTimeout(timer)
  }, [search])

  const load = useCallback(async (q: string, blockedOnly: boolean, opts?: { silent?: boolean }) => {
    if (!api.getDnsLog) return
    const id = ++reqId.current
    if (!opts?.silent) setLoading(true)
    setError(null)
    try {
      const result = await api.getDnsLog({
        onlyBlocked: blockedOnly || undefined,
        q: q || undefined,
        limit: 200,
      })
      if (reqId.current === id) setData(result)
    } catch (err) {
      if (reqId.current === id) {
        setError(err instanceof Error ? err.message : 'Не удалось загрузить журнал DNS-запросов.')
      }
    } finally {
      if (reqId.current === id) setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!active) return
    void load(debouncedSearch, onlyBlocked)
  }, [active, debouncedSearch, onlyBlocked, load])

  useEffect(() => {
    if (!active || !autoRefresh || !api.getDnsLog) return
    const tick = () => {
      if (!document.hidden) void load(debouncedSearch, onlyBlocked, { silent: true })
    }
    const interval = window.setInterval(tick, 3000)
    const onVisibility = () => {
      if (!document.hidden) void load(debouncedSearch, onlyBlocked, { silent: true })
    }
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      window.clearInterval(interval)
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [active, autoRefresh, debouncedSearch, onlyBlocked, load])

  if (!api.getDnsLog) return null

  const editable = canWrite && !disabled && Boolean(policy?.managed)
  const exceptions = policy?.exceptions ?? []
  const totalQueries = data?.totalQueries ?? 0
  const totalBlocked = data?.totalBlocked ?? 0
  const blockedPct = totalQueries > 0 ? Math.round((totalBlocked / totalQueries) * 100) : 0
  const topBlocked = data?.topBlocked ?? []
  const entries = data?.entries ?? []
  const uplinkId = caps?.ispUplinks[0]?.id ?? 'isp-main'
  const globalPolicy = config?.policies.find((p) => p.kind === 'global')
  const zapretRunning = caps?.zapret.available !== false
    && (rt?.services.zapret.state === 'running' || Object.values(rt?.zapret ?? {}).some((svc) => svc.engine === 'running'))

  const handleClear = async () => {
    if (!api.clearDnsLog || clearing || disabled) return
    setClearing(true)
    try {
      await api.clearDnsLog()
      toast.success('Журнал DNS-запросов очищен')
      await load(debouncedSearch, onlyBlocked)
    } catch (err) {
      toast.error('Не удалось очистить журнал DNS', {
        description: err instanceof Error ? err.message : String(err),
      })
    } finally {
      setClearing(false)
    }
  }

  const handleAddException = async (entry: DnsLogEntry) => {
    if (!policy || !editable || mutatingKey) return
    const clean = normalizeDomain(entry.domain)
    if (!isValidDomain(clean)) {
      toast.error('Некорректный домен для исключения')
      return
    }
    if (isDomainInExceptions(clean, exceptions)) return
    setMutatingKey(`${entry.id}:exc`)
    try {
      const ok = await edit(`DNS «${policy.name}»: добавлено исключение «${clean}»`, (draft) => {
        const target = draft.dns.find(({ id }) => id === policy.id)
        if (!target) return
        if (!target.exceptions.some((item) => normalizeDomain(item) === clean)) {
          target.exceptions.push(clean)
        }
      })
      if (ok) {
        toast.success(`«${clean}» добавлен в исключения DNS`, {
          description: 'Повторные запросы к этому домену не будут блокироваться.',
        })
      }
    } finally {
      setMutatingKey(null)
    }
  }

  const handleQuickRule = async (entry: DnsLogEntry, mode: QuickDomainAction) => {
    if (!canWrite || disabled || mutatingKey) return
    const clean = normalizeDomain(entry.domain)
    if (!isValidDomain(clean)) {
      toast.error('Некорректный домен для создания правила')
      return
    }
    if (mode === 'zapret' && !zapretRunning) {
      toast.error('Zapret сейчас не запущен')
      return
    }
    setMutatingKey(`${entry.id}:${mode}`)
    try {
      if (api.quickDomainRule) {
        const res = await api.quickDomainRule({ domain: clean, action: mode })
        await refetch('config')
        void load(debouncedSearch, onlyBlocked, { silent: true })
        toast.success(`Правило применено: ${res.ruleName || `${clean} → ${QUICK_ACTION_LABEL[mode]}`}`)
        return
      }
      if (!globalPolicy) return
      const action: Action = mode === 'vpn'
        ? { kind: 'vpn', target: { type: 'primary' } }
        : mode === 'direct'
          ? { kind: 'direct', uplinkId }
          : mode === 'block'
            ? { kind: 'block' }
            : { kind: 'zapret', strategyId: config?.zapret[0]?.strategyId ?? '', exit: 'direct' }
      const label = `${clean} → ${QUICK_ACTION_LABEL[mode]}`
      const ok = await edit(`Правило из DNS-журнала: ${label}`, (draft) => {
        const target = draft.policies.find((p) => p.id === globalPolicy.id)
        if (!target) return
        target.rules.unshift({
          id: newId('rule'),
          name: label,
          matches: [{ type: 'suffix', value: clean }],
          families: ['v4', 'v6'],
          protos: ['tcp', 'udp'],
          action,
          enabled: true,
          source: { type: 'manual', label: 'Журнал DNS', at: new Date().toISOString() },
        })
      })
      if (ok) toast.success(`Добавлено правило: ${label}`)
    } catch (err) {
      toast.error('Не удалось добавить правило', {
        description: err instanceof Error ? err.message : String(err),
      })
    } finally {
      setMutatingKey(null)
    }
  }

  return (
    <div className="space-y-3">
      {/* Compact inline summary strip + controls */}
      <Panel className="space-y-2.5 rounded-2xl p-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px]">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-muted-foreground">
            <span>
              Запросов: <strong className="tabular font-semibold text-foreground">{data ? totalQueries.toLocaleString('ru-RU') : '—'}</strong>
            </span>
            <span aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1.5">
              Заблокировано: <strong className="tabular font-semibold text-foreground">{data ? totalBlocked.toLocaleString('ru-RU') : '—'}</strong>
              {data && totalQueries > 0 && (
                <StatusBadge tone={totalBlocked > 0 ? 'bad' : 'muted'} className="h-4.5 px-1.5 text-[10.5px]">
                  {blockedPct}%
                </StatusBadge>
              )}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={loading}
              onClick={() => void load(debouncedSearch, onlyBlocked)}
            >
              <RefreshCw className={cn('size-3', loading && 'animate-spin')} aria-hidden="true" />
              Обновить
            </Button>
            {api.clearDnsLog && (
              <WriteButton
                type="button"
                variant="outline"
                size="xs"
                disabled={disabled || clearing || loading || totalQueries === 0}
                reason={totalQueries === 0 ? 'Журнал уже пуст' : undefined}
                onClick={() => void handleClear()}
              >
                {clearing ? <Loader2 className="size-3 animate-spin" aria-hidden="true" /> : <Trash2 className="size-3" aria-hidden="true" />}
                Очистить
              </WriteButton>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[12rem] flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Поиск: домен, устройство или IP"
              aria-label="Поиск по журналу DNS (домен, устройство или IP)"
              className="h-9 bg-background pr-8 pl-9"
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

          <label className="inline-flex h-9 cursor-pointer items-center gap-2 rounded-lg border border-border bg-background px-3 text-[12px] font-medium select-none">
            <Switch
              checked={onlyBlocked}
              onCheckedChange={setOnlyBlocked}
              aria-label="Только заблокированные"
            />
            <span>Заблокированные</span>
          </label>

          <label className="inline-flex h-9 cursor-pointer items-center gap-2 rounded-lg border border-border bg-background px-3 text-[12px] font-medium select-none">
            <Switch
              checked={autoRefresh}
              onCheckedChange={setAutoRefresh}
              aria-label="Автообновление каждые 3 секунды"
            />
            <span>Авто (3 с)</span>
          </label>
        </div>

        {topBlocked.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 border-t border-border/80 pt-2">
            <span className="inline-flex items-center gap-1 text-[11.5px] font-medium text-muted-foreground">
              <ShieldBan className="size-3.5 text-bad" aria-hidden="true" />
              Топ блокировок:
            </span>
            {topBlocked.map((item) => {
              const selected = search.trim().toLowerCase() === item.domain.toLowerCase()
              return (
                <button
                  key={item.domain}
                  type="button"
                  title={item.domain}
                  onClick={() => {
                    if (selected) {
                      setSearch('')
                    } else {
                      setSearch(item.domain)
                      setOnlyBlocked(true)
                    }
                  }}
                  className={cn(
                    'pressable inline-flex max-w-full min-w-0 items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/60',
                    selected
                      ? 'border-bad/50 bg-bad/12 text-foreground'
                      : 'border-border bg-muted/40 text-foreground/90 hover:bg-muted',
                  )}
                >
                  <Mono className="min-w-0 truncate text-[11px]">{item.domain}</Mono>
                  <span className="tabular shrink-0 text-[10px] font-medium text-muted-foreground">
                    {item.count}
                  </span>
                </button>
              )
            })}
          </div>
        )}
      </Panel>

      {error && (
        <Notice
          tone="warn"
          title="Не удалось загрузить журнал DNS"
          action={<Button variant="outline" size="sm" onClick={() => void load(debouncedSearch, onlyBlocked)}>Повторить</Button>}
        >
          {error}
        </Notice>
      )}

      {/* Query log table */}
      {!data && loading ? (
        <SkeletonBlock rows={5} />
      ) : entries.length === 0 ? (
        <EmptyState
          title={totalQueries === 0 ? 'Журнал запросов пуст' : 'Записей по фильтрам не найдено'}
          action={
            (search || onlyBlocked) ? (
              <Button variant="outline" size="sm" onClick={() => { setSearch(''); setOnlyBlocked(false) }}>
                Сбросить фильтры
              </Button>
            ) : undefined
          }
        >
          {totalQueries === 0 ? 'Новые DNS-запросы от устройств в сети появятся здесь.' : 'Попробуйте изменить поисковый запрос или снять фильтр блокировок.'}
        </EmptyState>
      ) : (
        <Panel className="overflow-hidden rounded-2xl">
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[12.5px]">
              <thead>
                <tr className="border-b border-border bg-muted/40 text-[11.5px] font-medium text-muted-foreground">
                  <th className="px-3.5 py-2 whitespace-nowrap">Время</th>
                  <th className="px-3 py-2">Домен</th>
                  <th className="px-3 py-2 whitespace-nowrap">Устройство</th>
                  <th className="px-3 py-2 whitespace-nowrap">Статус и маршрут</th>
                  <th className="px-3.5 py-2 text-right whitespace-nowrap">Быстрое правило</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/80">
                {entries.map((entry) => {
                  const meta = OUTCOME_META[entry.outcome] ?? { label: entry.outcome, tone: 'muted' as Tone }
                  const routeMeta = entry.routeAction ? ROUTE_META[entry.routeAction.toLowerCase()] : undefined
                  const cleanDomain = normalizeDomain(entry.domain)
                  const validDomain = isValidDomain(cleanDomain)
                  const alreadyExcepted = entry.outcome === 'blocked' && isDomainInExceptions(cleanDomain, exceptions)
                  const canAddException =
                    entry.outcome === 'blocked'
                    && Boolean(policy?.managed)
                    && validDomain
                    && !alreadyExcepted
                  const canCreateRule = validDomain && Boolean(api.quickDomainRule || globalPolicy) && !disabled
                  const busyVpn = mutatingKey === `${entry.id}:vpn`
                  const busyDirect = mutatingKey === `${entry.id}:direct`
                  const busyRow = Boolean(mutatingKey?.startsWith(`${entry.id}:`))
                  const anyBusy = Boolean(mutatingKey)
                  return (
                    <tr key={entry.id} className="hover:bg-surface-2/60">
                      <td className="px-3.5 py-2 align-middle whitespace-nowrap">
                        <time
                          dateTime={entry.at}
                          title={dateTime(entry.at)}
                          className="tabular block text-[11.5px] text-muted-foreground"
                        >
                          {clockSeconds(entry.at)}
                        </time>
                        <span className="tabular text-[10.5px] text-muted-foreground/75">{entry.latencyMs} мс</span>
                      </td>
                      <td className="max-w-[20rem] px-3 py-2 align-middle">
                        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                          <Mono className="min-w-0 font-medium text-foreground [overflow-wrap:anywhere]">
                            {entry.domain}
                          </Mono>
                          <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10.5px] text-muted-foreground">
                            {entry.qtype}
                          </span>
                        </div>
                        {(entry.answer || entry.upstream) && (
                          <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
                            {entry.answer && <Mono className="text-[11px]">{entry.answer}</Mono>}
                            {entry.answer && entry.upstream && ' · '}
                            {entry.upstream && <span>{entry.upstream}</span>}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2 align-middle whitespace-nowrap">
                        {entry.deviceName ? (
                          <>
                            <div className="text-[12px] font-medium">{entry.deviceName}</div>
                            <Mono className="text-[11px] text-muted-foreground">{entry.client}</Mono>
                          </>
                        ) : (
                          <Mono className="text-[12px] text-muted-foreground">{entry.client}</Mono>
                        )}
                      </td>
                      <td className="px-3 py-2 align-middle whitespace-nowrap">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <StatusBadge tone={meta.tone} className="h-5 px-2 text-[11px]">
                            {meta.label}
                          </StatusBadge>
                          {routeMeta && (
                            <span title={entry.matchedRuleName ? `Правило: ${entry.matchedRuleName}` : undefined}>
                              <StatusBadge tone={routeMeta.tone} dashed className="h-5 px-2 text-[11px]">
                                {routeMeta.label}
                              </StatusBadge>
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="px-3.5 py-2 text-right align-middle whitespace-nowrap">
                        <div className="inline-flex items-center justify-end gap-1">
                          <WriteButton
                            type="button"
                            size="xs"
                            variant="outline"
                            className="px-1.5"
                            title="Создать правило: направлять через VPN"
                            aria-label={`Направлять ${entry.domain} через VPN`}
                            disabled={!canCreateRule || anyBusy}
                            onClick={() => void handleQuickRule(entry, 'vpn')}
                          >
                            {busyVpn ? <Loader2 className="animate-spin" aria-hidden="true" /> : <Shield aria-hidden="true" />}
                            VPN
                          </WriteButton>
                          <WriteButton
                            type="button"
                            size="xs"
                            variant="outline"
                            className="px-1.5"
                            title="Создать правило: направлять напрямую"
                            aria-label={`Направлять ${entry.domain} напрямую`}
                            disabled={!canCreateRule || anyBusy}
                            onClick={() => void handleQuickRule(entry, 'direct')}
                          >
                            {busyDirect ? <Loader2 className="animate-spin" aria-hidden="true" /> : <Globe aria-hidden="true" />}
                            Прямо
                          </WriteButton>
                          <DropdownMenu>
                            <DropdownMenuTrigger
                              render={
                                <Button
                                  type="button"
                                  size="icon-xs"
                                  variant="outline"
                                  disabled={!validDomain || anyBusy}
                                  aria-label={`Другие действия для ${entry.domain}`}
                                  title="Ещё действия"
                                >
                                  {busyRow && !busyVpn && !busyDirect ? (
                                    <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                                  ) : (
                                    <MoreHorizontal className="size-3.5" aria-hidden="true" />
                                  )}
                                </Button>
                              }
                            />
                            <DropdownMenuContent align="end" className="min-w-44">
                              <DropdownMenuItem
                                disabled={!canWrite || !canCreateRule || !zapretRunning}
                                onClick={() => void handleQuickRule(entry, 'zapret')}
                              >
                                <Waves className="size-3.5 text-warn" aria-hidden="true" />
                                <span>{zapretRunning ? 'Через Zapret' : 'Zapret (не запущен)'}</span>
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                variant="destructive"
                                disabled={!canWrite || !canCreateRule}
                                onClick={() => void handleQuickRule(entry, 'block')}
                              >
                                <Ban className="size-3.5" aria-hidden="true" />
                                <span>Заблокировать</span>
                              </DropdownMenuItem>
                              {(canAddException || alreadyExcepted) && (
                                <>
                                  <DropdownMenuSeparator />
                                  {alreadyExcepted ? (
                                    <DropdownMenuItem disabled>
                                      <Check className="size-3.5 text-ok" aria-hidden="true" />
                                      <span>Уже в исключениях</span>
                                    </DropdownMenuItem>
                                  ) : (
                                    <DropdownMenuItem
                                      disabled={!editable || anyBusy}
                                      onClick={() => void handleAddException(entry)}
                                    >
                                      <Plus className="size-3.5 text-muted-foreground" aria-hidden="true" />
                                      <span>В исключения DNS</span>
                                    </DropdownMenuItem>
                                  )}
                                </>
                              )}
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  )
}

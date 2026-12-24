import { useCallback, useEffect, useRef, useState } from 'react'
import { Check, Loader2, Plus, RefreshCw, Search, ShieldBan, Trash2, X } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { DnsLogEntry, DnsLogOutcome, DnsLogResponse, DnsPolicy } from '@/api/contract'
import { Mono, WriteButton } from '@/components/rh/controls'
import { EmptyState, Notice, Panel, SkeletonBlock } from '@/components/rh/layout'
import { StatusBadge, type Tone } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { isValidDomain } from '@/lib/dnsAddress'
import { dateTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { useDraft } from '@/state/draft'
import { useCanWrite } from '@/state/resource'

const OUTCOME_META: Record<DnsLogOutcome, { label: string; tone: Tone }> = {
  blocked: { label: 'Заблокирован', tone: 'bad' },
  rewrite: { label: 'Локальная запись', tone: 'info' },
  'aaaa-suppressed': { label: 'IPv6 скрыт', tone: 'info' },
  cached: { label: 'Кэш', tone: 'muted' },
  allowed: { label: 'Разрешён', tone: 'ok' },
  native: { label: 'Локальный', tone: 'muted' },
  error: { label: 'Ошибка', tone: 'warn' },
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
  const { edit } = useDraft()
  const canWrite = useCanWrite()
  const [data, setData] = useState<DnsLogResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [onlyBlocked, setOnlyBlocked] = useState(false)
  const [clearing, setClearing] = useState(false)
  const [addingDomain, setAddingDomain] = useState<string | null>(null)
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
    if (!policy || !editable || addingDomain) return
    const clean = normalizeDomain(entry.domain)
    if (!isValidDomain(clean)) {
      toast.error('Некорректный домен для исключения')
      return
    }
    if (isDomainInExceptions(clean, exceptions)) return
    setAddingDomain(clean)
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
      setAddingDomain(null)
    }
  }

  return (
    <div className="space-y-3">
      {/* Header summary counters */}
      <div className="grid gap-2.5 sm:grid-cols-2">
        <Panel className="rounded-xl px-3.5 py-2.5">
          <div className="text-[11.5px] font-medium text-muted-foreground">Всего запросов</div>
          <div className="mt-0.5 tabular text-xl font-semibold">
            {data ? totalQueries.toLocaleString('ru-RU') : '—'}
          </div>
        </Panel>
        <Panel className="rounded-xl px-3.5 py-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11.5px] font-medium text-muted-foreground">Заблокировано</span>
            {data && totalQueries > 0 && (
              <StatusBadge tone={totalBlocked > 0 ? 'bad' : 'muted'} className="h-4.5 px-1.5 text-[10.5px]">
                {blockedPct}%
              </StatusBadge>
            )}
          </div>
          <div className="mt-0.5 tabular text-xl font-semibold">
            {data ? totalBlocked.toLocaleString('ru-RU') : '—'}
          </div>
        </Panel>
      </div>

      {/* Top blocked domain chips */}
      {topBlocked.length > 0 && (
        <Panel className="space-y-2 rounded-xl px-3.5 py-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-muted-foreground">
              <ShieldBan className="size-3.5 text-bad" aria-hidden="true" />
              Чаще всего блокируются
            </span>
            {search && (
              <button
                type="button"
                onClick={() => setSearch('')}
                className="text-[11.5px] text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
              >
                Сбросить фильтр
              </button>
            )}
          </div>
          <div className="flex flex-wrap gap-1.5">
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
                    'pressable inline-flex max-w-full min-w-0 items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11.5px] transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/60',
                    selected
                      ? 'border-bad/50 bg-bad/12 text-foreground'
                      : 'border-border bg-muted/40 text-foreground/90 hover:bg-muted',
                  )}
                >
                  <Mono className="min-w-0 truncate text-[11.5px]">{item.domain}</Mono>
                  <span className="tabular shrink-0 rounded-full bg-background/80 px-1.5 text-[10.5px] font-medium text-muted-foreground">
                    {item.count}
                  </span>
                </button>
              )
            })}
          </div>
        </Panel>
      )}

      {/* Controls bar */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[12rem] flex-1">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Поиск: домен или IP"
            aria-label="Поиск по журналу DNS (домен или IP)"
            className="h-9 bg-card pr-8 pl-9"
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

        <label className="inline-flex h-9 cursor-pointer items-center gap-2 rounded-lg border border-border bg-card px-3 text-[12.5px] font-medium select-none">
          <Switch
            checked={onlyBlocked}
            onCheckedChange={setOnlyBlocked}
            aria-label="Только заблокированные"
          />
          <span>Только заблокированные</span>
        </label>

        <label className="inline-flex h-9 cursor-pointer items-center gap-2 rounded-lg border border-border bg-card px-3 text-[12.5px] font-medium select-none">
          <Switch
            checked={autoRefresh}
            onCheckedChange={setAutoRefresh}
            aria-label="Автообновление каждые 3 секунды"
          />
          <span>Авто (3 с)</span>
        </label>

        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-9"
          disabled={loading}
          onClick={() => void load(debouncedSearch, onlyBlocked)}
        >
          <RefreshCw className={cn('size-3.5', loading && 'animate-spin')} aria-hidden="true" />
          Обновить
        </Button>

        {api.clearDnsLog && (
          <WriteButton
            type="button"
            variant="outline"
            size="sm"
            className="h-9"
            disabled={disabled || clearing || loading || totalQueries === 0}
            reason={totalQueries === 0 ? 'Журнал уже пуст' : undefined}
            onClick={() => void handleClear()}
          >
            {clearing ? <Loader2 className="size-3.5 animate-spin" aria-hidden="true" /> : <Trash2 className="size-3.5" aria-hidden="true" />}
            Очистить
          </WriteButton>
        )}
      </div>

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
                  <th className="px-3 py-2 whitespace-nowrap">Клиент</th>
                  <th className="px-3 py-2 whitespace-nowrap">Статус</th>
                  <th className="px-3 py-2 text-right whitespace-nowrap">Задержка</th>
                  <th className="px-3.5 py-2 text-right whitespace-nowrap">Действие</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/80">
                {entries.map((entry) => {
                  const meta = OUTCOME_META[entry.outcome] ?? { label: entry.outcome, tone: 'muted' as Tone }
                  const cleanDomain = normalizeDomain(entry.domain)
                  const alreadyExcepted = entry.outcome === 'blocked' && isDomainInExceptions(cleanDomain, exceptions)
                  const canAddException =
                    entry.outcome === 'blocked'
                    && Boolean(policy?.managed)
                    && isValidDomain(cleanDomain)
                    && !alreadyExcepted
                  const isAdding = addingDomain === cleanDomain
                  return (
                    <tr key={entry.id} className="hover:bg-surface-2/60">
                      <td className="px-3.5 py-2 align-middle whitespace-nowrap">
                        <time
                          dateTime={entry.at}
                          title={dateTime(entry.at)}
                          className="tabular text-[11.5px] text-muted-foreground"
                        >
                          {clockSeconds(entry.at)}
                        </time>
                      </td>
                      <td className="max-w-[22rem] px-3 py-2 align-middle">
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
                        <Mono className="text-[12px] text-muted-foreground">{entry.client}</Mono>
                      </td>
                      <td className="px-3 py-2 align-middle whitespace-nowrap">
                        <StatusBadge tone={meta.tone} className="h-5 px-2 text-[11px]">
                          {meta.label}
                        </StatusBadge>
                      </td>
                      <td className="px-3 py-2 text-right align-middle whitespace-nowrap tabular text-[12px] text-muted-foreground">
                        {entry.latencyMs} мс
                      </td>
                      <td className="px-3.5 py-2 text-right align-middle whitespace-nowrap">
                        {alreadyExcepted ? (
                          <span className="inline-flex items-center gap-1 text-[11.5px] text-muted-foreground">
                            <Check className="size-3 text-ok" aria-hidden="true" />
                            В исключениях
                          </span>
                        ) : canAddException ? (
                          <WriteButton
                            type="button"
                            variant="outline"
                            size="xs"
                            disabled={!editable || Boolean(addingDomain)}
                            reason={!editable ? 'Редактирование DNS недоступно' : undefined}
                            onClick={() => void handleAddException(entry)}
                          >
                            {isAdding
                              ? <Loader2 className="animate-spin" aria-hidden="true" />
                              : <Plus aria-hidden="true" />}
                            В исключения
                          </WriteButton>
                        ) : (
                          <span className="text-[11.5px] text-muted-foreground/50">—</span>
                        )}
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

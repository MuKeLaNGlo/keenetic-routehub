import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { FolderPlus, Globe, Loader2, RefreshCw, Search, Shield, Sparkles, Trash2, X } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { Action, Config, HitLogAction, HitLogEntry, HitLogResponse, NamedSet } from '@/api/contract'
import { Mono, Segmented, SimpleSelect, WriteButton } from '@/components/rh/controls'
import { EmptyState, Notice, Panel, SkeletonBlock } from '@/components/rh/layout'
import { StatusBadge, type Tone } from '@/components/rh/status'
import { Button, buttonVariants } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { isValidDomain } from '@/lib/dnsAddress'
import { deviceName, newId } from '@/lib/entities'
import { dateTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { useDraft } from '@/state/draft'
import { useCanWrite, useCaps, useTopology } from '@/state/resource'
import { href } from '@/state/router'

type ActionFilter = 'all' | 'vpn' | 'direct' | 'block' | 'zapret'

const ACTION_META: Record<HitLogAction, { label: string; tone: Tone }> = {
  vpn: { label: 'VPN', tone: 'info' },
  direct: { label: 'Напрямую', tone: 'ok' },
  block: { label: 'Блок', tone: 'bad' },
  zapret: { label: 'Zapret', tone: 'warn' },
  other: { label: 'Другое', tone: 'muted' },
}

function clockSeconds(iso: string): string {
  const date = new Date(iso)
  if (!Number.isFinite(date.getTime())) return '—'
  return date.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

function normalizeDomain(domain: string): string {
  return domain.trim().replace(/\.$/, '').toLowerCase()
}

function resolveOutboundLabel(tag: string | undefined, config?: Pick<Config, 'profiles' | 'exitGroups'>): string | null {
  const raw = tag?.trim()
  if (!raw) return null
  if (raw === 'direct' || raw === 'block' || raw === '@block' || raw === 'zapret') return null
  if (raw === 'zapret-youtube') return 'YouTube'
  if (raw === 'zapret-discord') return 'Discord'

  const byProfile = (id: string) => {
    const profile = config?.profiles.find((p) => p.id === id)
    return profile ? (profile.alias || profile.name) : null
  }
  const byGroup = (id: string) => config?.exitGroups.find((g) => g.id === id)?.name ?? null

  const directMatch = byProfile(raw) ?? byGroup(raw)
  if (directMatch) return directMatch

  if (raw.startsWith('@rh/member/')) {
    const rest = raw.slice('@rh/member/'.length)
    const first = rest.split('/')[0] ?? ''
    const resolved = byProfile(rest) ?? byProfile(first) ?? byGroup(rest) ?? byGroup(first)
    if (resolved) return resolved
    if (/^\d+$/.test(first)) return `Узел #${Number(first) + 1}`
    return first || raw
  }

  if (raw.startsWith('@rh/group/')) {
    const rest = raw.slice('@rh/group/'.length)
    const first = rest.split('/')[0] ?? ''
    return byGroup(rest) ?? byGroup(first) ?? byProfile(rest) ?? byProfile(first) ?? (first || raw)
  }

  return raw
}

export function HitLogPanel({ active }: { active: boolean }) {
  const { config, edit } = useDraft()
  const { data: caps } = useCaps()
  const { data: topology } = useTopology()
  const canWrite = useCanWrite()

  const [data, setData] = useState<HitLogResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [actionFilter, setActionFilter] = useState<ActionFilter>('all')
  const [deviceFilter, setDeviceFilter] = useState('')
  const [clearing, setClearing] = useState(false)
  const [mutatingKey, setMutatingKey] = useState<string | null>(null)
  const [selectedSetId, setSelectedSetId] = useState('')
  const [unfilteredCount, setUnfilteredCount] = useState<number | null>(null)
  const reqId = useRef(0)

  const manualDomainSets = useMemo<NamedSet[]>(
    () => (config?.sets ?? []).filter((s) => s.kind === 'domains' && s.source.type === 'manual'),
    [config?.sets],
  )
  const effectiveSetId = selectedSetId && manualDomainSets.some((s) => s.id === selectedSetId)
    ? selectedSetId
    : manualDomainSets[0]?.id ?? ''

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(search.trim()), 220)
    return () => window.clearTimeout(timer)
  }, [search])

  const hasActiveFilters = Boolean(debouncedSearch || actionFilter !== 'all' || deviceFilter)

  const load = useCallback(async (opts?: { silent?: boolean }) => {
    if (!api.getHitLog) return
    const id = ++reqId.current
    if (!opts?.silent) setLoading(true)
    setError(null)
    try {
      const response = await api.getHitLog({
        limit: 200,
        search: debouncedSearch || undefined,
        action: actionFilter === 'all' ? '' : actionFilter,
        device: deviceFilter || undefined,
      })
      if (reqId.current === id) {
        setData(response)
        if (!hasActiveFilters) {
          setUnfilteredCount(response.entries.length)
        } else if (response.entries.length > 0) {
          setUnfilteredCount((prev) => Math.max(prev ?? 0, response.entries.length))
        }
      }
    } catch (err) {
      if (reqId.current === id) {
        setError(err instanceof Error ? err.message : 'Не удалось загрузить живой журнал доменов.')
      }
    } finally {
      if (reqId.current === id) setLoading(false)
    }
  }, [debouncedSearch, actionFilter, deviceFilter, hasActiveFilters])

  useEffect(() => {
    if (!active) return
    void load()
  }, [active, load])

  useEffect(() => {
    if (!active || !autoRefresh || !api.getHitLog) return
    const tick = () => {
      if (!document.hidden) void load({ silent: true })
    }
    const interval = window.setInterval(tick, 3000)
    const onVisibility = () => {
      if (!document.hidden) void load({ silent: true })
    }
    document.addEventListener('visibilitychange', onVisibility)
    return () => {
      window.clearInterval(interval)
      document.removeEventListener('visibilitychange', onVisibility)
    }
  }, [active, autoRefresh, load])

  const deviceOptions = useMemo(() => {
    const seen = new Map<string, string>()
    for (const dev of topology?.devices ?? []) {
      seen.set(dev.id, deviceName(dev, config))
    }
    for (const entry of data?.entries ?? []) {
      const key = entry.deviceId || entry.clientIp
      if (!key || seen.has(key)) continue
      seen.set(key, entry.deviceName ? `${entry.deviceName} (${entry.clientIp})` : entry.clientIp)
    }
    return [
      { value: '', label: 'Все устройства' },
      ...[...seen.entries()].map(([value, label]) => ({ value, label })),
    ]
  }, [topology?.devices, config, data?.entries])

  if (!api.getHitLog) return null

  const entries = data?.entries ?? []
  const journalEmpty = hasActiveFilters ? unfilteredCount === 0 : entries.length === 0
  const targetDomainSet = manualDomainSets.find((s) => s.id === effectiveSetId)
  const setButtonTooltip = targetDomainSet
    ? `Добавить в набор «${targetDomainSet.name}»`
    : 'Добавить в новый набор «Из журнала доменов»'
  const uplinkId = caps?.ispUplinks[0]?.id ?? 'isp-main'
  const globalPolicy = config?.policies.find((p) => p.kind === 'global')

  const handleClear = async () => {
    if (!api.clearHitLog || clearing || !canWrite) return
    setClearing(true)
    try {
      const res = await api.clearHitLog()
      setUnfilteredCount(0)
      toast.success(`Журнал доменов очищен (${res.cleared})`)
      await load()
    } catch (err) {
      toast.error('Не удалось очистить журнал доменов', {
        description: err instanceof Error ? err.message : String(err),
      })
    } finally {
      setClearing(false)
    }
  }

  const addQuickRule = async (entry: HitLogEntry, mode: 'vpn' | 'direct') => {
    if (!canWrite || !globalPolicy || mutatingKey) return
    const clean = normalizeDomain(entry.domain)
    if (!isValidDomain(clean)) {
      toast.error('Некорректный домен для создания правила')
      return
    }
    const action: Action = mode === 'vpn'
      ? { kind: 'vpn', target: { type: 'primary' } }
      : { kind: 'direct', uplinkId }
    const duplicate = globalPolicy.rules.some((rule) =>
      rule.action.kind === action.kind
      && rule.matches.some((m) => (m.type === 'suffix' || m.type === 'domain') && normalizeDomain(m.value) === clean),
    )
    if (duplicate) {
      toast.info(`Правило для «${clean}» (${mode === 'vpn' ? 'через VPN' : 'напрямую'}) уже существует`)
      return
    }
    const key = `${entry.id}:${mode}`
    setMutatingKey(key)
    try {
      const label = mode === 'vpn' ? `${clean} → VPN` : `${clean} → напрямую`
      const ok = await edit(`Правило из журнала: ${label}`, (draft) => {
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
          source: { type: 'manual', label: 'Живой журнал доменов', at: new Date().toISOString() },
        })
      })
      if (ok) {
        toast.success(`Добавлено правило: ${label}`)
      }
    } finally {
      setMutatingKey(null)
    }
  }

  const addToSet = async (entry: HitLogEntry) => {
    if (!canWrite || !config || mutatingKey) return
    const clean = normalizeDomain(entry.domain)
    if (!isValidDomain(clean)) {
      toast.error('Некорректный домен для добавления в набор')
      return
    }
    const targetSet = manualDomainSets.find((s) => s.id === effectiveSetId)
    if (targetSet && targetSet.entries.some((item) => normalizeDomain(item) === clean)) {
      toast.info(`«${clean}» уже есть в наборе «${targetSet.name}»`)
      return
    }
    const key = `${entry.id}:set`
    setMutatingKey(key)
    try {
      const setName = targetSet?.name ?? 'Из журнала доменов'
      const ok = await edit(`Набор «${setName}»: добавлен домен ${clean}`, (draft) => {
        let set = targetSet ? draft.sets.find((s) => s.id === targetSet.id) : undefined
        if (!set) {
          set = {
            id: newId('set'),
            name: setName,
            kind: 'domains',
            entries: [],
            source: { type: 'manual' },
          }
          draft.sets.push(set)
        }
        if (!set.entries.some((item) => normalizeDomain(item) === clean)) {
          set.entries.push(clean)
        }
      })
      if (ok) {
        toast.success(`«${clean}» добавлен в набор «${setName}»`)
      }
    } finally {
      setMutatingKey(null)
    }
  }

  return (
    <div className="space-y-3">
      {data?.pendingRestart && (
        <Notice tone="info" title="Ожидается перезапуск Xray">
          Журнал доменов включён, но ядро Xray ещё не перезапущено. Новые записи появятся после перезапуска маршрутизатора/VPN.
        </Notice>
      )}
      {data && !data.enabled && !data.pendingRestart && (
        <Notice tone="warn" title="Живой журнал доменов отключён">
          Сбор обращений по доменам сейчас не активен на роутере.
        </Notice>
      )}

      {/* Filter & control toolbar */}
      <Panel className="space-y-2.5 p-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[12rem] flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Поиск: домен, IP, правило…"
              aria-label="Поиск по живому журналу доменов"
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

          <SimpleSelect
            aria-label="Фильтр по устройству"
            size="sm"
            className="h-9 min-w-[11rem] bg-background"
            value={deviceFilter}
            options={deviceOptions}
            onChange={setDeviceFilter}
          />

          <label className="inline-flex h-9 cursor-pointer items-center gap-2 rounded-lg border border-border bg-background px-3 text-[12px] font-medium select-none">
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
            onClick={() => void load()}
          >
            <RefreshCw className={cn('size-3.5', loading && 'animate-spin')} aria-hidden="true" />
            Обновить
          </Button>

          {api.clearHitLog && (
            <WriteButton
              type="button"
              variant="outline"
              size="sm"
              className="h-9"
              disabled={clearing || loading || journalEmpty}
              reason={journalEmpty ? 'Журнал пуст' : undefined}
              onClick={() => void handleClear()}
            >
              {clearing ? <Loader2 className="size-3.5 animate-spin" aria-hidden="true" /> : <Trash2 className="size-3.5" aria-hidden="true" />}
              Очистить
            </WriteButton>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="overflow-x-auto">
            <Segmented<ActionFilter>
              size="sm"
              aria-label="Фильтр по действию"
              value={actionFilter}
              onChange={setActionFilter}
              options={[
                { value: 'all', label: 'Все' },
                { value: 'vpn', label: 'VPN' },
                { value: 'direct', label: 'Напрямую' },
                { value: 'block', label: 'Блок' },
                { value: 'zapret', label: 'Zapret' },
              ]}
            />
          </div>

          {manualDomainSets.length > 1 && (
            <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
              <span>Набор для кнопки «Набор»:</span>
              <SimpleSelect
                aria-label="Целевой набор доменов"
                size="sm"
                className="h-7 min-w-[9rem] bg-background text-[12px]"
                value={effectiveSetId}
                options={manualDomainSets.map((s) => ({ value: s.id, label: s.name }))}
                onChange={setSelectedSetId}
              />
            </div>
          )}
        </div>
      </Panel>

      {error && (
        <Notice
          tone="warn"
          title="Не удалось загрузить журнал доменов"
          action={<Button variant="outline" size="sm" onClick={() => void load()}>Повторить</Button>}
        >
          {error}
        </Notice>
      )}

      {!data && loading ? (
        <SkeletonBlock rows={5} />
      ) : entries.length === 0 ? (
        <EmptyState
          title="Записей пока нет"
          action={
            (search || actionFilter !== 'all' || deviceFilter) ? (
              <Button variant="outline" size="sm" onClick={() => { setSearch(''); setActionFilter('all'); setDeviceFilter('') }}>
                Сбросить фильтры
              </Button>
            ) : undefined
          }
        >
          {search || actionFilter !== 'all' || deviceFilter
            ? 'Попробуйте изменить фильтры поиска, действия или устройства.'
            : 'Обращения устройств к доменам появятся здесь в реальном времени.'}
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
                  <th className="px-3 py-2 whitespace-nowrap">Маршрут</th>
                  <th className="px-3.5 py-2 text-right whitespace-nowrap">Быстрое правило</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/80">
                {entries.map((entry) => {
                  const meta = ACTION_META[entry.action] ?? ACTION_META.other
                  const cleanDomain = normalizeDomain(entry.domain)
                  const validDomain = isValidDomain(cleanDomain)
                  const showZapretFinder = caps?.zapret.available !== false && caps?.features?.zapretPro?.available !== false
                  const outboundLabel = resolveOutboundLabel(entry.outboundTag, config)
                  const busyVpn = mutatingKey === `${entry.id}:vpn`
                  const busyDirect = mutatingKey === `${entry.id}:direct`
                  const busySet = mutatingKey === `${entry.id}:set`
                  const anyBusy = Boolean(mutatingKey)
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
                      <td className="max-w-[20rem] px-3 py-2 align-middle">
                        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                          <Mono className="min-w-0 font-medium text-foreground [overflow-wrap:anywhere]">
                            {entry.domain}
                          </Mono>
                          <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10.5px] text-muted-foreground">
                            {entry.proto.toUpperCase()}/{entry.port}
                          </span>
                        </div>
                        {entry.matchedRuleName && (
                          <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
                            Правило: {entry.matchedRuleName}
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2 align-middle whitespace-nowrap">
                        <div className="text-[12px] font-medium">{entry.deviceName || entry.clientIp}</div>
                        {entry.deviceName && (
                          <Mono className="text-[11px] text-muted-foreground">{entry.clientIp}</Mono>
                        )}
                      </td>
                      <td className="px-3 py-2 align-middle whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <StatusBadge tone={meta.tone} className="h-5 px-2 text-[11px]">
                            {meta.label}
                          </StatusBadge>
                          {outboundLabel && (
                            <span
                              title={outboundLabel === entry.outboundTag ? outboundLabel : `${outboundLabel} (${entry.outboundTag})`}
                              className="max-w-[10rem] truncate text-[11.5px] text-muted-foreground"
                            >
                              {outboundLabel}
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
                            disabled={!validDomain || !globalPolicy || anyBusy}
                            reason={!validDomain ? 'Нельзя создать правило для этого адреса' : undefined}
                            onClick={() => void addQuickRule(entry, 'vpn')}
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
                            disabled={!validDomain || !globalPolicy || anyBusy}
                            reason={!validDomain ? 'Нельзя создать правило для этого адреса' : undefined}
                            onClick={() => void addQuickRule(entry, 'direct')}
                          >
                            {busyDirect ? <Loader2 className="animate-spin" aria-hidden="true" /> : <Globe aria-hidden="true" />}
                            Прямо
                          </WriteButton>
                          <WriteButton
                            type="button"
                            size="xs"
                            variant="outline"
                            className="px-1.5"
                            title={setButtonTooltip}
                            aria-label={`${setButtonTooltip}: ${entry.domain}`}
                            disabled={!validDomain || !config || anyBusy}
                            reason={!validDomain ? 'Нельзя добавить этот адрес в набор' : undefined}
                            onClick={() => void addToSet(entry)}
                          >
                            {busySet ? <Loader2 className="animate-spin" aria-hidden="true" /> : <FolderPlus aria-hidden="true" />}
                            Набор
                          </WriteButton>
                          {showZapretFinder && validDomain && (
                            <a
                              href={href('/zapret-preview', { view: 'finder', domain: cleanDomain })}
                              title="Подобрать стратегию Zapret для этого домена"
                              aria-label={`Подобрать стратегию Zapret для ${entry.domain}`}
                              className={cn(buttonVariants({ variant: 'outline', size: 'xs' }), 'px-1.5')}
                            >
                              <Sparkles aria-hidden="true" />
                              Zapret
                            </a>
                          )}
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

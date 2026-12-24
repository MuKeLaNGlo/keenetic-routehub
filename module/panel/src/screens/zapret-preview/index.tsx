import { useId } from 'react'
import { ChevronDown, Cpu, FileText, Layers, Loader2, MessagesSquare, MonitorPlay, Play, Settings2, Sparkles } from 'lucide-react'
import { isDemo } from '@/api/mode'
import type { Runtime, ZapretService, ZapretServiceId, ZapretTelemetry } from '@/api/contract'
import { ActionChip, ActionPicker } from '@/components/rh/action'
import { Mono, Segmented } from '@/components/rh/controls'
import { CapabilityNote, ReadOnlyHint } from '@/components/rh/coverage'
import { EmptyState, KV, Notice, Page, Panel, SkeletonBlock } from '@/components/rh/layout'
import { PageTabs, type PageTabItem } from '@/components/rh/page-tabs'
import { PreviewHeader } from '@/components/rh/preview-header'
import { SettingDisclosure } from '@/components/rh/setting-disclosure'
import { DetailSheet } from '@/components/rh/sheet'
import { SERVICE, StatusBadge, StatusDot, type Tone } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { bytes as formatBytes, duration as formatDuration } from '@/lib/format'
import { actionLabel } from '@/lib/labels'
import { READINESS, scopeLabel, ZAPRET_META } from '@/screens/zapret/meta'
import { ScopeBlock } from '@/screens/zapret/scope'
import { StrategyBlock } from '@/screens/zapret/strategy'
import { useCaps, useRuntime, useServerConfig, useStrategies, useTopology, useZapretStrategies } from '@/state/resource'
import { closeQuery, setQuery, useRoute } from '@/state/router'
import { selectionMode, StrategyChecks, useStrategyChecks } from './strategy-checks'
import { useZapretSettings, type SaveState } from './useZapretSettings'
import { ZapretDomainFinder } from './ZapretDomainFinder'
import { ZapretLogsPanel } from './ZapretLogsPanel'
import { ZapretStrategyEditor } from './ZapretStrategyEditor'

const serviceIcons = { youtube: MonitorPlay, discord: MessagesSquare } as const

type ZapretView = 'services' | 'finder' | 'strategies' | 'logs'

function humanServiceStatus(
  runtime: Runtime['zapret'][ZapretServiceId] | undefined,
  applied: ZapretService | undefined,
  unavailable: boolean,
): { tone: Tone; label: string; summary: string; fallback?: boolean } {
  if (unavailable) return { tone: 'muted', label: 'Недоступен', summary: 'Модуль обхода блокировок недоступен на этом роутере.' }
  if (!runtime) return { tone: 'muted', label: 'Нет статуса', summary: 'Ожидаем данные от роутера.' }
  if (applied?.enabled === false) return { tone: 'muted', label: 'Выключен', summary: 'Трафик идёт по обычным правилам сети.' }
  if (runtime.engine === 'not-installed') return { tone: 'muted', label: 'Не установлен', summary: 'Движок Zapret не установлен.' }
  if (runtime.engine !== 'running') return { tone: 'bad', label: 'Не работает', summary: 'Служба обхода остановлена или завершилась с ошибкой.', fallback: true }
  if (runtime.payloadCheck === 'down') return { tone: 'bad', label: 'Не работает', summary: 'Последняя проверка не прошла — попробуйте подобрать другую стратегию.' }
  if (runtime.payloadCheck === 'degraded') return { tone: 'warn', label: 'Работает частично', summary: 'Страница открывается, но часть функций или видео может зависать.' }
  if (runtime.payloadCheck === 'ok' || runtime.packetsSeen) {
    return {
      tone: 'ok',
      label: 'Работает',
      summary: runtime.payloadCheck === 'ok'
        ? 'Проверка пройдена, трафик обрабатывается выбранной стратегией.'
        : 'Трафик проходит через выбранную стратегию.',
    }
  }
  return { tone: 'muted', label: 'Ожидает трафик', summary: 'Включён и готов к работе — откройте сервис или запустите проверку.' }
}

function zapretCoverageLabel(telemetry?: Pick<ZapretTelemetry, 'mode' | 'udpReachable' | 'lanMode'>): string | null {
  if (!telemetry) return null
  if (telemetry.lanMode === 'redirect-tcp' || telemetry.mode === 'redirect-tcp') return 'Только TCP'
  if (telemetry.udpReachable === true || telemetry.lanMode === 'tproxy' || telemetry.mode === 'tproxy') return 'TCP + UDP'
  if (telemetry.lanMode === '') return 'Только роутер'
  return telemetry.mode || null
}

export default function ZapretPreview() {
  const settingsGroup = useId()
  const route = useRoute()
  const caps = useCaps()
  const runtime = useRuntime()
  const serverConfig = useServerConfig()
  const topology = useTopology()
  const strategies = useStrategies()
  const catalog = useZapretStrategies()
  const config = serverConfig.data
  const settings = useZapretSettings(config?.zapret)
  const services = (config?.zapret ?? []).map((service) => {
    const operation = settings.states[service.id]
    return operation?.phase === 'saving' ? { ...service, ...operation.patch } : service
  })
  const selected = services.find((service) => service.id === route.query.get('service'))
  const currentTab = route.query.get('tab') === 'checks' ? 'checks' : 'settings'
  const domainParam = route.query.get('domain')?.trim() || undefined
  const proAvailable = caps.data?.features?.zapretPro?.available !== false
  const rawView = route.query.get('view')
  const currentView: ZapretView = !proAvailable
    ? 'services'
    : rawView === 'finder' || rawView === 'strategies' || rawView === 'logs'
      ? rawView
      : domainParam
        ? 'finder'
        : 'services'
  const unavailable = caps.data?.zapret.available === false
  const readOnly = caps.data?.access === 'read'
  const stale = Boolean(runtime.error || runtime.data?.link.state === 'offline')
  const editable = Boolean(config && !serverConfig.error && caps.data?.access === 'write' && !unavailable && !stale)
  const revisionMismatch = Boolean(runtime.data && config && runtime.data.loadedRevision !== config.revision)
  const current = stale || serverConfig.error || revisionMismatch ? undefined : runtime.data
  const telemetryRuntime = stale || serverConfig.error ? undefined : runtime.data
  const engine = telemetryRuntime?.services.zapret
  const telemetry: ZapretTelemetry | undefined = telemetryRuntime?.zapretTelemetry ?? (() => {
    const sample = telemetryRuntime ? Object.values(telemetryRuntime.zapret).find((item) => item.packets !== undefined || item.mode !== undefined || item.udpReachable !== undefined || item.lanMode !== undefined) : undefined
    return sample ? {
      packets: sample.packets,
      bytes: sample.bytes,
      queueSeq: sample.queueSeq,
      packetsSeen: sample.packetsSeen,
      mode: sample.mode,
      udpReachable: sample.udpReachable,
      lanMode: sample.lanMode,
    } : undefined
  })()
  const coverageLabel = zapretCoverageLabel(telemetry)
  const segments = topology.data?.segments ?? []
  const managed = segments.filter((segment) => segment.state !== 'removed' && segment.routable.available
    && config?.segmentPolicies.some((policy) => policy.segmentId === segment.id && policy.mode === 'managed'))
  const selectedStrategy = strategies.data?.find((strategy) => strategy.service === selected?.id && strategy.id === selected.strategyId)
  const fallbackAvailability = selected && caps.data?.actions[selected.failAction.kind]
  const selectedSave = selected && settings.states[selected.id]
  const selectedEditable = editable && selectedSave?.phase !== 'saving'
  const checks = useStrategyChecks((id, strategyId, enable, isCurrent) =>
    settings.save(id, enable ? { strategyId, enabled: true } : { strategyId }, isCurrent),
  )
  const canCheck = !unavailable && !stale
  const zeroDowntimeAutoTune = caps.data?.features?.zapretZeroDowntime?.available === true || proAvailable
  const available = (id: ZapretServiceId) => strategies.data?.some((strategy) => strategy.service === id && strategy.readiness !== 'needs-kernel-module')
  const nfqwsVersion = telemetry?.nfqws2Version ?? telemetry?.bundledVersion ?? catalog.data?.bundledVersion
  const luaBundleVersion = telemetry?.luaBundleVersion ?? catalog.data?.luaBundleVersion
  const blobCount = telemetry?.blobCount ?? catalog.data?.blobCount
  const hasSplitCounters = telemetry?.tcpPackets !== undefined || telemetry?.udpPackets !== undefined

  const strategyNameFor = (serviceId: ZapretServiceId, strategyId: string): string =>
    catalog.data?.strategies.find((s) => s.id === strategyId)?.name
    ?? strategies.data?.find((s) => s.service === serviceId && s.id === strategyId)?.name
    ?? strategyId

  const tabItems: PageTabItem<ZapretView>[] = [
    { value: 'services', label: 'Сервисы', icon: <Layers className="size-3.5" aria-hidden="true" /> },
    { value: 'finder', label: 'Подбор по домену', icon: <Sparkles className="size-3.5" aria-hidden="true" /> },
    { value: 'strategies', label: 'Стратегии', icon: <Cpu className="size-3.5" aria-hidden="true" /> },
    { value: 'logs', label: 'Журнал', icon: <FileText className="size-3.5" aria-hidden="true" /> },
  ]

  const strategyConfiguration = (tab: 'settings' | 'checks') => selected && (
    <SettingDisclosure
      group={`${settingsGroup}-${tab}`}
      title="Стратегия"
      value={[
        selectedStrategy?.name ?? (strategies.data ? 'Стратегия недоступна' : 'Каталог не загружен'),
        selectionMode(selected) === 'auto' ? 'Автоподбор' : 'Ручной выбор',
        selectedStrategy && !selectedStrategy.protos.includes('udp') ? 'Только TCP' : undefined,
      ].filter(Boolean).join(' · ')}
      note={selectedStrategy && selectedStrategy.readiness !== 'ready' ? READINESS[selectedStrategy.readiness].label : undefined}
    >
      {isDemo && <div className="flex flex-wrap items-center justify-between gap-2 px-3 pt-3">
        <span className="text-[13px] font-medium">Выбор стратегии</span>
        <Segmented<'manual' | 'auto'>
          size="sm"
          aria-label={`Режим выбора стратегии ${ZAPRET_META[selected.id].name}`}
          value={selectionMode(selected)}
          options={[
            { value: 'manual', label: 'Вручную', disabled: !selectedEditable || checks.state(selected.id).busy },
            { value: 'auto', label: 'Автоматически', disabled: !selectedEditable || checks.state(selected.id).busy },
          ]}
          onChange={(mode) => {
            if (mode === selectionMode(selected)) return
            void settings.save(selected.id, { selectionMode: mode })
          }}
        />
      </div>}
      {strategies.data ? (
        <StrategyBlock
          compact
          service={selected}
          strategy={selectedStrategy}
          strategies={strategies.data}
          showPicker={selectionMode(selected) === 'manual'}
          disabled={!selectedEditable || checks.state(selected.id).busy}
          onChange={(id) => void settings.save(selected.id, { strategyId: id })}
        />
      ) : (
        <p className="px-3 py-3 text-[12.5px] text-muted-foreground">{strategies.error ?? 'Загружаем стратегии…'}</p>
      )}
      {selectionMode(selected) === 'auto' && (
        <p className="px-3 pb-3 text-[12px] text-muted-foreground">При включении обработки панель подберёт рабочую стратегию автоматически.</p>
      )}
    </SettingDisclosure>
  )

  const engineDetails = telemetryRuntime && !unavailable && (engine || telemetry) && (
    <details className="group rounded-xl border border-border bg-card">
      <summary className="flex min-h-10 cursor-pointer list-none items-center justify-between gap-2 rounded-xl px-4 py-2 text-[13px] font-medium text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden">
        <span>Технические сведения движка</span>
        <ChevronDown className="size-3.5 shrink-0 group-open:rotate-180" aria-hidden="true" />
      </summary>
      <div className="border-t border-border p-3.5">
        <KV
          cols={2}
          items={[
            ['Состояние службы', engine ? SERVICE[engine.state].label : '—'],
            ['Движок', nfqwsVersion ? <Mono>nfqws2 v{nfqwsVersion.replace(/^v/i, '')}{telemetry?.usingBundledBinary !== undefined ? ` (${telemetry.usingBundledBinary ? 'встроенный' : 'внешний'})` : ''}</Mono> : '—'],
            ['Перехват', coverageLabel ?? '—'],
            ['Трафик', hasSplitCounters
              ? `TCP: ${(telemetry?.tcpPackets ?? 0).toLocaleString('ru-RU')} пак. (${formatBytes(telemetry?.tcpBytes ?? 0)}) · UDP: ${(telemetry?.udpPackets ?? 0).toLocaleString('ru-RU')} пак. (${formatBytes(telemetry?.udpBytes ?? 0)})`
              : telemetry?.packets !== undefined
                ? `${telemetry.packets.toLocaleString('ru-RU')} пак. · ${formatBytes(telemetry.bytes ?? 0)}`
                : '—'],
            ...(luaBundleVersion ? [['Библиотека Lua', <Mono>{luaBundleVersion}{typeof blobCount === 'number' ? ` · ${blobCount} блобов` : ''}</Mono>] as [string, React.ReactNode]] : []),
            ...(telemetry?.replyHookActive !== undefined ? [['Reply-hook (входящие)', telemetry.replyHookActive ? 'Активен' : 'Выключен'] as [string, React.ReactNode]] : []),
            ...(telemetry?.pid != null ? [['Процесс (PID / RAM)', <span className="tabular">PID {telemetry.pid}{telemetry.rssKb != null ? ` · ${formatBytes(telemetry.rssKb * 1024)}` : ''}</span>] as [string, React.ReactNode]] : []),
            ...(telemetry?.uptimeSec != null ? [['Время работы', formatDuration(telemetry.uptimeSec)] as [string, React.ReactNode]] : []),
          ]}
        />
      </div>
    </details>
  )

  const servicesBody = !config ? (
    !serverConfig.error && <SkeletonBlock rows={3} />
  ) : services.length === 0 ? (
    <EmptyState title="Нет настроенных сервисов Zapret" />
  ) : (
    <div className="space-y-3.5">
      <div className="grid gap-3 @min-[640px]:grid-cols-2">
        {services.map((service) => {
          const { id } = service
          const { name, host } = ZAPRET_META[id]
          const Icon = serviceIcons[id]
          const applied = config.zapret.find((value) => value.id === id)
          const serviceRuntime = current?.zapret[id]
          const status = humanServiceStatus(serviceRuntime, applied, unavailable)
          const strategyLabel = strategyNameFor(id, service.strategyId)
          const testing = checks.state(id)
          const operation = settings.states[id]
          const automatic = selectionMode(service) === 'auto'
          const unavailableAuto = automatic && !service.enabled && (!canCheck || !available(id))

          return (
            <article key={id} aria-labelledby={`zapret-preview-${id}`} className="flex min-w-0 flex-col rounded-2xl border border-border bg-card">
              <div className="min-w-0 flex-1 space-y-3 p-4">
                <div className="flex min-w-0 items-center justify-between gap-3">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="flex size-9 shrink-0 items-center justify-center rounded-xl bg-muted text-foreground">
                      <Icon className="size-4.5" aria-hidden="true" />
                    </span>
                    <div className="min-w-0">
                      <h2 id={`zapret-preview-${id}`} className="text-[15.5px] font-semibold leading-tight">{name}</h2>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        {operation?.phase === 'saving' ? (
                          <StatusBadge tone="info" icon={<Loader2 className="animate-spin" aria-hidden="true" />}>Применяем…</StatusBadge>
                        ) : revisionMismatch && !stale && !unavailable ? (
                          <StatusBadge tone="muted">Синхронизация…</StatusBadge>
                        ) : (
                          <StatusBadge tone={status.tone}>{status.label}</StatusBadge>
                        )}
                      </div>
                    </div>
                  </div>
                  <Switch
                    checked={service.enabled}
                    disabled={!editable || testing.busy || unavailableAuto || operation?.phase === 'saving'}
                    aria-label={`Обработка ${name} через Zapret`}
                    onCheckedChange={(enabled) => {
                      if (enabled && automatic) {
                        if (!canCheck || !available(id)) return
                        void checks.start(service, 'auto', true)
                        return
                      }
                      void settings.save(id, { enabled })
                    }}
                  />
                </div>

                {/* Active Strategy Hero Block */}
                <div className="rounded-xl border border-border/80 bg-muted/30 px-3 py-2.5">
                  <div className="text-[11px] font-medium tracking-wide text-muted-foreground">Активная стратегия</div>
                  <div className="mt-0.5 text-[14px] font-semibold leading-snug text-foreground [overflow-wrap:anywhere]">
                    {service.enabled ? strategyLabel : 'Не применяется (сервис выключен)'}
                  </div>
                  <p className="mt-1 text-[12px] leading-snug text-muted-foreground">
                    {status.summary}
                  </p>
                </div>

                {operation?.phase === 'error' && <SaveIndicator state={operation} />}
                {testing.busy && operation?.phase !== 'saving' && (
                  <p role="status" className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
                    <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                    {testing.run?.kind === 'auto' ? 'Подбираем рабочую стратегию…' : 'Проверяем соединение…'}
                  </p>
                )}
                {automatic && !service.enabled && testing.run?.enable && testing.failed && (
                  <p role="alert" className="text-[12px] text-bad">
                    {testing.run.error ?? 'Рабочая стратегия не найдена. Сервис остаётся выключенным.'}
                  </p>
                )}
                {status.fallback && applied && (
                  <div className="flex flex-wrap items-center gap-1.5 text-[12px] text-muted-foreground">
                    <span>Запасной маршрут:</span>
                    {applied.failAction.kind === 'inherit'
                      ? <span>Обычные правила сети</span>
                      : <ActionChip action={applied.failAction} config={config} />}
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-1.5 border-t border-border px-3 py-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-8 text-xs"
                  disabled={!canCheck || testing.busy || !service.enabled}
                  onClick={() => setQuery({ service: id, tab: 'checks' })}
                >
                  <Play className="size-3.5" aria-hidden="true" />
                  Проверить
                </Button>
                {proAvailable ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-8 text-xs"
                    disabled={unavailable}
                    onClick={() => setQuery({ view: 'finder', domain: host })}
                  >
                    <Sparkles className="size-3.5" aria-hidden="true" />
                    Подобрать
                  </Button>
                ) : (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-8 text-xs"
                    disabled={!canCheck || !editable || testing.busy || !available(id)}
                    onClick={() => setQuery({ service: id, tab: 'checks' })}
                  >
                    <Sparkles className="size-3.5" aria-hidden="true" />
                    Подобрать
                  </Button>
                )}
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="ml-auto h-8 text-xs"
                  onClick={() => setQuery({ service: id, tab: null })}
                >
                  <Settings2 className="size-3.5" aria-hidden="true" />
                  Настройки
                </Button>
              </div>
            </article>
          )
        })}
      </div>

      {engineDetails}
    </div>
  )

  return (
    <Page className="@container pb-24 md:pb-14">
      <PreviewHeader
        title="Zapret 2"
        actions={
          <>
            {engine && !unavailable && (
              <span className="inline-flex items-center gap-1.5 text-[13px] text-muted-foreground">
                <StatusDot tone={SERVICE[engine.state].tone} />
                <span>{SERVICE[engine.state].label}</span>
              </span>
            )}
            {readOnly && <ReadOnlyHint />}
          </>
        }
      />

      {proAvailable && !unavailable ? (
        <Tabs
          value={currentView}
          onValueChange={(value) => {
            const next = value as ZapretView
            setQuery({
              view: next === 'services' ? null : next,
              domain: next === 'finder' ? (domainParam ?? null) : null,
            }, { replace: true })
          }}
          className="min-w-0 gap-4"
        >
          <PageTabs items={tabItems} ariaLabel="Разделы Zapret 2" />

          {caps.data && <CapabilityNote availability={caps.data.zapret}>Zapret недоступен на этом роутере</CapabilityNote>}
          {(serverConfig.error || stale) && (
            <Notice
              tone="warn"
              title={config ? 'Текущий статус недоступен' : 'Не удалось загрузить настройки Zapret'}
              action={<Button variant="outline" size="sm" onClick={() => {
                void serverConfig.refetch()
                void runtime.refetch()
              }}>Обновить</Button>}
            >
              {serverConfig.error ?? runtime.error ?? 'Роутер вне сети'}
            </Notice>
          )}

          <TabsContent value="services">{servicesBody}</TabsContent>
          <TabsContent value="finder">
            <ZapretDomainFinder
              initialDomain={domainParam}
              services={services}
              runtime={current}
              strategyNameFor={strategyNameFor}
              onApplyStrategy={(serviceId, strategyId) => settings.save(serviceId, { strategyId, enabled: true })}
            />
          </TabsContent>
          <TabsContent value="strategies">
            <ZapretStrategyEditor />
          </TabsContent>
          <TabsContent value="logs">
            <ZapretLogsPanel active={currentView === 'logs'} />
          </TabsContent>
        </Tabs>
      ) : (
        <div className="space-y-3">
          {caps.data && <CapabilityNote availability={caps.data.zapret}>Zapret недоступен на этом роутере</CapabilityNote>}
          {(serverConfig.error || stale) && (
            <Notice
              tone="warn"
              title={config ? 'Текущий статус недоступен' : 'Не удалось загрузить настройки Zapret'}
              action={<Button variant="outline" size="sm" onClick={() => {
                void serverConfig.refetch()
                void runtime.refetch()
              }}>Обновить</Button>}
            >
              {serverConfig.error ?? runtime.error ?? 'Роутер вне сети'}
            </Notice>
          )}
          {servicesBody}
        </div>
      )}

      <DetailSheet
        open={Boolean(selected)}
        title={selected ? ZAPRET_META[selected.id].name : 'Zapret'}
        headerExtra={readOnly && <ReadOnlyHint />}
        onClose={() => closeQuery('service', 'tab')}
        width="lg"
      >
        {selected && (
          <Tabs
            key={selected.id}
            value={currentTab}
            onValueChange={(tab) => setQuery({ tab: tab === 'checks' ? 'checks' : null }, { replace: true })}
            className="min-w-0 gap-3"
          >
            <div className="border-b border-border">
              <TabsList variant="line" aria-label={`Zapret для ${ZAPRET_META[selected.id].name}`} className="h-10 max-w-full p-0">
                <TabsTrigger value="settings" className="px-3 after:bottom-0">Настройки</TabsTrigger>
                <TabsTrigger value="checks" className="px-3 after:bottom-0">Проверки</TabsTrigger>
              </TabsList>
            </div>
            <SaveIndicator state={selectedSave} />
            <TabsContent value="settings">
              <Panel className="divide-y divide-border overflow-hidden">
                {strategyConfiguration('settings')}
                <SettingDisclosure
                  group={`${settingsGroup}-settings`}
                  title="Сети"
                  value={topology.data ? scopeLabel(segments, selected.segmentIds) : 'Список сетей не загружен'}
                  note={topology.data && selected.segmentIds.some((id) => !managed.some((segment) => segment.id === id)) ? 'Часть выбранных сетей недоступна' : undefined}
                >
                  {topology.data ? (
                    <ScopeBlock
                      compact
                      service={selected}
                      segments={segments}
                      managedIds={managed.map((segment) => segment.id)}
                      disabled={!selectedEditable || !isDemo}
                      onChange={(ids) => void settings.save(selected.id, { segmentIds: ids })}
                    />
                  ) : (
                    <p className="px-3 py-3 text-[12.5px] text-muted-foreground">{topology.error ?? 'Загружаем сети…'}</p>
                  )}
                </SettingDisclosure>
                <SettingDisclosure
                  group={`${settingsGroup}-settings`}
                  title="Если Zapret перестанет работать"
                  value={selected.failAction.kind === 'inherit' ? 'По правилам сети и устройства' : config ? actionLabel({ config, caps: caps.data }, selected.failAction) : ''}
                  note={selected.failAction.kind === 'zapret'
                    ? 'Выберите доступный запасной маршрут'
                    : fallbackAvailability?.available === false ? fallbackAvailability.reason ?? 'Запасной маршрут недоступен' : undefined}
                >
                  <div className="p-3">
                    <ActionPicker
                      aria-label="Маршрут при отказе Zapret"
                      allow={['inherit', 'vpn', 'direct', 'keenetic', 'block']}
                      value={selected.failAction}
                      disabled={!selectedEditable || !isDemo}
                      onChange={(action) => void settings.save(selected.id, { failAction: action })}
                    />
                  </div>
                </SettingDisclosure>
              </Panel>
            </TabsContent>
            <TabsContent value="checks" className="space-y-3">
              {caps.data && <CapabilityNote availability={caps.data.zapret}>Проверки Zapret недоступны</CapabilityNote>}
              {stale && <p className="text-[12.5px] text-muted-foreground">Для запуска проверки нужна связь с роутером.</p>}
              {!isDemo && <p className="text-[12.5px] text-muted-foreground">
                Проверяется HTTPS. {selected.id === 'discord'
                  ? 'Для проверки голоса нужен звонок в Discord.'
                  : 'Для проверки воспроизведения запустите видео на клиенте.'}
              </p>}
              <Panel className="overflow-hidden">{strategyConfiguration('checks')}</Panel>
              <StrategyChecks
                key={selected.id}
                service={selected}
                strategies={strategies.data ?? []}
                {...checks.state(selected.id)}
                disabled={!canCheck || !strategies.data || selectedSave?.phase === 'saving'}
                editable={editable}
                zeroDowntime={zeroDowntimeAutoTune}
                error={checks.tasksError}
                start={(kind) => void checks.start(selected, kind)}
                onApplyStrategy={(strategyId) => settings.save(selected.id, { strategyId, enabled: true })}
              />
            </TabsContent>
          </Tabs>
        )}
      </DetailSheet>
    </Page>
  )
}

function SaveIndicator({ state }: { state?: SaveState }) {
  if (!state) return null
  if (state.phase === 'error') return <p role="alert" className="text-[12px] text-bad [overflow-wrap:anywhere]">Не удалось применить настройку. {state.message}</p>
  return (
    <p role="status" className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
      <Loader2 aria-hidden="true" className="size-3.5 shrink-0 motion-safe:animate-spin" /> Применяем настройки…
    </p>
  )
}

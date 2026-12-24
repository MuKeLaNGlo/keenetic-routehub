/**
 * In-browser mock of the RouteHub daemon.
 *
 * Server state lives in localStorage, so two open tabs share one "router":
 * a revision applied in one tab really conflicts with a draft in the other.
 * Read latency, long-running tasks and the trial-apply timer are simulated.
 */
import type {
  AlertSettings,
  AlertTestResult,
  ApplyPlan,
  ApplyResult,
  AwgParamsResponse,
  AwgParamsUpdate,
  ChangeTopic,
  CheckComparison,
  Config,
  DnsCheckResult,
  DnsLogEntry,
  DnsLogResponse,
  DnsState,
  EncryptedBackupExportRequest,
  EncryptedBackupRestoreRequest,
  EncryptedBackupRestoreResult,
  EntityChange,
  ExtraLanSegment,
  ExtraSegmentsResponse,
  GeoSource,
  GeoSourceInput,
  GeoUpdateResult,
  HitLogEntry,
  HitLogQuery,
  HitLogResponse,
  JournalEvent,
  LanModeState,
  ProfileImportCandidate,
  ProfilePauseResponse,
  ProfilePauseUpdate,
  QuickDomainRuleRequest,
  QuickDomainRuleResponse,
  Revision,
  RouteHubApi,
  RouterResources,
  RuleImportPreview,
  RuleImportRow,
  Runtime,
  SaveExtraSegmentsResponse,
  ServiceCheckItem,
  StorageCleanupRequest,
  StorageCleanupResult,
  StorageReclaimableBreakdown,
  StorageSettingsRequest,
  SubscriptionPreview,
  SubscriptionStatus,
  SwitchLanModeInput,
  SystemLogResponse,
  SystemLogSource,
  SystemStorageReport,
  SystemUpdateActionResponse,
  SystemUpdateAvailable,
  SystemUpdateChannel,
  SystemUpdateState,
  SystemUpdateStatus,
  Task,
  TaskKind,
  TaskStep,
  TproxyProbe,
  TraceQuery,
  UpdateComponent,
  UpdateInfo,
  VpnHistoryResponse,
  ZapretAutoSelectResult,
  ZapretCheckResult,
  ZapretDomainProbeInput,
  ZapretDomainProbeResponse,
  ZapretLogsResponse,
  ZapretProbeScore,
  ZapretServiceId,
  ZapretStrategiesResponse,
  ZapretStrategyInfo,
  ZapretStrategyInput,
  ZapretValidateResult,
} from '../contract'
import { diffConfig } from '@/lib/configDiff'
import { inferDirectUpstreamProtocol, serverHost, validDirectUpstream, validDnsAddress } from '@/lib/dnsAddress'
import { evaluate, isIp, policyChain, type EvalCtx } from './evaluate'
import { DEFAULT_FLAGS, overlayCaps, overlayRuntime, overlayTopology, trafficSeries, type ScenarioFlags } from './scenarios'
import {
  ago,
  inMin,
  seedAlertSettings,
  seedCapabilities,
  seedConfig,
  seedDnsLog,
  seedEvents,
  seedExtraSegments,
  seedFlows,
  seedGeo,
  seedHitLog,
  seedLanModeState,
  seedRevisions,
  seedRouterResources,
  seedRuntime,
  seedSubscriptionStatus,
  seedSystemLogs,
  seedSystemStorage,
  seedSystemUpdate,
  seedTopology,
  seedTproxyProbe,
  seedUpdates,
  seedVpnHistory,
  seedZapretLogs,
  seedZapretStrategyCatalog,
} from './seed'

// Bump when the stored shape changes (v3: TPROXY lanMode + Zapret2 v1.0.9 Pro strategy catalog).
const STORAGE_KEY = 'routehub-mock-server-v3'
const OFFLINE_ERROR = 'Нет связи с роутером: запрос не дошёл до демона RouteHub'

interface ServerState {
  config: Config
  runtime: Runtime
  revisions: Revision[]
  events: JournalEvent[]
  tasks: Task[]
  subs: SubscriptionStatus[]
  updates: UpdateInfo[]
  geoSources: GeoSource[]
  systemUpdate: SystemUpdateStatus
  systemStorage: SystemStorageReport
  systemUpdateStartedAt: string
  dnsLog: DnsLogEntry[]
  hitLog: HitLogEntry[]
  extraSegments: ExtraLanSegment[]
  tproxyProbe: TproxyProbe
  lanMode: LanModeState
  zapretStrategies: ZapretStrategyInfo[]
  zapretLogs: string[]
  alerts: AlertSettings
  flags: ScenarioFlags
  /** Config to restore if a trial expires. */
  trialPrev: Config | null
  /** Snapshot of `config` before the last subscription refresh preview applied. */
  subscriptionApplied: boolean
  /** Full config per revision the daemon has loaded (bounded). */
  snapshots: Record<number, Config>
}

function fresh(): ServerState {
  const c148 = seedConfig()
  // r147: before the vacuum's local overrides
  const c147: Config = structuredClone(c148)
  c147.revision = 147
  c147.devicePolicies = c147.devicePolicies.filter((d) => d.deviceId !== 'd-vacuum')
  c147.policies = c147.policies.filter((p) => p.id !== 'pol-dev-vacuum')
  // r145: stream group still suspended on failure
  const c145: Config = structuredClone(c147)
  c145.revision = 145
  c145.exitGroups.find((g) => g.id === 'grp-stream')!.failAction = { kind: 'suspend' }
  return {
    config: c148,
    runtime: seedRuntime(),
    revisions: seedRevisions(),
    events: seedEvents(),
    tasks: [],
    subs: seedSubscriptionStatus(),
    updates: seedUpdates(),
    geoSources: seedGeo(),
    systemUpdate: seedSystemUpdate(),
    systemStorage: seedSystemStorage(),
    systemUpdateStartedAt: new Date(Date.now() - 3 * 86_400_000).toISOString(),
    dnsLog: seedDnsLog(),
    hitLog: seedHitLog(),
    extraSegments: seedExtraSegments(),
    tproxyProbe: seedTproxyProbe(),
    lanMode: seedLanModeState(),
    zapretStrategies: seedZapretStrategyCatalog(),
    zapretLogs: seedZapretLogs(),
    alerts: seedAlertSettings(),
    flags: { ...DEFAULT_FLAGS },
    trialPrev: null,
    subscriptionApplied: false,
    snapshots: { 145: c145, 147: c147, 148: structuredClone(c148) },
  }
}

const clone = <T,>(v: T): T => structuredClone(v)
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))
let seq = 0
const uid = (p: string) => `${p}-${Date.now().toString(36)}-${(seq++).toString(36)}`

const SYSTEM_UPDATE_ACTIVE_STATES: SystemUpdateState[] = [
  'checking',
  'downloading',
  'verifying',
  'applying',
  'restarting',
  'verifying-restart',
]

function mockSystemCandidate(currentVersion: string, _channel: SystemUpdateChannel): SystemUpdateAvailable | null {
  if (currentVersion === '0.1.0') return null
  return {
    version: '0.1.0',
    tag: 'v0.1.0',
    channel: 'stable',
    publishedAt: ago(120),
    notes: [
      '### Что нового в v0.1.0',
      '- **Первый стабильный релиз RouteHub:** полный цикл маршрутизации для Keenetic ARM64 (VLESS/Reality, Trojan, Shadowsocks, AmneziaWG 2.0/3.1, гибридный TPROXY, DNS-резолвер DoH/DoT, Zapret2 v1.0.9 Pro).',
      '- **Надёжный холодный старт:** автоматическая подгрузка `xt_TPROXY.ko` и резервный откат `TPROXY → redirect-tcp → панель` гарантируют доступность веб-панели после перезагрузки роутера.',
      '- **Безопасное OTA-обновление внутренней памяти:** `service.sh` автоматически обновляется и корректно разворачивает `.lua.gz` и ассеты Zapret2 без ручного вмешательства.',
    ].join('\n'),
    filename: 'routehub-0.1.0-aarch64-3.10.ipk',
    url: 'https://github.com/MuKeLaNGlo/keenetic-routehub/releases/download/v0.1.0/routehub-0.1.0-aarch64-3.10.ipk',
    sha256: '4f9c2e8a71b03d5f1c9a0e6b4d2f8a1c3e5b7d9f0a2c4e6b8d0f1a3c5e7b9d01',
    size: 12_845_056,
    binarySha256: '8b1d4f6a9c2e0b3d5f7a9c1e3b5d7f9a0c2e4b6d8f0a1c3e5b7d9f1a3c5e7b9d',
    binarySize: 24_117_248,
    staged: false,
  }
}

export class MockRouteHub implements RouteHubApi {
  private s: ServerState
  private storedState: string | null = null
  private listeners = new Set<(t: ChangeTopic) => void>()
  private timers = new Map<string, number>()

  constructor() {
    this.s = this.load()
    window.addEventListener('storage', (e) => {
      if (e.key !== STORAGE_KEY) return
      this.s = this.load()
      ;(['config', 'runtime', 'events', 'tasks', 'topology', 'capabilities', 'system-storage'] as ChangeTopic[]).forEach((t) => this.emit(t, false))
    })
    this.resumeTrial()
    this.resumeLanModeTrial()
    // Runtime "ticks": link heartbeat + probe freshness.
    window.setInterval(() => {
      this.s.runtime.link.lastSyncAt = new Date().toISOString()
      this.emit('runtime', false)
    }, 5000)
  }

  /* ───────────── persistence / plumbing ───────────── */

  private load(): ServerState {
    try {
      const raw = localStorage.getItem(STORAGE_KEY)
      this.storedState = raw
      if (raw) return { ...fresh(), ...JSON.parse(raw) }
    } catch {
      /* corrupted → reseed */
    }
    return fresh()
  }
  private save() {
    const raw = JSON.stringify(this.s)
    localStorage.setItem(STORAGE_KEY, raw)
    this.storedState = raw
  }
  private emit(t: ChangeTopic, persist = true) {
    if (persist) this.save()
    this.listeners.forEach((l) => l(t))
  }
  private async latency(min = 120, max = 380) {
    const f = this.s.flags
    if (f.link === 'offline') {
      await sleep(900)
      throw new Error(OFFLINE_ERROR)
    }
    await sleep(f.link === 'slow' ? 1400 + Math.random() * 600 : min + Math.random() * (max - min))
  }
  private ctx(config?: Config): EvalCtx {
    return {
      config: config ?? this.s.config,
      topology: overlayTopology(seedTopology(), this.s.flags),
      runtime: overlayRuntime(this.s.runtime, this.s.flags, this.s.config),
      caps: overlayCaps(seedCapabilities(), this.s.flags),
      flows: seedFlows(),
    }
  }
  private addEvent(e: Omit<JournalEvent, 'id' | 'at'>) {
    this.s.events.unshift({ ...e, id: uid('e'), at: new Date().toISOString() })
  }
  private event(e: Omit<JournalEvent, 'id' | 'at'>) {
    this.addEvent(e)
    this.emit('events')
  }
  private requireWrite() {
    if (this.s.flags.readOnly) throw new Error('Доступ только на чтение: изменения запрещены для этого ключа панели')
  }
  private requireConfigIdle(allowOtherSubscriptions = false) {
    if (this.s.runtime.trial) throw new Error('Уже идёт пробное применение. Подтвердите или откатите его.')
    const writers = this.s.tasks.filter((task) =>
      task.state === 'running' && (task.kind === 'apply' || task.kind === 'trial' || task.kind === 'rollback' ||
        (!allowOtherSubscriptions && task.kind === 'subscription-refresh')),
    )
    const now = Date.now()
    // Mock steps take a few seconds. Closing the owning tab can leave the task marked as running.
    if (writers.some((task) => now - Date.parse(task.startedAt) < 30_000)) {
      throw new Error('Конфигурация уже обновляется. Дождитесь завершения текущей задачи.')
    }
    for (const task of writers) {
      task.state = 'error'
      task.error = 'Задача прервана до завершения проверок.'
      task.finishedAt = new Date(now).toISOString()
      task.steps.forEach((step) => {
        if (step.state === 'pending' || step.state === 'running') step.state = 'skipped'
      })
    }
    if (writers.length) this.emit('tasks')
  }

  subscribe(listener: (topic: ChangeTopic) => void) {
    this.listeners.add(listener)
    return () => void this.listeners.delete(listener)
  }

  /* ───────────── mock-only controls (Scenario Lab) ───────────── */

  getFlags(): ScenarioFlags {
    return clone(this.s.flags)
  }
  setFlags(patch: Partial<ScenarioFlags>) {
    const before = this.s.flags
    this.s.flags = { ...before, ...patch }
    if (patch.nlDown && !before.nlDown)
      this.event({ type: 'failover', severity: 'warn', object: { kind: 'group', id: 'grp-nl-ee', name: 'Нидерланды / Эстония' }, title: 'Переключение: NL Amsterdam → EE Tallinn', facts: [['Было', 'NL Amsterdam'], ['Стало', 'EE Tallinn'], ['Причина', '3 неуспешные HTTPS-пробы подряд'], ['Пробы EE', 'медиана 97 мс, 5/5'], ['Затронуто правил', '5']] })
    if (patch.nlEeDown && !before.nlEeDown)
      this.event({ type: 'fallback', severity: 'error', object: { kind: 'group', id: 'grp-nl-ee', name: 'Нидерланды / Эстония' }, title: 'Полный отказ группы — новые подключения приостановлены', detail: 'Правила с прямым выходом (Госуслуги, банки) продолжают работать.', facts: [['Действие при отказе', 'Приостановить (по умолчанию)'], ['Затронуто правил', '5']] })
    if (patch.streamDown && !before.streamDown)
      this.event({ type: 'fallback', severity: 'warn', object: { kind: 'group', id: 'grp-stream', name: 'Стриминг' }, title: 'Включён временный прямой выход', detail: 'Все профили группы недоступны. Разрешено настройкой группы.', facts: [['Выход', 'Напрямую · Ростелеком'], ['Причина', 'Ни один профиль не прошёл пробу 3 раза подряд']] })
    if (patch.dnsPrimaryFail && !before.dnsPrimaryFail) {
      const policy = this.s.config.dns.find((item) => item.id === 'dns-main' && item.managed)
      if (policy) {
        const live = overlayRuntime(this.s.runtime, this.s.flags, this.s.config).dns[policy.id]
        const reserve = live?.active === 'fallback' && policy.fallback
        this.event({ type: 'dns', severity: reserve ? 'warn' : 'error', object: { kind: 'dns', id: policy.id, name: policy.name }, title: reserve ? 'Основной DNS недоступен — работает резерв' : 'Основной DNS недоступен', detail: reserve ? `Резерв отвечает через ${serverHost(reserve.address)}.` : live?.fallback?.note ?? 'Рабочий резерв отсутствует.' })
      }
    }
    if (patch.zapretQueueFail && !before.zapretQueueFail)
      this.event({ type: 'zapret', severity: 'error', object: { kind: 'zapret', name: 'Zapret' }, title: 'Очередь Zapret не обслуживается', detail: 'YouTube → обычные правила сети, Discord → VPN по настройке отказа.' })
    if (patch.iotMovedToGuest !== undefined && patch.iotMovedToGuest !== before.iotMovedToGuest)
      this.emit('topology')
    if (patch.readOnly !== undefined) this.emit('capabilities')
    this.emit('runtime')
    this.emit('config', false)
  }
  /** Simulates another tab/admin saving a revision. */
  simulateOtherWriter() {
    const c = clone(this.s.config)
    const p = c.profiles.find((x) => x.id === 'p-nl-ams')!
    p.alias = 'Амстердам'
    const home = c.policies.find((x) => x.id === 'pol-seg-home')!
    const steam = home.rules.find((x) => x.id === 'h-steam')
    if (steam) steam.name = 'Steam и Epic загрузки напрямую'
    this.commit(c, 'Вкладка 2 · 192.168.1.34', 'Профиль NL: псевдоним; правило Steam', 'ok')
  }
  reset() {
    this.timers.forEach((t) => clearTimeout(t))
    this.s = fresh()
    ;(['config', 'runtime', 'events', 'tasks', 'topology', 'capabilities', 'system-storage'] as ChangeTopic[]).forEach((t) => this.emit(t))
  }

  /* ───────────── reads ───────────── */

  async getCapabilities() {
    await this.latency(60, 120)
    const caps = overlayCaps(seedCapabilities(), this.s.flags)
    const lanMode = this.currentLanMode()
    if (lanMode.mode === 'tproxy') {
      caps.interception = {
        ...caps.interception,
        mode: 'tproxy',
        label: 'Гибридный TPROXY (TCP REDIRECT + UDP TPROXY)',
        coverage: {
          ...caps.interception.coverage,
          v4udp: { state: 'verified', note: 'Активен прозрачный перехват UDP (QUIC, Discord, WebRTC) через TPROXY' },
        },
      }
      caps.gameRouting = {
        ...caps.gameRouting,
        udpRouteAtOpen: { available: true },
      }
    } else {
      caps.gameRouting = {
        ...caps.gameRouting,
        udpRouteAtOpen: { available: false, reason: 'Включите гибридный TPROXY в разделе «Сети» для маршрутизации UDP-игр.' },
      }
    }
    return caps
  }
  async getTopology() {
    await this.latency()
    return overlayTopology(seedTopology(), this.s.flags)
  }
  async getConfig() {
    await this.latency()
    return clone(this.s.config)
  }
  async getRuntime() {
    await this.latency(80, 200)
    const out = overlayRuntime(this.s.runtime, this.s.flags, this.s.config)
    const lanMode = this.currentLanMode()
    const isTproxy = lanMode.mode === 'tproxy'
    if (out.zapretTelemetry) {
      out.zapretTelemetry.lanMode = lanMode.mode
      out.zapretTelemetry.udpReachable = isTproxy
    }
    for (const key of ['youtube', 'discord'] as const) {
      if (out.zapret[key]) {
        out.zapret[key].lanMode = lanMode.mode
        out.zapret[key].udpReachable = isTproxy
      }
    }
    return out
  }
  async getTraffic(period: '5m' | '15m' | '1h') {
    await this.latency(80, 160)
    return trafficSeries(period, this.s.flags)
  }
  async getRouterResources(): Promise<RouterResources> {
    await this.latency(40, 100)
    return seedRouterResources()
  }
  async getVpnHistory(): Promise<VpnHistoryResponse> {
    await this.latency(60, 140)
    return seedVpnHistory(this.s.config.primaryProfileId || 'p-nl-ams', this.s.flags.nlEeDown)
  }
  async getAlertSettings(): Promise<AlertSettings> {
    await this.latency(60, 140)
    const defaults = seedAlertSettings()
    const alerts = this.s.alerts ?? defaults
    return clone({
      ...alerts,
      telegram: {
        enabled: alerts.telegram.enabled,
        chatId: alerts.telegram.chatId,
        botTokenConfigured: alerts.telegram.botTokenConfigured,
      },
      webhook: {
        enabled: alerts.webhook.enabled,
        url: alerts.webhook.url,
        secretConfigured: alerts.webhook.secretConfigured,
      },
      events: {
        ...defaults.events,
        ...alerts.events,
      },
    })
  }
  async saveAlertSettings(patch: AlertSettings): Promise<AlertSettings> {
    await this.latency(140, 280)
    this.requireWrite()
    const current = this.s.alerts ?? seedAlertSettings()
    const nextBotConfigured = patch.telegram.botToken !== undefined
      ? patch.telegram.botToken.trim().length > 0
      : current.telegram.botTokenConfigured
    const nextSecretConfigured = patch.webhook.secret !== undefined
      ? patch.webhook.secret.trim().length > 0
      : current.webhook.secretConfigured
    this.s.alerts = {
      enabled: Boolean(patch.enabled),
      cooldownSec: Math.max(60, Math.min(3600, Math.round(patch.cooldownSec || 300))),
      telegram: {
        enabled: Boolean(patch.telegram.enabled),
        chatId: patch.telegram.chatId.trim(),
        botTokenConfigured: nextBotConfigured,
      },
      webhook: {
        enabled: Boolean(patch.webhook.enabled),
        url: patch.webhook.url.trim(),
        secretConfigured: nextSecretConfigured,
      },
      events: {
        vpnDown: Boolean(patch.events.vpnDown),
        vpnRecovered: Boolean(patch.events.vpnRecovered),
        failover: Boolean(patch.events.failover),
        xrayCrash: Boolean(patch.events.xrayCrash),
        conntrackHigh: Boolean(patch.events.conntrackHigh),
        tempHigh: Boolean(patch.events.tempHigh),
        diskLow: Boolean(patch.events.diskLow),
        geoUpdateFailed: Boolean(patch.events.geoUpdateFailed),
        updateAvailable: Boolean(patch.events.updateAvailable),
      },
    }
    this.event({
      type: 'apply',
      severity: 'ok',
      object: { kind: 'component', name: 'Уведомления' },
      title: this.s.alerts.enabled ? 'Настройки уведомлений сохранены' : 'Уведомления отключены',
    })
    this.save()
    return this.getAlertSettings()
  }
  async testAlertSettings(): Promise<AlertTestResult> {
    await this.latency(220, 420)
    this.requireWrite()
    const alerts = this.s.alerts ?? seedAlertSettings()
    const tgReady = alerts.telegram.enabled && alerts.telegram.botTokenConfigured && Boolean(alerts.telegram.chatId.trim())
    const whReady = alerts.webhook.enabled && Boolean(alerts.webhook.url.trim())
    if (!tgReady && !whReady) {
      return {
        ok: false,
        message: 'Включите и настройте Telegram (токен и Chat ID) или Webhook URL перед отправкой теста.',
      }
    }
    const result: AlertTestResult = {
      ok: true,
      ...(alerts.telegram.enabled
        ? { telegram: tgReady ? { ok: true } : { ok: false, error: 'Не задан токен бота или Chat ID' } }
        : {}),
      ...(alerts.webhook.enabled
        ? { webhook: whReady ? { ok: true } : { ok: false, error: 'Не указан Webhook URL' } }
        : {}),
      message: 'Тестовое уведомление отправлено (демо-режим)',
    }
    this.event({
      type: 'task',
      severity: 'ok',
      object: { kind: 'component', name: 'Уведомления' },
      title: 'Отправлено тестовое уведомление',
    })
    return result
  }
  async exportEncryptedBackup(req: EncryptedBackupExportRequest): Promise<Blob> {
    await this.latency(180, 320)
    this.requireWrite()
    if (!req.password || req.password.length < 8) {
      throw new Error('Пароль шифрования должен содержать минимум 8 символов.')
    }
    const payload = {
      config: clone(this.s.config),
      includeDns: req.includeDns ?? true,
      includeRuntime: req.includeRuntime ?? true,
      includeAlerts: req.includeAlerts ?? true,
      alerts: (req.includeAlerts ?? true) ? clone(this.s.alerts ?? seedAlertSettings()) : undefined,
    }
    const envelope = await encryptDemoBackup(payload, req.password)
    this.event({
      type: 'task',
      severity: 'info',
      object: { kind: 'component', name: 'Резервная копия' },
      title: 'Создана зашифрованная резервная копия (.rhbackup)',
    })
    return new Blob([JSON.stringify(envelope, null, 2)], { type: 'application/json;charset=utf-8' })
  }
  async restoreEncryptedBackup(req: EncryptedBackupRestoreRequest): Promise<EncryptedBackupRestoreResult> {
    await this.latency(220, 420)
    this.requireWrite()
    if (req.baseRevision && String(this.s.config.revision) !== req.baseRevision) {
      throw new Error('Конфигурация на роутере изменилась. Повторите предпросмотр перед восстановлением.')
    }
    const decrypted = await decryptDemoBackup(req.backup, req.password)
    const restoredConfig = clone(decrypted.config)
    const warnings: string[] = []
    if (req.preserveNetwork !== false) {
      restoredConfig.segmentPolicies = clone(this.s.config.segmentPolicies)
      warnings.push('Сетевые настройки роутера и сегментов сохранены текущими (preserveNetwork).')
    }
    restoredConfig.revision = this.s.config.revision
    const changes = diffConfig(this.s.config, restoredConfig)
    const rulesBefore = this.s.config.policies.reduce((sum, p) => sum + p.rules.length, 0)
    const rulesAfter = restoredConfig.policies.reduce((sum, p) => sum + p.rules.length, 0)
    const preview: EncryptedBackupRestoreResult = {
      ok: true,
      dryRun: req.dryRun,
      formatVersion: 1,
      createdAt: decrypted.createdAt,
      appVersion: decrypted.appVersion,
      included: {
        config: true,
        dns: decrypted.includeDns,
        runtime: decrypted.includeRuntime,
        alerts: decrypted.includeAlerts,
      },
      diff: {
        profiles: { before: this.s.config.profiles.length, after: restoredConfig.profiles.length },
        rules: { before: rulesBefore, after: rulesAfter },
        devices: { before: this.s.config.devicePolicies.length, after: restoredConfig.devicePolicies.length },
        exitGroups: { before: this.s.config.exitGroups.length, after: restoredConfig.exitGroups.length },
        subscriptions: { before: this.s.config.subscriptions.length, after: restoredConfig.subscriptions.length },
        networkPreserved: req.preserveNetwork !== false,
        profilesAdded: changes.filter((c) => c.collection === 'profiles' && c.op === 'add').length,
        profilesRemoved: changes.filter((c) => c.collection === 'profiles' && c.op === 'remove').length,
        profilesChanged: changes.filter((c) => c.collection === 'profiles' && c.op === 'change').length,
        rulesBefore,
        rulesAfter,
        devicesBefore: this.s.config.devicePolicies.length,
        devicesAfter: restoredConfig.devicePolicies.length,
        exitGroupsBefore: this.s.config.exitGroups.length,
        exitGroupsAfter: restoredConfig.exitGroups.length,
        dnsChanged: changes.some((c) => c.collection === 'dns'),
        runtimeChanged: Boolean(decrypted.includeRuntime),
        alertsChanged: Boolean(decrypted.includeAlerts && decrypted.alerts && JSON.stringify(decrypted.alerts) !== JSON.stringify(this.s.alerts)),
        summary: changes.length ? changes.slice(0, 12).map((c) => `${c.op === 'add' ? '+' : c.op === 'remove' ? '−' : '~'} ${c.label}`) : ['Изменений в конфигурации нет'],
      },
      changes,
      warnings,
      errors: [],
    }
    if (!req.dryRun) {
      if (decrypted.includeAlerts && decrypted.alerts) {
        this.s.alerts = clone(decrypted.alerts)
      }
      this.commit(restoredConfig, 'Восстановление .rhbackup', 'Восстановлена зашифрованная резервная копия', 'ok', true)
      this.event({
        type: 'restore',
        severity: 'ok',
        object: { kind: 'revision', name: `r${this.s.config.revision}` },
        title: 'Конфигурация восстановлена из зашифрованной копии',
      })
      return {
        ...preview,
        restored: true,
        newRevision: String(this.s.config.revision),
        reloaded: true,
      }
    }
    return preview
  }
  async getEvents() {
    await this.latency(80, 160)
    return clone(this.s.events)
  }
  async getSystemLogs(params?: { source?: SystemLogSource; lines?: number; q?: string }): Promise<SystemLogResponse> {
    await this.latency(80, 180)
    const source: SystemLogSource = params?.source ?? 'routehub'
    const limit = params?.lines && params.lines > 0 ? params.lines : 200
    const allLines = seedSystemLogs(source)
    const needle = params?.q?.trim().toLowerCase() ?? ''
    const matched = needle ? allLines.filter((line) => line.toLowerCase().includes(needle)) : allLines
    const truncated = matched.length > limit
    const lines = truncated ? matched.slice(matched.length - limit) : matched
    const totalBytes = allLines.reduce((sum, line) => sum + line.length + 1, 0)
    return {
      source,
      path: source === 'update-helper' ? '/opt/var/log/routehub-update-helper.log' : '/opt/var/log/routehub.log',
      totalBytes,
      truncated,
      lines,
    }
  }
  async getDnsLog(params?: { onlyBlocked?: boolean; q?: string; client?: string; limit?: number }): Promise<DnsLogResponse> {
    await this.latency(70, 160)
    if (!Array.isArray(this.s.dnsLog)) this.s.dnsLog = seedDnsLog()
    const all = this.s.dnsLog
    const blockedCounts = new Map<string, number>()
    let totalBlocked = 0
    for (const entry of all) {
      if (entry.outcome === 'blocked') {
        totalBlocked += 1
        blockedCounts.set(entry.domain, (blockedCounts.get(entry.domain) ?? 0) + 1)
      }
    }
    const topBlocked = [...blockedCounts.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 8)
      .map(([domain, count]) => ({ domain, count }))
    const needle = params?.q?.trim().toLowerCase() ?? ''
    const client = params?.client?.trim().toLowerCase() ?? ''
    const limit = params?.limit && params.limit > 0 ? params.limit : 200
    const filtered = all
      .filter((entry) => {
        if (params?.onlyBlocked && entry.outcome !== 'blocked') return false
        if (client && entry.client.toLowerCase() !== client) return false
        if (needle) {
          const hay = `${entry.domain} ${entry.client} ${entry.deviceName ?? ''} ${entry.answer ?? ''} ${entry.upstream ?? ''} ${entry.qtype} ${entry.matchedRuleName ?? ''}`.toLowerCase()
          if (!hay.includes(needle)) return false
        }
        return true
      })
      .slice(0, limit)
    return {
      entries: clone(filtered),
      totalQueries: all.length,
      totalBlocked,
      topBlocked,
    }
  }
  async clearDnsLog(): Promise<{ cleared: boolean }> {
    await this.latency(100, 220)
    this.requireWrite()
    this.s.dnsLog = []
    this.save()
    return { cleared: true }
  }
  async getHitLog(params?: HitLogQuery): Promise<HitLogResponse> {
    await this.latency(60, 140)
    if (!Array.isArray(this.s.hitLog)) this.s.hitLog = seedHitLog()
    const limit = params?.limit && params.limit > 0 ? params.limit : 200
    const search = params?.search?.trim().toLowerCase() ?? ''
    const action = params?.action || ''
    const device = params?.device?.trim().toLowerCase() ?? ''
    const entries = this.s.hitLog
      .filter((entry) => {
        if (action && entry.action !== action) return false
        if (device) {
          const matchesDevice = entry.deviceId?.toLowerCase() === device
            || entry.clientIp.toLowerCase() === device
            || entry.deviceName?.toLowerCase().includes(device)
          if (!matchesDevice) return false
        }
        if (search) {
          const hay = `${entry.domain} ${entry.resolvedDomain ?? ''} ${entry.clientIp} ${entry.deviceName ?? ''} ${entry.outboundTag} ${entry.matchedRuleName ?? ''}`.toLowerCase()
          if (!hay.includes(search)) return false
        }
        return true
      })
      .slice(0, limit)
    return {
      enabled: true,
      pendingRestart: false,
      entries: clone(entries),
    }
  }
  async clearHitLog(): Promise<{ cleared: number }> {
    await this.latency(90, 180)
    this.requireWrite()
    const cleared = Array.isArray(this.s.hitLog) ? this.s.hitLog.length : 0
    this.s.hitLog = []
    this.save()
    return { cleared }
  }
  async quickDomainRule(req: QuickDomainRuleRequest): Promise<QuickDomainRuleResponse> {
    await this.latency(120, 240)
    this.requireWrite()
    const domain = req.domain.trim().replace(/^\*\./, '').replace(/\.$/, '').toLowerCase()
    if (!domain || !domain.includes('.')) {
      throw new Error('Укажите корректный домен для быстрого правила.')
    }
    const next = clone(this.s.config)
    const targetPolicy = next.policies.find((p) => p.kind === 'global') ?? next.policies[0]
    if (!targetPolicy) throw new Error('Общая политика не найдена.')

    if (req.action === 'zapret') {
      const runtime = overlayRuntime(this.s.runtime, this.s.flags, next)
      const zapretActive =
        next.zapret.some((z) => z.enabled) &&
        runtime.services.zapret.state !== 'stopped' &&
        runtime.services.zapret.state !== 'failed'
      if (!zapretActive) {
        throw new Error('Zapret не активен: включите сервис YouTube или Discord перед добавлением правила')
      }
    }

    const uplinkId = 'isp-main'
    const actionLabelMap: Record<QuickDomainRuleRequest['action'], string> = {
      vpn: 'VPN',
      direct: 'напрямую',
      zapret: 'Zapret',
      block: 'блок',
    }
    const ruleAction = req.action === 'vpn'
      ? { kind: 'vpn' as const, target: { type: 'primary' as const } }
      : req.action === 'direct'
        ? { kind: 'direct' as const, uplinkId }
        : req.action === 'zapret'
          ? { kind: 'zapret' as const, strategyId: next.zapret[0]?.strategyId ?? 'youtube-2026-multisplit', exit: 'direct' as const }
          : { kind: 'block' as const }
    const ruleName = `${domain} → ${actionLabelMap[req.action]}`

    // Remove any existing conflicting quick rule for the same domain before prepending
    targetPolicy.rules = targetPolicy.rules.filter(
      (r) => !r.matches.some((m) => (m.type === 'suffix' || m.type === 'domain') && m.value.toLowerCase() === domain),
    )
    targetPolicy.rules.unshift({
      id: uid('qrule'),
      name: ruleName,
      matches: [{ type: 'suffix', value: domain }],
      families: ['v4', 'v6'],
      protos: ['tcp', 'udp'],
      action: ruleAction,
      enabled: true,
      source: { type: 'manual', label: 'Быстрое правило', at: new Date().toISOString() },
    })

    // Update mock hit-log & dns-log entries for immediate visual feedback
    for (const entry of this.s.hitLog) {
      if (entry.domain.toLowerCase() === domain || entry.resolvedDomain?.toLowerCase() === domain) {
        entry.action = req.action
        entry.matchedRuleName = ruleName
      }
    }
    for (const entry of this.s.dnsLog) {
      if (entry.domain.toLowerCase() === domain) {
        entry.routeAction = req.action
        entry.matchedRuleName = ruleName
      }
    }

    this.commit(next, 'Быстрое правило', ruleName, 'ok', true)
    return {
      ok: true,
      domain,
      action: req.action,
      ruleName,
      hotReloaded: true,
      revision: this.s.config.revision,
    }
  }
  async updateAwgParams(profileId: string, params: AwgParamsUpdate): Promise<AwgParamsResponse> {
    await this.latency(140, 260)
    this.requireWrite()
    const profile = this.s.config.profiles.find((p) => p.id === profileId)
    if (!profile) throw new Error('Профиль не найден.')
    if (profile.protocol !== 'awg' || profile.adapter.engine !== 'awg-routehub') {
      throw new Error('Параметры MTU и Keepalive доступны только для управляемых профилей AmneziaWG (RouteHub).')
    }
    if (params.mtu !== undefined && params.mtu !== null && (!Number.isInteger(params.mtu) || params.mtu < 576 || params.mtu > 1500)) {
      throw new Error('MTU должен быть целым числом от 576 до 1500.')
    }
    if (params.keepaliveSec !== undefined && params.keepaliveSec !== null && (!Number.isInteger(params.keepaliveSec) || params.keepaliveSec < 0 || params.keepaliveSec > 3600)) {
      throw new Error('Keepalive должен быть целым числом от 0 до 3600 секунд.')
    }
    const next = clone(this.s.config)
    const target = next.profiles.find((p) => p.id === profileId)!
    target.awgMtu = params.mtu ?? null
    target.awgKeepaliveSec = params.keepaliveSec ?? null
    this.commit(next, 'Панель · AWG параметры', `AWG «${target.alias ?? target.name}»: MTU/Keepalive`, 'ok', true)
    return {
      ok: true,
      revision: String(this.s.config.revision),
      mtu: target.awgMtu ?? null,
      keepaliveSec: target.awgKeepaliveSec ?? null,
    }
  }
  async setProfilePause(profileId: string, params: ProfilePauseUpdate): Promise<ProfilePauseResponse> {
    await this.latency(120, 240)
    this.requireWrite()
    const profile = this.s.config.profiles.find((p) => p.id === profileId)
    if (!profile) throw new Error('Профиль не найден.')
    const next = clone(this.s.config)
    const target = next.profiles.find((p) => p.id === profileId)!
    target.disabled = Boolean(params.disabled)
    target.enabled = !params.disabled
    target.pausedUntil = params.disabled ? (params.pausedUntil ?? null) : null
    const label = target.alias ?? target.name
    this.commit(next, 'Панель · пауза профиля', params.disabled ? `Пауза профиля «${label}»` : `Возобновлён профиль «${label}»`, 'ok', true)
    return {
      ok: true,
      revision: String(this.s.config.revision),
      disabled: target.disabled,
      pausedUntil: target.pausedUntil ?? null,
    }
  }
  async getExtraSegments(): Promise<ExtraSegmentsResponse> {
    await this.latency(80, 160)
    if (!Array.isArray(this.s.extraSegments)) this.s.extraSegments = seedExtraSegments()
    if (!this.s.tproxyProbe) this.s.tproxyProbe = seedTproxyProbe()
    return {
      segments: clone(this.s.extraSegments),
      tproxy: clone(this.s.tproxyProbe),
    }
  }
  async saveExtraSegments(segments: ExtraLanSegment[]): Promise<SaveExtraSegmentsResponse> {
    await this.latency(150, 280)
    this.requireWrite()
    this.s.extraSegments = clone(segments)
    if (!this.s.tproxyProbe) this.s.tproxyProbe = seedTproxyProbe()
    this.event({
      type: 'apply',
      severity: 'ok',
      object: { kind: 'component', name: 'Дополнительные сегменты LAN' },
      title: `Сохранены дополнительные сегменты (${segments.filter((s) => s.enabled).length} активных)`,
    })
    this.emit('topology')
    return {
      ok: true,
      revision: String(this.s.config.revision),
      segments: clone(this.s.extraSegments),
      tproxy: clone(this.s.tproxyProbe),
    }
  }
  async probeTproxy(): Promise<TproxyProbe> {
    await this.latency(220, 420)
    this.requireWrite()
    const base = this.s.tproxyProbe ?? seedTproxyProbe()
    this.s.tproxyProbe = { ...base, ipRule: base.ipRule ?? true, checkedAt: new Date().toISOString() }
    if (this.s.lanMode) {
      this.s.lanMode.tproxy = clone(this.s.tproxyProbe)
    }
    this.save()
    return clone(this.s.tproxyProbe)
  }
  private clearLanModeTimer() {
    const existing = this.timers.get('lan-mode-trial')
    if (existing !== undefined) {
      window.clearTimeout(existing)
      this.timers.delete('lan-mode-trial')
    }
  }
  private currentLanMode(): LanModeState {
    if (!this.s.lanMode) {
      this.s.lanMode = seedLanModeState()
    }
    const state = this.s.lanMode
    state.tproxy = clone(this.s.tproxyProbe ?? state.tproxy ?? seedTproxyProbe())
    if (state.trial?.pending) {
      const remainingSec = Math.max(0, Math.ceil((Date.parse(state.trial.expiresAt) - Date.now()) / 1000))
      if (remainingSec <= 0) {
        const prev = state.trial.previousMode
        state.mode = prev
        state.configuredMode = prev
        state.trial = null
        this.clearLanModeTimer()
        this.addEvent({
          type: 'rollback',
          severity: 'warn',
          object: { kind: 'component', name: 'Режим LAN' },
          title: 'Пробный режим TPROXY истёк — выполнен автооткат на TCP REDIRECT',
          detail: 'Подтверждение не получено за отведённое время.',
        })
        this.save()
      } else {
        state.trial.remainingSec = remainingSec
      }
    }
    return state
  }
  private resumeLanModeTrial() {
    const state = this.currentLanMode()
    if (!state.trial?.pending) return
    const ms = Math.max(250, Date.parse(state.trial.expiresAt) - Date.now())
    this.clearLanModeTimer()
    const timer = window.setTimeout(() => {
      this.timers.delete('lan-mode-trial')
      const active = this.s.lanMode
      if (!active?.trial?.pending) return
      const prev = active.trial.previousMode
      active.mode = prev
      active.configuredMode = prev
      active.trial = null
      this.event({
        type: 'rollback',
        severity: 'warn',
        object: { kind: 'component', name: 'Режим LAN' },
        title: 'Пробный режим TPROXY истёк — выполнен автооткат на TCP REDIRECT',
        detail: 'Подтверждение не получено за отведённое время.',
      })
      this.emit('config')
      this.emit('runtime')
      this.emit('capabilities')
      this.emit('topology')
    }, ms)
    this.timers.set('lan-mode-trial', timer)
  }
  async getLanMode(): Promise<LanModeState> {
    await this.latency(60, 140)
    return clone(this.currentLanMode())
  }
  async switchLanMode(input: SwitchLanModeInput): Promise<LanModeState> {
    await this.latency(180, 340)
    this.requireWrite()
    const state = this.currentLanMode()
    if (input.mode === 'tproxy' && !state.tproxy.supported) {
      throw new Error('Ядро роутера не поддерживает гибридный TPROXY (проверьте xt_TPROXY и ip rule).')
    }
    if (input.mode === state.mode && !state.trial?.pending) {
      return clone(state)
    }
    this.clearLanModeTimer()
    if (input.mode === 'tproxy') {
      const trialSeconds = Math.max(15, Math.min(300, Math.round(input.trialSeconds ?? 60)))
      const startedMs = Date.now()
      const previousMode = state.configuredMode
      state.mode = 'tproxy'
      state.trial = {
        pending: true,
        targetMode: 'tproxy',
        previousMode,
        startedAt: new Date(startedMs).toISOString(),
        expiresAt: new Date(startedMs + trialSeconds * 1000).toISOString(),
        remainingSec: trialSeconds,
      }
      this.resumeLanModeTrial()
      this.event({
        type: 'trial',
        severity: 'info',
        object: { kind: 'component', name: 'Режим LAN' },
        title: `Запущена проба TPROXY (${trialSeconds} с)`,
        detail: 'Проверьте доступ в интернет и подтвердите переключение; иначе роутер автоматически вернёт TCP REDIRECT.',
      })
    } else {
      state.mode = 'redirect-tcp'
      state.configuredMode = 'redirect-tcp'
      state.trial = null
      this.event({
        type: 'apply',
        severity: 'ok',
        object: { kind: 'component', name: 'Режим LAN' },
        title: 'Перехвату LAN возвращён режим TCP REDIRECT',
      })
    }
    this.emit('config')
    this.emit('runtime')
    this.emit('capabilities')
    this.emit('topology')
    return clone(state)
  }
  async confirmLanMode(): Promise<LanModeState & { revision?: string }> {
    await this.latency(140, 260)
    this.requireWrite()
    const state = this.currentLanMode()
    this.clearLanModeTimer()
    state.configuredMode = state.mode
    state.trial = null
    this.event({
      type: 'apply',
      severity: 'ok',
      object: { kind: 'component', name: 'Режим LAN' },
      title: `Режим ${state.mode === 'tproxy' ? 'Гибридный TPROXY (TCP + UDP)' : 'TCP REDIRECT'} подтверждён`,
      detail: 'Таймер автоотката отключён, настройки сохранены.',
    })
    this.emit('config')
    this.emit('runtime')
    this.emit('capabilities')
    return { ...clone(state), revision: String(this.s.config.revision) }
  }
  async rollbackLanMode(): Promise<LanModeState> {
    await this.latency(140, 260)
    this.requireWrite()
    const state = this.currentLanMode()
    this.clearLanModeTimer()
    const target = state.trial?.previousMode ?? 'redirect-tcp'
    state.mode = target
    state.configuredMode = target
    state.trial = null
    this.event({
      type: 'rollback',
      severity: 'warn',
      object: { kind: 'component', name: 'Режим LAN' },
      title: 'Выполнен откат на TCP REDIRECT',
      detail: 'Пробное переключение TPROXY отменено пользователем.',
    })
    this.emit('config')
    this.emit('runtime')
    this.emit('capabilities')
    this.emit('topology')
    return clone(state)
  }
  async getTasks() {
    return clone(this.s.tasks)
  }
  async getRevisions() {
    await this.latency()
    return clone(this.s.revisions)
  }
  async getGeoSources() {
    await this.latency()
    return clone(this.s.geoSources)
  }
  async updateGeoSource(id: string): Promise<GeoUpdateResult> {
    await this.latency(250, 500)
    this.requireWrite()
    const nowIso = new Date().toISOString()
    const today = nowIso.slice(0, 10)
    const targets = id === '*' ? this.s.geoSources : this.s.geoSources.filter((item) => item.id === id)
    if (!targets.length) throw new Error('Источник геоданных не найден.')
    let updated = 0
    let unchanged = 0
    for (const item of targets) {
      const alreadyCurrent = item.status === 'ready' && item.version === today && !item.lastError
      if (alreadyCurrent) {
        unchanged += 1
      } else {
        updated += 1
        const prevVersion = item.version
        const prevTotal = item.tags || (item.kind === 'geosite' ? 1400 : 245)
        const added = item.kind === 'geosite' ? 18 : 6
        const removed = item.kind === 'geosite' ? 4 : 2
        const total = Math.max(0, prevTotal + added - removed)
        item.status = 'ready'
        item.version = today
        item.tags = total
        item.updatedAt = nowIso
        item.lastDiff = { added, removed, total, prevTotal }
        item.history = [
          {
            at: nowIso,
            fromVersion: prevVersion && prevVersion !== '—' ? prevVersion : undefined,
            toVersion: today,
            added,
            removed,
            total,
            outcome: 'applied' as const,
          },
          ...(item.history ?? []),
        ].slice(0, 10)
        if (!item.sizeBytes || item.sizeBytes <= 0) {
          item.sizeBytes = item.kind === 'geosite' ? 2_293_760 : 5_242_880
          item.sizeKb = Math.round(item.sizeBytes / 1024)
        }
      }
      item.lastCheck = nowIso
      item.lastCheckedAt = nowIso
      item.lastAttemptAt = nowIso
      item.nextUpdateAt = inMin((item.frequency ?? 24) * 60)
      item.error = undefined
      item.lastError = undefined
    }
    this.event({
      type: 'update',
      severity: 'ok',
      object: { kind: 'component', name: 'GeoIP / GeoSite' },
      title: id === '*' ? 'Обновлены все источники геоданных' : `Обновлён источник «${targets[0].name}»`,
    })
    this.emit('runtime')
    this.emit('config', false)
    return { updated, unchanged, failed: 0, reloaded: updated > 0 }
  }
  async saveGeoSource(source: GeoSourceInput) {
    await this.latency(150, 300)
    this.requireWrite()
    const existing = this.s.geoSources.find((item) => item.id === source.id)
    const kind: GeoSource['kind'] = source.asset.toLowerCase().includes('geosite')
      || source.asset.toLowerCase() === 'dlc.dat'
      || source.name.toLowerCase().includes('geosite')
      ? 'geosite'
      : 'geoip'
    if (existing) {
      existing.name = source.name
      existing.repository = source.repository
      existing.asset = source.asset
      existing.auto = source.auto
      existing.frequency = source.frequency
      existing.kind = kind
    } else {
      this.s.geoSources.push({
        id: source.id,
        kind,
        name: source.name,
        repository: source.repository,
        asset: source.asset,
        version: '—',
        sizeKb: 0,
        tags: 0,
        lastCheck: '1970-01-01T00:00:00Z',
        status: 'missing',
        auto: source.auto,
        frequency: source.frequency,
        usedTags: [],
        usedByCount: 0,
      })
    }
    this.emit('config')
    this.emit('runtime', false)
  }
  async deleteGeoSource(id: string) {
    await this.latency(150, 300)
    this.requireWrite()
    this.s.geoSources = this.s.geoSources.filter((item) => item.id !== id)
    this.emit('config')
    this.emit('runtime', false)
  }
  async getSubscriptionStatus() {
    await this.latency()
    return clone(this.s.subs)
  }
  private ensureZapretCatalog(): ZapretStrategyInfo[] {
    if (!Array.isArray(this.s.zapretStrategies) || !this.s.zapretStrategies.length) {
      this.s.zapretStrategies = seedZapretStrategyCatalog()
    }
    return this.s.zapretStrategies
  }
  private ensureZapretLogs(): string[] {
    if (!Array.isArray(this.s.zapretLogs)) {
      this.s.zapretLogs = seedZapretLogs()
    }
    return this.s.zapretLogs
  }
  async getZapretStrategies(): Promise<ZapretStrategiesResponse> {
    await this.latency(70, 150)
    const catalog = this.ensureZapretCatalog()
    const usage = new Map<string, string[]>()
    for (const svc of this.s.config.zapret) {
      if (!svc.enabled) continue
      const list = usage.get(svc.strategyId) ?? []
      list.push(svc.id)
      usage.set(svc.strategyId, list)
    }
    const strategies = catalog.map((item) => ({
      ...clone(item),
      inUseBy: usage.get(item.id) ?? [],
    }))
    return {
      strategies,
      bundledVersion: '1.0.9',
      luaBundleVersion: '2026.11',
      blobCount: 14,
    }
  }
  async validateZapretStrategy(args: string): Promise<ZapretValidateResult> {
    await this.latency(120, 260)
    return validateMockZapretArgs(args)
  }
  async createZapretStrategy(input: ZapretStrategyInput): Promise<ZapretStrategyInfo> {
    await this.latency(160, 300)
    this.requireWrite()
    const catalog = this.ensureZapretCatalog()
    const name = input.name.trim()
    if (!name) throw new Error('Укажите название стратегии.')
    const check = validateMockZapretArgs(input.args)
    if (!check.valid) throw new Error(check.error ?? 'Синтаксическая ошибка аргументов nfqws2.')
    const rawId = (input.id?.trim() || slugifyStrategyId(name))
    if (!/^[a-z0-9][a-z0-9_-]{1,47}$/.test(rawId)) {
      throw new Error('ID стратегии должен содержать 2–48 символов: латинские строчные буквы, цифры, дефис или подчёркивание.')
    }
    if (catalog.some((item) => item.id === rawId)) {
      throw new Error(`Стратегия с ID «${rawId}» уже существует.`)
    }
    const created: ZapretStrategyInfo = {
      id: rawId,
      name,
      description: input.description?.trim() || undefined,
      builtIn: false,
      editable: true,
      services: input.services.length ? [...new Set(input.services)] : ['youtube', 'discord'],
      protos: input.protos?.length ? [...new Set(input.protos)] : ['tcp'],
      requiresConnbytes: Boolean(input.requiresConnbytes),
      args: input.args.trim(),
      inUseBy: [],
      updatedAt: new Date().toISOString(),
    }
    catalog.push(created)
    this.ensureZapretLogs().push(`${new Date().toISOString()} [INFO]  strategy: created custom profile ${created.id} (${check.blocks} blocks)`)
    this.event({
      type: 'zapret',
      severity: 'ok',
      object: { kind: 'zapret', id: created.id, name: created.name },
      title: `Создана пользовательская стратегия Zapret «${created.name}»`,
    })
    this.emit('config')
    this.emit('runtime')
    return clone(created)
  }
  async updateZapretStrategy(id: string, input: ZapretStrategyInput): Promise<ZapretStrategyInfo> {
    await this.latency(160, 300)
    this.requireWrite()
    const catalog = this.ensureZapretCatalog()
    const target = catalog.find((item) => item.id === id)
    if (!target) throw new Error('Стратегия не найдена.')
    if (target.builtIn || !target.editable) {
      throw new Error('Встроенные пресеты нельзя изменять. Клонируйте пресет в пользовательскую стратегию.')
    }
    const name = input.name.trim()
    if (!name) throw new Error('Укажите название стратегии.')
    const check = validateMockZapretArgs(input.args)
    if (!check.valid) throw new Error(check.error ?? 'Синтаксическая ошибка аргументов nfqws2.')
    target.name = name
    target.description = input.description?.trim() || undefined
    target.services = input.services.length ? [...new Set(input.services)] : ['youtube', 'discord']
    target.protos = input.protos?.length ? [...new Set(input.protos)] : ['tcp']
    target.requiresConnbytes = Boolean(input.requiresConnbytes)
    target.args = input.args.trim()
    target.updatedAt = new Date().toISOString()
    this.ensureZapretLogs().push(`${new Date().toISOString()} [INFO]  strategy: updated custom profile ${target.id} (${check.blocks} blocks)`)
    this.event({
      type: 'zapret',
      severity: 'ok',
      object: { kind: 'zapret', id: target.id, name: target.name },
      title: `Обновлена стратегия Zapret «${target.name}»`,
    })
    this.emit('config')
    this.emit('runtime')
    return clone(target)
  }
  async deleteZapretStrategy(id: string): Promise<{ ok?: boolean; deleted?: boolean; id?: string }> {
    await this.latency(140, 260)
    this.requireWrite()
    const catalog = this.ensureZapretCatalog()
    const target = catalog.find((item) => item.id === id)
    if (!target) throw new Error('Стратегия не найдена.')
    if (target.builtIn || !target.editable) {
      throw new Error('Встроенную стратегию нельзя удалить.')
    }
    const usedBy = this.s.config.zapret.filter((svc) => svc.strategyId === id).map((svc) => svc.id)
    if (usedBy.length) {
      throw new Error(`Стратегия используется сервисом: ${usedBy.join(', ')}. Сначала выберите другую стратегию.`)
    }
    this.s.zapretStrategies = catalog.filter((item) => item.id !== id)
    this.ensureZapretLogs().push(`${new Date().toISOString()} [INFO]  strategy: removed custom profile ${id}`)
    this.event({
      type: 'zapret',
      severity: 'info',
      object: { kind: 'zapret', id, name: target.name },
      title: `Удалена пользовательская стратегия «${target.name}»`,
    })
    this.emit('config')
    this.emit('runtime')
    return { ok: true, deleted: true, id }
  }
  async probeZapretDomain(input: ZapretDomainProbeInput): Promise<ZapretDomainProbeResponse> {
    await this.latency(480, 880)
    this.requireWrite()
    const domain = input.domain.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '')
    if (!domain || !domain.includes('.')) {
      throw new Error('Укажите корректный домен (например, youtube.com, discord.com или claude.ai).')
    }
    const catalog = this.ensureZapretCatalog()
    const pool = input.strategyIds?.length
      ? catalog.filter((item) => input.strategyIds!.includes(item.id))
      : catalog
    const includeUdp = Boolean(input.testUdp ?? input.includeUdp)
    const results = buildMockDomainScores(domain, pool, includeUdp, this.s.flags)
    const recommendedId = results.find((r) => r.recommended)?.strategyId
    this.ensureZapretLogs().push(
      `${new Date().toISOString()} [INFO]  probe-domain: ${domain} (q315, ${results.length} strategies, udp=${includeUdp ? 'on' : 'off'}) -> best=${recommendedId ?? 'none'}`,
    )
    this.save()
    return { domain, recommendedId, results }
  }
  async getZapretLogs(lines = 100): Promise<ZapretLogsResponse> {
    await this.latency(80, 180)
    const all = this.ensureZapretLogs()
    const limit = Math.max(10, Math.min(2000, Math.round(lines)))
    const truncated = all.length > limit
    const slice = truncated ? all.slice(all.length - limit) : [...all]
    const sizeBytes = all.reduce((sum, line) => sum + line.length + 1, 0)
    return { lines: slice, truncated, sizeBytes }
  }
  async getClassifiedFlows() {
    await this.latency()
    return seedFlows()
  }
  async getUpdates() {
    await this.latency()
    return clone(this.s.updates)
  }
  async getDaemonStatus() {
    return { version: this.s.systemUpdate.currentVersion, startedAt: this.s.systemUpdateStartedAt }
  }
  async getSystemUpdate() {
    await this.latency(80, 200)
    return clone(this.s.systemUpdate)
  }
  private ensureSystemStorageState(): SystemStorageReport {
    const st = this.s.systemStorage
    const defaults = seedSystemStorage()
    if (st.breakdown.backupsBytes === undefined) st.breakdown.backupsBytes = defaults.breakdown.backupsBytes ?? 0
    if (st.breakdown.otherBytes === undefined) {
      const installMount = st.mounts.find((m) => m.id === 'install')
      const tracked =
        st.breakdown.binaryBytes
        + st.breakdown.rollbackBytes
        + st.breakdown.geoipBytes
        + st.breakdown.dnsBlocklistBytes
        + st.breakdown.revisionsBytes
        + st.breakdown.xrayCoreBytes
        + st.breakdown.logsBytes
        + (st.breakdown.backupsBytes ?? 0)
      st.breakdown.otherBytes = installMount ? Math.max(0, installMount.usedBytes - tracked) : (defaults.breakdown.otherBytes ?? 0)
    }
    if (!st.xrayCore) {
      st.xrayCore = clone(defaults.xrayCore!)
    }
    if (!st.reclaimableByCategory) {
      st.reclaimableByCategory = {
        revisionsBytes: Math.round(st.breakdown.revisionsBytes * 0.85),
        logsBytes: st.breakdown.logsBytes,
        tempBytes: st.breakdown.tempBytes,
        backupsBytes: st.breakdown.backupsBytes ?? 0,
        rollbackBytes: this.s.systemUpdate.rollback.available ? st.breakdown.rollbackBytes : 0,
        xrayCoreBytes: st.xrayCore.managedRedundant ? st.xrayCore.managedArchiveBytes : 0,
      }
    } else if (st.reclaimableByCategory.xrayCoreBytes === undefined) {
      st.reclaimableByCategory.xrayCoreBytes = st.xrayCore.managedRedundant ? st.xrayCore.managedArchiveBytes : 0
    }
    if (!st.autoCleanup) {
      st.autoCleanup = clone(defaults.autoCleanup!)
    }
    st.updateBusy = SYSTEM_UPDATE_ACTIVE_STATES.includes(this.s.systemUpdate.state)
    st.rollbackAvailable = this.s.systemUpdate.rollback.available
    if (!st.rollbackAvailable) {
      st.breakdown.rollbackBytes = 0
      st.reclaimableByCategory.rollbackBytes = 0
    } else {
      st.reclaimableByCategory.rollbackBytes = st.breakdown.rollbackBytes
    }
    st.reclaimableByCategory.xrayCoreBytes = st.xrayCore.managedRedundant ? st.xrayCore.managedArchiveBytes : 0
    const r = st.reclaimableByCategory
    st.safeReclaimableBytes = r.revisionsBytes + r.logsBytes + r.tempBytes + r.backupsBytes + (r.xrayCoreBytes ?? 0)
    st.reclaimableBytes = r.rollbackBytes + st.safeReclaimableBytes
    return st
  }
  async getSystemStorage(): Promise<SystemStorageReport> {
    await this.latency(80, 200)
    return clone(this.ensureSystemStorageState())
  }
  async cleanupSystemStorage(req: StorageCleanupRequest): Promise<StorageCleanupResult> {
    await this.latency(180, 360)
    this.requireWrite()
    if (SYSTEM_UPDATE_ACTIVE_STATES.includes(this.s.systemUpdate.state)) {
      throw new Error('Очистка недоступна во время обновления RouteHub.')
    }
    const st = this.ensureSystemStorageState()
    const r: StorageReclaimableBreakdown = st.reclaimableByCategory!
    let freedInstall = 0
    let freedTmp = 0
    const pruneRevisions = Boolean(req.pruneRevisions || req.allSafe)
    const cleanLogs = Boolean(req.cleanLogs || req.allSafe)
    const cleanTemp = Boolean(req.cleanTemp || req.allSafe)
    const cleanBackups = Boolean(req.cleanBackups || req.allSafe)
    const discardManagedXray = Boolean(req.discardManagedXray || (req.allSafe && st.xrayCore?.managedRedundant))
    if (req.discardRollback && this.s.systemUpdate.rollback.available) {
      freedInstall += st.breakdown.rollbackBytes
      st.breakdown.rollbackBytes = 0
      r.rollbackBytes = 0
      st.rollbackAvailable = false
      this.s.systemUpdate.rollback = { available: false, version: null, backedUpAt: null }
    }
    if (discardManagedXray && st.xrayCore && (st.xrayCore.managedArchiveBytes > 0 || st.xrayCore.managedTmpBytes > 0)) {
      if (st.xrayCore.managedArchiveBytes > 0) {
        freedInstall += st.xrayCore.managedArchiveBytes
        st.breakdown.xrayCoreBytes = Math.max(0, st.breakdown.xrayCoreBytes - st.xrayCore.managedArchiveBytes)
      }
      if (st.xrayCore.managedTmpBytes > 0) {
        freedTmp += st.xrayCore.managedTmpBytes
        st.breakdown.tempBytes = Math.max(0, st.breakdown.tempBytes - st.xrayCore.managedTmpBytes)
      }
      st.xrayCore = {
        ...st.xrayCore,
        managedVersion: null,
        managedActive: false,
        managedArchiveBytes: 0,
        managedTmpBytes: 0,
        managedRedundant: false,
      }
      r.xrayCoreBytes = 0
    }
    if (pruneRevisions && r.revisionsBytes > 0) {
      freedInstall += r.revisionsBytes
      st.breakdown.revisionsBytes = Math.max(0, st.breakdown.revisionsBytes - r.revisionsBytes)
      r.revisionsBytes = 0
    }
    if (cleanLogs && r.logsBytes > 0) {
      freedInstall += r.logsBytes
      st.breakdown.logsBytes = Math.max(0, st.breakdown.logsBytes - r.logsBytes)
      r.logsBytes = 0
    }
    if (cleanTemp && r.tempBytes > 0) {
      freedTmp += r.tempBytes
      st.breakdown.tempBytes = Math.max(0, st.breakdown.tempBytes - r.tempBytes)
      r.tempBytes = 0
    }
    if (cleanBackups && r.backupsBytes > 0) {
      freedInstall += r.backupsBytes
      st.breakdown.backupsBytes = Math.max(0, (st.breakdown.backupsBytes ?? 0) - r.backupsBytes)
      r.backupsBytes = 0
    }
    const installMount = st.mounts.find((m) => m.id === 'install')
    if (installMount && freedInstall > 0) {
      installMount.usedBytes = Math.max(0, installMount.usedBytes - freedInstall)
      installMount.availableBytes = Math.min(installMount.totalBytes, installMount.availableBytes + freedInstall)
    }
    const tmpMount = st.mounts.find((m) => m.id === 'tmp')
    if (tmpMount && freedTmp > 0) {
      tmpMount.usedBytes = Math.max(0, tmpMount.usedBytes - freedTmp)
      tmpMount.availableBytes = Math.min(tmpMount.totalBytes, tmpMount.availableBytes + freedTmp)
    }
    const freedBytes = freedInstall + freedTmp
    const normalized = this.ensureSystemStorageState()
    this.event({
      type: 'storage',
      severity: 'info',
      object: { kind: 'component', name: 'Хранилище' },
      title: 'Очистка хранилища завершена',
      detail: `Освобождено ${(freedBytes / (1024 * 1024)).toFixed(1)} МБ.`,
    })
    this.emit('system-storage')
    this.emit('runtime', false)
    return { freedBytes, storage: clone(normalized) }
  }
  async updateStorageSettings(req: StorageSettingsRequest): Promise<SystemStorageReport> {
    await this.latency(120, 240)
    this.requireWrite()
    const st = this.ensureSystemStorageState()
    const current = st.autoCleanup!
    const intervalHours =
      typeof req.intervalHours === 'number' && Number.isFinite(req.intervalHours) && req.intervalHours >= 1
        ? Math.round(req.intervalHours)
        : current.intervalHours
    st.autoCleanup = {
      ...current,
      enabled: req.enabled,
      intervalHours,
      nextRunAt: req.enabled ? inMin(intervalHours * 60) : null,
      lastError: null,
    }
    this.event({
      type: 'storage',
      severity: 'info',
      object: { kind: 'component', name: 'Хранилище' },
      title: req.enabled ? `Автоочистка включена (каждые ${intervalHours} ч)` : 'Автоочистка отключена',
    })
    this.emit('system-storage')
    return clone(this.ensureSystemStorageState())
  }
  async refreshDnsBlocklist(): Promise<DnsState> {
    await this.latency(250, 500)
    this.requireWrite()
    const policy = this.s.config.dns.find((item) => item.managed) ?? this.s.config.dns[0]
    const nowIso = new Date().toISOString()
    const nextIso = inMin(60 * 24)
    const entries = 177_587 + Math.floor(Math.random() * 140)
    const sizeBytes = 3_420_160 + Math.floor(Math.random() * 8_192)
    if (policy && this.s.runtime.dns[policy.id]) {
      this.s.runtime.dns[policy.id].blocklist = {
        entries,
        sampleBlocked: true,
        updatedAt: nowIso,
        nextRefreshAt: nextIso,
        sizeBytes,
        refreshing: false,
      }
    }
    this.event({
      type: 'dns',
      severity: 'ok',
      object: { kind: 'dns', id: policy?.id, name: policy?.name ?? 'DNS' },
      title: 'Список блокировки DNS обновлён',
      detail: `${entries.toLocaleString('ru-RU')} записей.`,
    })
    this.emit('runtime')
    return {
      protocol: policy?.primary.protocol === 'udp' ? 'plain' : (policy?.primary.protocol ?? 'doh'),
      primary: policy?.primary.address ?? '',
      secondary: policy?.fallback?.address ?? '',
      directUpstream: policy?.directUpstream ?? '',
      directStatus: policy ? this.s.runtime.dns[policy.id]?.directStatus ?? undefined : undefined,
      cache: policy?.cache ?? true,
      adblock: policy?.filteringEnabled ?? Boolean(policy?.blocklists.length),
      lan: policy?.lan,
      lists: policy?.blocklists ?? [],
      exceptions: policy?.exceptions ?? [],
      rewrites: policy?.rewrites ?? [],
      viaVpn: policy?.viaVpn,
      fallbackDirect: policy?.fallbackDirect,
      vpnFallbackCount: policy ? this.s.runtime.dns[policy.id]?.vpnFallbackCount : undefined,
      enabled: policy?.managed ?? true,
      blocklistEntries: entries,
      sampleBlocked: true,
      blocklistUpdatedAt: nowIso,
      blocklistNextRefreshAt: nextIso,
      blocklistSizeBytes: sizeBytes,
      blocklistRefreshing: false,
    }
  }

  /* ───────────── apply ───────────── */

  async previewApply(draft: Config, baseRevision: number): Promise<ApplyPlan> {
    await this.latency(300, 600)
    return this.buildApplyPlan(draft, baseRevision)
  }

  private buildApplyPlan(draft: Config, baseRevision: number): ApplyPlan {
    const base = this.s.config
    const changes = diffConfig(base, draft)
    const ctx = this.ctx()
    const errors: string[] = []
    const warnings: ApplyPlan['warnings'] = []
    errors.push(...dnsAddressErrors(base, draft))

    if (baseRevision !== base.revision)
      warnings.push({ level: 'warn', text: `Черновик основан на r${baseRevision}, на роутере уже r${base.revision}. При применении потребуется перенести правки.` })

    for (const p of draft.policies) {
      if (policyChain(draft, p.id).cycle) errors.push(`Политика «${p.name}»: циклическая ссылка на родителя`)
      for (const r of p.rules) if (!r.matches.length) errors.push(`Правило «${r.name}» в «${p.name}»: нет ни одного условия`)
      for (const r of p.rules)
        if (r.action.kind === 'vpn' && r.action.target.type === 'profile') {
          const pid = r.action.target.profileId
          const pr = draft.profiles.find((x) => x.id === pid)
          if (!pr) errors.push(`Правило «${r.name}» ссылается на удалённый профиль`)
          else if (!pr.enabled) warnings.push({ level: 'warn', text: `Правило «${r.name}» ведёт на отключённый профиль «${pr.alias ?? pr.name}» — новые соединения будут приостановлены` })
        }
    }
    for (const dp of draft.devicePolicies) {
      const d = ctx.topology.devices.find((x) => x.id === dp.deviceId)
      if (d && d.binding !== 'confirmed' && dp.mode !== 'inherit-actual')
        warnings.push({ level: 'warn', text: `«${dp.alias ?? d.hostname}»: привязка IPv4 не подтверждена — личная политика начнёт действовать после подтверждения` })
    }
    for (const g of draft.exitGroups)
      if (g.autoInclude?.includeFuture) warnings.push({ level: 'warn', text: `Группа «${g.name}» будет автоматически включать будущие узлы подписки (${g.autoInclude.filter})` })

    // Saved checks: live vs draft
    const draftCtx = this.ctx(draft)
    const checks: CheckComparison[] = draft.checks.map((chk) => {
      const q: TraceQuery = { source: chk.source, target: chk.target, proto: chk.proto, port: chk.port }
      const live = evaluate(ctx, q)
      const next = evaluate(draftCtx, q)
      const ok = next.configured.kind === chk.expect
      const changed = live.configuredLabel !== next.configuredLabel
      return {
        checkId: chk.id, name: chk.name, required: chk.required, live: live.configuredLabel, draft: next.configuredLabel, ok,
        message: ok ? (changed ? 'Путь изменится, ожидание выполняется' : 'Без изменений') : `Ожидается «${KIND_RU[chk.expect]}», получится «${next.configuredLabel}»`,
      }
    })
    checks
      .filter((c) => !c.ok)
      .forEach((c) =>
        c.required
          ? errors.push(`Обязательная проверка «${c.name}» не проходит: ${c.message}`)
          : warnings.push({ level: 'warn', text: `Проверка «${c.name}»: ${c.message}` }),
      )

    // Affected scope
    const segs = new Set<string>()
    const devs = new Set<string>()
    const profiles = new Set<string>()
    let rules = 0
    for (const ch of changes) {
      if (ch.collection === 'policies') {
        const p = draft.policies.find((x) => x.id === ch.id) ?? base.policies.find((x) => x.id === ch.id)!
        const bp = base.policies.find((x) => x.id === ch.id)
        // Rules touched, by id: added, removed, edited, or switched off/on for this scope only.
        const before = new Map((bp?.rules ?? []).map((r) => [r.id, JSON.stringify(r)]))
        const after = new Map((draft.policies.find((x) => x.id === ch.id)?.rules ?? []).map((r) => [r.id, JSON.stringify(r)]))
        for (const id of new Set([...before.keys(), ...after.keys()])) if (before.get(id) !== after.get(id)) rules++
        const offBefore = new Set(bp?.disabledParentRuleIds ?? [])
        const offAfter = new Set(draft.policies.find((x) => x.id === ch.id)?.disabledParentRuleIds ?? [])
        for (const id of new Set([...offBefore, ...offAfter])) if (offBefore.has(id) !== offAfter.has(id)) rules++
        // who uses this policy?
        for (const sp of draft.segmentPolicies) if (policyChain(draft, sp.policyId).chain.some((x) => x.id === p.id)) segs.add(segName(ctx, sp.segmentId))
        for (const dp of draft.devicePolicies)
          if ([dp.policyId, dp.sourcePolicyId].some((id) => id && policyChain(draft, id).chain.some((x) => x.id === p.id))) devs.add(devName(ctx, draft, dp.deviceId))
        for (const g of draft.deviceGroups) if (g.policyId === p.id) g.deviceIds.forEach((id) => devs.add(devName(ctx, draft, id)))
      }
      if (ch.collection === 'devicePolicies') devs.add(devName(ctx, draft, ch.id))
      if (ch.collection === 'segmentPolicies') segs.add(segName(ctx, ch.id))
      if (ch.collection === 'profiles') profiles.add(ch.label)
    }
    const restarts: string[] = []
    if (changes.some((c) => c.collection === 'profiles' && c.fields?.some((f) => f === 'adapter' || f === 'enabled'))) restarts.push('Ядро: перезагрузка конфигурации Xray / sing-box (≈2 с, активные TCP-сессии переподключатся)')
    if (changes.some((c) => c.collection === 'zapret')) restarts.push('Zapret: перезапуск очереди nfqws (≈1 с)')
    if (changes.some((c) => c.collection === 'dns')) restarts.push('DNS: перезапуск локального резолвера RouteHub (кэш будет сброшен)')

    const devOnly = changes.length > 0 && changes.every((c) => c.collection === 'devicePolicies' || (c.collection === 'policies' && draft.policies.find((p) => p.id === c.id)?.kind === 'device'))
    const devIds = new Set<string>()
    if (devOnly)
      for (const c of changes) {
        if (c.collection === 'devicePolicies') devIds.add(c.id)
        else draft.devicePolicies.filter((dp) => dp.policyId === c.id).forEach((dp) => devIds.add(dp.deviceId))
      }
    const sole = devIds.size === 1 ? [...devIds][0] : undefined

    return {
      baseRevision,
      changes,
      affected: { segments: [...segs], devices: [...devs], rules, profiles: [...profiles] },
      restarts,
      warnings,
      checks,
      errors,
      trial: sole
        ? { available: true, suggestedScope: { deviceId: sole, label: devName(ctx, draft, sole) } }
        : { available: false, reason: 'Пробное применение доступно, когда изменения затрагивают одно устройство.' },
    }
  }

  async saveSettings(config: Config, baseRevision: number): Promise<Config> {
    const candidate = clone(config)
    await this.latency(160, 300)

    const save = () => {
      // A second tab may have saved since this tab last processed storage events.
      if (this.storedState !== localStorage.getItem(STORAGE_KEY)) this.s = this.load()
      if (this.s.flags.link === 'offline') throw new Error(OFFLINE_ERROR)
      this.requireWrite()
      if (baseRevision !== this.s.config.revision) {
        throw new Error('Конфигурация уже изменилась. Обновите настройки и повторите действие.')
      }
      this.requireConfigIdle()

      const { changes, errors } = this.buildApplyPlan(candidate, baseRevision)
      if (!changes.length) return clone(this.s.config)
      if (errors.length) throw new Error(errors.join(' '))
      if (this.s.flags.applyFails) throw new Error('Сбой при применении настроек. Прежняя конфигурация сохранена.')

      this.commit(candidate, 'Панель · эта вкладка', summarize(changes), 'ok', true)
      return clone(this.s.config)
    }

    // Serialize the revision check and commit across tabs where Web Locks are available.
    const locks = globalThis.navigator?.locks
    return locks ? locks.request(STORAGE_KEY, save) : save()
  }

  async apply(draft: Config, baseRevision: number, opts: Parameters<RouteHubApi['apply']>[2]): Promise<ApplyResult> {
    await this.latency(200, 400)
    this.requireWrite()
    if (baseRevision !== this.s.config.revision) {
      const last = this.s.revisions[0]
      return { ok: false, conflict: { serverRevision: this.s.config.revision, theirChanges: diffConfig(this.baseOf(baseRevision), this.s.config), by: last.by, at: last.at } }
    }
    this.requireConfigIdle()
    const invalidDns = dnsAddressErrors(this.s.config, draft)
    if (invalidDns.length) throw new Error(invalidDns.join(' '))
    const prev = clone(this.s.config)
    const changes = diffConfig(prev, draft)
    const rev = this.nextRev()
    const trial = opts.mode === 'trial'
    const dev = trial ? devName(this.ctx(), draft, opts.deviceId) : ''
    const steps = [
      'Проверка конфигурации и ресурсов',
      `Резервная копия r${prev.revision}`,
      'Компиляция итоговой политики',
      trial ? `Применение только для «${dev}»` : 'Применение на роутере',
      'Проверка доступа к панели',
      'Контрольный трафик (обязательные проверки)',
      ...(trial ? ['Ожидание подтверждения'] : []),
    ]
    const task = this.startTask(trial ? 'trial' : 'apply', trial ? `Пробное применение · ${dev}` : `Применение r${rev}`, trial ? dev : `${changes.length} изм.`, steps)

    let revisionChanged = false
    void this.runSteps(task, async (i) => {
      if (i === 3) {
        if (this.s.config.revision !== baseRevision) {
          revisionChanged = true
          throw new Error('Конфигурация изменилась во время применения. Повторите действие для актуальной ревизии.')
        }
        if (this.s.flags.applyFails) {
          task.steps[3].detail = 'Xray: «failed to listen on 127.0.0.1:10808: address in use»'
          throw new Error('Ошибка при применении')
        }
        this.setConfig({ ...clone(draft), revision: rev })
        this.emit('config')
      }
      if (trial && i === 6) {
        const seconds = (opts as { seconds: number }).seconds
        this.s.trialPrev = prev
        this.s.runtime.trial = { taskId: task.id, scope: dev, revision: rev, expiresAt: new Date(Date.now() + seconds * 1000).toISOString(), totalSec: seconds }
        task.steps[6].detail = `Сервер вернёт r${prev.revision} через ${seconds} с без подтверждения — даже если вкладка закрыта`
        this.emit('runtime')
        this.armTrial()
        return 'hold'
      }
      return 'next'
    }).then((res) => {
      if (res === 'error' && !revisionChanged) {
        // automatic restore of the previous working config
        this.s.config = prev
        this.s.runtime.loadedRevision = prev.revision
        task.state = 'restored'
        task.summary = `Восстановлена r${prev.revision}; откат проверен контрольным трафиком`
        task.steps.push({ label: `Восстановление r${prev.revision}`, state: 'done', detail: 'Конфигурация восстановлена, доступ к панели и контрольный трафик проверены' })
        this.pushRevision(rev, 'Применение отклонено при запуске ядра', 'rolled-back', changes.length)
        this.event({ type: 'rollback', severity: 'error', object: { kind: 'revision', name: `r${rev}` }, title: `Ошибка применения r${rev} — восстановлена r${prev.revision}`, detail: task.steps[3].detail })
        this.emit('tasks')
        this.emit('config')
        return
      }
      if (res === 'done' && !trial) {
        this.s.runtime.lastApply = { revision: rev, at: new Date().toISOString(), result: 'ok' }
        this.pushRevision(rev, summarize(changes), 'ok', changes.length)
        this.event({ type: 'apply', severity: 'ok', object: { kind: 'revision', name: `r${rev}` }, title: `Применена ревизия r${rev}`, detail: summarize(changes) })
        task.summary = 'Конфигурация применена и проверена контрольным трафиком'
        this.emit('tasks')
      }
    })
    return { ok: true, task: clone(task) }
  }

  private baseOf(rev: number): Config {
    return this.s.snapshots[rev] ?? this.s.config
  }

  private armTrial() {
    const t = this.s.runtime.trial
    if (!t) return
    const ms = Math.max(0, new Date(t.expiresAt).getTime() - Date.now())
    clearTimeout(this.timers.get('trial'))
    this.timers.set('trial', window.setTimeout(() => this.endTrial('timeout'), ms))
  }
  private resumeTrial() {
    if (this.s.runtime.trial) this.armTrial()
  }
  /** Ends a trial by restoring the previous revision: on timeout, or because the user chose to go back. */
  private endTrial(why: 'timeout' | 'user') {
    const t = this.s.runtime.trial
    if (!t || !this.s.trialPrev) return
    const prev = this.s.trialPrev
    clearTimeout(this.timers.get('trial'))
    this.s.config = prev
    this.s.runtime.loadedRevision = prev.revision
    this.s.runtime.trial = null
    this.s.trialPrev = null
    const timeout = why === 'timeout'
    const task = this.s.tasks.find((x) => x.id === t.taskId)
    if (task) {
      task.state = 'restored'
      task.finishedAt = new Date().toISOString()
      task.steps[6] = timeout
        ? { label: 'Ожидание подтверждения', state: 'error', detail: `Время истекло (${t.totalSec} с)` }
        : { label: 'Ожидание подтверждения', state: 'skipped', detail: 'Вы выбрали вернуть прежнюю конфигурацию' }
      task.steps.push({ label: `Восстановление r${prev.revision}`, state: 'done', detail: 'Выполнено сервером' })
      task.summary = timeout ? `Подтверждение не получено — восстановлена r${prev.revision}` : `Возвращена r${prev.revision} по вашему выбору`
    }
    this.pushRevision(t.revision, `Пробное применение на ${t.scope} (${timeout ? 'истекло' : 'отменено'})`, timeout ? 'trial-expired' : 'trial-cancelled', 1)
    this.event(
      timeout
        ? { type: 'trial', severity: 'warn', object: { kind: 'device', name: t.scope }, title: `Пробное применение истекло — восстановлена r${prev.revision}`, detail: `Подтверждение не получено за ${t.totalSec} с. Сервер вернул прежнюю конфигурацию.` }
        : { type: 'trial', severity: 'info', object: { kind: 'device', name: t.scope }, title: `Пробное применение отменено — восстановлена r${prev.revision}`, detail: 'Прежняя конфигурация возвращена по запросу из панели.' },
    )
    this.emit('tasks')
    this.emit('config')
    this.emit('runtime')
  }

  async confirmTrial(taskId: string) {
    await this.latency()
    this.requireWrite()
    const t = this.s.runtime.trial
    if (!t || t.taskId !== taskId) throw new Error('Пробное применение уже завершено')
    clearTimeout(this.timers.get('trial'))
    this.s.runtime.trial = null
    this.s.trialPrev = null
    this.s.runtime.lastApply = { revision: t.revision, at: new Date().toISOString(), result: 'ok' }
    const task = this.s.tasks.find((x) => x.id === taskId)
    if (task) {
      task.state = 'done'
      task.finishedAt = new Date().toISOString()
      task.steps[6] = { label: 'Ожидание подтверждения', state: 'done', detail: 'Подтверждено' }
      task.summary = `r${t.revision} сохранена как действующая`
    }
    this.pushRevision(t.revision, `Пробное применение на ${t.scope} подтверждено`, 'trial-confirmed', 1)
    this.event({ type: 'trial', severity: 'ok', object: { kind: 'device', name: t.scope }, title: `Пробное применение подтверждено — r${t.revision} действует` })
    this.emit('tasks')
    this.emit('runtime')
  }

  async rollbackTrial(taskId: string) {
    await this.latency()
    const t = this.s.runtime.trial
    if (!t || t.taskId !== taskId) return
    this.endTrial('user')
  }

  async rollbackTo(revision: number): Promise<Task> {
    await this.latency()
    this.requireWrite()
    this.requireConfigIdle()
    const snap = this.s.snapshots[revision]
    if (!snap) throw new Error(`Копия r${revision} не хранится на роутере (хранятся последние 25 ревизий с копиями)`)
    const task = this.startTask('rollback', `Возврат к r${revision}`, `r${this.s.config.revision} → r${revision}`, [
      'Проверка целостности копии', 'Сверка ссылок и совместимости', 'Применение', 'Контрольный трафик',
    ])
    void this.runSteps(task, async () => 'next').then((res) => {
      if (res !== 'done') return
      const next = this.nextRev()
      this.setConfig({ ...clone(snap), revision: next })
      this.pushRevision(next, `Возврат к содержимому r${revision}`, 'ok', 0)
      this.event({ type: 'restore', severity: 'ok', object: { kind: 'revision', name: `r${revision}` }, title: `Восстановлено содержимое r${revision} как r${next}` })
      task.summary = `Действует r${next} (= r${revision})`
      this.emit('config')
    })
    return clone(task)
  }

  private nextRev(): number {
    return Math.max(this.s.config.revision, ...this.s.revisions.map((r) => r.revision)) + 1
  }

  private commit(c: Config, by: string, summary: string, result: Revision['result'], applyNow = false) {
    const next = this.nextRev()
    const n = diffConfig(this.s.config, c).length
    const previous = this.s
    this.s = { ...previous, runtime: { ...previous.runtime }, snapshots: { ...previous.snapshots }, revisions: [...previous.revisions], events: [...previous.events] }
    try {
      this.setConfig({ ...c, revision: next })
      if (applyNow) this.s.runtime.lastApply = { revision: next, at: new Date().toISOString(), result: 'ok' }
      this.pushRevision(next, summary, result, n, by)
      this.addEvent({ type: 'apply', severity: applyNow ? 'ok' : 'info', object: { kind: 'revision', name: `r${next}` }, title: `${applyNow ? 'Применена' : 'Сохранена'} ревизия r${next}`, detail: `${by}: ${summary}` })
      this.save()
    } catch (error) {
      this.s = previous
      throw error
    }
    this.emit('events', false)
    this.emit('config', false)
    if (applyNow) this.emit('runtime', false)
  }

  /** Every config the daemon loads is snapshotted by revision (rollback + conflict diffs). */
  private setConfig(c: Config) {
    this.s.config = c
    this.s.runtime.loadedRevision = c.revision
    this.s.snapshots[c.revision] = clone(c)
    const keep = Object.keys(this.s.snapshots).map(Number).sort((a, b) => b - a).slice(0, 25)
    for (const k of Object.keys(this.s.snapshots)) if (!keep.includes(Number(k))) delete this.s.snapshots[Number(k)]
  }

  private pushRevision(revision: number, summary: string, result: Revision['result'], changes: number, by = 'Панель · эта вкладка') {
    this.s.revisions.unshift({ revision, at: new Date().toISOString(), by, summary, result, changes })
  }

  /* ───────────── diagnostics ───────────── */

  async evaluate(query: TraceQuery, config?: Config) {
    await this.latency(150, 300)
    return evaluate(this.ctx(config), query)
  }

  async realTest(query: TraceQuery): Promise<Task> {
    await this.latency()
    const tr = evaluate(this.ctx(), query)
    const f = this.s.flags
    const task = this.startTask('real-test', `Реальный запрос · ${query.target}`, tr.effective.label, ['DNS', 'Соединение', 'TLS', 'Ответ приложения'])
    const ms = [12 + rnd(20), 30 + rnd(60), 40 + rnd(80), 60 + rnd(140)]
    const isYtMedia = /googlevideo|youtubei/.test(query.target)
    void this.runSteps(task, async (i) => {
      task.steps[i].detail = `${ms[i]} мс`
      if (tr.effective.suspended && i === 1) {
        task.steps[i].detail = 'Новые соединения по этой группе приостановлены'
        throw new Error('suspended')
      }
      if (tr.configured.kind === 'block' && i === 1) {
        task.steps[i].detail = 'Заблокировано правилом'
        throw new Error('blocked')
      }
      if (i === 3 && isYtMedia && tr.configured.kind === 'zapret' && f.zapretYtPartial) {
        task.steps[i].detail = 'TLS прошёл, ответ не получен за 10 с (DPI сбрасывает поток)'
        throw new Error('app')
      }
      return 'next'
    }).then(() => {
      task.result = {
        target: query.target,
        exitLabel: tr.effective.label,
        stages: task.steps.map((s, i) => ({ stage: (['dns', 'connect', 'tls', 'app'] as const)[i], label: s.label, state: s.state === 'done' ? 'ok' : s.state === 'error' ? 'fail' : 'skipped', ms: s.state === 'done' ? ms[i] : undefined, detail: s.detail })),
        totalMs: task.state === 'done' ? ms.reduce((a, b) => a + b, 0) : undefined,
        observedFrom: 'router',
        note: 'Запрос выполнен с роутера через выбранный выход. Это подтверждает путь роутера; проверка со стороны клиента требует контрольного клиента в этой сети.',
      }
      this.emit('tasks')
    })
    return clone(task)
  }

  async observeConnections(seconds: number) {
    await this.latency(400, 800)
    return { seconds, finishedAt: new Date().toISOString(), limited: false, rows: [
      { id: 'c1', deviceId: 'd-mbp', dst: 'chatgpt.com:443', proto: 'tcp' as const, exit: 'VPN · NL Amsterdam', rule: 'ChatGPT и Claude', stalePolicy: false, bytes: 482_113 },
      { id: 'c2', deviceId: 'd-pc', dst: '155.133.252.37:27031', proto: 'udp' as const, exit: 'Напрямую · Ростелеком', rule: 'Пресет «Counter‑Strike 2»', stalePolicy: false, bytes: 3_201_442 },
      { id: 'c3', deviceId: 'd-tv', dst: 'nflxvideo.net:443', proto: 'tcp' as const, exit: 'VPN · DE Frankfurt', rule: 'Фиксированный выход', stalePolicy: false, bytes: 88_120_331 },
      { id: 'c4', deviceId: 'd-pixel', dst: 'portal.work-example.ru:443', proto: 'tcp' as const, exit: 'VPN · Офис AWG', rule: 'Рабочий портал', stalePolicy: true, bytes: 120_554 },
      { id: 'c5', deviceId: 'd-mbp', dst: 'online.sberbank.ru:443', proto: 'tcp' as const, exit: 'Напрямую · Ростелеком', rule: 'Банки напрямую', stalePolicy: false, bytes: 51_092 },
    ] }
  }

  async buildSupportReport() {
    await this.latency(500, 900)
    const caps = seedCapabilities()
    return {
      redactedCount: 23,
      sizeKb: 41,
      sections: [
        { title: 'Версии', lines: [{ key: 'Модель', value: caps.device.model }, { key: 'Прошивка', value: caps.device.firmware }, { key: 'RouteHub', value: `${caps.routehub.version} (${caps.routehub.build})` }, { key: 'Xray', value: '25.9.11' }, { key: 'sing-box', value: '1.13.2' }] },
        { title: 'Возможности', lines: [{ key: 'Перехват', value: caps.interception.label }, { key: 'IPv4 UDP', value: 'частично (TPROXY, SOCKS5)' }, { key: 'IPv6', value: 'не испытано' }] },
        { title: 'Профили', lines: [{ key: 'NL Amsterdam', value: 'vless://••••@••••:443 (uuid, sni, pbk скрыты)', redacted: true }, { key: 'Офис AWG', value: 'PrivateKey ••••, Endpoint ••••', redacted: true }, { key: 'Подписка VPNBox', value: 'https://sub.vpnbox.example/••••', redacted: true }] },
        { title: 'Устройства', lines: [{ key: 'Pixel‑8', value: 'MAC ••:••:••:••:10:8f · 10.10.0.••', redacted: true }, { key: 'MacBook‑Pro', value: 'MAC ••:••:••:••:aa:01 · 192.168.1.••', redacted: true }] },
        { title: 'Ошибки за 24 ч', lines: [{ key: 'set-cdn', value: 'HTTP 503 при обновлении' }, { key: 'geoip', value: 'подпись не прошла проверку' }] },
        { title: 'Измерения', lines: [{ key: 'NL Amsterdam', value: 'HTTPS 84 мс, 5/5' }, { key: 'NL Rotterdam', value: 'HTTPS 212 мс, 4/5' }] },
      ],
    }
  }

  /* ───────────── imports ───────────── */

  async previewRuleImport(text: string, targetPolicyId: string, config: Config): Promise<RuleImportPreview> {
    await this.latency(250, 500)
    const policy = config.policies.find((p) => p.id === targetPolicyId)
    const existing = new Set(policy?.rules.flatMap((r) => r.matches.map((m) => `${m.type}:${m.value}`)) ?? [])
    const seen = new Set<string>()
    const lines = text.split(/\r?\n/)
    const isV2fly = lines.some((l) => /^(full|domain|keyword|regexp|include):/.test(l.trim()))
    const isClash = lines.some((l) => /^(DOMAIN|DOMAIN-SUFFIX|IP-CIDR)/.test(l.trim()))
    const rows: RuleImportRow[] = []
    lines.forEach((raw, i) => {
      const l = raw.trim()
      if (!l || l.startsWith('#') || l.startsWith('//')) return
      let match: RuleImportRow['match']
      let reason: string | undefined
      const m = l.match(/^(full|domain|keyword|regexp|include):(.+)$/)
      const cl = l.match(/^(DOMAIN|DOMAIN-SUFFIX|IP-CIDR6?|DOMAIN-KEYWORD),([^,]+)/)
      if (m) {
        if (m[1] === 'full') match = { type: 'domain', value: m[2] }
        else if (m[1] === 'domain') match = { type: 'suffix', value: m[2] }
        else if (m[1] === 'include') reason = `include:${m[2]} — нужен развёрнутый локальный набор: загрузите «${m[2]}» как отдельный набор и сошлитесь на него`
        else reason = `Тип «${m[1]}» не поддерживается компилятором RouteHub`
      } else if (cl) {
        if (cl[1] === 'DOMAIN') match = { type: 'domain', value: cl[2] }
        else if (cl[1] === 'DOMAIN-SUFFIX') match = { type: 'suffix', value: cl[2] }
        else if (cl[1].startsWith('IP-CIDR')) match = { type: 'cidr', value: cl[2] }
        else reason = 'DOMAIN-KEYWORD не поддерживается'
      } else if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(l) || /^[0-9a-f:]+\/\d{1,3}$/i.test(l)) match = { type: 'cidr', value: l }
      else if (isIp(l)) match = { type: 'ip', value: l }
      else if (/^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(l)) match = { type: 'suffix', value: l.replace(/^\*\./, '').toLowerCase() }
      else reason = 'Не распознано: ожидается домен, IP или CIDR'

      if (!match) return rows.push({ line: i + 1, raw, status: 'skip', reason })
      const key = `${match.type}:${match.value}`
      if (existing.has(key)) return rows.push({ line: i + 1, raw, status: 'duplicate', match, reason: `Уже есть в «${policy?.name}»` })
      if (seen.has(key)) return rows.push({ line: i + 1, raw, status: 'duplicate', match, reason: 'Повтор внутри импорта' })
      seen.add(key)
      rows.push({ line: i + 1, raw, status: 'add', match })
    })
    return {
      format: isV2fly ? 'v2fly domain-list-community' : isClash ? 'Clash (подмножество)' : 'Текст: домены / IP / CIDR',
      detected: isV2fly ? 'v2fly' : isClash ? 'clash' : 'txt',
      rows,
      targetPolicyId,
      limits: { maxLines: 50_000, maxBytes: 4 * 1024 * 1024 },
    }
  }

  async previewProfileImport(text: string): Promise<ProfileImportCandidate[]> {
    await this.latency(300, 600)
    const out: ProfileImportCandidate[] = []
    const blocks = splitProfiles(text)
    blocks.forEach((raw, i) => {
      const key = `imp-${i}`
      const name = decodeURIComponent(raw.match(/#(.+)$/)?.[1] ?? '').trim()
      if (raw.startsWith('vless://')) {
        const xhttp = /type=xhttp/.test(raw)
        const reality = /security=reality/.test(raw)
        out.push({ key, raw, protocol: 'vless', name: name || 'VLESS', transport: xhttp ? 'XHTTP · TLS' : reality ? 'REALITY · TCP' : 'TLS · TCP', server: maskHost(raw), status: 'ok', adapter: 'xray', alternatives: xhttp ? [] : ['sing-box'], reason: xhttp ? 'XHTTP: подтверждённый адаптер — Xray' : 'Совместим с действующим адаптером Xray (приоритет у проверенного)', requires: ['Xray ≥ 25.x'] })
      } else if (/^(hy2|hysteria2):\/\//.test(raw)) {
        const salamander = /obfs=salamander/.test(raw)
        out.push({ key, raw, protocol: 'hysteria2', name: name || 'Hysteria2', transport: salamander ? 'QUIC · salamander' : 'QUIC', server: maskHost(raw), status: salamander ? 'needs-other-engine' : 'ok', adapter: 'sing-box', alternatives: salamander ? [] : ['xray'], reason: salamander ? 'Параметр obfs=salamander не поддерживается Xray 25.9 — будет использован sing-box 1.13 (установлен)' : 'sing-box: подтверждённая поддержка Hysteria2', requires: ['sing-box ≥ 1.12', 'UDP до сервера'] })
      } else if (raw.startsWith('trojan://')) {
        out.push({ key, raw, protocol: 'trojan', name: name || 'Trojan', transport: /type=ws/.test(raw) ? 'TLS · WS' : 'TLS · TCP', server: maskHost(raw), status: 'ok', adapter: 'xray', alternatives: ['sing-box'], reason: 'Совместим с действующим адаптером Xray', requires: ['Xray ≥ 1.8'] })
      } else if (/\[Interface\]/.test(raw)) {
        const has = (k: string) => new RegExp(`^${k}\\s*=`, 'm').test(raw)
        const nm = raw.match(/^#\s*Name\s*=\s*(.+)$/m)?.[1] ?? 'AmneziaWG'
        if (has('I1') || has('I2')) {
          out.push({ key, raw, protocol: 'awg', name: nm, transport: 'AWG 3.1 · UDP', server: '••••:51820', status: 'engine-missing', adapter: null, alternatives: [], reason: 'Поколение 3.1 (параметры I1–I5) требует встроенный адаптер ≥ 0.10. Установлен 0.9.3.', requires: ['AWG RouteHub ≥ 0.10 (≈3 МБ, 6 МБ RAM)'] })
        } else if (has('S3') || has('S4')) {
          out.push({ key, raw, protocol: 'awg', name: nm, transport: 'AWG 2.0 · UDP', server: '••••:51820', status: 'ok', adapter: 'awg-routehub', alternatives: [], reason: 'Найдены S3/S4 — однозначно AWG 2.0. Встроенный адаптер поддерживает это поколение.', requires: ['UDP до сервера', 'Лимит: 2 одновременных экземпляра'] })
        } else if (has('Jc')) {
          out.push({ key, raw, protocol: 'awg', name: nm, transport: 'AWG · UDP', server: '••••:51820', status: 'needs-confirmation', adapter: null, alternatives: ['awg-keenetic', 'awg-routehub'], awgGenerations: ['1.0', '1.5'], reason: 'Параметры Jc/S1/S2/H1–H4 есть и в AWG 1.0, и в 1.5. Поколение нельзя определить однозначно — выберите вручную.', requires: ['Интерфейс WireGuard ASC (KeeneticOS) или встроенный адаптер'] })
        } else {
          out.push({ key, raw, protocol: 'awg', name: nm, transport: 'WireGuard', server: '••••:51820', status: 'unsupported', adapter: null, alternatives: [], reason: 'Обычный WireGuard без параметров обфускации — настройте его в KeeneticOS.', requires: [] })
        }
      } else {
        out.push({ key, raw, protocol: 'unknown', name: raw.slice(0, 24), transport: '—', server: '—', status: 'unsupported', adapter: null, alternatives: [], reason: raw.startsWith('ss://') ? 'Shadowsocks не входит в первую версию каталога' : 'Формат не распознан', requires: [] })
      }
    })
    return out
  }

  async previewSubscription(subscriptionId: string): Promise<SubscriptionPreview> {
    await this.latency(600, 1100)
    const error = this.s.flags.subscriptionFails
      ? 'Таймаут при загрузке подписки.'
      : subscriptionId === 'sub-lite' ? 'Поставщик вернул пустой список профилей.' : undefined
    if (error)
      return { subscriptionId, fetchedAt: new Date().toISOString(), ok: false, error, added: [], changed: [], missing: [], incompatible: [], ambiguous: [] }
    if (subscriptionId !== 'sub-vpnbox' || this.s.subscriptionApplied)
      return { subscriptionId, fetchedAt: new Date().toISOString(), ok: true, added: [], changed: [], missing: [], incompatible: [], ambiguous: [] }
    const usedBy = (pid: string) => [
      ...this.s.config.exitGroups.filter((g) => g.memberIds.includes(pid)).map((g) => `Группа «${g.name}»`),
      ...this.s.config.policies.flatMap((p) => p.rules.filter((r) => r.action.kind === 'vpn' && r.action.target.type === 'profile' && r.action.target.profileId === pid).map((r) => `Правило «${r.name}»`)),
    ]
    return {
      subscriptionId, fetchedAt: new Date().toISOString(), ok: true,
      added: [{ upstreamKey: 'uuid:nl-ams-02', name: 'NL-AMS-02 ⚡' }, { upstreamKey: 'uuid:pl-waw-01', name: 'PL-WAW-01' }],
      changed: [{ profileId: 'p-ee-tll', from: 'EE-TLL-02', to: 'EE Tallinn Premium', kind: 'renamed' }],
      missing: [{ profileId: 'p-us-nyc', name: 'US New York', usedBy: usedBy('p-us-nyc') }],
      incompatible: [{ upstreamKey: 'uuid:jp-tyo-ss', name: 'JP-TYO-SS', reason: 'Shadowsocks — нет адаптера в каталоге' }],
      ambiguous: [],
    }
  }

  /* ───────────── operations ───────────── */

  async probeProfiles(ids: string[]): Promise<Task> {
    await this.latency()
    const limit = 3
    const task = this.startTask('probe', ids.length === 1 ? 'Проверка профиля' : `Проверка ${ids.length} профилей`, `HTTPS через профиль · одновременно ≤ ${limit}`, ids.map((id) => this.s.config.profiles.find((p) => p.id === id)?.name ?? id))
    ids.forEach((id, idx) => (this.s.runtime.profiles[id] = { ...(this.s.runtime.profiles[id] ?? { method: 'https' }), state: idx === 0 ? 'probing' : 'pending' }))
    this.emit('runtime')
    void this.runSteps(task, async (i) => {
      const id = ids[i]
      const p = this.s.config.profiles.find((x) => x.id === id)
      const prev = this.s.runtime.profiles[id]
      if (p && !p.enabled) {
        this.s.runtime.profiles[id] = { state: 'disabled', method: 'handshake' }
        task.steps[i].detail = 'Отключён'
      } else if (p?.lifecycle === 'missing-upstream') {
        this.s.runtime.profiles[id] = { state: 'missing', method: 'https', note: 'Исчез из подписки' }
        task.steps[i].detail = 'Исчез из подписки'
      } else if (p?.xrayGroup) {
        const med = Math.round((prev?.medianMs ?? 92) * (0.85 + Math.random() * 0.3))
        const total = p.groupSize ?? 5
        const alive = Math.max(1, total - (Math.random() < 0.35 ? 1 : 0))
        const state = alive < total ? 'degraded' : 'ok'
        this.s.runtime.profiles[id] = {
          state, method: 'https', medianMs: med, jitterMs: Math.round(med * 0.08),
          lossPct: state === 'degraded' ? Math.round(((total - alive) / total) * 100) : 0,
          samples: 5, measuredAt: new Date().toISOString(),
          note: `Доступно ${alive} из ${total} узлов · fi-02.example`,
        }
        task.steps[i].detail = `${med} мс · ${alive}/${total} узлов`
      } else {
        const med = Math.round((prev?.medianMs ?? 90) * (0.85 + Math.random() * 0.3))
        this.s.runtime.profiles[id] = { state: id === 'p-nl-rtm' ? 'degraded' : 'ok', method: 'https', medianMs: med, jitterMs: Math.round(med * 0.08), lossPct: id === 'p-nl-rtm' ? 20 : 0, samples: 5, measuredAt: new Date().toISOString() }
        task.steps[i].detail = `${med} мс`
      }
      if (i + 1 < ids.length) {
        const nextId = ids[i + 1]
        this.s.runtime.profiles[nextId] = { ...(this.s.runtime.profiles[nextId] ?? { method: 'https' }), state: 'probing' }
      }
      this.emit('runtime')
      return 'next'
    }, 450)
    return clone(task)
  }

  async refreshSubscription(subscriptionId: string): Promise<Task> {
    await this.latency()
    this.requireWrite()
    this.requireConfigIdle(true)
    const sub = this.s.config.subscriptions.find((s) => s.id === subscriptionId)!
    const failure = this.s.flags.subscriptionFails
      ? { code: 'TIMEOUT', reason: 'Таймаут при загрузке подписки.' }
      : subscriptionId === 'sub-lite' ? { code: 'EMPTY_RESPONSE', reason: 'Поставщик вернул пустой список профилей.' } : null
    const task = this.startTask('subscription-refresh', `Обновление подписки «${sub.name}»`, sub.name, [
      'Загрузка через начальный маршрут (напрямую)', 'Проверка размера и распаковки', 'Разбор профилей', 'Сопоставление по устойчивым ключам', 'Сохранение снимка',
    ])
    void this.runSteps(task, async (i) => {
      if (failure && i === (failure.code === 'TIMEOUT' ? 0 : 2)) {
        task.steps[i].detail = failure.reason
        throw new Error(failure.reason)
      }
      return 'next'
    }).then((res) => {
      if (res === 'cancelled') return
      const st = this.s.subs.find((x) => x.subscriptionId === subscriptionId)!
      if (res === 'error') {
        st.lastAttempt = { at: new Date().toISOString(), ok: false, code: failure?.code, reason: failure?.reason }
        task.summary = `Рабочий снимок ${st.lastSuccess?.revision ?? '—'} сохранён`
        this.event({ type: 'subscription', severity: 'error', object: { kind: 'subscription', id: subscriptionId, name: sub.name }, title: 'Не удалось обновить подписку', detail: `${failure?.reason ?? 'Ошибка загрузки.'} Рабочий каталог сохранён.` })
        this.emit('tasks')
        return
      }
      if (subscriptionId === 'sub-vpnbox' && !this.s.subscriptionApplied) {
        const c = clone(this.s.config)
        const ee = c.profiles.find((p) => p.id === 'p-ee-tll')!
        if (ee.origin.type === 'subscription') ee.origin.upstreamName = 'EE Tallinn Premium'
        ee.lifecycle = 'renamed-upstream'
        ee.alias = ee.alias ?? 'EE Tallinn'
        const us = c.profiles.find((p) => p.id === 'p-us-nyc')!
        us.lifecycle = 'missing-upstream'
        c.profiles.push({
          id: 'p-nl-ams2', name: 'NL Amsterdam 2', protocol: 'vless', transport: 'REALITY · TCP', server: 'nl-••••.example:443', country: 'nl', tags: [],
          origin: { type: 'subscription', subscriptionId, upstreamName: 'NL-AMS-02 ⚡', upstreamKey: 'uuid:nl-ams-02' },
          adapter: { mode: 'auto', engine: 'xray', reason: 'Совместим с действующим адаптером Xray' }, enabled: true, favorite: false, lifecycle: 'active',
        }, {
          id: 'p-pl-waw', name: 'PL Warsaw', protocol: 'vless', transport: 'REALITY · TCP', server: 'pl-••••.example:443', country: 'pl', tags: [],
          origin: { type: 'subscription', subscriptionId, upstreamName: 'PL-WAW-01', upstreamKey: 'uuid:pl-waw-01' },
          adapter: { mode: 'auto', engine: 'xray', reason: 'Совместим с действующим адаптером Xray' }, enabled: true, favorite: false, lifecycle: 'active',
        })
        this.s.runtime.profiles['p-us-nyc'] = { state: 'missing', method: 'https', note: 'Исчез из подписки' }
        this.s.runtime.profiles['p-nl-ams2'] = { state: 'untested', method: 'https' }
        this.s.runtime.profiles['p-pl-waw'] = { state: 'untested', method: 'https' }
        this.s.subscriptionApplied = true
        st.lastSuccess = { at: new Date().toISOString(), revision: 'snap-0043', profiles: 5 }
        st.lastAttempt = { at: new Date().toISOString(), ok: true }
        this.commit(c, `Подписка «${sub.name}»`, 'snap-0043: +2, переименован 1, исчез 1', 'ok')
        this.event({ type: 'subscription', severity: 'warn', object: { kind: 'subscription', id: subscriptionId, name: sub.name }, title: 'Подписка обновлена · snap-0043', detail: '+2 новых, 1 переименован (псевдоним и группы сохранены), 1 исчез — используется в группе «Стриминг».' })
        task.summary = 'snap-0043 · +2 · переименован 1 · исчез 1'
      } else {
        st.lastAttempt = { at: new Date().toISOString(), ok: true }
        task.summary = 'Изменений нет'
      }
      this.emit('tasks')
    })
    return clone(task)
  }

  async zapretCheck(service: ZapretServiceId, strategyId: string, phase: ZapretCheckResult['phase']): Promise<Task> {
    await this.latency()
    const f = this.s.flags
    const viaVpn = strategyId.startsWith('vpn')
    const catalog = this.ensureZapretCatalog()
    const strategy = catalog.find((s) => s.id === strategyId)
    if (phase === 'selected' && !strategy) {
      throw new Error('Выбранная стратегия недоступна на этой установке')
    }
    const items = zapretCheckItems(service)
    const phaseLabel = { before: 'до применения', after: 'после', selected: 'проверка выбранной' }[phase]
    const task = this.startTask('zapret-check', `${service === 'youtube' ? 'YouTube' : 'Discord'} · ${viaVpn ? 'через VPN' : strategy?.name ?? strategyId} · ${phaseLabel}`, phase, items.map((x) => x.label))
    void this.runSteps(task, async (i) => {
      const item = simulateZapretItem(items[i], strategyId, strategy?.protos.includes('udp') ?? false, f, phase === 'selected')
      task.steps[i].state = item.state === 'ok' ? 'done' : item.state === 'fail' ? 'error' : 'skipped'
      task.steps[i].detail = item.detail
      return 'next'
    }, 520, true).then(() => {
      task.result = { service, strategyId, phase, at: new Date().toISOString(), items: stepItems(task, items) } satisfies ZapretCheckResult
      this.emit('tasks')
    })
    return clone(task)
  }

  async zapretAutoSelect(service: ZapretServiceId, preferredStrategyId: string): Promise<Task> {
    await this.latency()
    const flags = this.s.flags
    const candidates = this.ensureZapretCatalog().filter((strategy) => strategy.services.includes(service))
    const priority = (strategy: ZapretStrategyInfo) => strategy.id === preferredStrategyId ? 0 : strategy.builtIn ? 1 : 2
    candidates.sort((left, right) => priority(left) - priority(right))
    const task = this.startTask('zapret-check', `Подбор Zapret · ${service === 'youtube' ? 'YouTube' : 'Discord'}`, service, candidates.map((strategy) => strategy.name))

    const search = async () => {
      const domain = service === 'youtube' ? 'youtube.com' : 'discord.com'
      const allScores = buildMockDomainScores(domain, candidates, this.currentLanMode().mode === 'tproxy', flags)
      const scoreById = new Map(allScores.map((s) => [s.strategyId, s]))
      const collectedScores: ZapretProbeScore[] = []
      const result: ZapretAutoSelectResult = { service, strategyId: null, lastCandidateId: null, items: [], scores: [] }
      for (const [index, strategy] of candidates.entries()) {
        if (task.state !== 'running') return
        const step = task.steps[index]
        step.state = 'running'
        this.emit('tasks')
        await sleep(520)
        const taskIndex = this.s.tasks.findIndex((item) => item.id === task.id)
        if (taskIndex === -1 || this.s.tasks[taskIndex].state !== 'running') return
        this.s.tasks[taskIndex] = task
        const score = scoreById.get(strategy.id)
        if (score) collectedScores.push(score)
        const items = zapretCheckItems(service).map((item) => simulateZapretItem(item, strategy.id, strategy.protos.includes('udp'), flags, true))
        const required = items.filter((item) => item.proto.includes('TCP'))
        const passed = required.filter((item) => item.state === 'ok').length
        result.lastCandidateId = strategy.id
        result.items = items
        const matched = score ? (score.tlsOk && score.body16kStatus === 'ok') : (required.length > 0 && passed === required.length)
        step.state = matched ? 'done' : 'error'
        step.detail = score
          ? `TLS: ${score.tlsOk ? 'OK' : 'ошибка'} · 16 КБ: ${score.body16kStatus === 'ok' ? 'OK' : score.body16kStatus === 'stalled' ? 'зависание' : 'ошибка'} · балл ${score.score}`
          : `Обязательные проверки TCP: ${passed} из ${required.length}`
        this.emit('tasks')
      }
      collectedScores.sort((a, b) => a.tier - b.tier || b.score - a.score)
      const winner = collectedScores.find((s) => s.tlsOk && s.body16kStatus === 'ok')
      for (const entry of collectedScores) entry.recommended = Boolean(winner && entry.strategyId === winner.strategyId)
      result.scores = collectedScores
      result.strategyId = winner?.strategyId ?? null
      task.result = result
      task.state = result.strategyId ? 'done' : 'error'
      task.finishedAt = new Date().toISOString()
      task.summary = result.strategyId
        ? `Найдена лучшая стратегия (очередь 315): ${winner?.strategyName ?? result.strategyId}`
        : 'Ни одна доступная стратегия не прошла 3-этапную проверку'
      this.ensureZapretLogs().push(`${new Date().toISOString()} [INFO]  auto-tune: ${service} finished on q315 -> best=${result.strategyId ?? 'none'}`)
      this.emit('tasks')
    }
    void search()
    return clone(task)
  }

  async dnsCheck(policyId: string): Promise<Task> {
    await this.latency()
    const policy = this.s.config.dns.find((item) => item.id === policyId && item.managed)
    if (!policy) throw new Error('Политика DNS не применяется RouteHub.')

    const live = overlayRuntime(this.s.runtime, this.s.flags, this.s.config).dns[policyId]
    const primaryHost = serverHost(policy.primary.address)
    const backupHost = policy.fallback ? serverHost(policy.fallback.address) : undefined
    const verified = live.active !== 'none'
    const filtering = policy.filteringEnabled ?? policy.blocklists.length > 0
    const protocol = { doh: 'DoH · HTTPS', dot: 'DoT · TLS', udp: 'DNS · UDP' } as const
    const checks: (Pick<TaskStep, 'label' | 'state' | 'detail'> & { proto: string })[] = [
      { label: 'Адрес основного сервера', proto: 'DNS', state: 'done', detail: primaryHost },
      { label: 'Достижимость основного', proto: protocol[policy.primary.protocol], state: live.primary.state === 'ok' ? 'done' : 'error', detail: live.primary.note ?? `${live.primary.medianMs ?? '—'} мс` },
      policy.primary.protocol === 'udp'
        ? { label: 'Шифрование основного', proto: 'UDP', state: 'skipped', detail: 'Обычный DNS использует UDP без шифрования.' }
        : { label: 'Шифрование основного', proto: 'TLS', state: live.primary.state === 'ok' ? 'done' : 'error', detail: live.primary.note ?? 'TLS-рукопожатие прошло.' },
      policy.fallback && live.fallback
        ? { label: 'Резервный сервер', proto: protocol[policy.fallback.protocol], state: live.fallback.state === 'ok' ? 'done' : live.fallback.state === 'disabled' ? 'skipped' : 'error', detail: live.fallback.note ?? `${live.fallback.medianMs ?? '—'} мс · ${backupHost}` }
        : { label: 'Резервный сервер', proto: 'DNS', state: 'skipped', detail: 'Резерв не настроен.' },
      ...(policy.directUpstream?.trim()
        ? [{
            label: 'DNS для прямых доменов (РФ)',
            proto: protocol[inferDirectUpstreamProtocol(policy.directUpstream)],
            state: (live.direct?.state === 'ok' ? 'done' : 'error') as TaskStep['state'],
            detail: live.direct?.note ?? `${live.direct?.medianMs ?? live.directStatus?.latencyMs ?? '—'} мс · ${serverHost(policy.directUpstream)}`,
          }]
        : []),
      { label: 'Обычное разрешение · example.org', proto: 'DNS', state: verified ? 'done' : 'error', detail: verified ? (live.active === 'fallback' ? `Ответ через резерв · ${backupHost}` : `Ответ через основной · ${primaryHost}`) : 'Рабочий сервер не выбран.' },
      { label: 'Локальное имя · nas.home.arpa (Keenetic)', proto: 'DNS', state: 'done', detail: '192.168.1.5 · штатный резолвер' },
      { label: 'Настройки DNS-фильтрации', proto: 'DNS', state: filtering && policy.blocklists.length ? 'done' : 'skipped', detail: filtering ? `Списков: ${policy.blocklists.length}, исключений: ${policy.exceptions.length}.` : 'DNS-фильтрация выключена.' },
    ]

    const task = this.startTask('dns-check', 'Проверка DNS', policyId, checks.map(({ label }) => label))
    void this.runSteps(task, async (i) => {
      Object.assign(task.steps[i], { state: checks[i].state, detail: checks[i].detail })
      return 'next'
    }, 380, true).then(() => {
      task.result = { policyId, at: new Date().toISOString(), items: stepItems(task, checks.map(({ label, proto }, i) => ({ id: `s${i}`, label, proto }))) } satisfies DnsCheckResult
      this.emit('tasks')
    })
    return clone(task)
  }

  async checkUpdate(component: UpdateComponent): Promise<Task> {
    await this.latency()
    const u = this.s.updates.find((x) => x.component === component)!
    const o = this.s.flags.updateOutcome
    u.state = 'checking'
    this.emit('runtime')
    const task = this.startTask('update', `Проверка совместимости · ${u.name} ${u.target}`, u.name, [
      'Получение кандидата', 'Подпись и хеш из доверенного канала', 'Совместимость KeeneticOS 5.0.4 и aarch64', 'Свободное место', 'RAM на время проверки', 'Сверка с текущими профилями',
    ])
    void this.runSteps(task, async (i) => {
      const s = task.steps[i]
      if (i === 1) s.detail = u.signature === 'verified' ? 'SHA-256 совпадает, подпись проверена' : 'Подпись не проверена'
      if (i === 2 && o === 'incompatible') {
        s.detail = `${u.target} требует ядро Linux ≥ 5.10 (у KeeneticOS 5.0.4 — 4.9)`
        throw new Error('incompatible')
      }
      if (i === 2) s.detail = 'Совместимо'
      if (i === 3 && o === 'no-space') {
        s.detail = 'Нужно 34 МБ (кандидат + резервная копия), свободно 21 МБ на /opt'
        throw new Error('space')
      }
      if (i === 3) s.detail = 'Нужно 34 МБ, свободно 212 МБ'
      if (i === 4) s.detail = 'Пик 61 МБ, свободно 180 МБ'
      if (i === 5) s.detail = 'Все 5 профилей Xray совместимы'
      return 'next'
    }).then((res) => {
      u.state = res === 'error' ? 'blocked' : 'available'
      u.checks = task.steps.map((s) => ({ label: s.label, state: s.state === 'done' ? 'ok' : s.state === 'error' ? 'fail' : 'untested', detail: s.detail }))
      task.summary = res === 'error' ? 'Обновление невозможно — текущая версия продолжает работать' : 'Совместимо, можно обновлять'
      this.emit('tasks')
      this.emit('runtime')
    })
    return clone(task)
  }

  async runUpdate(component: UpdateComponent): Promise<Task> {
    await this.latency()
    this.requireWrite()
    const u = this.s.updates.find((x) => x.component === component)!
    const o = this.s.flags.updateOutcome
    const from = u.current
    const to = u.target!
    u.state = 'updating'
    const task = this.startTask('update', `Обновление · ${u.name} ${from} → ${to}`, u.name, [
      'Резервная копия текущей версии', 'Проверка конфигурации кандидатом', 'Пробный запуск', 'Переключение', 'Контрольный трафик',
    ])
    void this.runSteps(task, async (i) => {
      if (i === 4 && o === 'verify-fail') {
        task.steps[4].detail = 'Обязательная проверка «ChatGPT из «Дом» через VPN»: TLS не завершён'
        throw new Error('verify')
      }
      return 'next'
    }, 800).then((res) => {
      if (res === 'error') {
        u.state = 'rolled-back'
        u.history.unshift({ at: new Date().toISOString(), from, to, result: 'rolled-back' })
        task.state = 'restored'
        task.steps.push({ label: `Возврат ${from}`, state: 'done', detail: 'Предыдущая версия запущена, контрольный трафик проходит' })
        task.summary = `Возвращена ${from}`
        this.event({ type: 'update', severity: 'error', object: { kind: 'component', name: u.name }, title: `${u.name} ${to} не прошёл проверку — возвращена ${from}`, detail: task.steps[4].detail })
      } else {
        u.current = to
        u.target = null
        u.state = 'up-to-date'
        u.history.unshift({ at: new Date().toISOString(), from, to, result: 'ok' })
        task.summary = `${u.name} ${to} работает`
        this.event({ type: 'engine', severity: 'ok', object: { kind: 'component', name: u.name }, title: `${u.name} обновлён до ${to}`, detail: 'Контрольный трафик проходит.' })
      }
      this.emit('tasks')
      this.emit('runtime')
    })
    return clone(task)
  }

  async checkSystemUpdate(channel?: SystemUpdateChannel): Promise<SystemUpdateStatus> {
    await this.latency(220, 480)
    this.requireWrite()
    const su = this.s.systemUpdate
    if (SYSTEM_UPDATE_ACTIVE_STATES.includes(su.state)) {
      throw new Error('Операция обновления RouteHub уже выполняется.')
    }
    const effectiveChannel = channel ?? su.channel
    su.channel = effectiveChannel
    const startedAt = new Date().toISOString()
    su.checkedAt = startedAt
    su.error = null
    const candidate = mockSystemCandidate(su.currentVersion, effectiveChannel)
    su.available = candidate
    su.state = candidate ? 'available' : 'up-to-date'
    su.lastOperation = {
      id: uid('upd'),
      action: 'check',
      fromVersion: su.currentVersion,
      toVersion: candidate?.version ?? su.currentVersion,
      startedAt,
      finishedAt: startedAt,
      status: 'succeeded',
      stage: 'checked',
      message: candidate ? `Найдено обновление ${candidate.version}` : 'Установлена актуальная версия',
      error: null,
    }
    this.emit('runtime')
    return clone(su)
  }

  async applySystemUpdate(targetVersion?: string, channel?: SystemUpdateChannel): Promise<SystemUpdateActionResponse> {
    await this.latency(120, 260)
    this.requireWrite()
    const su = this.s.systemUpdate
    if (!su.canApply) {
      throw new Error(su.unsupportedReason ?? 'Самообновление недоступно для этого типа установки.')
    }
    if (SYSTEM_UPDATE_ACTIVE_STATES.includes(su.state)) {
      throw new Error('Операция обновления RouteHub уже выполняется.')
    }
    if (!su.available) {
      throw new Error('Сначала проверьте доступные обновления.')
    }
    if (targetVersion && targetVersion !== su.available.version) {
      throw new Error(`Запрошена версия ${targetVersion}, но доступна ${su.available.version}.`)
    }
    if (channel) su.channel = channel

    const operationId = uid('upd')
    const fromVersion = su.currentVersion
    const toVersion = su.available.version
    const startedAt = new Date().toISOString()
    su.state = 'downloading'
    su.error = null
    su.lastOperation = {
      id: operationId,
      action: 'apply',
      fromVersion,
      toVersion,
      startedAt,
      finishedAt: null,
      status: 'running',
      stage: 'downloading',
      message: `Загрузка RouteHub ${toVersion}`,
      error: null,
    }
    this.emit('runtime')
    this.emit('tasks', false)

    this.scheduleSystemUpdateTransition(operationId, [
      { delayMs: 450, state: 'verifying', stage: 'verifying', message: 'Проверка SHA-256 и ELF64 ARM64' },
      { delayMs: 900, state: 'applying', stage: 'applying', message: 'Атомарная замена файлов' },
      { delayMs: 1350, state: 'restarting', stage: 'restarting', message: 'SIGUSR2 перезапуск процесса' },
      { delayMs: 1800, state: 'verifying-restart', stage: 'verifying-restart', message: 'Проверка /api/status после перезапуска' },
    ], () => {
      const finishedAt = new Date().toISOString()
      const current = this.s.systemUpdate
      if (this.s.flags.updateOutcome === 'verify-fail') {
        const reason = 'Новый процесс не подтвердил запуск за 25 с — выполнен автооткат'
        current.state = 'rolled-back'
        current.error = reason
        current.lastOperation = {
          id: operationId,
          action: 'apply',
          fromVersion,
          toVersion,
          startedAt,
          finishedAt,
          status: 'rolled-back',
          stage: 'rolled-back',
          message: `Возвращена версия ${fromVersion}`,
          error: reason,
        }
        current.history = [
          { at: finishedAt, action: 'apply' as const, from: fromVersion, to: toVersion, result: 'rolled-back' as const, detail: reason },
          ...current.history,
        ].slice(0, 12)
        this.event({
          type: 'update',
          severity: 'error',
          object: { kind: 'component', name: 'RouteHub' },
          title: `Обновление RouteHub ${toVersion} отменено — возвращена ${fromVersion}`,
          detail: reason,
        })
      } else {
        current.currentVersion = toVersion
        this.s.systemUpdateStartedAt = finishedAt
        current.available = null
        current.state = 'succeeded'
        current.error = null
        current.rollback = { available: true, version: fromVersion, backedUpAt: finishedAt }
        current.lastOperation = {
          id: operationId,
          action: 'apply',
          fromVersion,
          toVersion,
          startedAt,
          finishedAt,
          status: 'succeeded',
          stage: 'verified',
          message: `Обновление до ${toVersion} подтверждено`,
          error: null,
        }
        current.history = [
          { at: finishedAt, action: 'apply' as const, from: fromVersion, to: toVersion, result: 'ok' as const, detail: 'SIGUSR2 handoff verified' },
          ...current.history,
        ].slice(0, 12)
        this.event({
          type: 'engine',
          severity: 'ok',
          object: { kind: 'component', name: 'RouteHub' },
          title: `RouteHub обновлён до ${toVersion}`,
          detail: 'Бесшовный перезапуск SIGUSR2 подтверждён.',
        })
      }
      this.emit('runtime')
      this.emit('tasks', false)
    })

    return { ok: true, operationId, fromVersion, toVersion, status: clone(su) }
  }

  async rollbackSystemUpdate(): Promise<SystemUpdateActionResponse> {
    await this.latency(120, 260)
    this.requireWrite()
    const su = this.s.systemUpdate
    if (!su.canApply) {
      throw new Error(su.unsupportedReason ?? 'Откат недоступен для этого типа установки.')
    }
    if (SYSTEM_UPDATE_ACTIVE_STATES.includes(su.state)) {
      throw new Error('Операция обновления RouteHub уже выполняется.')
    }
    if (!su.rollback.available || !su.rollback.version) {
      throw new Error('Резервная копия для отката недоступна.')
    }

    const operationId = uid('upd')
    const fromVersion = su.currentVersion
    const toVersion = su.rollback.version
    const startedAt = new Date().toISOString()
    su.state = 'applying'
    su.error = null
    su.lastOperation = {
      id: operationId,
      action: 'rollback',
      fromVersion,
      toVersion,
      startedAt,
      finishedAt: null,
      status: 'running',
      stage: 'applying',
      message: `Откат RouteHub на ${toVersion}`,
      error: null,
    }
    this.emit('runtime')
    this.emit('tasks', false)

    this.scheduleSystemUpdateTransition(operationId, [
      { delayMs: 500, state: 'restarting', stage: 'restarting', message: 'SIGUSR2 перезапуск на прежнюю версию' },
      { delayMs: 1000, state: 'verifying-restart', stage: 'verifying-restart', message: 'Проверка /api/status после отката' },
    ], () => {
      const finishedAt = new Date().toISOString()
      const current = this.s.systemUpdate
      current.currentVersion = toVersion
      this.s.systemUpdateStartedAt = finishedAt
      current.available = null
      current.state = 'succeeded'
      current.error = null
      current.rollback = { available: false, version: null, backedUpAt: null }
      current.lastOperation = {
        id: operationId,
        action: 'rollback',
        fromVersion,
        toVersion,
        startedAt,
        finishedAt,
        status: 'succeeded',
        stage: 'verified',
        message: `Откат на ${toVersion} подтверждён`,
        error: null,
      }
      current.history = [
        { at: finishedAt, action: 'rollback' as const, from: fromVersion, to: toVersion, result: 'ok' as const, detail: 'Ручной откат подтверждён' },
        ...current.history,
      ].slice(0, 12)
      this.event({
        type: 'rollback',
        severity: 'warn',
        object: { kind: 'component', name: 'RouteHub' },
        title: `Выполнен откат RouteHub на ${toVersion}`,
        detail: 'Бесшовный перезапуск подтверждён.',
      })
      this.emit('runtime')
      this.emit('tasks', false)
    })

    return { ok: true, operationId, fromVersion, toVersion, status: clone(su) }
  }

  private scheduleSystemUpdateTransition(
    operationId: string,
    steps: { delayMs: number; state: SystemUpdateState; stage: string; message: string }[],
    complete: () => void,
  ) {
    steps.forEach((step, idx) => {
      const key = `sysupd-${operationId}-${idx}`
      const timer = window.setTimeout(() => {
        this.timers.delete(key)
        const current = this.s.systemUpdate
        if (current.lastOperation?.id !== operationId) return
        current.state = step.state
        current.lastOperation = { ...current.lastOperation, stage: step.stage, message: step.message }
        this.emit('runtime')
      }, step.delayMs)
      this.timers.set(key, timer)
    })
    const finalDelay = (steps.at(-1)?.delayMs ?? 0) + 550
    const finalKey = `sysupd-${operationId}-done`
    const finalTimer = window.setTimeout(() => {
      this.timers.delete(finalKey)
      if (this.s.systemUpdate.lastOperation?.id !== operationId) return
      complete()
    }, finalDelay)
    this.timers.set(finalKey, finalTimer)
  }

  async cancelTask(taskId: string) {
    const t = this.s.tasks.find((x) => x.id === taskId)
    if (!t || !t.cancellable || t.state !== 'running') return
    t.state = 'cancelled'
    t.finishedAt = new Date().toISOString()
    t.steps.forEach((s) => s.state === 'running' && (s.state = 'skipped'))
    t.summary = 'Отменено. Незавершённые шаги не выполнялись.'
    this.emit('tasks')
  }

  /* ───────────── task engine ───────────── */

  private startTask(kind: TaskKind, title: string, scope: string, steps: string[]): Task {
    const t: Task = {
      id: uid('t'), kind, title, scope, state: 'running', startedAt: new Date().toISOString(), cancellable: !['apply', 'trial', 'rollback', 'update'].includes(kind),
      steps: steps.map((label): TaskStep => ({ label, state: 'pending' })),
    }
    this.s.tasks.unshift(t)
    this.s.tasks = this.s.tasks.slice(0, 30)
    this.emit('tasks')
    return t
  }

  /**
   * Runs steps one after another. `step(i)` may throw (→ error), return 'hold'
   * (task stays running; e.g. waiting for trial confirmation) or 'next'.
   * With `keepGoing`, a step that set its own state to 'error' doesn't stop the task.
   */
  private async runSteps(t: Task, step: (i: number) => Promise<'next' | 'hold'>, ms = 650, keepGoing = false): Promise<'done' | 'error' | 'hold' | 'cancelled'> {
    for (let i = 0; i < t.steps.length; i++) {
      if (t.state !== 'running') return 'cancelled'
      t.steps[i].state = 'running'
      this.emit('tasks')
      await sleep(ms * (0.7 + Math.random() * 0.6))
      const index = this.s.tasks.findIndex((task) => task.id === t.id)
      if (index === -1 || this.s.tasks[index].state !== 'running') return 'cancelled'
      // A storage event may have replaced the in-memory copy while the step waited.
      this.s.tasks[index] = t
      try {
        const r = await step(i)
        if (r === 'hold') {
          // A held step is still in progress (e.g. waiting for trial
          // confirmation): whoever releases it sets its final state.
          this.emit('tasks')
          return 'hold'
        }
        if (t.steps[i].state === 'running') t.steps[i].state = 'done'
      } catch (e) {
        t.steps[i].state = 'error'
        t.steps.slice(i + 1).forEach((s) => (s.state = 'skipped'))
        t.state = 'error'
        t.error = t.steps[i].detail ?? (e as Error).message
        t.finishedAt = new Date().toISOString()
        this.emit('tasks')
        return 'error'
      }
      this.emit('tasks')
    }
    const anyErr = keepGoing && t.steps.some((s) => s.state === 'error')
    t.state = anyErr ? 'error' : 'done'
    if (anyErr) t.error = 'Часть проверок не прошла'
    t.finishedAt = new Date().toISOString()
    this.emit('tasks')
    return 'done'
  }
}

/* ───────────── helpers ───────────── */

type ZapretItem = Pick<ServiceCheckItem, 'id' | 'label' | 'proto'>

function zapretCheckItems(service: ZapretServiceId): ZapretItem[] {
  return service === 'youtube'
    ? [
        { id: 'page', label: 'Страница youtube.com', proto: 'HTTPS · TCP' },
        { id: 'media', label: 'Видео (googlevideo.com)', proto: 'HTTPS · TCP' },
        { id: 'comments', label: 'Комментарии (youtubei API)', proto: 'HTTPS · TCP' },
        { id: 'quic', label: 'QUIC', proto: 'UDP 443' },
      ]
    : [
        { id: 'https', label: 'Веб-клиент discord.com', proto: 'HTTPS · TCP' },
        { id: 'gateway', label: 'Gateway WebSocket', proto: 'WSS · TCP' },
        { id: 'voice', label: 'Голос', proto: 'UDP' },
      ]
}

function simulateZapretItem(item: ZapretItem, strategyId: string, handlesUdp: boolean, flags: ScenarioFlags, separateUdp: boolean): ServiceCheckItem {
  const viaVpn = strategyId.startsWith('vpn')
  if (flags.zapretQueueFail && !viaVpn && (!separateUdp || item.proto.includes('TCP'))) {
    return { ...item, state: 'fail', detail: 'Очередь не обслуживается' }
  }
  if (item.id === 'quic' && !viaVpn) {
    return {
      ...item, state: 'untested',
      detail: handlesUdp ? 'Не проверено: стратегия экспериментальная' : 'Не проверено: стратегия обрабатывает только TCP',
    }
  }
  if (item.id === 'voice') {
    return {
      ...item,
      state: viaVpn ? 'untested' : 'unavailable',
      detail: viaVpn ? 'UDP через VPN: не испытано на этой установке' : 'Недоступно: нужен модуль xt_u32',
    }
  }
  if (strategyId === 'youtube-2026-multisplit' && flags.zapretYtPartial && (item.id === 'media' || item.id === 'comments')) {
    return { ...item, state: 'fail', detail: 'TLS прошёл, ответ завис на 16 КБ (ТСПУ)' }
  }
  const ms = item.id === 'quic' ? 48 : 80 + rnd(160)
  return { ...item, state: 'ok', ms, detail: `${ms} мс` }
}

const KIND_RU: Record<string, string> = { keenetic: 'Штатный Keenetic', direct: 'Напрямую', vpn: 'VPN', zapret: 'Zapret', block: 'Блокировать', inherit: 'Наследовать' }
const rnd = (n: number) => Math.round(Math.random() * n)

function segName(ctx: EvalCtx, id: string) {
  return ctx.topology.segments.find((s) => s.id === id)?.name ?? id
}
function devName(ctx: EvalCtx, c: Config, id: string) {
  return c.devicePolicies.find((d) => d.deviceId === id)?.alias ?? ctx.topology.devices.find((d) => d.id === id)?.hostname ?? id
}
function summarize(ch: EntityChange[]) {
  if (!ch.length) return 'Без изменений'
  const head = ch.slice(0, 2).map((c) => c.label).join(', ')
  return ch.length > 2 ? `${head} и ещё ${ch.length - 2}` : head
}
function maskHost(raw: string) {
  const h = raw.match(/@([^:/?#]+)/)?.[1] ?? '••••'
  return h.replace(/^[^.]+/, '••••')
}
function splitProfiles(text: string): string[] {
  const out: string[] = []
  const awg = text.split(/(?=\[Interface\])/)
  for (const chunk of awg) {
    if (chunk.includes('[Interface]')) {
      out.push(chunk.trim())
      continue
    }
    chunk.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#')).forEach((l) => out.push(l))
  }
  return out
}

export const ISO = { ago, inMin }

function dnsAddressErrors(base: Config, draft: Config): string[] {
  const errors: string[] = []
  for (const policy of draft.dns) {
    if (!policy.managed) continue
    const previous = base.dns.find(({ id }) => id === policy.id)
    for (const role of ['primary', 'fallback'] as const) {
      const current = policy[role]
      const old = previous?.[role]
      if (!current || (previous?.managed && current.address === old?.address && current.protocol === old?.protocol)) continue
      if (!validDnsAddress(current.protocol, current.address)) {
        errors.push(`DNS «${policy.name}»: недопустимый адрес ${role === 'primary' ? 'основного' : 'резервного'} сервера.`)
      }
    }
    const directUpstream = policy.directUpstream?.trim() ?? ''
    if (directUpstream && directUpstream !== (previous?.directUpstream?.trim() ?? '') && !validDirectUpstream(directUpstream)) {
      errors.push(`DNS «${policy.name}»: недопустимый адрес DNS для прямых доменов (РФ).`)
    }
  }
  return errors
}

/** Per-sub-check results from a finished check task's steps (the contract's `result`). */
function stepItems(task: Task, items: { id: string; label: string; proto: string }[]): ServiceCheckItem[] {
  return items.map((it, i) => {
    const st = task.steps[i]
    const ms = st?.detail?.match(/^(\d+) мс/)
    const state: ServiceCheckItem['state'] =
      st?.state === 'done' ? 'ok' : st?.state === 'error' ? 'fail' : st?.state === 'skipped' ? ((st.detail ?? '').startsWith('Недоступно') ? 'unavailable' : 'untested') : 'interrupted'
    return { ...it, state, ms: ms ? Number(ms[1]) : undefined, detail: st?.detail }
  })
}

interface DemoBackupPayload {
  config: Config
  includeDns: boolean
  includeRuntime: boolean
  includeAlerts: boolean
  alerts?: AlertSettings
}

function toBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary)
}

function fromBase64(b64: string): Uint8Array {
  const binary = atob(b64)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

async function encryptDemoBackup(payload: DemoBackupPayload, password: string) {
  const plain = new TextEncoder().encode(JSON.stringify(payload))
  const createdAt = new Date().toISOString()
  const appVersion = '0.1.0-alpha.10'
  if (globalThis.crypto?.subtle) {
    const salt = crypto.getRandomValues(new Uint8Array(16))
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const baseKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey'])
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 100_000, hash: 'SHA-256' },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt'],
    )
    const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain))
    return {
      format: 'routehub-backup',
      version: 1,
      formatVersion: 1,
      cipher: 'aes-256-gcm',
      kdf: 'pbkdf2-sha256',
      createdAt,
      appVersion,
      salt: toBase64(salt),
      iv: toBase64(iv),
      ciphertext: toBase64(encrypted),
    }
  }
  const keyBytes = new TextEncoder().encode(password)
  const xored = plain.map((b, i) => b ^ keyBytes[i % keyBytes.length])
  return {
    format: 'routehub-backup',
    version: 1,
    formatVersion: 1,
    cipher: 'demo-xor',
    createdAt,
    appVersion,
    ciphertext: toBase64(xored),
  }
}

async function decryptDemoBackup(raw: unknown, password: string): Promise<DemoBackupPayload & { createdAt?: string; appVersion?: string }> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Некорректный формат файла резервной копии.')
  }
  const env = raw as Record<string, unknown>
  if ((env.format !== 'routehub-backup' && env.format !== 'routehub-encrypted-backup') || typeof env.ciphertext !== 'string') {
    throw new Error('Файл не является зашифрованной резервной копией RouteHub (.rhbackup).')
  }
  if (!password) throw new Error('Введите пароль для расшифровки.')
  try {
    let text: string
    if (env.cipher === 'aes-256-gcm') {
      if (!globalThis.crypto?.subtle || typeof env.salt !== 'string' || typeof env.iv !== 'string') {
        throw new Error('WebCrypto недоступен в этом контексте браузера.')
      }
      const salt = fromBase64(env.salt)
      const iv = fromBase64(env.iv)
      const cipher = fromBase64(env.ciphertext)
      const baseKey = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey'])
      const key = await crypto.subtle.deriveKey(
        { name: 'PBKDF2', salt: salt as BufferSource, iterations: 100_000, hash: 'SHA-256' },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt'],
      )
      const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv as BufferSource }, key, cipher as BufferSource)
      text = new TextDecoder().decode(decrypted)
    } else if (env.cipher === 'demo-xor') {
      const cipher = fromBase64(env.ciphertext)
      const keyBytes = new TextEncoder().encode(password)
      text = new TextDecoder().decode(cipher.map((b, i) => b ^ keyBytes[i % keyBytes.length]))
    } else {
      throw new Error('Неподдерживаемый алгоритм шифрования в файле копии.')
    }
    const parsed = JSON.parse(text) as DemoBackupPayload
    if (!parsed?.config || !Array.isArray(parsed.config.policies)) {
      throw new Error('Повреждённое содержимое резервной копии.')
    }
    return {
      ...parsed,
      createdAt: typeof env.createdAt === 'string' ? env.createdAt : undefined,
      appVersion: typeof env.appVersion === 'string' ? env.appVersion : undefined,
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes('WebCrypto')) throw err
    throw new Error('Неверный пароль или повреждённый файл резервной копии.')
  }
}

function slugifyStrategyId(name: string): string {
  const cleaned = name
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32)
  return `custom-${cleaned || Date.now().toString(36)}`
}

function validateMockZapretArgs(raw: string): ZapretValidateResult {
  const args = raw.trim()
  if (!args) {
    return { valid: false, blocks: 0, error: 'Укажите хотя бы один параметр nfqws2 (например, --filter-tcp=443 --lua-desync=multisplit:pos=1,midsld).' }
  }
  if (/[;&|`$<>]/.test(args)) {
    return { valid: false, blocks: 0, error: 'Запрещены shell-символы (;, &, |, `, $, <, >).' }
  }
  let quote: '"' | "'" | null = null
  for (const ch of args) {
    if (quote) {
      if (ch === quote) quote = null
    } else if (ch === '"' || ch === "'") {
      quote = ch
    }
  }
  if (quote) {
    return { valid: false, blocks: 0, error: `Незакрытая кавычка (${quote}) в аргументах.` }
  }
  const tokens = args.split(/\s+/).filter(Boolean)
  if (!tokens[0]?.startsWith('--')) {
    return { valid: false, blocks: 0, error: 'Аргументы nfqws2 должны начинаться с флага --…' }
  }
  const hasDesync = tokens.some((t) => t.startsWith('--lua-desync=') || t.startsWith('--dpi-desync='))
  if (!hasDesync) {
    return { valid: false, blocks: 0, error: 'Не указан метод обхода (--lua-desync=…).' }
  }
  const blocks = tokens.filter((t) => t === '--new').length + 1
  return { valid: true, blocks }
}

function buildMockDomainScores(
  domain: string,
  pool: ZapretStrategyInfo[],
  includeUdp: boolean,
  flags: ScenarioFlags,
): ZapretProbeScore[] {
  const isCloudflare = /claude|chatgpt|openai|cloudflare|discord/i.test(domain)
  const isYoutube = /youtube|youtu\.be|googlevideo/i.test(domain)
  const isDiscord = /discord/i.test(domain)
  let hash = 0
  for (let i = 0; i < domain.length; i += 1) {
    hash = ((hash << 5) - hash + domain.charCodeAt(i)) | 0
  }
  const absHash = Math.abs(hash)

  const results = pool.map((strategy, idx): ZapretProbeScore => {
    const id = strategy.id
    if (flags.zapretQueueFail) {
      return {
        strategyId: id,
        strategyName: strategy.name,
        tier: 4,
        score: 0,
        recommended: false,
        tlsOk: false,
        body16kStatus: 'failed',
        udpStatus: includeUdp ? 'timeout' : 'skipped',
        queueVerified: false,
        error: 'Очередь NFQUEUE 315 не обслуживается (nfqws2 недоступен)',
      }
    }

    // Simulate realistic 16KB ТСПУ stall on one strategy so the 3-stage scorecard clearly differentiates it
    const stalls16k =
      (id === 'youtube-2026-fakedsplit' && (isCloudflare || isYoutube))
      || (id === 'youtube-2026-multisplit' && flags.zapretYtPartial)
      || (id === 'discord-2026-fake-syndata' && isCloudflare)

    const tlsFailed = id === 'discord-2026-tls-stun' && isYoutube && !isDiscord

    const supportsUdp = strategy.protos.includes('udp')
    const udpStatus: ZapretProbeScore['udpStatus'] = !includeUdp
      ? 'skipped'
      : supportsUdp && !tlsFailed
        ? 'ok'
        : 'timeout'

    if (tlsFailed) {
      return {
        strategyId: id,
        strategyName: strategy.name,
        tier: 4,
        score: 12,
        recommended: false,
        tlsOk: false,
        body16kStatus: 'failed',
        udpStatus,
        queueVerified: true,
        error: 'TLS ClientHello сброшен (RST от DPI)',
      }
    }

    const baseTls = 48 + ((absHash + idx * 19) % 55)
    if (stalls16k) {
      return {
        strategyId: id,
        strategyName: strategy.name,
        tier: 3,
        score: 38,
        recommended: false,
        tlsOk: true,
        tlsHandshakeMs: baseTls,
        body16kStatus: 'stalled',
        bodyBytes: 16_384,
        bodyDownloadMs: 4200,
        udpStatus,
        queueVerified: true,
        error: 'Поток завис после 16 КБ (ТСПУ TCP-window throttle)',
      }
    }

    const bonus =
      (isCloudflare && id === 'cloudflare-16kb-2026' ? 24 : 0)
      + (isYoutube && id === 'youtube-2026-multisplit' ? 22 : 0)
      + (isDiscord && id === 'discord-2026-tls-stun' ? 22 : 0)
      + (id === 'universal-ru-2026' ? 10 : 0)
      + (!strategy.builtIn ? 12 : 0)
      + (udpStatus === 'ok' ? 8 : 0)

    const tlsHandshakeMs = Math.max(28, baseTls - Math.round(bonus / 2))
    const bodyDownloadMs = Math.max(95, 220 + ((absHash + idx * 31) % 140) - bonus * 2)
    const score = Math.min(99, Math.max(62, 74 + bonus - Math.round((tlsHandshakeMs + bodyDownloadMs) / 45)))
    return {
      strategyId: id,
      strategyName: strategy.name,
      tier: udpStatus === 'timeout' ? 2 : 1,
      score,
      recommended: false,
      tlsOk: true,
      tlsHandshakeMs,
      body16kStatus: 'ok',
      bodyBytes: 32_768,
      bodyDownloadMs,
      udpStatus,
      queueVerified: true,
    }
  })

  results.sort((a, b) => a.tier - b.tier || b.score - a.score)
  const winner = results.find((r) => r.tlsOk && r.body16kStatus === 'ok')
  if (winner) winner.recommended = true
  return results
}

import { diffConfig } from '@/lib/configDiff'
import { inferDirectUpstreamProtocol } from '@/lib/dnsAddress'
import { subscriptionPreviewFailure } from '@/lib/subscriptions'
import type {
  AlertSettings, AlertTestResult, ApplyPlan, ApplyResult, AwgParamsResponse, AwgParamsUpdate, Capabilities, ChangeTopic, CheckComparison, Config, ConnectionObservation, DnsBlocklistState, DnsCheckResult, DnsLogResponse, DnsState, DnsTestRequest,
  EncryptedBackupExportRequest, EncryptedBackupRestoreRequest, EncryptedBackupRestoreResult, EngineInfo, ExitGroupRuntime, ExtraLanSegment, ExtraSegmentsResponse,
  GeoSource, GeoSourceDiff, GeoSourceHistoryEntry, GeoSourceInput, GeoSourceStatus, GeoUpdateResult, HitLogQuery, HitLogResponse, JournalEvent, LanModeState, ProfileImportCandidate, ProfileImportOptions, ProfilePauseResponse, ProfilePauseUpdate, ProbeResult, ProfileProbeUpdate, Proto, QuickDomainRuleRequest, QuickDomainRuleResponse, Revision, RouteHubApi,
  RouterResources, RuleImportOptions, RuleImportPreview, Runtime, SaveExtraSegmentsResponse, ServiceCheckItem, ServiceLogStorage, StorageCleanupRequest, StorageCleanupResult, StorageSettingsRequest, SubscriptionInput, SubscriptionPreview, SubscriptionStatus, SupportReport,
  SwitchLanModeInput, SystemLogResponse, SystemLogSource, SystemStorageReport, SystemUpdateActionResponse, SystemUpdateChannel, SystemUpdateStatus,
  Task, TaskKind, Topology, TproxyProbe, TraceQuery, TraceResult, TrafficPeriod, TrafficSeries, UpdateComponent, UpdateInfo, UpstreamStatus, VpnHistoryResponse,
  ZapretAutoSelectResult, ZapretCheckResult, ZapretDomainProbeInput, ZapretDomainProbeResponse, ZapretLogsResponse, ZapretProbeScore, ZapretServiceId, ZapretStrategiesResponse, ZapretStrategyInfo, ZapretStrategyInput, ZapretTelemetry, ZapretValidateResult,
} from './contract'
import {
  dateUnknown, DNS_ID, encodeDNS, encodePlan, fromProfile, fromRule, fromTarget, GLOBAL_ID, knownSegment,
  makeTopology, noCapability, projectConfig, same, toTarget, untestedCoverage, WAN_ID, zapretIds,
  type LegacyDNS, type LegacyExitGroupRuntimeView, type LegacyInventory, type LegacyPlan, type LegacyPlanUpdate, type LegacyProfile, type LegacyRule, type LegacyRuntime,
} from './legacy'

export class RequestError extends Error {
  readonly status: number
  readonly retryAfterMs: number | undefined

  constructor(status: number, description: string, retryAfter: string | null = null) {
    super(description)
    this.status = status
    if (retryAfter !== null && /^\d+$/.test(retryAfter)) {
      this.retryAfterMs = Number(retryAfter) * 1000
    } else if (retryAfter) {
      const date = Date.parse(retryAfter)
      if (Number.isFinite(date)) this.retryAfterMs = Math.max(0, date - Date.now())
    }
  }
}

async function request(path: string, method = 'GET', body?: unknown, signal?: AbortSignal): Promise<Response> {
  const multipart = body instanceof FormData
  const response = await fetch(path, {
    method,
    signal,
    credentials: 'same-origin',
    cache: 'no-store',
    ...(body === undefined ? {} : {
      headers: multipart ? undefined : { 'Content-Type': 'application/json' },
      body: multipart ? body : JSON.stringify(body),
    }),
  })
  if (!response.ok) {
    if (response.status === 401) window.dispatchEvent(new Event('routehub-session-expired'))
    const value = await response.json().catch(() => null) as { error?: string } | null
    throw new RequestError(response.status, value?.error || `RouteHub: HTTP ${response.status}`, response.headers.get('Retry-After'))
  }
  return response
}

export async function json<T>(path: string, method = 'GET', body?: unknown, signal?: AbortSignal): Promise<T> {
  return (await request(path, method, body, signal)).json() as Promise<T>
}

async function optional<T>(path: string): Promise<T | null> {
  try {
    return await json<T>(path)
  } catch (error) {
    if (error instanceof RequestError && error.status === 404) return null
    throw error
  }
}

interface Snapshot {
  config: Config
  plan: LegacyPlan
  runtime: LegacyRuntime | null
  dns: LegacyDNS | null
}

interface CheckResponse {
  id?: string
  role?: string
  status: string
  message: string
  latencyMs?: number
  aliveMembers?: number
  totalMembers?: number
  selectedMember?: string
}

interface LegacyRevision {
  revision: string
  revisionNumber?: number
  createdAt: string
  by: string
  note: string
  changes?: number
  result?: Revision['result']
  active?: boolean
}

type PlanWrite = LegacyPlanUpdate
  | Required<Pick<LegacyPlanUpdate, 'revision' | 'savedChecks'>>
  | Required<Pick<LegacyPlanUpdate, 'revision' | 'games'>>
type Write = { path: string; method: 'PUT'; body: unknown; legacyPlan?: PlanWrite }
type Listener = (topic: ChangeTopic) => void
const emptyInventory: LegacyInventory = { neighbors: [], configured: [] }
const emptyList = async () => []
const unsupported = async (): Promise<never> => { throw new Error(noCapability.reason) }
const now = () => new Date().toISOString()
const probeQueueTimeoutMs = 15_000

function waitForProbeSlot(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal?.aborted) {
      resolve()
      return
    }
    const finish = () => {
      window.clearTimeout(timer)
      signal?.removeEventListener('abort', finish)
      resolve()
    }
    const timer = window.setTimeout(finish, ms)
    signal?.addEventListener('abort', finish, { once: true })
  })
}

const dnsProbeStates = new Set<ProbeResult['state']>(['ok', 'degraded', 'down', 'probing', 'pending', 'untested'])

function normalizeDnsState(raw: unknown): ProbeResult['state'] {
  if (typeof raw !== 'string') return 'untested'
  if (raw === 'ok' || raw === 'verified' || raw === 'healthy') return 'ok'
  if (raw === 'degraded' || raw === 'unverified') return 'degraded'
  if (['failed', 'cooldown', 'timeout', 'unavailable', 'down', 'error'].includes(raw)) return 'down'
  if (raw === 'unknown') return 'untested'
  return dnsProbeStates.has(raw as ProbeResult['state']) ? (raw as ProbeResult['state']) : 'untested'
}

function toProbe(reply: CheckResponse): ProbeResult {
  const state = reply.status === 'ok' || reply.status === 'verified' ? 'ok'
    : reply.status === 'degraded' || reply.status === 'unverified' ? 'degraded'
    : ['failed', 'timeout', 'unavailable'].includes(reply.status) ? 'down' : 'untested'
  const message = reply.message?.trim()
  const memberSummary = reply.aliveMembers != null && reply.totalMembers != null
    ? `Доступно ${reply.aliveMembers} из ${reply.totalMembers} узлов`
    : undefined
  if (message && (message.startsWith('Доступно ') || (memberSummary && message.includes(memberSummary)))) {
    return { state, method: 'https', medianMs: reply.latencyMs, measuredAt: now(), samples: 1, note: message }
  }
  const parts: string[] = []
  if (memberSummary) parts.push(memberSummary)
  if (reply.selectedMember && !message?.includes(reply.selectedMember)) parts.push(reply.selectedMember)
  if (message) parts.push(message)
  return { state, method: 'https', medianMs: reply.latencyMs, measuredAt: now(), samples: 1, note: parts.join(' · ') || undefined }
}

function dnsFingerprint(dns: LegacyDNS): string {
  return JSON.stringify([dns.protocol, dns.primary, dns.secondary ?? '', dns.directUpstream ?? '', Boolean(dns.lan), Boolean(dns.adblock), Boolean(dns.viaVpn), dns.fallbackDirect ?? true])
}

function parseDnsStatus(raw: unknown, protocol: LegacyDNS['protocol']): ProbeResult | null {
  if (!raw) return null
  const method = protocol === 'doh' ? 'https' as const : 'tcp' as const
  if (typeof raw === 'string') {
    return { state: normalizeDnsState(raw), method }
  }
  if (typeof raw === 'object') {
    if ('status' in raw) return { ...toProbe(raw as CheckResponse), method }
    if ('state' in raw) {
      const obj = raw as Partial<ProbeResult> & Partial<UpstreamStatus> & { state?: unknown; latencyMs?: unknown; error?: unknown }
      const state = normalizeDnsState(obj.state)
      const medianMs = typeof obj.latencyMs === 'number' ? obj.latencyMs : obj.medianMs
      const failureNote = state === 'down' && typeof obj.consecutiveFailures === 'number' && obj.consecutiveFailures > 0
        ? `Ошибок подряд: ${obj.consecutiveFailures}`
        : undefined
      const note = typeof obj.error === 'string' && obj.error ? obj.error : obj.note ?? failureNote
      return {
        state,
        method,
        ...(medianMs != null ? { medianMs } : {}),
        ...(obj.jitterMs != null ? { jitterMs: obj.jitterMs } : {}),
        ...(obj.lossPct != null ? { lossPct: obj.lossPct } : {}),
        ...(obj.samples != null ? { samples: obj.samples } : {}),
        ...(obj.measuredAt ? { measuredAt: obj.measuredAt } : {}),
        ...(obj.failStage ? { failStage: obj.failStage } : {}),
        ...(note ? { note } : {}),
      }
    }
  }
  return null
}

function checkItem(reply: CheckResponse, id: string, label: string, proto: string): ServiceCheckItem {
  const state = reply.status === 'ok' || reply.status === 'verified'
    ? 'ok' : reply.status === 'failed' || reply.status === 'timeout' ? 'fail' : reply.status === 'unverified' ? 'untested' : reply.status === 'canceled' ? 'interrupted' : 'unavailable'
  return { id, label, proto, state, ms: reply.latencyMs, detail: reply.message }
}

const zapretName = (id: ZapretServiceId) => id === 'youtube' ? 'YouTube' : 'Discord'

function actionLabel(legacy: string, config: Config): string {
  switch (legacy) {
    case 'direct': return 'Напрямую через обычный WAN'
    case '@block': return 'Заблокировать'
    case '@vpn': return 'Основной VPN'
    case 'zapret': return 'Zapret'
    default: {
      if (legacy.startsWith('@group:') || legacy.startsWith('group:')) {
        const groupId = legacy.startsWith('@group:') ? legacy.slice(7) : legacy.slice(6)
        const name = config.exitGroups.find(({ id }) => id === groupId)?.name ?? groupId
        return `Группа «${name}»`
      }
      const group = config.exitGroups.find(({ id }) => id === legacy)
      if (group) return `Группа «${group.name}»`
      return config.profiles.find(({ id }) => id === legacy)?.name ?? legacy
    }
  }
}

function normalizeExitGroupRuntime(
  raw: ExitGroupRuntime | LegacyExitGroupRuntimeView,
  groupConfig?: Config['exitGroups'][number],
  allGroups?: Config['exitGroups'],
): ExitGroupRuntime {
  if ('selectedProfileId' in raw && raw.selectedProfileId !== undefined && 'state' in raw && raw.state !== undefined) {
    return raw as ExitGroupRuntime
  }
  const view = raw as LegacyExitGroupRuntimeView
  const active = view.activeMember && view.activeMember !== '@fail' ? view.activeMember : null
  const failed = !active || view.effectiveTarget === '@block' || view.effectiveTarget === '@fail'
  const state: ExitGroupRuntime['state'] = failed ? 'failed' : view.degraded ? 'degraded' : 'ok'
  const since = view.lastSwitchAt || view.since || dateUnknown
  const reason = view.lastReason || view.reason || (failed ? 'Все профили группы недоступны' : 'Активный профиль группы')
  const fallbackDescription = (() => {
    if (groupConfig?.failAction.kind === 'group') {
      const backupGroupId = groupConfig.failAction.groupId
      const backupName = allGroups?.find((g) => g.id === backupGroupId)?.name
      return backupName ? `Переключено на резервную группу «${backupName}»` : 'Переключено на резервную группу'
    }
    if (view.effectiveTarget === 'direct' || groupConfig?.failAction.kind === 'direct') {
      return 'Временный прямой выход'
    }
    if (view.effectiveTarget && view.effectiveTarget !== '@block' && view.effectiveTarget !== '@fail') {
      return 'Переключено на резервную группу'
    }
    return 'Новые подключения приостановлены'
  })()
  return {
    selectedProfileId: active,
    reason,
    since,
    state,
    fallback: failed ? {
      description: fallbackDescription,
      since,
      reason,
    } : null,
  }
}

function parseRuntimeGroups(raw: LegacyRuntime['groups'], exitGroups?: Config['exitGroups']): Runtime['groups'] {
  if (!raw) return {}
  const byId = new Map((exitGroups ?? []).map((g) => [g.id, g]))
  if (Array.isArray(raw)) {
    return Object.fromEntries(raw.map((item) => [item.id, normalizeExitGroupRuntime(item, byId.get(item.id), exitGroups)]))
  }
  return Object.fromEntries(Object.entries(raw).map(([id, item]) => [id, normalizeExitGroupRuntime(item, byId.get(id), exitGroups)]))
}

interface RawAlertPublicView {
  enabled?: boolean
  cooldownSec?: number
  telegram?: {
    enabled?: boolean
    chatId?: string
    hasBotToken?: boolean
    botTokenConfigured?: boolean
    botTokenMasked?: string
  }
  webhook?: {
    enabled?: boolean
    url?: string
    hasSecret?: boolean
    secretConfigured?: boolean
    secretMasked?: string
  }
  events?: Partial<AlertSettings['events']>
  lastDelivery?: AlertSettings['lastDelivery']
}

function normalizeAlertSettings(raw: RawAlertPublicView): AlertSettings {
  return {
    enabled: Boolean(raw.enabled),
    cooldownSec: typeof raw.cooldownSec === 'number' && Number.isFinite(raw.cooldownSec) && raw.cooldownSec >= 60 && raw.cooldownSec <= 3600
      ? Math.round(raw.cooldownSec)
      : 300,
    telegram: {
      enabled: Boolean(raw.telegram?.enabled),
      chatId: raw.telegram?.chatId ?? '',
      botTokenConfigured: Boolean(raw.telegram?.botTokenConfigured ?? raw.telegram?.hasBotToken),
      ...(raw.telegram?.botTokenMasked ? { botTokenMasked: raw.telegram.botTokenMasked } : {}),
    },
    webhook: {
      enabled: Boolean(raw.webhook?.enabled),
      url: raw.webhook?.url ?? '',
      secretConfigured: Boolean(raw.webhook?.secretConfigured ?? raw.webhook?.hasSecret),
      ...(raw.webhook?.secretMasked ? { secretMasked: raw.webhook.secretMasked } : {}),
    },
    events: {
      vpnDown: raw.events?.vpnDown ?? true,
      vpnRecovered: raw.events?.vpnRecovered ?? true,
      failover: raw.events?.failover ?? true,
      xrayCrash: raw.events?.xrayCrash ?? true,
      conntrackHigh: raw.events?.conntrackHigh ?? true,
      tempHigh: raw.events?.tempHigh ?? true,
      diskLow: raw.events?.diskLow ?? true,
      geoUpdateFailed: raw.events?.geoUpdateFailed ?? true,
      updateAvailable: raw.events?.updateAvailable ?? true,
    },
    ...(raw.lastDelivery !== undefined ? { lastDelivery: raw.lastDelivery } : {}),
  }
}

function newTask(kind: TaskKind, title: string, scope: string): Task {
  return {
    id: `panel-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 9)}`,
    kind, title, scope, state: 'running', startedAt: now(),
    steps: [{ label: title, state: 'running' }], cancellable: false,
  }
}

function finalize(task: Task, result?: unknown, error?: unknown): Task {
  const detail = error instanceof Error ? error.message : undefined
  return {
    ...task,
    state: detail ? 'error' : 'done',
    finishedAt: now(),
    steps: [{ label: task.title, state: detail ? 'error' : 'done', detail }],
    error: detail,
    result,
  }
}

function preflightError(error: unknown) {
  return error instanceof Error ? error.message : String(error)
}

interface RawZapretStrategyInfo extends Partial<ZapretStrategyInfo> {
  builtin?: boolean
  label?: string
}

function normalizeZapretStrategy(raw: RawZapretStrategyInfo): ZapretStrategyInfo {
  const builtIn = Boolean(raw.builtIn ?? raw.builtin)
  const editable = typeof raw.editable === 'boolean' ? raw.editable : !builtIn
  const services = Array.isArray(raw.services)
    ? raw.services.filter((s): s is string => typeof s === 'string')
    : []
  const protos = Array.isArray(raw.protos) && raw.protos.length > 0
    ? raw.protos.filter((p): p is string => typeof p === 'string')
    : ['tcp']
  const inUseBy = Array.isArray(raw.inUseBy)
    ? raw.inUseBy.filter((s): s is string => typeof s === 'string')
    : []
  const id = typeof raw.id === 'string' ? raw.id : ''
  const name = typeof raw.name === 'string' && raw.name.trim()
    ? raw.name
    : (typeof raw.label === 'string' && raw.label.trim() ? raw.label : id)
  return {
    id,
    name,
    ...(typeof raw.description === 'string' && raw.description ? { description: raw.description } : {}),
    builtIn,
    editable,
    services,
    protos: protos.length > 0 ? protos : ['tcp'],
    requiresConnbytes: Boolean(raw.requiresConnbytes),
    args: typeof raw.args === 'string' ? raw.args : '',
    inUseBy,
    ...(typeof raw.updatedAt === 'string' && raw.updatedAt ? { updatedAt: raw.updatedAt } : {}),
  }
}

interface RawZapretProbeScore extends Omit<Partial<ZapretProbeScore>, 'body16kStatus' | 'udpStatus'> {
  id?: string
  status?: string
  httpStatus?: number | null
  latencyMs?: number | null
  message?: string | null
  body16kStatus?: string | null
  udpStatus?: string | null
}

const VALID_BODY_16K_STATUSES = new Set<ZapretProbeScore['body16kStatus']>(['ok', 'stalled', 'small', 'failed', 'skipped'])
const VALID_UDP_STATUSES = new Set<ZapretProbeScore['udpStatus']>(['ok', 'timeout', 'skipped'])

export function normalizeZapretProbeScore(
  raw: RawZapretProbeScore,
  strategyNamesById?: Record<string, string>,
): ZapretProbeScore {
  const strategyId = raw.strategyId ?? raw.id ?? ''
  const strategyName = raw.strategyName ?? (strategyId ? strategyNamesById?.[strategyId] : undefined) ?? raw.id ?? ''
  const tlsOk = typeof raw.tlsOk === 'boolean'
    ? raw.tlsOk
    : (raw.status === 'verified' || (typeof raw.httpStatus === 'number' && raw.httpStatus >= 200 && raw.httpStatus < 400))
  const tlsHandshakeMs = raw.tlsHandshakeMs ?? raw.latencyMs ?? null
  const queueVerified = typeof raw.queueVerified === 'boolean' ? raw.queueVerified : raw.status === 'verified'
  const rawBody16k = raw.body16kStatus ?? 'skipped'
  const body16kStatus: ZapretProbeScore['body16kStatus'] =
    VALID_BODY_16K_STATUSES.has(rawBody16k as ZapretProbeScore['body16kStatus'])
      ? (rawBody16k as ZapretProbeScore['body16kStatus'])
      : 'skipped'
  const bodyBytes = typeof raw.bodyBytes === 'number' ? raw.bodyBytes : 0
  const bodyDownloadMs = raw.bodyDownloadMs ?? null
  const rawUdp = raw.udpStatus ?? 'skipped'
  const udpStatus: ZapretProbeScore['udpStatus'] =
    VALID_UDP_STATUSES.has(rawUdp as ZapretProbeScore['udpStatus'])
      ? (rawUdp as ZapretProbeScore['udpStatus'])
      : 'skipped'
  const tier = typeof raw.tier === 'number' ? raw.tier : 0
  const score = typeof raw.score === 'number' ? raw.score : 0
  const recommended = Boolean(raw.recommended)
  const error = raw.error ?? (tier === 0 && raw.message ? raw.message : undefined)
  return {
    strategyId,
    strategyName,
    tlsOk,
    tlsHandshakeMs,
    queueVerified,
    body16kStatus,
    bodyBytes,
    bodyDownloadMs,
    udpStatus,
    tier,
    score,
    recommended,
    ...(error ? { error } : {}),
  }
}

export class HttpRouteHub implements RouteHubApi {
  private listeners = new Set<Listener>()
  private pollCount = 0
  private poll: number | undefined
  private freshRead: Promise<Snapshot> | null = null
  private snapshot: Snapshot | null = null
  private cacheUntil = 0
  private storageCache: { report: SystemStorageReport; until: number } | null = null
  private recent = new Map<number, { config: Config; planRevision: string }>()
  private revisions = new Map<number, string>()
  private localTasks = new Map<string, Task>()
  private localEvents = new Map<string, JournalEvent>()
  private profileProbeBusy = false
  private capabilitiesRead: Promise<Capabilities> | null = null
  private lastApply: Runtime['lastApply'] | undefined
  private previews = new Map<string, LegacyProfile>()
  private imported = new Map<string, LegacyProfile>()
  private probes: Runtime['profiles'] = {}
  private dnsProbe: { fingerprint: string; result: Runtime['dns'][string] } | undefined
  private zapretProbe = new Map<ZapretServiceId, { enabled: boolean; strategy: string; reply: CheckResponse }>()
  private zapretStrategyNames: Record<string, string> = {}

  private publish(...topics: ChangeTopic[]) {
    topics.forEach((topic) => this.listeners.forEach((listener) => listener(topic)))
  }

  subscribe(listener: Listener): () => void {
    this.listeners.add(listener)
    if (this.poll === undefined) this.poll = window.setInterval(() => {
      if (document.hidden) return
      this.publish('runtime', 'tasks', 'events')
      if (++this.pollCount % 3 === 0) this.publish('config')
      if (this.pollCount % 6 === 0) this.publish('topology', 'capabilities')
    }, 5000)
    return () => {
      this.listeners.delete(listener)
      if (!this.listeners.size) {
        window.clearInterval(this.poll)
        this.poll = undefined
      }
    }
  }

  private setRecent(snapshot: Snapshot) {
    this.recent.set(snapshot.config.revision, { config: snapshot.config, planRevision: snapshot.plan.revision })
    while (this.recent.size > 10) this.recent.delete(this.recent.keys().next().value!)
  }

  private remember(snapshot: Snapshot, overwrite = true) {
    this.snapshot = snapshot
    this.cacheUntil = Date.now() + 800
    if (overwrite || !this.recent.has(snapshot.config.revision)) {
      this.setRecent(snapshot)
    }
    return snapshot
  }

  private hasConcurrentChange(prev: { config: Config; planRevision: string } | undefined, baseRevision: number, active: Snapshot): boolean {
    if (active.config.revision !== baseRevision) return true
    if (!prev) return false
    return prev.planRevision !== active.plan.revision || diffConfig(prev.config, active.config).length > 0
  }

  private async readConfig(force = false, overwrite = true): Promise<Snapshot> {
    if (!force && this.snapshot && Date.now() < this.cacheUntil) {
      if (overwrite) this.setRecent(this.snapshot)
      return this.snapshot
    }
    if (this.freshRead) {
      if (!force) {
        const snapshot = await this.freshRead
        if (overwrite) this.setRecent(snapshot)
        return snapshot
      }
      await this.freshRead
      return this.readConfig(true, overwrite)
    }
    const promise = Promise.all([
      json<LegacyPlan>('/api/plan'), optional<LegacyRuntime>('/api/runtime'), optional<LegacyDNS>('/api/dns'),
    ]).then(([plan, runtime, dns]) => this.remember({ plan, runtime, dns, config: projectConfig(plan, runtime, dns) }, overwrite))
    this.freshRead = promise
    try {
      return await promise
    } finally {
      if (this.freshRead === promise) this.freshRead = null
    }
  }

  async getConfig(): Promise<Config> {
    return (await this.readConfig()).config
  }

  async getCapabilities(): Promise<Capabilities> {
    if (this.capabilitiesRead) return this.capabilitiesRead
    const read = json<Capabilities>('/api/panel/capabilities')
    this.capabilitiesRead = read
    try {
      return await read
    } finally {
      this.capabilitiesRead = null
    }
  }

  getSavedCheckResults(): Promise<CheckComparison[]> {
    return json<CheckComparison[]>('/api/panel/saved-checks/results')
  }

  private getInventory() {
    return json<LegacyInventory>('/api/devices')
  }

  async getTopology(): Promise<Topology> {
    const topology = await optional<Topology>('/api/panel/topology')
    if (topology) return topology
    const [plan, inventory] = await Promise.all([json<LegacyPlan>('/api/plan'), this.getInventory()])
    return makeTopology(plan, inventory, now())
  }

  async getRuntime(): Promise<Runtime> {
    const started = performance.now()
    const [snapshot, traffic, status] = await Promise.all([
      this.readConfig(false, false),
      this.getTraffic('5m').catch(() => ({ state: 'error' as const, object: 'Счётчики WAN недоступны' })),
      json<{ version: string; startedAt?: string }>('/api/status'),
    ])
    const { config, runtime, dns } = snapshot
    const state = (enabled?: boolean) => enabled ? 'running' as const : 'stopped' as const
    const activeProfiles = config.profiles.filter((p) => p.lifecycle !== 'missing-upstream')
    const awgProfiles = activeProfiles.filter(({ protocol }) => protocol === 'awg')
    const engine = (
      id: EngineInfo['id'],
      name: string,
      installed: string | null,
      usedBy: number,
      running = false,
      capabilities: string[] = [],
      source = 'RouteHub',
      ramMb: number | null = null,
      diskMb: number | null = null,
    ): EngineInfo => ({
      id, name, installed, available: null, source, ramMb, diskMb,
      status: installed ? state(running) : 'not-installed', usedBy, capabilities,
    })
    const xrayRamMb = typeof runtime?.xrayRssBytes === 'number' && Number.isFinite(runtime.xrayRssBytes) && runtime.xrayRssBytes >= 0
      ? Math.round(runtime.xrayRssBytes / (1024 * 1024))
      : null
    const groups = parseRuntimeGroups(runtime?.groups, config.exitGroups)
    const profiles: Runtime['profiles'] = Object.fromEntries(
      config.profiles.filter(({ id }) => this.probes[id]).map(({ id }) => [id, this.probes[id]]),
    )
    const rawGroupViews: LegacyExitGroupRuntimeView[] = !runtime?.groups
      ? []
      : Array.isArray(runtime.groups)
        ? runtime.groups
        : Object.values(runtime.groups) as LegacyExitGroupRuntimeView[]
    for (const view of rawGroupViews) {
      if (!Array.isArray(view.members)) continue
      for (const member of view.members) {
        if (!member.id) continue
        const existing = profiles[member.id]
        if (existing && (existing.state === 'pending' || existing.state === 'probing')) continue
        const memberTime = member.checkedAt ? Date.parse(member.checkedAt) : NaN
        const existingTime = existing?.measuredAt ? Date.parse(existing.measuredAt) : NaN
        const isNewer = Number.isFinite(memberTime) && (!Number.isFinite(existingTime) || memberTime > existingTime)
        if (existing && !isNewer) continue
        if (member.ok == null && member.latencyMs == null && !member.checkedAt) continue
        const probeState: ProbeResult['state'] =
          member.ok === true ? 'ok'
          : member.ok === false ? 'down'
          : 'untested'
        const latencyMs = typeof member.latencyMs === 'number' && Number.isFinite(member.latencyMs) && member.latencyMs >= 0
          ? Math.round(member.latencyMs)
          : undefined
        profiles[member.id] = {
          state: probeState,
          method: 'https',
          ...(latencyMs !== undefined ? { medianMs: latencyMs } : {}),
          ...(member.checkedAt ? { measuredAt: member.checkedAt } : {}),
          samples: 1,
          ...(member.ok === false && member.consecutiveFailures && member.consecutiveFailures > 0
            ? { note: `Ошибок подряд: ${member.consecutiveFailures}` }
            : {}),
        }
      }
    }
    const rawVpnProfileId = runtime?.vpn.profile ?? ''
    const effectiveActiveProfileId = (rawVpnProfileId && groups[rawVpnProfileId])
      ? (groups[rawVpnProfileId].selectedProfileId ?? null)
      : (rawVpnProfileId || null)
    if (effectiveActiveProfileId && runtime?.vpn.enabled && runtime.vpn.health) {
      const health = runtime.vpn.health
      const existing = profiles[effectiveActiveProfileId]
      const inProgress = existing && (existing.state === 'pending' || existing.state === 'probing')
      if (!inProgress) {
        const healthTime = health.checkedAt ? Date.parse(health.checkedAt) : NaN
        const existingTime = existing?.measuredAt ? Date.parse(existing.measuredAt) : NaN
        const isNewer = Number.isFinite(healthTime) && (!Number.isFinite(existingTime) || healthTime > existingTime)
        if (!existing || existing.state === 'untested' || isNewer) {
          const probeState: ProbeResult['state'] =
            health.status === 'verified' ? 'ok'
            : health.status === 'failed' ? 'down'
            : health.status === 'unverified' ? 'degraded'
            : 'untested'
          if (probeState !== 'untested' || !existing) {
            const latencyMs = typeof health.latencyMs === 'number' && Number.isFinite(health.latencyMs) && health.latencyMs >= 0
              ? Math.round(health.latencyMs)
              : undefined
            profiles[effectiveActiveProfileId] = {
              state: probeState,
              method: 'https',
              ...(latencyMs !== undefined ? { medianMs: latencyMs } : {}),
              ...(health.checkedAt ? { measuredAt: health.checkedAt } : {}),
              samples: 1,
              ...(health.message?.trim() ? { note: health.message.trim() } : {}),
            }
          }
        }
      }
    }
    const dnsError = dns?.error?.trim() || undefined
    const lanBroken = Boolean(dns?.lan && !dns.lanActive)
    const dnsDetail = dnsError ?? (lanBroken ? 'Перехват DNS для локальной сети не активен.' : undefined)
    const dnsRuntime = ((): Runtime['dns'] => {
      if (!dns) return {}
      const fp = dnsFingerprint(dns)
      const cached = this.dnsProbe?.fingerprint === fp ? this.dnsProbe.result : undefined
      const apiPrimary = parseDnsStatus(dns.primaryStatus, dns.protocol)
      const apiFallback = dns.secondary ? parseDnsStatus(dns.secondaryStatus, dns.protocol) : null
      const directUpstream = dns.directUpstream?.trim() || ''
      const directProto: LegacyDNS['protocol'] = directUpstream
        ? (inferDirectUpstreamProtocol(directUpstream) === 'udp' ? 'plain' : inferDirectUpstreamProtocol(directUpstream) as 'doh' | 'dot')
        : dns.protocol
      const apiDirect = directUpstream ? parseDnsStatus(dns.directStatus, directProto) : null
      const hasConfirmedProbe = (probe: ProbeResult | null) => probe?.state === 'ok' || probe?.state === 'down'
      const apiActive: Runtime['dns'][string]['active'] | undefined =
        dns.active === 'primary' || dns.active === 'fallback' ? dns.active
        : dns.active === 'none' ? (hasConfirmedProbe(apiPrimary) || hasConfirmedProbe(apiFallback) ? 'none' : 'unknown')
        : dns.active === 'unknown' ? 'unknown'
        : undefined
      const method = dns.protocol === 'doh' ? 'https' as const : 'tcp' as const
      const primary = cached?.primary ?? apiPrimary ?? { state: 'untested' as const, method }
      const fallback = dns.secondary ? (cached?.fallback ?? apiFallback ?? { state: 'untested' as const, method }) : null
      const cachedDirect = cached?.direct && !(dns.directStatus?.ok === false || apiDirect?.state === 'down')
        ? cached.direct
        : undefined
      const direct = directUpstream
        ? (cachedDirect ?? apiDirect ?? { state: 'untested' as const, method: directProto === 'doh' ? 'https' as const : 'tcp' as const })
        : null
      const active: Runtime['dns'][string]['active'] =
        (cached && cached.active !== 'unknown' ? cached.active : undefined)
        ?? apiActive
        ?? (primary.state === 'ok' ? 'primary' : fallback?.state === 'ok' ? 'fallback' : (hasConfirmedProbe(apiPrimary) || hasConfirmedProbe(apiFallback) ? 'none' : 'unknown'))
      const blocklist: DnsBlocklistState | undefined = (
        dns.blocklistEntries !== undefined
        || dns.sampleBlocked !== undefined
        || dns.blocklistUpdatedAt !== undefined
        || dns.blocklistNextRefreshAt !== undefined
        || dns.blocklistSizeBytes !== undefined
        || dns.blocklistError !== undefined
        || dns.blocklistRefreshing !== undefined
      ) ? {
        ...(typeof dns.blocklistEntries === 'number' ? { entries: dns.blocklistEntries } : {}),
        ...(typeof dns.sampleBlocked === 'boolean' ? { sampleBlocked: dns.sampleBlocked } : {}),
        ...(dns.blocklistUpdatedAt ? { updatedAt: dns.blocklistUpdatedAt } : {}),
        ...(dns.blocklistNextRefreshAt ? { nextRefreshAt: dns.blocklistNextRefreshAt } : {}),
        ...(typeof dns.blocklistSizeBytes === 'number' ? { sizeBytes: dns.blocklistSizeBytes } : {}),
        ...(dns.blocklistError?.trim() ? { error: dns.blocklistError.trim() } : {}),
        ...(typeof dns.blocklistRefreshing === 'boolean' ? { refreshing: dns.blocklistRefreshing } : {}),
      } : undefined
      return {
        [DNS_ID]: {
          primary,
          fallback,
          ...(direct ? { direct } : {}),
          ...(directUpstream && dns.directStatus ? { directStatus: dns.directStatus } : {}),
          active,
          lanActive: dns.lanActive,
          ...((dns.ipv6Guard ?? dns.ipv6GuardMode) ? { ipv6Guard: dns.ipv6Guard ?? dns.ipv6GuardMode } : {}),
          ...(dns.ipv6DnsMode ? { ipv6DnsMode: dns.ipv6DnsMode } : {}),
          error: dnsError,
          ...(typeof dns.vpnFallbackCount === 'number' && Number.isFinite(dns.vpnFallbackCount) && dns.vpnFallbackCount >= 0
            ? { vpnFallbackCount: dns.vpnFallbackCount }
            : {}),
          ...(blocklist ? { blocklist } : {}),
          ...(dns.rewrites !== undefined ? { rewrites: dns.rewrites } : {}),
        },
      }
    })()
    const activeZapret = runtime?.zapret
    const expectedZapret = activeZapret?.youtube.enabled || activeZapret?.discord.enabled
    const queueStatus = activeZapret?.engineStatus
    const installedZapret = Boolean(activeZapret?.engineVersion || activeZapret?.available)
    const zapretState: Runtime['services']['zapret']['state'] =
      queueStatus === 'running' || queueStatus === 'degraded' ? queueStatus
        : expectedZapret || (installedZapret && queueStatus === 'unknown') ? 'degraded'
        : installedZapret ? 'stopped' : 'not-installed'
    const zapretPackets = typeof activeZapret?.packets === 'number' && Number.isFinite(activeZapret.packets) ? activeZapret.packets : undefined
    const zapretBytes = typeof activeZapret?.bytes === 'number' && Number.isFinite(activeZapret.bytes) ? activeZapret.bytes : undefined
    const zapretQueueSeq = typeof activeZapret?.queueSeq === 'number' && Number.isFinite(activeZapret.queueSeq) ? activeZapret.queueSeq : undefined
    const zapretMode = typeof activeZapret?.mode === 'string' && activeZapret.mode.trim() ? activeZapret.mode.trim() : undefined
    const zapretUdpReachable = typeof activeZapret?.udpReachable === 'boolean' ? activeZapret.udpReachable : undefined
    const zapretLanMode = typeof activeZapret?.lanMode === 'string' ? activeZapret.lanMode.trim() : undefined
    const optNum = (v: unknown) => typeof v === 'number' && Number.isFinite(v) ? v : undefined
    const optStr = (v: unknown) => typeof v === 'string' && v.trim() ? v.trim() : undefined
    const optBool = (v: unknown) => typeof v === 'boolean' ? v : undefined
    const tcpPackets = optNum(activeZapret?.tcpPackets)
    const tcpBytes = optNum(activeZapret?.tcpBytes)
    const udpPackets = optNum(activeZapret?.udpPackets)
    const udpBytes = optNum(activeZapret?.udpBytes)
    const totalPackets = zapretPackets ?? (tcpPackets !== undefined || udpPackets !== undefined ? (tcpPackets ?? 0) + (udpPackets ?? 0) : undefined)
    const serverPacketsSeen = activeZapret?.packetsSeen === true || (totalPackets ?? 0) > 0
    const zapretTelemetry: ZapretTelemetry | undefined = activeZapret ? {
      ...(zapretPackets !== undefined ? { packets: zapretPackets } : {}),
      ...(zapretBytes !== undefined ? { bytes: zapretBytes } : {}),
      ...(zapretQueueSeq !== undefined ? { queueSeq: zapretQueueSeq } : {}),
      ...(activeZapret.packetsSeen !== undefined || totalPackets !== undefined ? { packetsSeen: serverPacketsSeen } : {}),
      ...(zapretMode !== undefined ? { mode: zapretMode } : {}),
      ...(zapretUdpReachable !== undefined ? { udpReachable: zapretUdpReachable } : {}),
      ...(zapretLanMode !== undefined ? { lanMode: zapretLanMode } : {}),
      ...(optStr(activeZapret.nfqws2Version ?? activeZapret.engineVersion) !== undefined ? { nfqws2Version: optStr(activeZapret.nfqws2Version ?? activeZapret.engineVersion) } : {}),
      ...(optStr(activeZapret.bundledVersion) !== undefined ? { bundledVersion: optStr(activeZapret.bundledVersion) } : {}),
      ...(optStr(activeZapret.luaBundleVersion) !== undefined ? { luaBundleVersion: optStr(activeZapret.luaBundleVersion) } : {}),
      ...(optNum(activeZapret.blobCount) !== undefined ? { blobCount: optNum(activeZapret.blobCount) } : {}),
      ...(optBool(activeZapret.usingBundledBinary) !== undefined ? { usingBundledBinary: optBool(activeZapret.usingBundledBinary) } : {}),
      ...(optNum(activeZapret.pid) !== undefined ? { pid: optNum(activeZapret.pid) } : {}),
      ...(optNum(activeZapret.rssKb) !== undefined ? { rssKb: optNum(activeZapret.rssKb) } : {}),
      ...(optNum(activeZapret.uptimeSec) !== undefined ? { uptimeSec: optNum(activeZapret.uptimeSec) } : {}),
      ...(optBool(activeZapret.trialActive) !== undefined ? { trialActive: optBool(activeZapret.trialActive) } : {}),
      ...(optNum(activeZapret.trialQueue) !== undefined ? { trialQueue: optNum(activeZapret.trialQueue) } : {}),
      ...(optStr(activeZapret.trialStrategy) !== undefined ? { trialStrategy: optStr(activeZapret.trialStrategy) } : {}),
      ...(optBool(activeZapret.replyHookActive) !== undefined ? { replyHookActive: optBool(activeZapret.replyHookActive) } : {}),
      ...(tcpPackets !== undefined ? { tcpPackets } : {}),
      ...(tcpBytes !== undefined ? { tcpBytes } : {}),
      ...(udpPackets !== undefined ? { udpPackets } : {}),
      ...(udpBytes !== undefined ? { udpBytes } : {}),
    } : undefined
    const zapret = Object.fromEntries(zapretIds.map((id) => {
      const service = activeZapret?.[id]
      const enabled = Boolean(service?.enabled)
      const it = this.zapretProbe.get(id)
      const previous = it?.strategy === service?.strategy && it?.enabled === service?.enabled ? it : undefined
      const probeVerified = previous?.reply.status === 'verified'
      const packetsSeen = enabled && (serverPacketsSeen || probeVerified)
      return [id, {
        engine: enabled ? zapretState : 'stopped',
        packetsSeen,
        payloadCheck: previous ? toProbe(previous.reply).state : 'untested',
        effective: enabled ? 'Назначен Zapret' : 'По обычным правилам',
        ...(enabled && zapretPackets !== undefined ? { packets: zapretPackets } : {}),
        ...(enabled && zapretBytes !== undefined ? { bytes: zapretBytes } : {}),
        ...(enabled && zapretQueueSeq !== undefined ? { queueSeq: zapretQueueSeq } : {}),
        ...(enabled && zapretMode !== undefined ? { mode: zapretMode } : {}),
        ...(enabled && zapretUdpReachable !== undefined ? { udpReachable: zapretUdpReachable } : {}),
        ...(enabled && zapretLanMode !== undefined ? { lanMode: zapretLanMode } : {}),
      }]
    })) as Runtime['zapret']
    // The kernel counters below only identify the default WAN interface. They
    // cannot attest end-to-end internet access or an external address.
    return {
      link: { state: 'online', latencyMs: Math.round(performance.now() - started), lastSyncAt: now() },
      wan: { state: 'unknown', uplinkId: WAN_ID, publicIp: '' },
      vpn: runtime?.vpn,
      loadedRevision: config.revision,
      lastApply: this.lastApply ?? { revision: config.revision, at: status.startedAt ?? dateUnknown, result: 'ok' },
      networkChecks: { passed: 0, failed: 0, untested: 0, at: dateUnknown },
      services: {
        core: { state: 'running', label: 'Ядро RouteHub', detail: runtime?.vpn.enabled ? 'VPN включён' : 'VPN выключен' },
        zapret: {
          state: zapretState,
          label: 'Zapret 2',
          detail: activeZapret?.engineVersion ? `nfqws2 v${activeZapret.engineVersion.replace(/^v/i, '')}` : undefined,
        },
        dns: { state: dnsError || lanBroken ? 'degraded' : dns ? state(dns.enabled) : 'not-installed', label: 'Резолвер RouteHub', detail: dnsDetail },
        collector: { state: traffic.state === 'error' ? 'failed' : traffic.state === 'stale' ? 'degraded' : 'running', label: traffic.object },
      },
      profiles,
      groups, sets: {}, dns: dnsRuntime, zapret, zapretTelemetry,
      engines: [
        engine('xray', 'Xray', runtime?.xrayVersion?.trim() || 'версия не сообщена', activeProfiles.length - awgProfiles.length, true,
          ['VLESS', 'Hysteria2', 'Trojan'], 'Пакет RouteHub или GitHub Releases', xrayRamMb, null),
        engine('sing-box', 'sing-box', null, 0, false),
        engine('awg-routehub', 'AmneziaWG RouteHub', `пакет RouteHub ${status.version}`,
          awgProfiles.filter(({ adapter }) => adapter.engine === 'awg-routehub').length,
          Boolean(runtime?.vpn.enabled && effectiveActiveProfileId && awgProfiles.some(({ id, adapter }) => id === effectiveActiveProfileId && adapter.engine === 'awg-routehub')),
          ['AmneziaWG'], 'Обновляется с пакетом RouteHub'),
        ...(awgProfiles.some(({ adapter }) => adapter.engine === 'awg-keenetic')
          ? [engine('awg-keenetic', 'Keenetic WireGuard ASC', 'настроено',
            awgProfiles.filter(({ adapter }) => adapter.engine === 'awg-keenetic').length,
            Boolean(runtime?.vpn.enabled && effectiveActiveProfileId && awgProfiles.some(({ id, adapter }) => id === effectiveActiveProfileId && adapter.engine === 'awg-keenetic')),
            ['WireGuard ASC'], 'Обновляется с KeeneticOS')]
          : []),
      ],
      trial: null,
    }
  }

  getRouterResources(): Promise<RouterResources> {
    return json<RouterResources>('/api/panel/router-resources')
  }

  getVpnHistory(): Promise<VpnHistoryResponse> {
    return json<VpnHistoryResponse>('/api/panel/vpn-history')
  }

  getServiceLogStorage(): Promise<ServiceLogStorage> {
    return json<ServiceLogStorage>('/api/panel/log-storage')
  }

  getSystemLogs(params?: { source?: SystemLogSource; lines?: number; q?: string }): Promise<SystemLogResponse> {
    const qs = new URLSearchParams()
    if (params?.source) qs.set('source', params.source)
    if (params?.lines != null && params.lines > 0) qs.set('lines', String(params.lines))
    if (params?.q?.trim()) qs.set('q', params.q.trim())
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return json<SystemLogResponse>(`/api/panel/logs${suffix}`)
  }

  getDnsLog(params?: { onlyBlocked?: boolean; q?: string; client?: string; limit?: number }): Promise<DnsLogResponse> {
    const qs = new URLSearchParams()
    if (params?.onlyBlocked) qs.set('onlyBlocked', 'true')
    if (params?.q?.trim()) qs.set('q', params.q.trim())
    if (params?.client?.trim()) qs.set('client', params.client.trim())
    if (params?.limit != null && params.limit > 0) qs.set('limit', String(params.limit))
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return json<DnsLogResponse>(`/api/dns/log${suffix}`)
  }

  clearDnsLog(): Promise<{ cleared: boolean }> {
    return json<{ cleared: boolean }>('/api/dns/log/clear', 'POST', {})
  }

  getHitLog(params?: HitLogQuery): Promise<HitLogResponse> {
    const qs = new URLSearchParams()
    qs.set('limit', String(params?.limit && params.limit > 0 ? params.limit : 200))
    if (params?.search?.trim()) qs.set('search', params.search.trim())
    if (params?.action) qs.set('action', params.action)
    if (params?.device?.trim()) qs.set('device', params.device.trim())
    return json<HitLogResponse>(`/api/panel/hit-log?${qs.toString()}`)
  }

  clearHitLog(): Promise<{ cleared: number }> {
    return json<{ cleared: number }>('/api/panel/hit-log/clear', 'POST', {})
  }

  async quickDomainRule(req: QuickDomainRuleRequest): Promise<QuickDomainRuleResponse> {
    const result = await json<QuickDomainRuleResponse>('/api/panel/rules/quick-domain', 'POST', req)
    this.cacheUntil = 0
    this.publish('config', 'runtime', 'events')
    return result
  }

  async updateAwgParams(profileId: string, params: AwgParamsUpdate): Promise<AwgParamsResponse> {
    const revision = params.revision ?? this.snapshot?.plan.revision
    const body = revision ? { ...params, revision } : params
    const result = await json<AwgParamsResponse>(`/api/exits/profiles/${encodeURIComponent(profileId)}/awg-params`, 'PUT', body)
    this.cacheUntil = 0
    this.publish('config', 'runtime', 'events')
    return result
  }

  async setProfilePause(profileId: string, params: ProfilePauseUpdate): Promise<ProfilePauseResponse> {
    const revision = params.revision ?? this.snapshot?.plan.revision
    const body = revision ? { ...params, revision } : params
    const result = await json<ProfilePauseResponse>(`/api/exits/profiles/${encodeURIComponent(profileId)}/pause`, 'PUT', body)
    this.cacheUntil = 0
    this.publish('config', 'runtime', 'events')
    return result
  }

  getExtraSegments(): Promise<ExtraSegmentsResponse> {
    return json<ExtraSegmentsResponse>('/api/network/extra-segments')
  }

  async saveExtraSegments(segments: ExtraLanSegment[]): Promise<SaveExtraSegmentsResponse> {
    const revision = this.snapshot?.plan.revision
    const body = revision ? { segments, revision } : { segments }
    const result = await json<SaveExtraSegmentsResponse>('/api/network/extra-segments', 'PUT', body)
    this.cacheUntil = 0
    this.publish('config', 'topology', 'runtime', 'events')
    return result
  }

  probeTproxy(): Promise<TproxyProbe> {
    return json<TproxyProbe>('/api/network/tproxy-probe', 'POST', {})
  }

  getLanMode(): Promise<LanModeState> {
    return json<LanModeState>('/api/network/lan-mode')
  }

  async switchLanMode(input: SwitchLanModeInput): Promise<LanModeState> {
    const revision = input.revision ?? this.snapshot?.plan.revision
    const body = revision ? { ...input, revision } : input
    const state = await json<LanModeState>('/api/network/lan-mode', 'PUT', body)
    this.cacheUntil = 0
    this.publish('config', 'runtime', 'capabilities', 'topology', 'events')
    return state
  }

  async confirmLanMode(): Promise<LanModeState & { revision?: string }> {
    const state = await json<LanModeState & { revision?: string }>('/api/network/lan-mode/confirm', 'POST', {})
    this.cacheUntil = 0
    this.publish('config', 'runtime', 'capabilities', 'events')
    return state
  }

  async rollbackLanMode(): Promise<LanModeState> {
    const state = await json<LanModeState>('/api/network/lan-mode/rollback', 'POST', {})
    this.cacheUntil = 0
    this.publish('config', 'runtime', 'capabilities', 'events')
    return state
  }

  async getTraffic(period: TrafficPeriod): Promise<TrafficSeries> {
    const result = await json<{
      interface?: string; startedAt?: string
      samples: { at: string; receiveMbit: number; sendMbit: number }[]
    }>('/api/traffic')
    const seconds = { '5m': 300, '15m': 900, '1h': 3600 }[period]
    const stepSec = 5
    const interval = stepSec * 1000
    const base = Math.floor(Date.now() / interval) * interval - seconds * 1000 + interval
    const points: TrafficSeries['points'] = Array.from({ length: seconds / stepSec }, () => null)
    const count = new Uint16Array(points.length)
    const samples = result.samples ?? []
    for (const sample of samples) {
      const t = Date.parse(sample.at)
      const index = Math.floor((t - base) / interval)
      if (!Number.isInteger(index) || index < 0 || index >= points.length) continue
      const previous = points[index] ?? { t: base + index * interval, rx: 0, tx: 0 }
      const n = ++count[index]
      previous.rx += (sample.receiveMbit * 125_000 - previous.rx) / n
      previous.tx += (sample.sendMbit * 125_000 - previous.tx) / n
      points[index] = previous
    }
    const lastSampleAt = samples.at(-1)?.at ?? null
    return {
      period, stepSec, points,
      historySec: result.startedAt ? Math.max(0, Math.min(seconds, Math.round((Date.now() - Date.parse(result.startedAt)) / 1000))) : 0,
      lastSampleAt,
      state: !lastSampleAt ? 'no-data' : Date.now() - Date.parse(lastSampleAt) > 20_000 ? 'stale' : points.some(Boolean) ? 'ok' : 'no-data',
      object: result.interface ? `WAN · ${result.interface}` : 'Счётчик WAN недоступен',
    }
  }

  private runTask(kind: TaskKind, title: string, scope: string, perform: () => Promise<unknown>): Task {
    const task = newTask(kind, title, scope)
    this.storeTask(task)
    void Promise.resolve().then(perform).then((result) => {
      this.storeTask(finalize(task, result))
    }).catch((error: unknown) => {
      this.storeTask(finalize(task, undefined, error instanceof Error ? error : new Error(String(error))))
    })
    return task
  }

  private storeTask(task: Task) {
    this.localTasks.set(task.id, task)
    if (task.state === 'done' || task.state === 'error') {
      const eventType: JournalEvent['type'] = task.kind === 'apply' || task.kind === 'rollback' ? task.kind
        : task.kind === 'dns-check' ? 'dns' : task.kind === 'zapret-check' ? 'zapret' : 'task'
      this.localEvents.set(task.id, {
        id: task.id, at: task.finishedAt ?? task.startedAt, type: eventType, severity: task.state === 'done' ? 'ok' : 'error',
        object: { kind: 'panel', name: task.scope }, title: task.title, detail: task.error,
      })
    }
    while (this.localTasks.size > 40) this.localTasks.delete(this.localTasks.keys().next().value!)
    while (this.localEvents.size > 40) this.localEvents.delete(this.localEvents.keys().next().value!)
    this.publish('tasks', 'events', 'runtime')
  }

  async getTasks(): Promise<Task[]> {
    const server = await json<Task[]>('/api/panel/tasks')
    return [...this.localTasks.values(), ...(server ?? [])].sort((a, b) => b.startedAt.localeCompare(a.startedAt))
  }

  async getEvents(): Promise<JournalEvent[]> {
    const server = await json<JournalEvent[]>('/api/panel/events')
    return [...this.localEvents.values(), ...(server ?? [])].sort((a, b) => b.at.localeCompare(a.at))
  }

  async getRevisions(): Promise<Revision[]> {
    const revisions = await json<LegacyRevision[]>('/api/panel/revisions')
    const active = await this.readConfig(false, false)
    this.revisions.clear()
    const list = revisions ?? []
    return list.map((item, index) => {
      const revision = typeof item.revisionNumber === 'number' && Number.isInteger(item.revisionNumber) && item.revisionNumber > 0
        ? item.revisionNumber
        : list.length - index
      this.revisions.set(revision, item.revision)
      return {
        revision,
        at: item.createdAt,
        by: item.by || 'RouteHub',
        summary: item.note || 'Без описания',
        result: item.result ?? 'ok',
        changes: typeof item.changes === 'number' ? item.changes : 0,
        active: item.active ?? item.revision === active.plan.revision,
      }
    })
  }

  async getGeoSources(): Promise<GeoSource[]> {
    const { plan } = await this.readConfig(false, false)
    interface RawGeoSource {
      id: string
      name?: string
      repository?: string
      asset?: string
      status?: string
      version?: string
      updatedAt?: string
      sizeBytes?: number
      lastCheckedAt?: string
      lastAttemptAt?: string
      nextUpdateAt?: string
      lastError?: string
      auto?: boolean
      frequency?: number
      groups?: string[]
      categories?: string[]
      countries?: string[]
      sites?: string[]
      usedBy?: string[] | number
      lastDiff?: GeoSourceDiff
      history?: GeoSourceHistoryEntry[]
    }
    const { sources } = await json<{ sources?: RawGeoSource[] }>('/api/geoip')
    const normalizeStatus = (raw: string | undefined, hasVersion: boolean): GeoSourceStatus => {
      if (raw === 'ready' || raw === 'ok') return 'ready'
      if (raw === 'missing') return 'missing'
      if (raw === 'stale') return 'stale'
      if (raw === 'failed' || raw === 'error') return 'failed'
      return hasVersion ? 'ready' : 'missing'
    }
    const allRules = [
      ...(plan.rules ?? []),
      ...(plan.devices ?? []).flatMap((device) => device.rules ?? []),
    ]
    return (sources ?? []).map((item) => {
      const source = plan.geoSources?.find(({ id }) => id === item.id)
      const asset = item.asset ?? source?.asset
      const repository = item.repository ?? source?.repository
      const groups = item.groups ?? item.countries ?? []
      const categories = item.categories ?? item.sites ?? []
      const tags = [...groups, ...categories]
      const uses = allRules.filter((rule) => rule.geoSource === item.id)
      const sizeBytes = typeof item.sizeBytes === 'number' && Number.isFinite(item.sizeBytes) && item.sizeBytes >= 0
        ? item.sizeBytes
        : undefined
      const lastError = item.lastError?.trim() || undefined
      const version = item.version?.trim() || '—'
      const hasVersion = Boolean(item.version?.trim())
      const kind: GeoSource['kind'] = (asset ?? '').toLowerCase().includes('geosite')
        || (asset ?? '').toLowerCase() === 'dlc.dat'
        || item.id.toLowerCase().includes('geosite')
        || categories.length > 0
        ? 'geosite'
        : 'geoip'
      const usedByCount = Array.isArray(item.usedBy)
        ? item.usedBy.length
        : typeof item.usedBy === 'number'
          ? item.usedBy
          : uses.length
      return {
        id: item.id,
        name: item.name ?? source?.name ?? item.id,
        ...(repository ? { repository } : {}),
        ...(asset ? { asset } : {}),
        version,
        sizeKb: sizeBytes != null ? Math.round(sizeBytes / 1024) : 0,
        ...(sizeBytes != null ? { sizeBytes } : {}),
        tags: tags.length,
        kind,
        lastCheck: item.lastCheckedAt ?? item.updatedAt ?? dateUnknown,
        ...(item.updatedAt ? { updatedAt: item.updatedAt } : {}),
        ...(item.lastCheckedAt ? { lastCheckedAt: item.lastCheckedAt } : {}),
        ...(item.lastAttemptAt ? { lastAttemptAt: item.lastAttemptAt } : {}),
        ...(item.nextUpdateAt ? { nextUpdateAt: item.nextUpdateAt } : {}),
        status: normalizeStatus(item.status, hasVersion),
        ...(lastError ? { error: lastError, lastError } : {}),
        auto: item.auto ?? source?.auto,
        frequency: item.frequency ?? source?.frequency,
        ...(groups.length ? { groups } : {}),
        ...(categories.length ? { categories } : {}),
        usedTags: [...new Set(uses.map((rule) => rule.geoIP || rule.geoSite || '').filter(Boolean))],
        usedByCount,
        ...(item.lastDiff ? { lastDiff: item.lastDiff } : {}),
        ...(Array.isArray(item.history) && item.history.length ? { history: item.history } : {}),
      }
    })
  }

  async updateGeoSource(id: string): Promise<GeoUpdateResult> {
    const result = await json<GeoUpdateResult>('/api/geoip/update', 'POST', { id })
    this.cacheUntil = 0
    this.publish('config', 'runtime', 'events')
    return {
      ...(result?.revision !== undefined ? { revision: result.revision } : {}),
      ...(typeof result?.updated === 'number' ? { updated: result.updated } : {}),
      ...(typeof result?.unchanged === 'number' ? { unchanged: result.unchanged } : {}),
      ...(typeof result?.failed === 'number' ? { failed: result.failed } : {}),
      ...(typeof result?.reloaded === 'boolean' ? { reloaded: result.reloaded } : {}),
    }
  }

  async saveGeoSource(source: GeoSourceInput): Promise<void> {
    const active = await json<LegacyPlan>('/api/plan')
    const before = active.geoSources ?? []
    const exists = before.some((item) => item.id === source.id)
    const geoSources = exists
      ? before.map((item) => (item.id === source.id ? source : item))
      : [...before, source]
    const payload: LegacyPlanUpdate = {
      revision: active.revision,
      profiles: active.profiles.map(({ id, protocol, label, location }) => ({ id, protocol, label, location })),
      rules: active.rules ?? [],
      devices: active.devices ?? [],
      defaultTarget: active.defaultTarget ?? 'direct',
      geoSources,
    }
    await json<LegacyPlan>('/api/plan', 'PUT', payload)
    this.cacheUntil = 0
    this.lastApply = undefined
    this.publish('config', 'runtime', 'events')
  }

  async deleteGeoSource(id: string): Promise<void> {
    const active = await json<LegacyPlan>('/api/plan')
    const geoSources = (active.geoSources ?? []).filter((item) => item.id !== id)
    const payload: LegacyPlanUpdate = {
      revision: active.revision,
      profiles: active.profiles.map(({ id: pid, protocol, label, location }) => ({ id: pid, protocol, label, location })),
      rules: active.rules ?? [],
      devices: active.devices ?? [],
      defaultTarget: active.defaultTarget ?? 'direct',
      geoSources,
    }
    await json<LegacyPlan>('/api/plan', 'PUT', payload)
    this.cacheUntil = 0
    this.lastApply = undefined
    this.publish('config', 'runtime', 'events')
  }

  getClassifiedFlows = emptyList
  async getUpdates(): Promise<UpdateInfo[]> {
    return (await optional<UpdateInfo[]>('/api/panel/cores/updates')) ?? []
  }

  getDaemonStatus(): Promise<{ version: string; startedAt?: string }> {
    return json<{ version: string; startedAt?: string }>('/api/status')
  }

  getSystemUpdate(): Promise<SystemUpdateStatus> {
    return json<SystemUpdateStatus>('/api/system/update')
  }

  async getSystemStorage(): Promise<SystemStorageReport> {
    if (this.storageCache && Date.now() < this.storageCache.until) {
      const report = this.storageCache.report
      this.storageCache = null
      return report
    }
    this.storageCache = null
    return json<SystemStorageReport>('/api/system/storage')
  }

  async cleanupSystemStorage(req: StorageCleanupRequest): Promise<StorageCleanupResult> {
    const result = await json<StorageCleanupResult>('/api/system/storage/cleanup', 'POST', req)
    this.storageCache = { report: result.storage, until: Date.now() + 800 }
    this.publish('system-storage', 'runtime', 'tasks', 'events')
    return result
  }

  async updateStorageSettings(req: StorageSettingsRequest): Promise<SystemStorageReport> {
    const report = await json<SystemStorageReport>('/api/system/storage/settings', 'PUT', req)
    this.storageCache = { report, until: Date.now() + 800 }
    this.publish('system-storage')
    return report
  }

  async checkSystemUpdate(channel?: SystemUpdateChannel): Promise<SystemUpdateStatus> {
    const status = await json<SystemUpdateStatus>('/api/system/update/check', 'POST', channel ? { channel } : {})
    this.publish('runtime', 'tasks', 'events')
    return status
  }

  async applySystemUpdate(targetVersion?: string, channel?: SystemUpdateChannel): Promise<SystemUpdateActionResponse> {
    const body: { targetVersion?: string; channel?: SystemUpdateChannel } = {}
    if (targetVersion !== undefined) body.targetVersion = targetVersion
    if (channel !== undefined) body.channel = channel
    const response = await json<SystemUpdateActionResponse>('/api/system/update/apply', 'POST', body)
    this.publish('runtime', 'tasks', 'events')
    return response
  }

  async rollbackSystemUpdate(): Promise<SystemUpdateActionResponse> {
    const response = await json<SystemUpdateActionResponse>('/api/system/update/rollback', 'POST', {})
    this.publish('runtime', 'tasks', 'events')
    return response
  }

  checkUpdate(component: UpdateComponent): Promise<Task> {
    return this.startCoreUpdate(component, 'check')
  }

  runUpdate(component: UpdateComponent): Promise<Task> {
    return this.startCoreUpdate(component, 'install')
  }

  private async startCoreUpdate(component: UpdateComponent, action: 'check' | 'install') {
    if (component !== 'xray') throw new Error('Из панели обновляется Xray.')
    const task = await json<Task>(`/api/panel/cores/xray/${action}`, 'POST', {})
    this.cacheUntil = 0
    this.publish('tasks', 'runtime', 'events')
    return task
  }
  observeConnections(seconds: number, deviceId?: string) {
    return json<ConnectionObservation>('/api/panel/connections/observe', 'POST', { seconds, deviceId })
  }
  confirmTrial = unsupported
  rollbackTrial = unsupported
  cancelTask = unsupported

  async getSubscriptionStatus(): Promise<SubscriptionStatus[]> {
    const snapshot = await optional<{ statuses: SubscriptionStatus[] }>('/api/panel/subscriptions')
    return snapshot?.statuses ?? []
  }

  async previewSubscription(id: string): Promise<SubscriptionPreview> {
    try {
      const preview = await json<SubscriptionPreview | null>('/api/panel/subscriptions/preview', 'POST', { id })
      if (!preview || preview.subscriptionId !== id || typeof preview.ok !== 'boolean' ||
        !Number.isFinite(Date.parse(preview.fetchedAt)) ||
        ![preview.added, preview.changed, preview.missing, preview.incompatible, preview.ambiguous].every(Array.isArray)) {
        return subscriptionPreviewFailure(id, 'Роутер вернул ответ API в неожиданном формате.')
      }
      return preview
    } catch (error) {
      if (error instanceof RequestError) {
        const status = `HTTP ${error.status}`
        const detail = error.message.endsWith(status) ? error.message : `Панель вернула ${status}. ${error.message}`
        return subscriptionPreviewFailure(id, detail)
      }
      return subscriptionPreviewFailure(id, error instanceof SyntaxError
        ? 'Роутер вернул ответ API в неожиданном формате.'
        : 'Нет ответа от панели. Проверьте связь с роутером и повторите запрос.')
    } finally {
      this.publish('events')
    }
  }

  async probeSubscriptionProfile(subscriptionId: string, previewToken: string, profileId: string): Promise<ProbeResult> {
    return this.withProfileProbe(() =>
      this.requestProfileProbe('/api/panel/subscriptions/probe', { subscriptionId, previewToken, profileId }))
  }

  async probeSubscriptionProfiles(subscriptionId: string, previewToken: string, ids: string[], report: (update: ProfileProbeUpdate) => void, signal?: AbortSignal) {
    return this.withProfileProbe(() => this.runProbePool(
      [...new Set(ids)], '/api/panel/subscriptions/probe', (profileId) => ({ subscriptionId, previewToken, profileId }), report, signal,
    ))
  }

  async saveSubscription(input: SubscriptionInput, baseRevision: number): Promise<void> {
    const prev = this.recent.get(baseRevision)
    const active = await this.readConfig(true, false)
    if (this.hasConcurrentChange(prev, baseRevision, active)) throw new Error('Настройки изменились. Откройте форму заново.')
    await json('/api/panel/subscriptions', 'PUT', { ...input, revision: active.plan.revision })
    this.cacheUntil = 0
    this.lastApply = undefined
    this.publish('config', 'events')
  }

  async deleteSubscription(id: string, baseRevision: number): Promise<void> {
    const prev = this.recent.get(baseRevision)
    const active = await this.readConfig(true, false)
    if (this.hasConcurrentChange(prev, baseRevision, active)) throw new Error('Настройки изменились. Откройте форму заново.')
    await json('/api/panel/subscriptions', 'DELETE', { id, revision: active.plan.revision })
    this.cacheUntil = 0
    this.lastApply = undefined
    this.publish('config', 'events')
  }

  async refreshSubscription(id: string, token?: string): Promise<Task> {
    if (!token) throw new Error('Сначала загрузите предпросмотр подписки.')
    const active = await this.readConfig(false, false)
    const name = active.config.subscriptions.find((item) => item.id === id)?.name ?? 'Подписка'
    return this.runTask('subscription-refresh', 'Обновление подписки', name, async () => {
      try {
        return await json('/api/panel/subscriptions/refresh', 'POST', { id, token })
      } finally {
        this.cacheUntil = 0
        this.lastApply = undefined
        this.publish('config', 'events')
      }
    })
  }

  private async getZapretStrategyNameMap(runtime?: LegacyRuntime | null): Promise<Record<string, string>> {
    const map: Record<string, string> = { ...this.zapretStrategyNames }
    for (const s of runtime?.zapret.strategies ?? this.snapshot?.runtime?.zapret.strategies ?? []) {
      if (s.id && s.label && !map[s.id]) map[s.id] = s.label
    }
    if (Object.keys(this.zapretStrategyNames).length === 0) {
      try {
        const catalog = await this.getZapretStrategies()
        for (const s of catalog.strategies) {
          if (s.id && s.name) map[s.id] = s.name
        }
      } catch {
        // Fall back to runtime strategy labels or strategy IDs.
      }
    }
    return map
  }

  async getZapretStrategies(): Promise<ZapretStrategiesResponse> {
    const catalog = await optional<{
      strategies?: RawZapretStrategyInfo[]
      bundledVersion?: string
      luaBundleVersion?: string
      blobCount?: number
    }>('/api/zapret/strategies')
    if (catalog && Array.isArray(catalog.strategies)) {
      const strategies = catalog.strategies.map(normalizeZapretStrategy)
      this.zapretStrategyNames = Object.fromEntries(strategies.filter((s) => s.id && s.name).map((s) => [s.id, s.name]))
      return {
        strategies,
        bundledVersion: catalog.bundledVersion,
        luaBundleVersion: catalog.luaBundleVersion,
        blobCount: typeof catalog.blobCount === 'number' ? catalog.blobCount : 0,
      }
    }
    const runtime = await optional<LegacyRuntime>('/api/runtime')
    const protos: Proto[] = runtime?.zapret.udpReachable === true ? ['tcp', 'udp'] : ['tcp']
    const strategies: ZapretStrategyInfo[] = (runtime?.zapret.strategies ?? []).map((item) => normalizeZapretStrategy({
      id: item.id,
      name: item.label,
      builtIn: true,
      editable: false,
      services: item.services,
      protos,
      requiresConnbytes: false,
      args: '',
      inUseBy: [],
    }))
    this.zapretStrategyNames = Object.fromEntries(strategies.filter((s) => s.id && s.name).map((s) => [s.id, s.name]))
    return {
      strategies,
      bundledVersion: runtime?.zapret.bundledVersion ?? runtime?.zapret.engineVersion ?? undefined,
      luaBundleVersion: runtime?.zapret.luaBundleVersion,
      blobCount: runtime?.zapret.blobCount ?? 0,
    }
  }

  async createZapretStrategy(input: ZapretStrategyInput): Promise<ZapretStrategyInfo> {
    const payload = {
      ...(input.id?.trim() ? { id: input.id.trim() } : {}),
      name: input.name,
      description: input.description,
      services: input.services,
      args: input.args,
    }
    const created = await json<RawZapretStrategyInfo>('/api/zapret/strategies', 'POST', payload)
    const normalized = normalizeZapretStrategy(created)
    if (normalized.id && normalized.name) this.zapretStrategyNames[normalized.id] = normalized.name
    this.cacheUntil = 0
    this.publish('config', 'runtime', 'events')
    return normalized
  }

  async updateZapretStrategy(id: string, input: ZapretStrategyInput): Promise<ZapretStrategyInfo> {
    const payload = {
      name: input.name,
      description: input.description,
      services: input.services,
      args: input.args,
    }
    const updated = await json<RawZapretStrategyInfo>(`/api/zapret/strategies/${encodeURIComponent(id)}`, 'PUT', payload)
    const normalized = normalizeZapretStrategy(updated)
    if (normalized.id && normalized.name) this.zapretStrategyNames[normalized.id] = normalized.name
    this.cacheUntil = 0
    this.publish('config', 'runtime', 'events')
    return normalized
  }

  async deleteZapretStrategy(id: string): Promise<{ ok?: boolean; deleted?: boolean; id?: string }> {
    const result = await json<{ ok?: boolean; deleted?: boolean; id?: string }>(`/api/zapret/strategies/${encodeURIComponent(id)}`, 'DELETE', {})
    delete this.zapretStrategyNames[id]
    this.cacheUntil = 0
    this.publish('config', 'runtime', 'events')
    return result
  }

  validateZapretStrategy(args: string): Promise<ZapretValidateResult> {
    return json<ZapretValidateResult>('/api/zapret/strategies/validate', 'POST', { args })
  }

  async probeZapretDomain(input: ZapretDomainProbeInput): Promise<ZapretDomainProbeResponse> {
    const body = {
      domain: input.domain,
      testUdp: Boolean(input.testUdp ?? input.includeUdp),
      ...(input.strategyIds?.length ? { strategyIds: input.strategyIds } : {}),
    }
    const raw = await json<{
      domain?: string
      recommendedId?: string
      recommended?: string
      results?: RawZapretProbeScore[]
      scores?: RawZapretProbeScore[]
    }>('/api/zapret/probe-domain', 'POST', body)
    const strategyNamesById = await this.getZapretStrategyNameMap()
    const rawScores = Array.isArray(raw.results) ? raw.results : Array.isArray(raw.scores) ? raw.scores : []
    const results = rawScores.map((item) => normalizeZapretProbeScore(item, strategyNamesById))
    const recommendedId = raw.recommendedId
      ?? raw.recommended
      ?? results.find((item) => item.recommended)?.strategyId
    return {
      domain: raw.domain || input.domain,
      ...(recommendedId ? { recommendedId } : {}),
      results,
    }
  }

  getZapretLogs(lines = 100): Promise<ZapretLogsResponse> {
    const count = Math.max(10, Math.min(2000, Math.round(lines)))
    return json<ZapretLogsResponse>(`/api/zapret/logs?lines=${count}`)
  }

  private async prepare(config: Config, active: Snapshot): Promise<Write | null> {
    const { plan, runtime } = active
    const base = active.config
    const changes = diffConfig(base, config)
    if (!changes.length) return null
    const collections = new Set(changes.map(({ collection }) => collection))
    const unsupportedCollection = [...collections].find((name) =>
      !['policies', 'devicePolicies', 'profiles', 'exitGroups', 'sets', 'checks', 'games', 'dns', 'zapret', 'autostart', 'primaryProfileId'].includes(name))
    if (unsupportedCollection) throw new Error('Эти настройки не поддерживаются текущим обработчиком маршрутов.')

    const subsystem = (collection: string) => ['policies', 'devicePolicies', 'profiles', 'exitGroups', 'sets', 'checks', 'games'].includes(collection) ? 'plan' : collection
    if (new Set([...collections].map(subsystem)).size > 1) throw new Error('Правила, DNS, Zapret, VPN и автозапуск применяются по отдельности. Сохраните изменения по одной области.')

    if (collections.size === 1 && collections.has('games')) {
      const payload = { revision: plan.revision, games: config.games }
      return { path: '/api/plan', method: 'PUT', body: payload, legacyPlan: payload }
    }

    if (collections.size === 1 && collections.has('checks')) {
      const payload = { revision: plan.revision, savedChecks: config.checks }
      return { path: '/api/plan', method: 'PUT', body: payload, legacyPlan: payload }
    }

    if (collections.has('dns')) {
      if (base.dns.length !== 1 || config.dns.length !== 1) throw new Error('Настраивается единственный резолвер этого роутера.')
      const body = encodeDNS(config.dns[0], base.dns[0])
      if (body.lan && !active.dns?.lan && !active.dns?.lanAvailable) throw new Error('Перехват DNS в локальной сети недоступен на этой установке.')
      return { path: '/api/dns', method: 'PUT', body }
    }

    if (collections.has('autostart')) {
      if (!runtime) throw new Error('Управление автозапуском недоступно.')
      const next = config.autostart
      if (next.dns !== base.autostart.dns || next.initialPolicy !== 'last-applied' || next.waitForWanSec !== 0) {
        throw new Error('Настраивается автозапуск VPN и стратегий Zapret.')
      }
      const enabled = next.zapret !== base.autostart.zapret ? next.zapret : undefined
      return {
        path: '/api/runtime/boot', method: 'PUT',
        body: {
          vpn: next.vpn, profile: next.profileId ?? runtime.boot.profile,
          zapretYouTube: next.zapretYouTube !== base.autostart.zapretYouTube ? next.zapretYouTube : enabled ?? runtime.boot.zapretYouTube,
          zapretDiscord: next.zapretDiscord !== base.autostart.zapretDiscord ? next.zapretDiscord : enabled ?? runtime.boot.zapretDiscord,
        },
      }
    }

    if (collections.has('primaryProfileId')) {
      const validPrimaryTarget = config.profiles.some(({ id }) => id === config.primaryProfileId)
        || config.exitGroups.some(({ id }) => id === config.primaryProfileId)
      if (!runtime || !validPrimaryTarget) throw new Error('Выберите существующий профиль или группу VPN.')
      return { path: '/api/runtime/vpn', method: 'PUT', body: { enabled: runtime.vpn.enabled, profile: config.primaryProfileId } }
    }

    if (collections.has('zapret')) {
      const changed = config.zapret.filter((service) => !same(service, base.zapret.find(({ id }) => id === service.id)))
      if (changed.length !== 1 || config.zapret.length !== base.zapret.length) throw new Error('Применяйте изменения Zapret отдельно для каждого сервиса.')
      const next = changed[0]
      if (next.segmentIds.length || next.failAction.kind !== 'inherit' || next.selectionMode && next.selectionMode !== 'manual') {
        throw new Error('Текущее ядро применяет выбранную стратегию во всём управляемом сегменте, обычные правила действуют без Zapret.')
      }
      if (!runtime?.zapret.available) throw new Error('Zapret отключён в настройках RouteHub.')
      return { path: '/api/runtime/zapret', method: 'PUT', body: { service: next.id, enabled: next.enabled, strategy: next.strategyId } }
    }

    const currentDevices = base.devicePolicies.map(({ policyId }) => policyId).filter(Boolean)
    const deviceChange = changes.some(({ collection, id }) => collection === 'devicePolicies' || collection === 'policies' && id !== GLOBAL_ID && currentDevices.includes(id))
    const inventory = deviceChange ? await this.getInventory() : emptyInventory
    const payload = encodePlan(config, base, plan, inventory, this.imported)
    return { path: '/api/plan', method: 'PUT', body: payload, legacyPlan: payload }
  }

  private applyDetails(draft: Config, active: Snapshot, baseRevision: number): ApplyPlan {
    const changes = diffConfig(active.config, draft)
    return {
      baseRevision, changes, affected: {
        segments: knownSegment(active.plan) ? [knownSegment(active.plan)!.name] : [],
        devices: changes.filter(({ collection }) => collection === 'devicePolicies').map(({ label }) => label),
        rules: changes.some(({ collection }) => collection === 'policies') ? draft.policies.reduce((count, policy) => count + policy.rules.length, 0) : 0,
        profiles: changes.filter(({ collection }) => collection === 'profiles' || collection === 'primaryProfileId').map(({ label }) => label),
      },
      restarts: [],
      warnings: [], checks: [], errors: [], trial: noCapability,
    }
  }

  async previewApply(draft: Config, baseRevision: number): Promise<ApplyPlan> {
    const prev = this.recent.get(baseRevision)
    const active = await this.readConfig(true, false)
    const details = this.applyDetails(draft, active, baseRevision)
    if (this.hasConcurrentChange(prev, baseRevision, active)) {
      details.errors = ['Настройки изменились. Загрузите текущую конфигурацию и повторите проверку.']
      return details
    }
    try {
      const write = await this.prepare(draft, active)
      if (write?.legacyPlan) {
        const check = await json<Partial<Pick<ApplyPlan, 'warnings' | 'errors' | 'checks' | 'restarts'>>>('/api/panel/apply/preview', 'POST', write.legacyPlan)
        details.warnings = check.warnings ?? []
        details.errors = check.errors ?? []
        details.checks = check.checks ?? []
        details.restarts = check.restarts ?? []
      }
    } catch (error) {
      details.errors = [preflightError(error)]
    }
    return details
  }

  private async writeConfig(config: Config, active: Snapshot): Promise<Config> {
    const write = await this.prepare(config, active)
    if (!write) return active.config
    if (write.legacyPlan) {
      const plan = await json<LegacyPlan>(write.path, write.method, write.body)
      config.profiles.forEach(({ id }) => this.imported.delete(id))
      const applied = this.remember({ ...active, plan, config: projectConfig(plan, active.runtime, active.dns) }).config
      this.lastApply = { revision: applied.revision, at: now(), result: 'ok' }
      this.publish('runtime', 'capabilities', 'events', 'topology')
      return applied
    }
    // Acknowledge each dedicated runtime write from its server representation
    // and retain a matching configuration snapshot even if a refresh fails.
    const next = { ...active }
    if (write.path === '/api/dns') next.dns = await json<LegacyDNS>(write.path, write.method, write.body)
    else next.runtime = await json<LegacyRuntime>(write.path, write.method, write.body)
    next.config = projectConfig(next.plan, next.runtime, next.dns)
    const applied = this.remember(next).config
    this.lastApply = { revision: applied.revision, at: now(), result: 'ok' }
    this.publish('runtime', 'capabilities', 'events')
    return applied
  }

  async saveSettings(config: Config, baseRevision: number): Promise<Config> {
    const prev = this.recent.get(baseRevision)
    const active = await this.readConfig(true, false)
    if (this.hasConcurrentChange(prev, baseRevision, active)) throw new Error('Настройки уже изменились. Повторите редактирование с новой ревизии.')
    return this.writeConfig(config, active)
  }

  async apply(draft: Config, baseRevision: number, opts: { mode: 'full' } | { mode: 'trial'; deviceId: string; seconds: number }): Promise<ApplyResult> {
    if (opts.mode === 'trial') return unsupported()
    const prev = this.recent.get(baseRevision)
    const active = await this.readConfig(true, false)
    const conflict = (current: Config): ApplyResult => ({
      ok: false, conflict: {
        serverRevision: current.revision,
        theirChanges: prev ? diffConfig(prev.config, current) : [],
        by: 'RouteHub', at: now(),
      },
    })
    if (this.hasConcurrentChange(prev, baseRevision, active)) return conflict(active.config)
    const task = newTask('apply', 'Применить настройки', 'Роутер')
    try {
      await this.writeConfig(draft, active)
      const complete = finalize(task)
      this.storeTask(complete)
      this.publish('config')
      return { ok: true, task: complete }
    } catch (error) {
      if (error instanceof RequestError && error.status === 409 && prev) {
        const current = (await this.readConfig(true)).config
        if (current.revision !== baseRevision || prev.planRevision !== this.snapshot?.plan.revision) return conflict(current)
      }
      const failed = finalize(task, undefined, error)
      this.storeTask(failed)
      return { ok: true, task: failed }
    }
  }

  async rollbackTo(revision: number): Promise<Task> {
    const target = this.revisions.get(revision)
    if (!target) throw new Error('Эта ревизия недоступна. Обновите историю.')
    return this.runTask('rollback', 'Восстановить ревизию', 'Таблица маршрутизации', async () => {
      const active = await this.readConfig(true)
      await json<LegacyPlan>('/api/panel/revisions/restore', 'POST', { revision: target, baseRevision: active.plan.revision })
      this.cacheUntil = 0
      this.lastApply = undefined
      this.publish('config', 'topology', 'capabilities')
    })
  }

  async setVpnEnabled(enabled: boolean, profileId?: string): Promise<void> {
    const active = await this.readConfig(true)
    if (!active.runtime?.vpn.available) throw new Error('Добавьте профиль VPN.')
    const runtime = await json<LegacyRuntime>('/api/runtime/vpn', 'PUT', { enabled, profile: profileId ?? active.runtime.vpn.profile })
    this.remember({ ...active, runtime, config: projectConfig(active.plan, runtime, active.dns) })
    this.publish('config', 'runtime')
  }

  async evaluate(query: TraceQuery, config?: Config): Promise<TraceResult> {
    const active = await this.readConfig(false, false)
    if (config && !same(config, active.config)) throw new Error('Трассировка доступна для применённых правил.')
    const [topology, caps] = await Promise.all([this.getTopology(), this.getCapabilities()])
    const source = query.source
    const client = source.type === 'device' ? topology.devices.find(({ id }) => id === source.deviceId) : undefined
    if (source.type === 'device' && !client) throw new Error('Не удалось подтвердить сегмент этого устройства.')
    const segmentId = source.type === 'segment' ? source.segmentId : client?.segmentId
    const segment = topology.segments.find(({ id }) => id === segmentId)
    if (!segment?.routable.available) throw new Error('Этот сегмент не перехватывается RouteHub.')
    const clientMac = client?.mac
    const decision = await json<{
      rule?: string; target: string; scope: string; configuredTarget?: string; runtimeReason?: string; gamePresetId?: string
      clientPolicy?: { mode: string; active: boolean; reason?: string }
    }>('/api/evaluate', 'POST', {
      host: query.target, targetIP: query.resolvedIp, network: query.proto, port: query.port, clientMAC: clientMac,
    })
    const local = decision.scope === 'device'
    const device = active.config.devicePolicies.find(({ deviceId }) => deviceId === clientMac)
    const personal = active.config.policies.find(({ id }) => id === device?.policyId)
    const global = active.config.policies.find(({ id }) => id === GLOBAL_ID)
    const matched = local ? personal : global
    const rule = matched?.rules.find(({ name }) => name === decision.rule)
    const groupIds = new Set(active.config.exitGroups.map(({ id }) => id))
    const configuredTarget = decision.configuredTarget ?? decision.target
    const configured = fromTarget(configuredTarget, groupIds)
    const effective = fromTarget(decision.target, groupIds)
    const label = actionLabel(decision.target, active.config)
    const ip = query.target.includes(':') || /^(?:\d+\.){3}\d+$/.test(query.target)
    const family = (query.resolvedIp ?? query.target).includes(':') ? 'v6' : 'v4'
    const coverage = caps.interception.coverage ?? untestedCoverage()
    const supported = coverage[`${family}${query.proto}`].state !== 'unsupported'
    const limits = ['Расчёт по применённому плану. Для проверки соединения запустите сетевой тест.']
    if (!supported) limits.push('Такой транспорт или семейство IP не перехватывается в текущем режиме.')
    const steps: TraceResult['steps'] = []
    const personalLabel = personal?.name ?? device?.alias ?? client?.hostname ?? 'Устройство'
    const fixed = local && (decision.clientPolicy?.mode === 'fixed' || device?.mode === 'fixed-exit')
    if (client && !local) {
      const activePersonal = decision.clientPolicy?.active === true
      const inactiveNotes: Record<string, string> = {
        'global-only': 'Для устройства выбраны общие правила.',
        'lan-disabled': 'Перехват домашней сети выключен.',
        'missing-address': 'В политике нет закреплённого IPv4 устройства.',
        'unverified-address': 'Keenetic не подтвердил привязку IPv4 к этому устройству.',
      }
      steps.push({
        layer: 'device', scopeLabel: personalLabel, policyId: personal?.id,
        outcome: activePersonal ? 'no-match' : 'not-applicable',
        note: activePersonal ? 'Личные правила просмотрены. Подходящего правила нет, проверяются общие правила.'
          : inactiveNotes[decision.clientPolicy?.reason ?? '']
            ?? (device ? 'Применённый план передал трафик общим правилам.' : 'Личная политика не настроена.'),
      })
    }
    const scopeLabel = decision.gamePresetId ? 'Игровые пресеты' : matched?.name ?? (local ? personalLabel : 'Общие правила')
    if (!decision.rule && !fixed && !decision.gamePresetId) steps.push({
      layer: local ? 'device' : 'global', scopeLabel, policyId: matched?.id,
      outcome: 'no-match', note: 'Включённые правила этой области не совпали с запросом.',
    })
    if (decision.gamePresetId) {
      const preset = active.config.games.find(({ id }) => id === decision.gamePresetId)
      steps.push({
        layer: 'game', scopeLabel, outcome: 'matched',
        note: 'Точное совпадение игрового пресета после явных правил маршрутизации.',
        rule: {
          id: decision.gamePresetId, name: preset?.name ?? decision.rule ?? 'Игровой пресет', action: configured,
          match: `${query.resolvedIp ?? query.target}:${query.port} · ${query.proto.toUpperCase()}`, source: 'RouteHub',
        },
      })
    } else {
      steps.push({
        layer: decision.rule || fixed ? (local ? 'device' : 'global') : 'default',
        scopeLabel: decision.rule || fixed ? scopeLabel : local ? 'Выход по умолчанию устройства' : 'Общий выход по умолчанию',
        outcome: 'matched', policyId: matched?.id,
        note: fixed ? 'Для устройства указан единый выход.' : decision.rule || 'Применён выход по умолчанию.',
        ...(rule ? { rule: { id: rule.id, name: rule.name, action: configured, match: rule.matches.map(({ value }) => value).join(', '), source: 'RouteHub' } } : {}),
      })
    }
    const traversed = [decision.clientPolicy?.active || local ? personal : undefined, !local ? global : undefined]
    const policyChain = traversed.flatMap((policy) => policy ? [{ id: policy.id, name: policy.name, kind: policy.kind }] : [])
    const fallbackReason = supported ? ({
      'vpn-disabled': 'VPN выключен. Трафик по этому правилу направляется через обычный WAN.',
      'zapret-disabled': 'Обработка Zapret выключена. Трафик по этому правилу направляется через обычный WAN.',
    } as Record<string, string>)[decision.runtimeReason ?? ''] : undefined
    return {
      query,
      physical: { segmentId: segment.id, segmentName: segment.name, ssid: topology.ssids.find(({ id }) => id === client?.ssidId)?.name },
      policyChain,
      recognition: {
        via: ip ? 'ip' : 'domain', confidence: 'exact',
        detail: query.resolvedIp ? `Проверены домен и указанный IP ${query.resolvedIp}.` : 'Сопоставление запроса с применёнными правилами',
      },
      steps, configured, configuredLabel: actionLabel(configuredTarget, active.config),
      effective: { label: supported ? label : 'Перехват недоступен', viaFallback: !!fallbackReason, fallbackReason, suspended: supported && effective.kind === 'block' },
      coverage, limits,
    }
  }

  realTest(query: TraceQuery): Promise<Task> {
    return json<Task>('/api/panel/real-test', 'POST', query)
  }

  buildSupportReport(): Promise<SupportReport> {
    return json<SupportReport>('/api/panel/support-report')
  }

  async previewRuleImport(text: string, targetPolicyId: string, config: Config, input?: File | RuleImportOptions): Promise<RuleImportPreview> {
    const policy = config.policies.find(({ id }) => id === targetPolicyId)
    if (!policy) throw new Error('Выбранная политика недоступна.')
    const options = input instanceof File ? { files: [input] } : input ?? {}
    const action = options.action ?? (policy.defaultAction.kind === 'inherit' ? config.policies.find(({ id }) => id === GLOBAL_ID)?.defaultAction : policy.defaultAction)
    if (!action) throw new Error('Выберите маршрут для импортируемых правил.')
    const files = [...(options.files ?? [])]
    if (text.trim()) files.push(new File([text], 'pasted-rules.txt', { type: 'text/plain' }))
    const rows: RuleImportPreview['rows'] = []
    const matchKey = ({ name: _name, ...rule }: Omit<import('./contract').Rule, 'id'>) => JSON.stringify([
      rule.matches, rule.families, rule.protos, rule.ports, rule.action, rule.enabled,
    ])
    const previous = new Set(policy.rules.map(matchKey))
    for (const file of files) {
      const data = new FormData()
      data.set('file', file)
      data.set('target', toTarget(action))
      for (const key of ['format', 'type', 'domainMatch', 'template', 'geoSource'] as const) {
        if (options[key]) data.set(key, options[key])
      }
      const { rules } = await json<{ rules: LegacyRule[] }>('/api/import', 'POST', data)
      for (const item of rules ?? []) {
        if (rows.length >= 20_000) throw new Error('За один импорт допускается до 20 000 правил из всех источников.')
        const { id: _id, ...parsedRule } = fromRule(item, '')
        parsedRule.source = { type: 'import', label: file.name, at: now() }
        const key = matchKey(parsedRule)
        const duplicate = previous.has(key)
        previous.add(key)
        rows.push({ line: rows.length + 1, raw: item.name, match: parsedRule.matches[0], parsedRule, status: duplicate ? 'duplicate' : 'add' })
      }
    }
    return { rows, targetPolicyId, detected: 'RouteHub', format: options.format || 'Автоопределение RouteHub', limits: { maxBytes: 2 * 2 ** 20, maxLines: 20_000 } }
  }

  async previewProfileImport(text: string, options?: ProfileImportOptions): Promise<ProfileImportCandidate[]> {
    const file = options?.file ?? new File([text], options?.fileName ?? 'pasted-profile.txt', { type: 'text/plain' })
    const data = new FormData()
    data.set('file', file)
    if (options?.awgVersion) data.set('awgVersion', options.awgVersion)
    if (options?.interface) data.set('interface', options.interface)
    const response = await json<{ profiles: LegacyProfile[]; note?: string }>('/api/profiles/import', 'POST', data)
    this.previews.clear()
    return response.profiles.map((item) => {
      const profile = fromProfile(item)
      this.previews.set(item.id, item)
      return {
        key: item.id, raw: '', protocol: item.protocol, name: profile.name, transport: profile.transport,
        server: profile.server, status: 'ok', adapter: profile.adapter.engine,
        alternatives: [], requires: [], reason: response.note ?? profile.adapter.reason,
      }
    })
  }

  stageImportedProfile(key: string, profileId: string) {
    const profile = this.previews.get(key)
    if (!profile) throw new Error('Создайте новый предпросмотр профиля.')
    this.imported.set(profileId, profile)
    this.previews.delete(key)
    while (this.imported.size > 256) this.imported.delete(this.imported.keys().next().value!)
  }

  async probeImportedProfile(key: string): Promise<ProbeResult> {
    const entry = this.previews.get(key)
    if (!entry || entry.protocol !== 'vless' || (!entry.uri && !entry.outbound)) {
      throw new Error('Для проверки до добавления нужен профиль VLESS.')
    }
    return this.withProfileProbe(() =>
      this.requestProfileProbe('/api/panel/profiles/import/probe', {
        uri: entry.uri,
        outbound: entry.outbound,
      }))
  }

  async replaceProfileConnection(profileId: string, key: string): Promise<Config> {
    const imported = this.previews.get(key)
    if (!imported) throw new Error('Создайте новый предпросмотр профиля.')
    const active = await this.readConfig(true)
    const oldProfile = active.plan.profiles.find(({ id }) => id === profileId)
    if (!oldProfile) throw new Error('Профиль удалён. Обновите список.')
    if (imported.protocol !== oldProfile.protocol) throw new Error('Добавьте новый профиль, чтобы использовать другой протокол.')
    const payload = encodePlan(active.config, active.config, active.plan, emptyInventory, this.imported)
    const { awgNative: _kind, server: _server, label: _label, location: _location, ...secret } = imported
    payload.profiles = payload.profiles.map((profile) => profile.id === profileId
      ? { ...profile, ...secret, id: profileId }
      : profile)
    const plan = await json<LegacyPlan>('/api/plan', 'PUT', payload)
    this.previews.delete(key)
    delete this.probes[profileId]
    const config = this.remember({ ...active, plan, config: projectConfig(plan, active.runtime, active.dns) }).config
    this.lastApply = { revision: config.revision, at: now(), result: 'ok' }
    this.publish('config', 'runtime', 'capabilities', 'events')
    return config
  }

  async probeProfiles(ids: string[]): Promise<Task> {
    const profiles = [...new Set(ids)]
    if (!profiles.length) throw new Error('Выберите профили для проверки.')
    const labels = new Map(this.snapshot?.config.profiles.map(({ id, alias, name }) => [id, alias ?? name]))
    const task = newTask('probe', 'Проверка профилей VPN', 'HTTPS через профиль')
    task.steps = profiles.map((id) => ({ label: labels.get(id) ?? id, state: 'pending' }))
    this.acquireProfileProbe()
    for (const id of profiles) {
      this.probes[id] = { state: 'pending', method: 'https' }
    }
    this.storeTask(task)
    void this.runProfileProbes(task, profiles).catch((error: unknown) => {
      const err = error instanceof Error ? error : new Error(String(error))
      for (const id of profiles) {
        if (this.probes[id]?.state === 'pending' || this.probes[id]?.state === 'probing') {
          this.probes[id] = { state: 'untested', method: 'https', note: err.message }
        }
      }
      this.storeTask(finalize(task, undefined, err))
    }).finally(() => {
      let reset = false
      for (const id of profiles) {
        if (this.probes[id]?.state === 'pending' || this.probes[id]?.state === 'probing') {
          this.probes[id] = { state: 'untested', method: 'https' }
          reset = true
        }
      }
      this.profileProbeBusy = false
      if (reset) this.publish('runtime')
    })
    return task
  }

  private acquireProfileProbe() {
    if (this.profileProbeBusy) throw new Error('Дождитесь завершения текущей проверки профилей.')
    this.profileProbeBusy = true
  }

  private async withProfileProbe<T>(run: () => Promise<T>): Promise<T> {
    this.acquireProfileProbe()
    try {
      return await run()
    } finally {
      this.profileProbeBusy = false
    }
  }

  private async requestProfileProbe(path: string, body: object, signal?: AbortSignal, shouldRetry = () => true): Promise<ProbeResult> {
    const deadline = performance.now() + probeQueueTimeoutMs
    for (;;) {
      try {
        return toProbe(await json<CheckResponse>(path, 'POST', body, signal))
      } catch (error) {
        if (!(error instanceof RequestError) || error.status !== 429 || !shouldRetry()) throw error
        const delay = Math.max(250, error.retryAfterMs ?? 1000)
        if (performance.now() + delay >= deadline) throw error
        await waitForProbeSlot(delay, signal)
        if (!shouldRetry()) throw error
      }
    }
  }

  private async runProbePool(
    profiles: string[], path: string, body: (profileId: string) => object, report: (update: ProfileProbeUpdate) => void, signal?: AbortSignal,
  ) {
    if (!profiles.length || signal?.aborted) return
    const count = profiles.length > 1 ? (await this.getCapabilities()).profileProbeConcurrency : 1
    const concurrency = count && Number.isSafeInteger(count) && count > 0 ? Math.min(count, 4) : 1
    let nextIndex = 0
    let stopped: string | undefined
    const worker = async () => {
      while (!stopped && !signal?.aborted && nextIndex < profiles.length) {
        const profileId = profiles[nextIndex++]
        report({ profileId, state: 'running' })
        try {
          const result = await this.requestProfileProbe(path, body(profileId), signal, () => !stopped && !signal?.aborted)
          if (!signal?.aborted) report({ profileId, state: 'done', result })
        } catch (error) {
          const detail = preflightError(error)
          if (error instanceof RequestError && [401, 403, 409].includes(error.status)) stopped = detail
          if (!signal?.aborted) report({ profileId, state: 'error', error: detail })
        }
      }
    }
    await Promise.all(Array.from({ length: Math.min(profiles.length, concurrency) }, worker))
    if (stopped && !signal?.aborted) {
      for (const profileId of profiles.slice(nextIndex)) report({ profileId, state: 'skipped', error: stopped })
    }
  }

  private async runProfileProbes(task: Task, profiles: string[]) {
    const steps = [...task.steps]
    const positions = new Map(profiles.map((id, index) => [id, index]))
    const results = new Map<string, ProbeResult>()
    let passed = 0
    let skipped = 0

    await this.runProbePool(profiles, '/api/runtime/latency', (profile) => ({ profile }), (update) => {
      const { profileId, state } = update
      const index = positions.get(profileId)!
      const label = task.steps[index].label
      if (state === 'running') {
        this.probes[profileId] = { state: 'probing', method: 'https' }
        steps[index] = { label, state }
      } else if (state === 'skipped') {
        skipped++
        this.probes[profileId] = { state: 'untested', method: 'https', note: update.error }
        steps[index] = { label, state }
      } else {
        const probe: ProbeResult = state === 'done' ? update.result : { state: 'down', method: 'https', note: update.error }
        this.probes[profileId] = probe
        results.set(profileId, probe)
        const ok = probe.state === 'ok' || (probe.state === 'degraded' && probe.medianMs != null)
        if (ok) passed++
        const members = probe.note?.match(/Доступно (\d+) из (\d+) узлов/)
        const latencyDetail = probe.medianMs == null
          ? probe.note
          : members ? `${probe.medianMs} мс · ${members[1]}/${members[2]} узлов` : `${probe.medianMs} мс`
        steps[index] = {
          label,
          state: ok ? 'done' : 'error',
          detail: latencyDetail,
        }
      }
      const running = steps.filter(({ state }) => state === 'running').length
      this.storeTask({ ...task, steps: [...steps], summary: `Проверено ${results.size} из ${profiles.length}. Одновременно проверяется: ${running}.` })
    })

    for (const id of profiles) {
      if (this.probes[id]?.state === 'pending' || this.probes[id]?.state === 'probing') {
        this.probes[id] = { state: 'untested', method: 'https' }
      }
    }
    const ordered = profiles.flatMap((profileId) => {
      const result = results.get(profileId)
      return result ? [{ profileId, ...result }] : []
    })
    this.storeTask({
      ...task, steps, result: ordered,
      state: passed ? 'done' : 'error', finishedAt: now(),
      summary: `Доступно профилей: ${passed} из ${profiles.length}.` + (skipped ? ` Пропущено: ${skipped}.` : ''),
    })
  }

  async zapretCheck(service: ZapretServiceId, strategyId: string, phase: ZapretCheckResult['phase']): Promise<Task> {
    const active = await this.readConfig(true, false)
    const selected = active.runtime?.zapret[service]
    if (!selected?.enabled || selected.strategy !== strategyId) throw new Error('Проверка применяется только к активной стратегии этого сервиса.')
    return this.runTask('zapret-check', `Проверить ${zapretName(service)}`, 'Zapret', async (): Promise<ZapretCheckResult> => {
      const reply = await json<CheckResponse>('/api/zapret/check', 'POST', { service })
      this.zapretProbe.set(service, { enabled: selected.enabled, strategy: selected.strategy, reply })
      return { service, strategyId, phase, items: [checkItem(reply, service, 'HTTPS через очередь Zapret', 'TCP')], at: now() }
    })
  }

  async zapretAutoSelect(service: ZapretServiceId, _preferred: string): Promise<Task> {
    return this.runTask('zapret-check', `Подобрать стратегию для ${zapretName(service)}`, 'Zapret', async (): Promise<ZapretAutoSelectResult> => {
      const active = await this.readConfig(true)
      const raw = await json<{
        checks?: (CheckResponse & RawZapretProbeScore)[]
        runtime: LegacyRuntime
        scores?: RawZapretProbeScore[]
      }>('/api/runtime/zapret/auto', 'POST', { service })
      const checks = Array.isArray(raw.checks) ? raw.checks : []
      const runtime = raw.runtime
      this.remember({ ...active, runtime, config: projectConfig(active.plan, runtime, active.dns) })
      this.publish('config')
      const strategyNamesById = await this.getZapretStrategyNameMap(runtime)
      const rawScores = Array.isArray(raw.scores) && raw.scores.length > 0 ? raw.scores : checks
      const scores = rawScores.map((row) => normalizeZapretProbeScore(row, strategyNamesById))
      const verified = checks.some(({ status }) => status === 'verified')
        || scores.some((s) => s.recommended || s.queueVerified)
      return {
        service,
        applied: true,
        strategyId: verified ? runtime.zapret[service].strategy || null : null,
        lastCandidateId: checks.at(-1)?.id ?? scores.at(-1)?.strategyId ?? null,
        items: checks.map((row, index) => checkItem(row, row.id ?? String(index), strategyNamesById[row.id ?? ''] ?? row.id ?? 'Проверка стратегии', 'TCP')),
        ...(scores.length ? { scores } : {}),
      }
    })
  }

  async saveDns(policyId: string): Promise<Config> {
    const active = await this.readConfig(true, false)
    const policy = active.config.dns.find(({ id }) => id === policyId)
    if (!policy || !policy.managed) throw new Error('Этот резолвер недоступен.')
    const body = encodeDNS({ ...policy, lan: true }, policy)
    if (!active.dns?.lan && !active.dns?.lanAvailable) throw new Error('Перехват DNS в локальной сети недоступен на этой установке.')
    const dns = await json<LegacyDNS>('/api/dns', 'PUT', body)
    const next: Snapshot = { ...active, dns, config: projectConfig(active.plan, active.runtime, dns) }
    const applied = this.remember(next).config
    this.lastApply = { revision: applied.revision, at: now(), result: 'ok' }
    this.publish('config', 'runtime', 'capabilities', 'events')
    return applied
  }

  async refreshDnsBlocklist(): Promise<DnsState> {
    const dns = await json<LegacyDNS>('/api/dns/blocklist/refresh', 'POST', {})
    if (this.snapshot) {
      this.remember({ ...this.snapshot, dns, config: projectConfig(this.snapshot.plan, this.snapshot.runtime, dns) })
    } else {
      this.cacheUntil = 0
    }
    this.publish('runtime', 'config', 'events')
    return dns
  }

  async dnsCheck(policyId: string): Promise<Task> {
    const { dns } = await this.readConfig(true, false)
    if (!dns || policyId !== DNS_ID) throw new Error('Этот резолвер недоступен.')
    const fingerprint = dnsFingerprint(dns)
    return this.runTask('dns-check', 'Проверить DNS', 'Резолвер RouteHub', async (): Promise<DnsCheckResult> => {
      const directUpstream = dns.directUpstream?.trim() ?? ''
      const testReq: DnsTestRequest = {
        protocol: dns.protocol,
        primary: dns.primary,
        secondary: dns.secondary ?? '',
        directUpstream,
        viaVpn: Boolean(dns.viaVpn),
        fallbackDirect: dns.fallbackDirect ?? true,
      }
      const { servers } = await json<{ servers: CheckResponse[] }>('/api/dns/test', 'POST', testReq)
      const primary = servers.find(({ role }) => role === 'primary')
      const fallback = servers.find(({ role }) => role === 'secondary')
      const directReply = servers.find(({ role }) => role === 'direct')
      const lan = servers.find(({ role }) => role === 'lan')
      const lanActive = lan
        ? (lan.status === 'ok' || lan.status === 'verified' ? true
          : lan.status === 'unverified' || lan.status === 'canceled' ? dns.lanActive
          : false)
        : dns.lanActive
      const dnsProbe = (reply: CheckResponse): ProbeResult => ({ ...toProbe(reply), method: dns.protocol === 'doh' ? 'https' : 'tcp' })
      const directMethod = directUpstream && inferDirectUpstreamProtocol(directUpstream) === 'doh' ? 'https' as const : 'tcp' as const
      if (primary) {
        const primaryProbe = dnsProbe(primary)
        const fallbackProbe = fallback ? dnsProbe(fallback) : null
        const directProbe = directReply ? { ...toProbe(directReply), method: directMethod } : null
        const active: Runtime['dns'][string]['active'] =
          primaryProbe.state === 'ok' ? 'primary' : fallbackProbe?.state === 'ok' ? 'fallback' : 'none'
        this.dnsProbe = {
          fingerprint,
          result: {
            primary: primaryProbe,
            fallback: fallbackProbe,
            ...(directProbe ? { direct: directProbe } : {}),
            active,
            lanActive,
            error: dns.error,
          },
        }
      }
      this.cacheUntil = 0
      const upstreamProto = dns.protocol === 'plain' ? 'UDP' : dns.protocol.toUpperCase()
      const directProtoLabel = directUpstream ? inferDirectUpstreamProtocol(directUpstream).toUpperCase() : upstreamProto
      const roleMeta = (role?: string): { label: string; proto: string } => {
        switch (role) {
          case 'primary': return { label: 'Основной сервер DNS', proto: upstreamProto }
          case 'secondary': return { label: 'Резервный сервер DNS', proto: upstreamProto }
          case 'direct': return { label: 'DNS для прямых доменов (РФ)', proto: directProtoLabel }
          case 'listener': return { label: 'Локальный DNS-слушатель', proto: 'UDP' }
          case 'lan': return { label: 'Перехват DNS для LAN', proto: 'LAN' }
          case 'adblock': return { label: 'Фильтрация рекламы', proto: 'DNS' }
          default: return { label: role || 'Проверка DNS', proto: upstreamProto }
        }
      }
      return {
        policyId, at: now(),
        items: servers.map((server, index) => {
          const { label, proto } = roleMeta(server.role)
          return checkItem(server, server.role ?? String(index), label, proto)
        }),
      }
    })
  }

  async exportBackup(scope: 'rules' | 'configuration', deviceMAC?: string): Promise<Blob> {
    return (await request('/api/backup', 'POST', { scope, ...(deviceMAC ? { deviceMAC } : {}) })).blob()
  }

  async exportEncryptedBackup(req: EncryptedBackupExportRequest): Promise<Blob> {
    return (await request('/api/backup/export', 'POST', req)).blob()
  }

  async restoreEncryptedBackup(req: EncryptedBackupRestoreRequest): Promise<EncryptedBackupRestoreResult> {
    let baseRevision = req.baseRevision
    const numericRev = /^\d+$/.test(baseRevision) ? Number(baseRevision) : NaN
    if (!baseRevision || Number.isInteger(numericRev)) {
      const remembered = Number.isInteger(numericRev) ? this.recent.get(numericRev)?.planRevision : undefined
      baseRevision = remembered ?? (await this.readConfig(false, false)).plan.revision
    }
    const result = await json<EncryptedBackupRestoreResult>('/api/backup/restore', 'POST', {
      ...req,
      baseRevision,
    })
    if (!req.dryRun && result.ok) {
      this.cacheUntil = 0
      this.lastApply = undefined
      this.publish('config', 'runtime', 'topology', 'capabilities', 'events')
    }
    return result
  }

  async getAlertSettings(): Promise<AlertSettings> {
    const raw = await json<RawAlertPublicView>('/api/panel/alerts')
    return normalizeAlertSettings(raw)
  }

  async saveAlertSettings(patch: AlertSettings): Promise<AlertSettings> {
    const cooldownSec = Math.max(60, Math.min(3600, Math.round(patch.cooldownSec || 300)))
    const body = {
      enabled: Boolean(patch.enabled),
      cooldownSec,
      telegram: {
        enabled: Boolean(patch.telegram.enabled),
        chatId: patch.telegram.chatId.trim(),
        ...(patch.telegram.botToken === ''
          ? { clearBotToken: true }
          : patch.telegram.botToken?.trim()
            ? { botToken: patch.telegram.botToken.trim(), clearBotToken: false }
            : { clearBotToken: false }),
      },
      webhook: {
        enabled: Boolean(patch.webhook.enabled),
        url: patch.webhook.url.trim(),
        ...(patch.webhook.secret === ''
          ? { clearSecret: true }
          : patch.webhook.secret?.trim()
            ? { secret: patch.webhook.secret.trim(), clearSecret: false }
            : { clearSecret: false }),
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
    const raw = await json<RawAlertPublicView>('/api/panel/alerts', 'PUT', body)
    this.publish('events')
    return normalizeAlertSettings(raw)
  }

  async testAlertSettings(): Promise<AlertTestResult> {
    const result = await json<AlertTestResult>('/api/panel/alerts/test', 'POST', {})
    this.publish('events')
    return result
  }

  async checkBoot(): Promise<{ id: string; status: string; message: string }[]> {
    const result = await json<{ checks: { id: string; status: string; message: string }[] }>('/api/runtime/boot/check', 'POST', {})
    return result.checks
  }
}

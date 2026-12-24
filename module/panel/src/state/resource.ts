/**
 * Server-state cache. Each resource is fetched once, shared by every
 * component, and re-fetched when the daemon pushes one of its topics.
 * Keeps the last good value while refetching (never flashes empty), and
 * records errors separately so screens can show "stale + why".
 */
import { useEffect, useSyncExternalStore } from 'react'
import { api } from '@/api'
import type {
  Capabilities,
  ChangeTopic,
  ClassifiedFlow,
  Config,
  GeoSource,
  JournalEvent,
  LanModeState,
  Proto,
  Revision,
  Runtime,
  SubscriptionStatus,
  SystemStorageReport,
  SystemUpdateStatus,
  Task,
  Topology,
  TrafficPeriod,
  TrafficSeries,
  UpdateInfo,
  ZapretServiceId,
  ZapretStrategiesResponse,
  ZapretStrategy,
  ZapretStrategyInfo,
} from '@/api/contract'

export interface Resource<T> {
  data: T | undefined
  error: string | null
  loading: boolean
  updatedAt: number | null
}

interface Entry<T> {
  state: Resource<T>
  fetcher: () => Promise<T>
  topics: ChangeTopic[]
  listeners: Set<() => void>
  inflight: Promise<void> | null
  /** A topic fired since the last fetch started: the data may be outdated. */
  stale: boolean
  publication: number
}

const entries = new Map<string, Entry<unknown>>()

function entry<T>(key: string, fetcher: () => Promise<T>, topics: ChangeTopic[]): Entry<T> {
  let e = entries.get(key) as Entry<T> | undefined
  if (!e) {
    e = { state: { data: undefined, error: null, loading: false, updatedAt: null }, fetcher, topics, listeners: new Set(), inflight: null, stale: false, publication: 0 }
    entries.set(key, e as Entry<unknown>)
  }
  return e
}

function set<T>(e: Entry<T>, patch: Partial<Resource<T>>) {
  e.state = { ...e.state, ...patch }
  e.listeners.forEach((l) => l())
}

export function refetch(key: string): Promise<void> {
  const e = entries.get(key)
  if (!e) return Promise.resolve()
  if (e.inflight) return e.inflight
  const publication = e.publication
  e.stale = false
  set(e, { loading: true })
  e.inflight = e
    .fetcher()
    .then((data) => { if (e.publication === publication) set(e, { data, error: null, loading: false, updatedAt: Date.now() }) })
    .catch((err: Error) => { if (e.publication === publication) set(e, { error: err.message, loading: false }) })
    .finally(() => {
      e.inflight = null
      // A push landed while this fetch was in flight: its answer may predate it.
      if (e.stale && e.listeners.size) void refetch(key)
    })
  return e.inflight
}

api.subscribe((topic) => {
  for (const [key, e] of entries) {
    if (!e.topics.includes(topic)) continue
    e.stale = true
    // Unwatched entries refetch on their next mount (see useResource).
    if (e.listeners.size && !e.inflight) void refetch(key)
  }
})

export function useResource<T>(key: string, fetcher: () => Promise<T>, topics: ChangeTopic[]): Resource<T> & { refetch: () => Promise<void> } {
  const e = entry(key, fetcher, topics)
  const state = useSyncExternalStore(
    (l) => {
      e.listeners.add(l)
      return () => e.listeners.delete(l)
    },
    () => e.state,
  )
  useEffect(() => {
    if ((e.state.updatedAt === null || e.stale) && !e.inflight) void refetch(key)
  }, [key, e])
  return { ...state, refetch: () => refetch(key) }
}

/* ───────────── typed hooks ───────────── */

export const useCaps = () => useResource<Capabilities>('caps', () => api.getCapabilities(), ['capabilities'])
export const useTopology = () => useResource<Topology>('topology', () => api.getTopology(), ['topology'])
const fetchConfig = () => api.getConfig()
export const useServerConfig = () => useResource<Config>('config', fetchConfig, ['config'])

/** Publish the committed snapshot returned by a write, even while a read is outstanding. */
export function publishServerConfig(config: Config) {
  const e = entry('config', fetchConfig, ['config'])
  e.publication += 1
  set(e, { data: config, error: null, loading: false, updatedAt: Date.now() })
}
export const useRuntime = () => useResource<Runtime>('runtime', () => api.getRuntime(), ['runtime', 'config'])
export const useEvents = () => useResource<JournalEvent[]>('events', () => api.getEvents(), ['events'])
export const useTasks = () => useResource<Task[]>('tasks', () => api.getTasks(), ['tasks'])
export const useRevisions = () => useResource<Revision[]>('revisions', () => api.getRevisions(), ['config', 'tasks'])
export const useGeo = () => useResource<GeoSource[]>('geo', () => api.getGeoSources(), ['config', 'runtime'])
export const useSubscriptionStatus = () => useResource<SubscriptionStatus[]>('subs', () => api.getSubscriptionStatus(), ['tasks', 'events'])
export function toZapretStrategies(items: ZapretStrategyInfo[]): ZapretStrategy[] {
  const out: ZapretStrategy[] = []
  for (const item of Array.isArray(items) ? items : []) {
    const rawProtos = Array.isArray(item.protos) ? item.protos : []
    const protos = rawProtos.filter((p): p is Proto => p === 'tcp' || p === 'udp')
    const normalizedProtos: Proto[] = protos.length ? protos : ['tcp']
    const rawServices = Array.isArray(item.services) ? item.services : []
    const services = rawServices.filter((s): s is ZapretServiceId => s === 'youtube' || s === 'discord')
    const targetServices: ZapretServiceId[] = services.length ? services : ['youtube', 'discord']
    for (const service of targetServices) {
      out.push({
        id: item.id,
        name: item.name,
        service,
        protos: normalizedProtos,
        readiness: 'ready',
        kernelDependency: item.requiresConnbytes ? 'nfnetlink_queue, xt_connbytes' : 'nfnetlink_queue',
        queueOwner: 'nfqws2 (очередь 314)',
      })
    }
  }
  return out
}

export const useZapretStrategies = () => useResource<ZapretStrategiesResponse>(
  'zapret-strategies',
  () => api.getZapretStrategies(),
  ['config', 'runtime'],
)
export const useStrategies = () => useResource<ZapretStrategy[]>(
  'strategies',
  async () => toZapretStrategies((await api.getZapretStrategies()).strategies),
  ['config', 'runtime'],
)

const fetchLanMode = () => api.getLanMode
  ? api.getLanMode()
  : Promise.reject(new Error('Управление режимом LAN недоступно.'))
export const useLanMode = () => useResource<LanModeState>(
  'lan-mode',
  fetchLanMode,
  ['config', 'runtime', 'capabilities', 'topology'],
)

/** Publish the latest LAN mode snapshot returned by switch/confirm/rollback calls. */
export function publishLanMode(state: LanModeState) {
  const e = entry('lan-mode', fetchLanMode, ['config', 'runtime', 'capabilities', 'topology'])
  e.publication += 1
  set(e, { data: state, error: null, loading: false, updatedAt: Date.now() })
}
export const useFlows = () => useResource<ClassifiedFlow[]>('flows', () => api.getClassifiedFlows(), [])
export const useUpdates = () => useResource<UpdateInfo[]>('updates', () => api.getUpdates(), ['runtime', 'tasks'])
const fetchSystemUpdate = () => api.getSystemUpdate()
export const useSystemUpdate = () => useResource<SystemUpdateStatus>('system-update', fetchSystemUpdate, ['runtime', 'tasks'])

/** Publish the latest system-update snapshot returned by a check/apply/rollback call. */
export function publishSystemUpdate(status: SystemUpdateStatus) {
  const e = entry('system-update', fetchSystemUpdate, ['runtime', 'tasks'])
  e.publication += 1
  set(e, { data: status, error: null, loading: false, updatedAt: Date.now() })
}

const fetchSystemStorage = () => api.getSystemStorage
  ? api.getSystemStorage()
  : Promise.reject(new Error('Сведения о хранилище недоступны.'))
export const useSystemStorage = () => useResource<SystemStorageReport>('system-storage', fetchSystemStorage, ['runtime', 'tasks', 'system-storage'])

/** Publish the latest storage report returned by a cleanup or settings call. */
export function publishSystemStorage(report: SystemStorageReport) {
  const e = entry('system-storage', fetchSystemStorage, ['runtime', 'tasks', 'system-storage'])
  e.publication += 1
  set(e, { data: report, error: null, loading: false, updatedAt: Date.now() })
}
export const useTraffic = (p: TrafficPeriod) => useResource<TrafficSeries>(`traffic:${p}`, () => api.getTraffic(p), ['runtime'])

/** Write permission of this session. */
export function useCanWrite(): boolean {
  return useCaps().data?.access === 'write'
}

/** A task by id, live. */
export function useTask(id: string | null | undefined): Task | undefined {
  const { data } = useTasks()
  return id ? data?.find((t) => t.id === id) : undefined
}

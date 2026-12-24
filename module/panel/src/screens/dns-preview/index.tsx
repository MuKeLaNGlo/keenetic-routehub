import { useEffect, useRef, useState } from 'react'
import { ChevronDown } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { Availability } from '@/api/contract'
import { ReadOnlyHint } from '@/components/rh/coverage'
import { Mono, WriteButton } from '@/components/rh/controls'
import { EmptyState, Notice, Page, Panel, SkeletonBlock } from '@/components/rh/layout'
import { PageTabs, type PageTabItem } from '@/components/rh/page-tabs'
import { PreviewHeader } from '@/components/rh/preview-header'
import { StatusDot } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { Tabs, TabsContent } from '@/components/ui/tabs'
import { segmentName } from '@/lib/entities'
import { cn } from '@/lib/utils'
import { DnsCheck, type DnsCheckSession } from '@/screens/dns/check'
import { QueryLog } from '@/screens/dns/QueryLog'
import { DnsCoreSettings, DnsFiltersTab } from '@/screens/dns/settings'
import { useCaps, useRuntime, useServerConfig, useTopology } from '@/state/resource'
import { href, setQuery, useRoute } from '@/state/router'
import { ResolverEditor } from './ResolverEditor'
import { resolverStatus } from './status'

type DnsTab = 'overview' | 'filters' | 'log'

const path = '/dns-preview'
let savedCheckSessions: Record<string, DnsCheckSession> = {}

function DnsLimits({ perDevice }: { perDevice?: Availability }) {
  return (
    <details className="group rounded-xl border border-border bg-card">
      <summary className="flex min-h-10 cursor-pointer list-none items-center justify-between gap-2 rounded-xl px-4 py-2 text-[13px] font-medium text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring/60 [&::-webkit-details-marker]:hidden">
        Ограничения DNS <ChevronDown className="size-3.5 shrink-0 group-open:rotate-180" aria-hidden="true" />
      </summary>
      <dl className="grid gap-2.5 border-t border-border px-4 py-3 text-[12.5px] @min-[610px]:grid-cols-2 @min-[610px]:gap-4">
        <div>
          <dt className="font-medium">Локальные имена</dt>
          <dd className="mt-0.5 text-muted-foreground">Имена <Mono>home.arpa</Mono> и обратные запросы к частным адресам остаются у Keenetic.</dd>
        </div>
        <div>
          <dt className="font-medium">Приватный DNS клиента</dt>
          <dd className="mt-0.5 text-muted-foreground">Собственный DoH или DoT устройства обходит DNS-политику роутера.</dd>
        </div>
        <div>
          <dt className="font-medium">IPv6 DNS (RDNSS / DHCPv6)</dt>
          <dd className="mt-0.5 text-muted-foreground">Клиенты, получающие DNS по IPv6 (RDNSS или DHCPv6), обходят перехват IPv4 на порту 53.</dd>
        </div>
        {perDevice && (
          <div>
            <dt className="font-medium">DNS для устройства</dt>
            <dd className="mt-0.5 text-muted-foreground">{perDevice.available ? 'Доступен для клиентов с подтверждённой привязкой.' : perDevice.reason ?? 'Перенаправление по устройствам недоступно.'}</dd>
          </div>
        )}
      </dl>
    </details>
  )
}

export default function DnsPreview() {
  const route = useRoute()
  const caps = useCaps()
  const topology = useTopology()
  const runtime = useRuntime()
  const serverConfig = useServerConfig()
  const server = serverConfig.data
  const [checks, setChecks] = useState<Record<string, DnsCheckSession>>(() => savedCheckSessions)
  const [recovering, setRecovering] = useState(false)
  const diagnostics = useRef<HTMLElement>(null)
  const readOnly = caps.data?.access === 'read'
  const canEdit = !!server && caps.data?.access === 'write'
  const offline = runtime.data?.link.state === 'offline'
  const revisionMismatch = !!server && !!runtime.data && runtime.data.loadedRevision !== server.revision
  const staleReason = serverConfig.error ?? runtime.error ?? (offline ? 'Роутер вне сети.' : null)
  const current = server && !staleReason && !revisionMismatch ? runtime.data : undefined
  const policies = server?.dns ?? []
  const requestedId = route.query.get('policy')
  const selected = policies.find((policy) => policy.id === requestedId) ?? policies.find((policy) => policy.managed) ?? policies[0]
  const selectedId = selected?.id
  const managedPolicy = selected?.managed ? selected : policies.find((p) => p.managed) ?? selected
  const tabParam = route.query.get('tab')
  const checkLink = tabParam === 'checks'
  const hasLog = Boolean(api.getDnsLog)
  const activeTab: DnsTab = tabParam === 'filters'
    ? 'filters'
    : tabParam === 'log' && hasLog
      ? 'log'
      : 'overview'

  const dnsRt = selected ? runtime.data?.dns[selected.id] : undefined
  const dnsError = dnsRt?.error || (runtime.data?.services.dns.state === 'failed' ? runtime.data.services.dns.detail : undefined)
  const lanInactive = Boolean(selected?.lan && dnsRt?.lanActive === false)

  useEffect(() => {
    if (selectedId && checkLink) diagnostics.current?.scrollIntoView({ block: 'start' })
  }, [selectedId, checkLink])

  function updateCheckSession(policyId: string, update: (session: DnsCheckSession) => DnsCheckSession) {
    setChecks((sessions) => {
      const next = { ...sessions, [policyId]: update(sessions[policyId] ?? {}) }
      savedCheckSessions = next
      return next
    })
  }

  function refresh() {
    void serverConfig.refetch()
    void runtime.refetch()
  }

  async function recoverDns() {
    if (!selected || !canEdit || recovering) return
    setRecovering(true)
    try {
      if (lanInactive && selected.managed && api.saveDns) {
        await api.saveDns(selected.id)
      }
      await Promise.all([serverConfig.refetch(), runtime.refetch()])
      if (selected.managed) {
        const started = await api.dnsCheck(selected.id)
        updateCheckSession(selected.id, (prev) => ({ ...prev, taskId: started.id, revision: runtime.data?.loadedRevision }))
      }
    } catch (error) {
      toast.error(`Не удалось проверить DNS: ${error instanceof Error ? error.message : String(error)}`)
    } finally {
      setRecovering(false)
    }
  }

  const tabItems: PageTabItem<DnsTab>[] = [
    { value: 'overview', label: 'Обзор и серверы' },
    { value: 'filters', label: 'Фильтры и исключения' },
    ...(hasLog ? [{ value: 'log' as const, label: 'Журнал DNS' }] : []),
  ]

  const policyStrip = policies.length > 1 && (
    <div className="flex flex-wrap items-center gap-1.5" role="navigation" aria-label="DNS-политики сетей">
      {policies.map((policy) => {
        const isCurrent = policy.id === selectedId
        const status = resolverStatus(policy, current, true)
        const segNames = policy.segmentIds.map((id) => segmentName(topology.data, id))
        return (
          <a
            key={policy.id}
            href={href(path, { policy: policy.id, tab: activeTab === 'overview' ? null : activeTab })}
            aria-current={isCurrent ? 'true' : undefined}
            title={segNames.length ? `Сети: ${segNames.join(', ')}` : undefined}
            className={cn(
              'pressable inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-[12.5px] font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/60',
              isCurrent
                ? 'border-foreground/40 bg-card text-foreground shadow-xs'
                : 'border-border bg-muted/40 text-muted-foreground hover:bg-muted hover:text-foreground',
            )}
          >
            <StatusDot tone={status.tone} className="scale-90" />
            <span>{policy.name}</span>
          </a>
        )
      })}
    </div>
  )

  return (
    <Page className="@container pb-24 md:pb-14">
      <PreviewHeader title="DNS" actions={readOnly && <ReadOnlyHint />} />

      <Tabs
        value={activeTab}
        onValueChange={(value) => setQuery({ tab: value === 'overview' ? null : value }, { replace: true })}
        className="min-w-0 gap-4"
      >
        <PageTabs items={tabItems} ariaLabel="Раздел DNS" />

        {staleReason && (
          <Notice
            tone="warn"
            title={server ? 'Текущий статус DNS недоступен' : 'Не удалось загрузить политики DNS'}
            action={<Button variant="outline" size="sm" onClick={refresh}>Обновить</Button>}
          >
            {staleReason}
          </Notice>
        )}
        {!staleReason && selected && (dnsError || lanInactive) && (
          <Notice
            tone={dnsError ? 'bad' : 'warn'}
            title={dnsError ? 'Ошибка службы DNS' : 'Перехват DNS для локальной сети не активен'}
            action={
              <WriteButton variant="outline" size="sm" disabled={recovering || !canEdit} onClick={() => void recoverDns()}>
                {recovering ? 'Проверяем…' : 'Восстановить / Проверить'}
              </WriteButton>
            }
          >
            {dnsError || 'В настройках включён перехват DNS для LAN, но перенаправление сейчас не действует.'}
          </Notice>
        )}

        {requestedId && server && !policies.some(({ id }) => id === requestedId) && (
          <p className="text-xs text-muted-foreground">Политика из ссылки отсутствует в конфигурации.</p>
        )}

        {!server ? (
          !staleReason && <SkeletonBlock rows={4} />
        ) : !policies.length ? (
          <EmptyState title="Политики DNS не настроены" />
        ) : (
          <>
            <TabsContent value="overview" className="space-y-3.5">
              {policyStrip}

              {selected && (
                selected.managed ? (
                  <>
                    <ResolverEditor
                      key={`res-${selected.id}`}
                      policy={selected}
                      uplinkId={caps.data?.ispUplinks[0]?.id}
                      disabled={!canEdit}
                    />
                    <DnsCoreSettings key={`core-${selected.id}`} policy={selected} disabled={!canEdit} />
                    <section ref={diagnostics} aria-label="Диагностика DNS" className="scroll-mt-20">
                      <Panel className="rounded-2xl">
                        <DnsCheck
                          key={`chk-${selected.id}`}
                          compact
                          policy={selected}
                          disabled={!current}
                          revision={current?.loadedRevision}
                          session={checks[selected.id]}
                          onSessionChange={(update) => updateCheckSession(selected.id, update)}
                        />
                      </Panel>
                    </section>
                  </>
                ) : (
                  <Panel className="rounded-xl px-4 py-3 text-[13px] text-muted-foreground">
                    Этой сети отвечает штатный DNS Keenetic. Настройки резолвера доступны в KeeneticOS.
                  </Panel>
                )
              )}

              <DnsLimits perDevice={caps.data?.perDeviceDns} />
            </TabsContent>

            <TabsContent value="filters" className="space-y-3.5">
              {policyStrip}
              {selected?.managed ? (
                <DnsFiltersTab key={`flt-${selected.id}`} policy={selected} disabled={!canEdit} />
              ) : (
                <Panel className="rounded-xl px-4 py-3 text-[13px] text-muted-foreground">
                  Фильтрация и списки доменов доступны только для сетей с управляемым DNS RouteHub.
                </Panel>
              )}
            </TabsContent>

            {hasLog && (
              <TabsContent value="log">
                <QueryLog policy={managedPolicy} disabled={!canEdit} active={activeTab === 'log'} />
              </TabsContent>
            )}
          </>
        )}
      </Tabs>
    </Page>
  )
}

import { useState, type ReactNode } from 'react'
import { Activity, AlertTriangle, ArrowRight, ChevronRight, Ghost, Loader2, PauseCircle, Play, RefreshCw, Route, Search, Star } from 'lucide-react'
import { toast } from 'sonner'
import type { EngineId, Profile } from '@/api/contract'
import { api } from '@/api'
import { useCaps, useCanWrite, useRuntime, useServerConfig, useTask, useTasks } from '@/state/resource'
import { useDraft, useDrafted } from '@/state/draft'
import { closeQuery, href, setQuery, useRoute } from '@/state/router'
import { EmptyState, KV, Notice, Panel, Section } from '@/components/rh/layout'
import { ProbeBadge, StatusBadge } from '@/components/rh/status'
import { TruthLadder, DraftMark } from '@/components/rh/truth'
import { Mono, Segmented, SimpleSelect, TimeAgo, WriteButton } from '@/components/rh/controls'
import { Coverage, CoverageLegend, CapabilityNote } from '@/components/rh/coverage'
import { DetailSheet } from '@/components/rh/sheet'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { ENGINE_LABEL, COUNTRY_FLAG, profileFormatLabel, profileFormatSummary } from '@/lib/labels'
import { count } from '@/lib/format'
import { cn } from '@/lib/utils'
import ImportModal from './import'
import { AwgParamsEditor, ProfileConnection } from './profile-connection'
import { ProfileRemove } from './profile-remove'
import { ExitDisclosure } from './disclosure'
import { ExitSettingRow } from './setting-row'
import {
  LIFECYCLE_META,
  ProbeProgressStrip,
  effectiveProbe,
  engineName,
  formatPauseCountdown,
  hasActiveProfileProbe,
  isPaused,
  isProfileDisabled,
  isVisibleProfile,
  originLabel,
  probeVerified,
  probeableProfiles,
  profileLabel,
  referencedMissingProfiles,
  startOperation,
  tomorrowPauseIso,
} from './shared'

/* ═══════════════════════ вкладка ═══════════════════════ */

type Scope = 'all' | 'subscription' | 'problems'

export default function ProfilesTab({ compact = false }: { compact?: boolean }) {
  const { config, server } = useDraft()
  const { data: rt } = useRuntime()
  const { data: tasks } = useTasks()
  const route = useRoute()
  const [q, setQ] = useState('')
  const [localScope, setScope] = useState<Scope>('all')
  const [subId, setSubId] = useState<string>('')
  const [taskId, setTaskId] = useState<string | null>(null)
  const [dismissedTaskId, setDismissedTaskId] = useState<string | null>(null)
  const localTask = useTask(taskId)
  const activeProbeTask = tasks?.find((t) => t.kind === 'probe' && (t.state === 'pending' || t.state === 'running'))
  const progressTask = localTask ?? activeProbeTask

  if (!config) return null
  const needle = q.trim().toLowerCase()
  const linkedSub = route.query.get('sub')
  const scope = linkedSub ? 'subscription' : localScope
  const effSub = linkedSub || subId || config.subscriptions[0]?.id || ''

  const visibleProfiles = config.profiles.filter(isVisibleProfile)
  const missingRefs = referencedMissingProfiles(config)
  const groupsOf = (id: string) => config.exitGroups.filter((g) => g.memberIds.includes(id))
  const problems = (p: Profile) => {
    const s = effectiveProbe(p, rt).state
    return p.lifecycle !== 'active' || isPaused(p) || isProfileDisabled(p) || s === 'down' || s === 'degraded' || s === 'stale' || s === 'missing' || s === 'incompatible'
  }

  const list = visibleProfiles.filter((p) => {
    if (scope === 'problems' && !problems(p)) return false
    if (scope === 'subscription' && !(p.origin.type === 'subscription' && p.origin.subscriptionId === effSub)) return false
    if (!needle) return true
    const hay = [profileLabel(p), p.name, profileFormatSummary(p), originLabel(p, config), ENGINE_LABEL[p.adapter.engine], ...p.tags, ...groupsOf(p.id).map((g) => g.name)]
    return hay.some((x) => x.toLowerCase().includes(needle))
  })

  const primaryGroup = server?.exitGroups.find((g) => g.id === server.primaryProfileId)
    ?? config.exitGroups.find((g) => g.id === config.primaryProfileId)
  const activeGroupMemberId = primaryGroup ? (rt?.groups[primaryGroup.id]?.selectedProfileId ?? null) : null
  const topProfileId = activeGroupMemberId ?? server?.primaryProfileId ?? config.primaryProfileId

  if (topProfileId) {
    const topIndex = list.findIndex((profile) => profile.id === topProfileId)
    if (topIndex > 0) list.unshift(...list.splice(topIndex, 1))
  }

  const problemCount = visibleProfiles.filter(problems).length
  const readyProfiles = probeableProfiles(server?.profiles)
  const readyIds = new Set(readyProfiles.map(({ id }) => id))
  const batchIds = readyProfiles.filter(({ origin }) => scope !== 'subscription' ||
    (origin.type === 'subscription' && origin.subscriptionId === effSub)).map(({ id }) => id)
  const probing = hasActiveProfileProbe(tasks)

  const probe = (ids: string[]) => {
    if (!ids.length) return
    setDismissedTaskId(null)
    void startOperation(() => api.probeProfiles(ids), setTaskId)
  }
  const selectionActions = (
    <WriteButton
      variant="outline" size="sm" disabled={probing || !batchIds.length}
      reason={probing ? 'Уже идёт проверка профилей' : 'Нет сохранённых активных профилей для проверки'}
      onClick={() => probe(batchIds)}
    >
      <RefreshCw className={probing ? 'motion-safe:animate-spin' : undefined} aria-hidden="true" />
      {scope === 'subscription' ? 'Проверить подписку' : 'Проверить все'}
    </WriteButton>
  )

  return (
    <>
      <Section
        title={compact ? undefined : 'Каталог профилей'}
        description={compact ? undefined : 'Профили любого происхождения — в одном каталоге. Задержка — время HTTPS-запроса через сам профиль; разные методы сравниваются отдельно.'}
        actions={compact ? undefined : selectionActions}
      >
        <div className={cn('mb-3 flex flex-col gap-2 sm:flex-row sm:items-center', compact && 'sm:flex-wrap')}>
          <div className="relative sm:w-72">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder={compact ? 'Имя или протокол' : 'Имя, протокол, транспорт, группа'} className={cn('pl-8', compact && 'h-9 bg-card')} aria-label="Поиск профилей" />
          </div>
          <div className={compact ? 'min-w-0' : '-mx-4 overflow-x-auto px-4 sm:mx-0 sm:px-0'}>
            <Segmented
              value={scope}
              onChange={(v) => {
                setScope(v)
                if (linkedSub && v !== 'subscription') setQuery({ sub: null })
              }}
              options={[
                { value: 'all', label: 'Все' },
                { value: 'subscription', label: 'По подписке', disabled: !config.subscriptions.length },
                { value: 'problems', label: `Проблемы${problemCount ? ` · ${problemCount}` : ''}` },
              ]}
              aria-label="Фильтр профилей"
            />
          </div>
          {scope === 'subscription' && (
            <SimpleSelect
              size="sm"
              className={cn('min-w-44', compact && 'max-w-full')}
              value={effSub || null}
              options={config.subscriptions.map((s) => ({ value: s.id, label: s.name, hint: `${count(visibleProfiles.filter((p) => p.origin.type === 'subscription' && p.origin.subscriptionId === s.id).length, ['профиль', 'профиля', 'профилей'])}` }))}
              onChange={(v) => {
                if (linkedSub) setQuery({ sub: v })
                setSubId(v)
              }}
              aria-label="Подписка профилей"
            />
          )}
        </div>

        {compact && (
          <div className="mb-2 flex flex-wrap items-center justify-between gap-x-2 gap-y-1">
            <span className="text-xs text-muted-foreground">{count(list.length, ['профиль', 'профиля', 'профилей'])}</span>
            {selectionActions}
          </div>
        )}

        {missingRefs.length > 0 && (
          <Notice tone="warn" title="Есть ссылки на профили, исчезнувшие из подписки" className="mb-3">
            <ul className="space-y-1">
              {missingRefs.map(({ profile, usedBy }) => (
                <li key={profile.id}>
                  <button type="button" className="font-medium underline underline-offset-2" onClick={() => setQuery({ p: profile.id })}>
                    {profileLabel(profile)}
                  </button>{' '}
                  <span className="text-muted-foreground">({usedBy.join(', ')})</span>
                </li>
              ))}
            </ul>
          </Notice>
        )}

        {progressTask && progressTask.id !== dismissedTaskId && (
          <ProbeProgressStrip
            task={progressTask}
            onDismiss={() => {
              setDismissedTaskId(progressTask.id)
              setTaskId(null)
            }}
            className="mb-3"
          />
        )}

        {list.length === 0 ? (
          <EmptyState icon={<Search />} title="Ничего не найдено">
            {scope === 'problems' ? 'Среди профилей нет ни проблемных проверок, ни изменений жизненного цикла.' : 'Измените запрос, подписку или фильтр.'}
          </EmptyState>
        ) : (
          <div className="divide-y overflow-hidden rounded-xl ring-1 ring-border">
            {list.map((p) => (
              <ProfileRow
                key={p.id}
                profile={p}
                groups={groupsOf(p.id).map((g) => g.name)}
                canProbe={readyIds.has(p.id) && !probing}
                onProbe={() => probe([p.id])}
                onOpen={() => setQuery({ p: p.id })}
                compact={compact}
              />
            ))}
          </div>
        )}

        {!compact && <p className="mt-2 text-[12px] text-muted-foreground">
          {count(list.length, ['профиль', 'профиля', 'профилей'])} показано из {visibleProfiles.length}. «Не проверен» — это не «работает»: результат появляется только после проверки.
        </p>}

        {!compact && <p className="mt-4 text-[12.5px] leading-relaxed text-muted-foreground">
          Импорт ссылки или текста: <a className="text-foreground underline-offset-2 hover:underline" href={href('/exits', { import: '1' })}>добавить профиль вручную</a>{' '}
          — протокол определяется автоматически там, где это однозначно. Подписки обновляются отдельно, во вкладке «Подписки».
        </p>}
      </Section>

      <ImportModal open={route.query.get('import') === '1'} onClose={() => closeQuery('import')} />
      <ProfileSheet profileId={route.query.get('p')} compact={compact} />
    </>
  )
}

/* ═══════════════════════ строка списка ═══════════════════════ */

function ProfileRow({ profile: p, groups, canProbe, onProbe, onOpen, compact }: { profile: Profile; groups: string[]; canProbe: boolean; onProbe: () => void; onOpen: () => void; compact: boolean }) {
  const { config, server } = useDraft()
  const { data: rt } = useRuntime()
  const change = useDrafted('profiles', p.id)
  if (!config) return null
  const life = LIFECYCLE_META[p.lifecycle]
  const probe = effectiveProbe(p, rt)
  const paused = isPaused(p)
  const disabledProfile = isProfileDisabled(p)
  const pauseCountdown = formatPauseCountdown(p.pausedUntil)
  const isPrimary = config.primaryProfileId === p.id
  const primarySaved = server?.primaryProfileId === p.id
  const primaryGroup = server?.exitGroups.find((g) => g.id === server.primaryProfileId)
    ?? config.exitGroups.find((g) => g.id === config.primaryProfileId)
  const activeInPrimaryGroup = Boolean(primaryGroup && rt?.groups[primaryGroup.id]?.selectedProfileId === p.id)
  const rowProbing = probe.state === 'probing' || probe.state === 'pending'
  const probeBtn = (
    <WriteButton
      size="icon-sm"
      variant="ghost"
      className="size-8 shrink-0"
      disabled={!canProbe || rowProbing}
      reason={rowProbing ? 'Проверка выполняется' : 'Профиль нельзя проверить сейчас'}
      aria-label={`Проверить «${profileLabel(p)}»`}
      title={probe.note ?? `Проверить «${profileLabel(p)}»`}
      onClick={(e) => {
        e.stopPropagation()
        onProbe()
      }}
    >
      {rowProbing ? <RefreshCw className="size-3.5 motion-safe:animate-spin" aria-hidden="true" /> : <Activity className="size-3.5" aria-hidden="true" />}
    </WriteButton>
  )
  if (compact) return (
    <div className="flex min-w-0 items-center gap-1 bg-card px-2 py-0.5">
      <button type="button" aria-haspopup="dialog" onClick={onOpen} className="flex min-h-13 min-w-0 flex-1 cursor-pointer items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left hover:bg-surface-2 focus-visible:outline-2 focus-visible:outline-ring">
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
            <span className="min-w-0 text-[13px] font-medium [overflow-wrap:anywhere]">{profileLabel(p)}</span>
            {p.xrayGroup && <StatusBadge tone="info">Авто{p.groupSize ? ` · ${p.groupSize}` : ''}</StatusBadge>}
            {primarySaved && <StatusBadge tone="ok">Основной</StatusBadge>}
            {activeInPrimaryGroup && primaryGroup && <StatusBadge tone="ok">Активен · {primaryGroup.name}</StatusBadge>}
            {isPrimary && !primarySaved && <StatusBadge tone="draft">Основной в черновике</StatusBadge>}
            {paused && <StatusBadge tone="warn" icon={<PauseCircle />}>Пауза{pauseCountdown ? ` · ${pauseCountdown}` : ''}</StatusBadge>}
            {!paused && disabledProfile && <StatusBadge tone="muted" icon={<PauseCircle />}>На паузе</StatusBadge>}
            <DraftMark change={change} />
          </span>
          <span className="block text-[11.5px] text-muted-foreground [overflow-wrap:anywhere]">
            {profileFormatSummary(p)}
            {p.protocol === 'awg' && p.adapter.engine === 'awg-routehub' && (p.awgMtu != null || p.awgKeepaliveSec != null) && (
              <> · {[p.awgMtu != null ? `MTU ${p.awgMtu}` : null, p.awgKeepaliveSec != null ? `Keepalive ${p.awgKeepaliveSec} с` : null].filter(Boolean).join(', ')}</>
            )}
          </span>
        </span>
        <span className="shrink-0 text-[12px]" title={probe.note}><ProbeBadge probe={probe} compact /></span>
        <ChevronRight className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
      </button>
      {probeBtn}
    </div>
  )
  return (
    <div className="flex items-center gap-2 bg-card px-3 py-2.5">
      <button type="button" onClick={onOpen} className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1.5 rounded-md text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/50 sm:flex-nowrap">
        <span className="w-5 shrink-0 text-center text-[16px] leading-none" aria-hidden>
          {COUNTRY_FLAG[p.country] ?? '🏳️'}
        </span>
        <div className="min-w-0 flex-1 max-sm:basis-[calc(100%-2rem)]">
          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
            <span className="truncate text-[14px] font-medium">{profileLabel(p)}</span>
            {p.xrayGroup && <StatusBadge tone="info">Авто{p.groupSize ? ` · ${p.groupSize}` : ''}</StatusBadge>}
            <DraftMark change={change} />
            {isPrimary && (
              <StatusBadge tone="ok" icon={<Star />}>
                основной
              </StatusBadge>
            )}
            {activeInPrimaryGroup && primaryGroup && (
              <StatusBadge tone="ok">Активен · {primaryGroup.name}</StatusBadge>
            )}
            {life && (
              <StatusBadge tone={life.tone} icon={life.tone === 'warn' ? <AlertTriangle /> : <Ghost />} dashed={life.tone === 'warn'}>
                {life.label}
              </StatusBadge>
            )}
            {paused && (
              <StatusBadge tone="warn" icon={<PauseCircle />}>
                пауза{pauseCountdown ? ` · ${pauseCountdown}` : <> до <TimeAgo at={p.pausedUntil ?? undefined} /></>}
              </StatusBadge>
            )}
            {disabledProfile && !paused && (
              <StatusBadge tone="muted" icon={<PauseCircle />}>
                отключён
              </StatusBadge>
            )}
          </div>
          <div className="truncate text-[12px] text-muted-foreground">
            {profileFormatSummary(p)}
            <span className="hidden sm:inline">
              {' · '}
              {engineName(p.adapter.engine)}
              {p.adapter.mode === 'manual' && ' (вручную)'}
            </span>
            <span className="hidden md:inline"> · {originLabel(p, config)}</span>
          </div>
          {groups.length > 0 && (
            <div className="mt-1 flex flex-wrap gap-1">
              {groups.map((g) => (
                <span key={g} className="rounded-full bg-muted px-1.5 py-0.5 text-[10.5px] text-muted-foreground">
                  {g}
                </span>
              ))}
            </div>
          )}
        </div>
        <div className="shrink-0 max-sm:basis-full max-sm:pl-8" title={probe.note}>
          <ProbeBadge probe={probe} compact />
        </div>
      </button>
      {probeBtn}
    </div>
  )
}

/* ═══════════════════════ детальный лист ═══════════════════════ */

function ProfileSheet({ profileId, compact }: { profileId: string | null; compact: boolean }) {
  const { config } = useDraft()
  const p = config?.profiles.find((x) => x.id === profileId)
  return (
    <DetailSheet
      open={!!profileId}
      onClose={() => closeQuery('p')}
      title={p ? profileLabel(p) : 'Профиль не найден'}
      description={p ? `${profileFormatSummary(p)} · ${COUNTRY_FLAG[p.country] ?? '🏳️'}` : undefined}
      headerExtra={p && !compact ? <ProfileLadder profile={p} /> : undefined}
      width={compact ? 'md' : 'lg'}
    >
      {p ? (
        <ProfileDetail key={p.id} profile={p} compact={compact} />
      ) : (
        <EmptyState title="Профиль удалён из каталога">Возможно, подписка убрала его или его удалили в черновике.</EmptyState>
      )}
    </DetailSheet>
  )
}

function ProfileLadder({ profile: p }: { profile: Profile }) {
  const { server } = useDraft()
  const { data: rt } = useRuntime()
  const change = useDrafted('profiles', p.id)
  const probe = effectiveProbe(p, rt)
  return (
    <TruthLadder
      draft={!!change}
      savedRevision={server?.revision ?? null}
      active={rt ? rt.loadedRevision === server?.revision : false}
      verified={probeVerified(probe)}
      notes={{ verified: probe.measuredAt ? 'Проверено HTTPS-запросом через профиль' : 'Измерений через этот профиль ещё не было' }}
    />
  )
}

function ProfileDetail({ profile: p, compact }: { profile: Profile; compact: boolean }) {
  const { config, server, edit } = useDraft()
  const serverConfig = useServerConfig()
  const runtime = useRuntime()
  const rt = runtime.data
  const { data: caps } = useCaps()
  const can = useCanWrite()
  const [aliasDraft, setAliasDraft] = useState<string | null>(null)
  const [openSetting, setOpenSetting] = useState<'alias' | 'adapter' | 'participation' | 'connection' | 'awg' | null>(null)
  const [pauseBusy, setPauseBusy] = useState(false)
  const [taskId, setTaskId] = useState<string | null>(null)
  const [measuring, setMeasuring] = useState(false)
  const measureTask = useTask(taskId)
  const change = useDrafted('profiles', p.id)
  if (!config) return null

  const label = profileLabel(p)
  const probe = effectiveProbe(p, rt)
  const groups = config.exitGroups.filter((g) => g.memberIds.includes(p.id))
  const isPrimary = config.primaryProfileId === p.id
  const rules = config.policies.flatMap((pol) =>
    pol.rules
      .filter(
        (r) =>
          r.action.kind === 'vpn' &&
          ((r.action.target.type === 'profile' && r.action.target.profileId === p.id) || (r.action.target.type === 'primary' && isPrimary)),
      )
      .map((r) => ({ ruleId: r.id, rule: r.name, policyId: pol.id, policy: pol.name, viaPrimary: r.action.kind === 'vpn' && r.action.target.type === 'primary' })),
  )
  const paused = isPaused(p)
  const disabledProfile = isProfileDisabled(p)
  const isSuspended = paused || disabledProfile
  const pauseCountdown = formatPauseCountdown(p.pausedUntil)
  const canPauseFeature = caps?.features?.profilePause?.available !== false
  const canAwgTuning = p.protocol === 'awg' && p.adapter.engine === 'awg-routehub' && caps?.features?.awgTuning?.available !== false && Boolean(api.updateAwgParams)
  const engineOptions = [
    { value: 'auto', label: 'Автоматически', hint: 'Проверить протокол, транспорт и установленное ядро при применении' },
    ...(rt?.engines ?? []).map((e) => ({
      value: e.id,
      label: engineName(e.id),
      text: engineName(e.id),
      hint: e.installed ? `Установлено ${e.installed}` : 'Ядро не установлено',
      disabled: !e.installed,
    })),
  ]
  const udpTransport = p.protocol === 'awg' || p.protocol === 'hysteria2' || /QUIC|UDP/i.test(p.transport)

  const applyPause = async (disabled: boolean, pausedUntil: string | null, summary: string) => {
    if (pauseBusy) return
    if (api.setProfilePause) {
      setPauseBusy(true)
      try {
        await api.setProfilePause(p.id, { disabled, pausedUntil })
        await Promise.all([serverConfig.refetch(), runtime.refetch()])
        toast.success(summary)
      } catch (err) {
        toast.error(err instanceof Error ? err.message : 'Не удалось обновить статус паузы профиля.')
      } finally {
        setPauseBusy(false)
      }
      return
    }
    await edit(summary, (c) => {
      const x = c.profiles.find((q) => q.id === p.id)
      if (!x) return
      x.disabled = disabled
      x.enabled = !disabled
      x.pausedUntil = pausedUntil
    })
  }

  const commitAlias = () => {
    if (aliasDraft === null) return
    const alias = aliasDraft.trim() || undefined
    if (alias !== p.alias) {
      edit(`Псевдоним профиля «${label}»`, (c) => {
        const x = c.profiles.find((q) => q.id === p.id)
        if (x) x.alias = alias
      })
    }
    setAliasDraft(null)
  }

  const toggleSetting = (setting: Exclude<typeof openSetting, null>) => {
    setOpenSetting((current) => current === setting ? null : setting)
  }

  const notices = (
    <>
      {p.lifecycle !== 'active' && (
        <Notice tone={p.lifecycle === 'renamed-upstream' ? 'info' : 'warn'} title={LIFECYCLE_META[p.lifecycle]?.label}>
          {p.lifecycle === 'missing-upstream' && 'Подписка больше не содержит этот профиль. Он остаётся в каталоге и в группах; новые подключения по нему невозможны, пока источник не вернёт его или вы не замените его вручную. Автоматической замены по имени нет.'}
          {p.lifecycle === 'renamed-upstream' && 'Поставщик переименовал профиль. Устойчивый ключ тот же, поэтому псевдоним, избранное и участие в группах сохранены.'}
          {p.lifecycle === 'ambiguous-replacement' && 'Найдено несколько кандидатов на замену исчезнувшего профиля. Автоматическая замена не выполняется — выберите вручную в предпросмотре подписки.'}
        </Notice>
      )}

      {disabledProfile && (
        <Notice tone="muted" title={paused ? 'Профиль на паузе' : 'Профиль отключён'} icon={<PauseCircle />}>
          Он остаётся в каталоге и в группах, но не используется для новых подключений.
          {pauseCountdown ? ` (${pauseCountdown})` : ''}
        </Notice>
      )}
    </>
  )

  const state = (
    <>
      <Section title="Состояние">
        <KV
          items={[
            p.xrayGroup ? ['Формат', profileFormatSummary(p)] : ['Протокол', profileFormatLabel(p)],
            ...(!p.xrayGroup && p.transport ? [['Транспорт', <Mono>{p.transport}</Mono>] as [string, ReactNode]] : []),
            ['Движок', <EngineChip profile={p} />],
            ...(compact ? [['Причина выбора', p.adapter.reason] as [string, string]] : []),
            ['Происхождение', originLabel(p, config)],
            ['Проверка', <span className="inline-flex flex-wrap items-center gap-2"><ProbeBadge probe={probe} />{probe.note && <span className="text-xs text-muted-foreground">{probe.note}</span>}</span>],
            ['Теги', p.tags.length ? p.tags.join(', ') : '—'],
          ]}
        />
      </Section>
    </>
  )

  const host = (
    <>
      <Section
        title="Сервер"
        description={p.xrayGroup
          ? 'Автоматический балансировщик Xray по узлам подписки.'
          : 'Адрес показан в маскированном виде: ключи, UUID и параметры обфускации не передаются в панель.'}
      >
        <Panel className="px-3.5 py-3">
          {p.xrayGroup ? (
            <div className="flex flex-wrap items-center justify-between gap-2 text-[13px]">
              <span className="font-medium">Балансировщик Xray{p.groupSize ? ` · ${p.groupSize} узлов` : ''}</span>
              <StatusBadge tone="info">Авто · {p.groupSize ?? '—'}</StatusBadge>
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <Mono>{p.server}</Mono>
              <StatusBadge tone="muted">секрет скрыт</StatusBadge>
            </div>
          )}
          {p.origin.type === 'subscription' && (
            <div className="mt-1.5 text-[12px] text-muted-foreground">
              Устойчивый ключ источника: <Mono>{p.origin.upstreamKey.replace(/[^:]+$/, '••••')}</Mono> — по нему сопоставляются переименования.
            </div>
          )}
        </Panel>
      </Section>
    </>
  )

  const adapter = (
    <>
      <Section title={compact ? undefined : 'Адаптер'} description="Какой движок исполняет профиль и почему.">
        <div className="space-y-2">
          <SimpleSelect
            aria-label={compact ? 'Ядро адаптера профиля' : undefined}
            className={compact ? 'w-full min-w-0' : undefined}
            value={p.adapter.mode === 'manual' ? p.adapter.engine : 'auto'}
            disabled={!can}
            options={engineOptions}
            onChange={(v) =>
              edit(v === 'auto' ? `Адаптер «${label}»: автоматически` : `Адаптер «${label}»: ${engineName(v as EngineId)}`, (c) => {
                const x = c.profiles.find((q) => q.id === p.id)
                if (!x) return
                x.adapter =
                  v === 'auto'
                    ? { mode: 'auto', engine: x.adapter.engine, reason: 'Автоматически: движок пересчитывается при применении по протоколу, транспорту и установленным ядрам' }
                    : { mode: 'manual', engine: v as EngineId, reason: `Выбрано вручную в панели; автоматика предложила ${engineName(p.adapter.engine)}` }
              })
            }
          />
          {!compact && (
            <p className="text-[12.5px] leading-relaxed text-muted-foreground">
              <span className="font-medium text-foreground">Почему так: </span>
              {p.adapter.reason}
            </p>
          )}
          {p.adapter.mode === 'manual' && (
            <p className="text-[12px] text-muted-foreground">Ручной выбор проверяется при применении: если ядро не поддерживает транспорт, конфигурация не будет применена и прежняя останется действующей.</p>
          )}
        </div>
      </Section>
    </>
  )

  const name = (
    <>
      <Section title={compact ? undefined : 'Имя в каталоге'}>
        <Input
          aria-label={compact ? 'Псевдоним профиля' : undefined}
          value={aliasDraft ?? p.alias ?? ''}
          placeholder={p.name}
          disabled={!can}
          onChange={(e) => setAliasDraft(e.target.value)}
          onBlur={commitAlias}
          onKeyDown={(e) => e.key === 'Enter' && (e.target as HTMLInputElement).blur()}
        />
        <p className="mt-1.5 text-[12px] text-muted-foreground [overflow-wrap:anywhere]">
          Настоящее имя поставщика: <Mono>{p.name}</Mono>. Псевдоним переживает переименование в подписке.
        </p>
      </Section>
    </>
  )

  const participation = (
    <>
      <Section title={compact ? undefined : 'Пауза и участие в маршрутизации'}>
        <div className={compact ? 'space-y-3' : 'space-y-3 rounded-xl bg-card p-3.5 ring-1 ring-border'}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <span className="block text-[13px] font-medium">
                {isSuspended
                  ? paused
                    ? `На паузе${pauseCountdown ? ` (${pauseCountdown})` : ''}`
                    : 'На паузе бессрочно'
                  : 'Профиль активен'}
              </span>
              <span className="block text-[12px] text-muted-foreground">
                {isSuspended
                  ? 'Профиль остаётся в каталоге и группах, но не используется для новых соединений.'
                  : 'Приостановите профиль временно или бессрочно без удаления из групп и правил.'}
              </span>
            </div>
            {isSuspended && (
              <WriteButton
                size="sm"
                disabled={pauseBusy || p.lifecycle === 'missing-upstream'}
                reason={p.lifecycle === 'missing-upstream' ? 'Профиль исчез из подписки' : undefined}
                onClick={() => void applyPause(false, null, `Профиль «${label}» возобновлён`)}
              >
                {pauseBusy ? <Loader2 className="size-3.5 animate-spin" aria-hidden="true" /> : <Play aria-hidden="true" />}
                Возобновить
              </WriteButton>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-1.5 border-t border-border pt-2.5">
            <span className="mr-1 text-[12px] text-muted-foreground">Пауза:</span>
            <WriteButton
              size="sm"
              variant="outline"
              disabled={pauseBusy || p.lifecycle === 'missing-upstream'}
              onClick={() => void applyPause(true, new Date(Date.now() + 15 * 60_000).toISOString(), `Профиль «${label}» на паузе (15 мин)`)}
            >
              15 мин
            </WriteButton>
            <WriteButton
              size="sm"
              variant="outline"
              disabled={pauseBusy || p.lifecycle === 'missing-upstream'}
              onClick={() => void applyPause(true, new Date(Date.now() + 60 * 60_000).toISOString(), `Профиль «${label}» на паузе (1 час)`)}
            >
              1 час
            </WriteButton>
            <WriteButton
              size="sm"
              variant="outline"
              disabled={pauseBusy || p.lifecycle === 'missing-upstream'}
              onClick={() => void applyPause(true, tomorrowPauseIso(), `Профиль «${label}» на паузе до завтра`)}
            >
              До завтра
            </WriteButton>
            <WriteButton
              size="sm"
              variant="outline"
              disabled={pauseBusy || p.lifecycle === 'missing-upstream'}
              onClick={() => void applyPause(true, null, `Профиль «${label}» поставлен на бессрочную паузу`)}
            >
              Бессрочно
            </WriteButton>
          </div>
        </div>
      </Section>
    </>
  )

  const primary = (
    <>
      <Section title="Основной профиль" description="Используется там, где политика выбирает «основной профиль».">
        {isPrimary ? (
          <div className="flex items-center gap-2 rounded-xl bg-ok/8 px-3.5 py-3 ring-1 ring-ok/20">
            <Star className="size-4 text-ok" />
            <span className="text-[13px]">Сейчас основной профиль сети.</span>
          </div>
        ) : (
          <WriteButton
            variant="outline"
            disabled={isSuspended}
            reason="Приостановленный профиль не может быть основным"
            onClick={() => edit(`Основной профиль: «${label}»`, (c) => void (c.primaryProfileId = p.id))}
          >
            <Star /> Сделать основным
          </WriteButton>
        )}
      </Section>
    </>
  )

  const usage = (
    <>
      <Section title="Где используется" description="Группы и правила, которые выбирают этот профиль. Изменения не должны разорвать эти ссылки.">
        {groups.length === 0 && rules.length === 0 && !isPrimary ? (
          <p className="text-[13px] text-muted-foreground">Ни одна группа и ни одно правило не ссылаются на этот профиль.</p>
        ) : (
          <div className="space-y-2">
            {isPrimary && (
              <div className="flex items-center gap-2 text-[13px]">
                <StatusBadge tone="ok" icon={<Star />}>основной</StatusBadge>
                <span className="text-muted-foreground">действие «Основной профиль» в правилах и политиках</span>
              </div>
            )}
            {groups.map((g) => (
              <a key={g.id} href={href(compact ? '/exits-preview' : '/exits', { tab: 'groups', g: g.id })} className="pressable flex items-center gap-2 rounded-lg bg-card px-3 py-2 text-[13px] ring-1 ring-border hover:bg-surface-2">
                <ArrowRight className="size-3.5 text-muted-foreground" />
                Группа «{g.name}»
                <span className="ml-auto text-[12px] text-muted-foreground">
                  {g.memberIds.indexOf(p.id) + 1} из {g.memberIds.length}
                </span>
              </a>
            ))}
            {rules.map((r) => (
              <a key={`${r.policyId}/${r.ruleId}`} href={href(compact ? '/rules-preview' : '/rules', { policy: r.policyId, rule: compact ? r.ruleId : null })} className="pressable flex items-center gap-2 rounded-lg bg-card px-3 py-2 text-[13px] ring-1 ring-border hover:bg-surface-2">
                <ArrowRight className="size-3.5 text-muted-foreground" />
                Правило «{r.rule}»
                {r.viaPrimary && <StatusBadge tone="muted">через основной</StatusBadge>}
                <span className="ml-auto text-[12px] text-muted-foreground">политика «{r.policy}»</span>
              </a>
            ))}
          </div>
        )}
      </Section>
    </>
  )

  const coverage = (
    <>
      {caps && (
        <Section title="Покрытие" description="Что подтверждено трафиком на этой установке для путей этого профиля.">
          <Coverage coverage={caps.interception.coverage} size="md" />
          <div className="mt-3">
            <CoverageLegend />
          </div>
          {udpTransport && (
            <p className="mt-3 text-[12.5px] leading-relaxed text-muted-foreground">
              Профиль работает по UDP. Прозрачный перехват UDP на этой установке — «частично»: только через TPROXY и локальный SOCKS5, и это не проверено на этой прошивке KeeneticOS. TCP-пути профиля от этого не зависят.
            </p>
          )}
          <div className="mt-3">
            <CapabilityNote availability={caps.ipv6}>IPv6</CapabilityNote>
          </div>
        </Section>
      )}
    </>
  )

  const trace = (
    <>
      <a href={href('/trace')} className="pressable flex items-center gap-3 rounded-xl bg-info/8 px-3.5 py-3 text-[13.5px] ring-1 ring-info/20 hover:bg-info/12">
        <Route className="size-4 text-info" />
        <span className="flex-1">
          <span className="font-medium">Почему так?</span> <span className="text-muted-foreground">Объяснить, куда пойдёт трафик и какой выход выберется</span>
        </span>
        <ArrowRight className="size-4 text-muted-foreground" />
      </a>
    </>
  )


  if (!compact) return (
    <div className="space-y-7">
      {notices}{state}{host}{canAwgTuning && <Section title="Параметры AWG (MTU / Keepalive)"><Panel className="p-3.5"><AwgParamsEditor key={`${p.id}-${p.awgMtu ?? ''}-${p.awgKeepaliveSec ?? ''}`} profile={p} /></Panel></Section>}{adapter}{name}{canPauseFeature && participation}{primary}{usage}{coverage}{trace}
    </div>
  )

  const availability = probe.state === 'incompatible' ? 'Профиль несовместим с ядром'
    : p.lifecycle === 'missing-upstream' ? 'Профиль исчез из подписки'
    : paused ? 'Профиль на паузе'
    : disabledProfile ? 'Профиль на паузе бессрочно'
    : rt?.engines.some((engine) => engine.id === p.adapter.engine && !engine.installed) ? 'Ядро не установлено'
    : undefined
  const persisted = server?.profiles.some((item) => item.id === p.id)
  const primarySaved = server?.primaryProfileId === p.id
  const primaryGroup = server?.exitGroups.find((g) => g.id === server.primaryProfileId)
    ?? config.exitGroups.find((g) => g.id === config.primaryProfileId)
  const activeInPrimaryGroup = Boolean(primaryGroup && rt?.groups[primaryGroup.id]?.selectedProfileId === p.id)
  const primaryInDraft = isPrimary && !primarySaved
  const measuringNow = measuring || measureTask?.state === 'pending' || measureTask?.state === 'running' || probe.state === 'probing'

  async function measure() {
    setMeasuring(true)
    try {
      await startOperation(() => api.probeProfiles([p.id]), setTaskId)
    } finally {
      setMeasuring(false)
    }
  }

  return (
    <div className="space-y-3">
      <Panel className="space-y-2 px-3.5 py-3">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px]">
          <ProbeBadge probe={probe} />
          {probe.state === 'stale' && <span className="text-xs text-warn">Замер устарел</span>}
          {primarySaved && <StatusBadge tone="ok">Основной</StatusBadge>}
          {activeInPrimaryGroup && primaryGroup && <StatusBadge tone="ok">Активен · {primaryGroup.name}</StatusBadge>}
          {primaryInDraft && <StatusBadge tone="draft">Основной в черновике</StatusBadge>}
          {paused && <StatusBadge tone="warn" icon={<PauseCircle />}>Пауза{pauseCountdown ? ` · ${pauseCountdown}` : ''}</StatusBadge>}
          {!paused && disabledProfile && <StatusBadge tone="muted" icon={<PauseCircle />}>Пауза бессрочно</StatusBadge>}
          {!!change && <StatusBadge tone="draft">Черновик</StatusBadge>}
        </div>
        {probe.note && <p className="text-xs text-muted-foreground">{probe.note}</p>}
        {availability && <p className="text-xs text-muted-foreground">{availability}{paused && pauseCountdown ? ` (${pauseCountdown})` : ''}</p>}
        {p.lifecycle === 'ambiguous-replacement' && <p className="text-xs text-warn">Выберите замену в предпросмотре подписки.</p>}
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" className="min-h-8" disabled={!persisted || !!availability || measuringNow} onClick={() => void measure()}>
            <RefreshCw className={measuringNow ? 'motion-safe:animate-spin' : undefined} aria-hidden="true" />
            {measuringNow ? 'Измеряем…' : 'Измерить задержку'}
          </Button>
          {!isPrimary && <WriteButton size="sm" className="min-h-8" disabled={!!availability} reason={availability}
            onClick={() => edit(`Основной профиль: «${label}»`, (current) => void (current.primaryProfileId = p.id))}
          ><Star aria-hidden="true" /> Сделать основным</WriteButton>}
          {canPauseFeature && isSuspended && (
            <WriteButton size="sm" variant="outline" className="min-h-8" disabled={pauseBusy} onClick={() => void applyPause(false, null, `Профиль «${label}» возобновлён`)}>
              {pauseBusy ? <Loader2 className="size-3.5 animate-spin" aria-hidden="true" /> : <Play aria-hidden="true" />}
              Возобновить
            </WriteButton>
          )}
        </div>
        {!persisted && <p className="text-xs text-muted-foreground">Измерение доступно после применения профиля.</p>}
      </Panel>
      {measureTask && <ProbeProgressStrip task={measureTask} onDismiss={() => setTaskId(null)} />}
      <Panel className="divide-y divide-border">
        <ExitSettingRow label="Псевдоним" value={p.alias || 'Не задан'} open={can && openSetting === 'alias'} onToggle={() => toggleSetting('alias')}>
          {name}
        </ExitSettingRow>
        {canAwgTuning && <ExitSettingRow
          label="Параметры AWG (MTU / Keepalive)"
          value={
            p.awgMtu != null || p.awgKeepaliveSec != null
              ? [p.awgMtu != null ? `MTU ${p.awgMtu}` : null, p.awgKeepaliveSec != null ? `Keepalive ${p.awgKeepaliveSec} с` : null].filter(Boolean).join(' · ')
              : 'По умолчанию'
          }
          open={can && openSetting === 'awg'}
          onToggle={() => toggleSetting('awg')}
        >
          <AwgParamsEditor key={`${p.id}-${p.awgMtu ?? ''}-${p.awgKeepaliveSec ?? ''}`} profile={p} />
        </ExitSettingRow>}
        {persisted && p.origin.type !== 'subscription' && api.replaceProfileConnection && <ExitSettingRow
          label="Параметры подключения"
          value={profileFormatLabel(p)}
          open={can && openSetting === 'connection'}
          onToggle={() => toggleSetting('connection')}
        >
          <ProfileConnection profile={p} />
        </ExitSettingRow>}
        {caps?.features?.engineSelection?.available !== false && <ExitSettingRow
          label="Адаптер"
          value={`${engineName(p.adapter.engine)} · ${p.adapter.mode === 'auto' ? 'автоматически' : 'вручную'}`}
          open={can && openSetting === 'adapter'}
          onToggle={() => toggleSetting('adapter')}
        >
          {adapter}
        </ExitSettingRow>}
        {canPauseFeature && <ExitSettingRow
          label="Пауза профиля"
          value={isSuspended ? (paused ? `Пауза · ${pauseCountdown ?? 'временно'}` : 'Пауза бессрочно') : 'Активен'}
          open={can && openSetting === 'participation'}
          onToggle={() => toggleSetting('participation')}
        >
          {participation}
        </ExitSettingRow>}
      </Panel>
      <ExitDisclosure title="Сервер и покрытие">
        <ProfileLadder profile={p} />
        {state}{host}{coverage}
      </ExitDisclosure>
      <ExitDisclosure title="Где используется">
        {usage}
      </ExitDisclosure>
      <a href={href('/trace-preview')} className="inline-flex min-h-9 items-center gap-1.5 rounded-md px-1 text-[13px] text-info underline-offset-4 hover:underline focus-visible:outline-2 focus-visible:outline-ring">
        <Route className="size-4" aria-hidden="true" /> Проверить маршрут <ArrowRight className="size-3.5" aria-hidden="true" />
      </a>
      {persisted && api.replaceProfileConnection && <ProfileRemove profile={p} onRemoved={() => closeQuery('p')} />}
    </div>
  )
}

function EngineChip({ profile: p }: { profile: Profile }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <span>{engineName(p.adapter.engine)}</span>
      <StatusBadge tone={p.adapter.mode === 'manual' ? 'info' : 'muted'} dashed={p.adapter.mode === 'auto'}>
        {p.adapter.mode === 'manual' ? 'выбрано вручную' : 'автоматически'}
      </StatusBadge>
    </span>
  )
}

/**
 * Общие кусочки экрана «Выходы»: подписи происхождения и жизненного цикла
 * профиля, «действительный» результат проверки, лестница правды и карточка
 * длительной операции. Только этот экран.
 */
import type { Action, EngineId, EngineInfo, ProbeResult, Profile, Runtime, Task } from '@/api/contract'
import type { Config } from '@/api/contract'
import { ENGINE_LABEL } from '@/lib/labels'
import { TaskCard } from '@/components/rh/task'
import { Button } from '@/components/ui/button'
import { useTask } from '@/state/resource'
import { toast } from 'sonner'
import { Loader2, X } from 'lucide-react'
import { cn } from '@/lib/utils'
import type { Tone } from '@/components/rh/status'

export const profileLabel = (p: Pick<Profile, 'name' | 'alias'>) => p.alias ?? p.name

export const isVisibleProfile = (p: Profile) => p.lifecycle !== 'missing-upstream'

const usesProfile = (action: Action | undefined, profileId: string) =>
  action?.kind === 'vpn' && action.target.type === 'profile' && action.target.profileId === profileId

export function referencedMissingProfiles(config: Config): { profile: Profile; usedBy: string[] }[] {
  const out: { profile: Profile; usedBy: string[] }[] = []
  for (const profile of config.profiles) {
    if (profile.lifecycle !== 'missing-upstream') continue
    const usedBy: string[] = []
    if (config.primaryProfileId === profile.id) usedBy.push('Основной профиль VPN')
    if (config.autostart.profileId === profile.id) usedBy.push('Автозапуск')
    for (const g of config.exitGroups) {
      if (g.memberIds.includes(profile.id) || g.pin?.profileId === profile.id) usedBy.push(`Группа «${g.name}»`)
    }
    for (const pol of config.policies) {
      if (usesProfile(pol.defaultAction, profile.id)) usedBy.push(`Политика «${pol.name}» (по умолчанию)`)
      for (const r of pol.rules) {
        if (usesProfile(r.action, profile.id)) usedBy.push(`Правило «${r.name}»`)
      }
    }
    for (const dp of config.devicePolicies) {
      if (usesProfile(dp.fixedExit, profile.id)) usedBy.push(`Устройство «${dp.alias || dp.deviceId}»`)
    }
    for (const g of config.games) {
      if (usesProfile(g.routeAction, profile.id)) usedBy.push(`Игра «${g.name}»`)
    }
    for (const z of config.zapret) {
      if (usesProfile(z.failAction, profile.id)) usedBy.push(`Zapret (${z.id})`)
    }
    for (const d of config.dns) {
      if (usesProfile(d.primary.via, profile.id) || usesProfile(d.fallback?.via, profile.id)) usedBy.push(`DNS «${d.name}»`)
    }
    if (usedBy.length) out.push({ profile, usedBy })
  }
  return out
}

export function originLabel(p: Profile, config: Config): string {
  const origin = p.origin
  if (origin.type === 'manual') return 'Вручную'
  if (origin.type === 'file') return `Файл · ${origin.fileName}`
  const sub = config.subscriptions.find((s) => s.id === origin.subscriptionId)
  return `Подписка · ${sub?.name ?? origin.upstreamName}`
}

export const isPaused = (p: Profile) => !!p.pausedUntil && new Date(p.pausedUntil).getTime() > Date.now()

export const isProfileDisabled = (p: Profile) => p.disabled === true || !p.enabled

export function tomorrowPauseIso(): string {
  const now = new Date()
  const target = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1, 9, 0, 0, 0)
  if (target.getTime() - now.getTime() < 2 * 3600_000) {
    target.setDate(target.getDate() + 1)
  }
  return target.toISOString()
}

export function formatPauseCountdown(pausedUntil?: string | null): string | null {
  if (!pausedUntil) return null
  const diffMs = Date.parse(pausedUntil) - Date.now()
  if (!Number.isFinite(diffMs) || diffMs <= 0) return null
  const totalMin = Math.ceil(diffMs / 60_000)
  if (totalMin < 60) return `осталось ${totalMin} мин`
  const hours = Math.floor(totalMin / 60)
  const mins = totalMin % 60
  if (hours < 24) return mins > 0 ? `осталось ${hours} ч ${mins} мин` : `осталось ${hours} ч`
  const dt = new Date(pausedUntil)
  return `до ${dt.toLocaleDateString('ru-RU', { day: 'numeric', month: 'short' })} ${dt.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' })}`
}

export function probeableProfiles(profiles: Profile[] = []) {
  return profiles.filter((profile) => !isProfileDisabled(profile) && !isPaused(profile) && profile.lifecycle !== 'missing-upstream')
}

export function hasActiveProfileProbe(tasks?: Task[]) {
  return Boolean(tasks?.some(({ kind, state }) => kind === 'probe' && (state === 'pending' || state === 'running')))
}

/** Что реально известно о профиле: отключённый не может быть «доступен». */
export function effectiveProbe(p: Profile, rt: Runtime | undefined): ProbeResult {
  const raw: ProbeResult = rt?.profiles[p.id] ?? { state: 'untested', method: 'https' }
  if (p.lifecycle === 'missing-upstream') return { ...raw, state: 'missing' }
  if (isProfileDisabled(p) || isPaused(p)) return { ...raw, state: 'disabled', medianMs: undefined, jitterMs: undefined, lossPct: undefined }
  return raw
}

/** Стадии жизненного цикла внутри подписки, которые надо показать. */
export const LIFECYCLE_META: Record<Profile['lifecycle'], { label: string; tone: Tone } | null> = {
  active: null,
  'missing-upstream': { label: 'Исчез из подписки', tone: 'warn' },
  'renamed-upstream': { label: 'Переименован', tone: 'info' },
  'ambiguous-replacement': { label: 'Неоднозначная замена', tone: 'warn' },
}

/** Проверка → ступень «Проверено» в лестнице правды. */
export function probeVerified(p: ProbeResult | undefined): 'ok' | 'fail' | 'partial' | 'untested' | 'na' {
  switch (p?.state) {
    case 'ok':
      return 'ok'
    case 'degraded':
    case 'stale':
      return 'partial'
    case 'down':
      return 'fail'
    case 'disabled':
    case 'incompatible':
    case 'missing':
      return 'na'
    default:
      return 'untested'
  }
}

export function engineStatusHint(e: EngineInfo): string {
  if (!e.installed) return 'Ядро не установлено'
  return e.available && e.available !== e.installed ? `Установлено ${e.installed}, доступно ${e.available}` : `Установлено ${e.installed}`
}

export const engineName = (id: EngineId) => ENGINE_LABEL[id] ?? id

/** Первое установленное ядро, которое заявляет поддержку поколения AWG. */
export function engineForGeneration(generation: string, engines: EngineInfo[] | undefined): EngineId | null {
  return engines?.find((e) => e.installed && e.capabilities.includes(`AWG ${generation}`))?.id ?? null
}

/** Запуск операции без правки конфигурации: id задачи отдаётся наверх, ошибка — тостом. */
export async function startOperation(run: () => Promise<Task>, showTask: (taskId: string) => void) {
  try {
    const t = await run()
    showTask(t.id)
  } catch (e) {
    toast.error(e instanceof Error ? e.message : String(e))
  }
}

/** Живая карточка задачи, найденной по id. */
export function TaskById({ id }: { id: string }) {
  const task = useTask(id)
  if (!task) return <div className="rounded-xl bg-card px-4 py-3 text-[12.5px] text-muted-foreground ring-1 ring-border">Задача запускается…</div>
  return <TaskCard task={task} />
}

/** Компактная однострочная полоса хода проверки без дублирующего списка шагов. */
export function ProbeProgressStrip({ task, onDismiss, className }: { task: Task; onDismiss?: () => void; className?: string }) {
  const running = task.state === 'pending' || task.state === 'running'
  const total = task.steps.length
  const checked = task.steps.filter((s) => s.state === 'done' || s.state === 'error').length
  const text = running
    ? total > 1
      ? `Проверено ${checked} из ${total} · идёт проверка…`
      : 'Идёт проверка профиля…'
    : task.error ?? task.summary ?? 'Проверка завершена'

  return (
    <div
      role="status"
      aria-live="polite"
      className={cn(
        'flex items-center justify-between gap-2 rounded-lg px-3 py-1.5 text-[12px] ring-1 ring-inset',
        running ? 'bg-muted/50 text-muted-foreground ring-border' : task.state === 'error' ? 'bg-bad/8 text-bad ring-bad/25' : 'bg-ok/8 text-foreground ring-ok/25',
        className,
      )}
    >
      <span className="flex min-w-0 items-center gap-2">
        {running && <Loader2 className="size-3.5 shrink-0 text-info motion-safe:animate-spin" aria-hidden="true" />}
        <span className="truncate">{text}</span>
      </span>
      {!running && onDismiss && (
        <Button type="button" variant="ghost" size="icon-sm" className="size-6 shrink-0" aria-label="Скрыть статус проверки" onClick={onDismiss}>
          <X className="size-3.5" aria-hidden="true" />
        </Button>
      )}
    </div>
  )
}

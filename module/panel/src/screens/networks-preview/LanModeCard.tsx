import { useEffect, useRef, useState } from 'react'
import { AlertTriangle, Check, CheckCircle2, ChevronDown, Cpu, Loader2, Radio, RefreshCw, RotateCcw, ShieldCheck, X } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { LanCaptureMode } from '@/api/contract'
import { Mono, TimeAgo, useCountdown, WriteButton } from '@/components/rh/controls'
import { Notice, Panel, SkeletonBlock } from '@/components/rh/layout'
import { StatusBadge } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { publishLanMode, useCanWrite, useCaps, useLanMode } from '@/state/resource'

function isKnownIso(iso?: string | null): iso is string {
  if (!iso || iso === '1970-01-01T00:00:00Z') return false
  const ms = Date.parse(iso)
  return Number.isFinite(ms) && ms > 0
}

export function LanModeCard() {
  const { data: caps } = useCaps()
  const canWrite = useCanWrite()
  const lanMode = useLanMode()

  const enabledByCaps = caps?.features?.lanModeSwitch?.available !== false
  const state = lanMode.data
  const trial = state?.trial?.pending ? state.trial : null
  const countdown = useCountdown(trial?.expiresAt)
  const remaining = trial ? (trial.expiresAt ? countdown : Math.max(0, trial.remainingSec)) : 0

  const [busy, setBusy] = useState<'switch-tproxy' | 'switch-redirect' | 'confirm' | 'rollback' | 'probe' | null>(null)
  const expiredRefetchSent = useRef<string | null>(null)

  useEffect(() => {
    if (!trial) {
      expiredRefetchSent.current = null
      return
    }
    if (remaining === 0 && expiredRefetchSent.current !== trial.expiresAt) {
      expiredRefetchSent.current = trial.expiresAt
      const timer = window.setTimeout(() => {
        void lanMode.refetch()
      }, 600)
      return () => window.clearTimeout(timer)
    }
  }, [trial, remaining, lanMode])

  if (!api.getLanMode || !enabledByCaps) return null

  const handleSwitch = async (mode: LanCaptureMode) => {
    if (!api.switchLanMode || busy || !canWrite) return
    setBusy(mode === 'tproxy' ? 'switch-tproxy' : 'switch-redirect')
    try {
      const next = await api.switchLanMode(mode === 'tproxy' ? { mode, trialSeconds: 60 } : { mode })
      publishLanMode(next)
      if (next.trial?.pending) {
        toast.info('Пробный режим TPROXY активирован на 60 с', {
          description: 'Проверьте доступ в интернет и нажмите «Подтвердить TPROXY», иначе роутер откатится автоматически.',
        })
      } else {
        toast.success(mode === 'tproxy' ? 'Включён гибридный TPROXY (TCP REDIRECT + UDP TPROXY)' : 'Включён режим TCP REDIRECT')
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Не удалось переключить режим перехвата LAN.')
    } finally {
      setBusy(null)
    }
  }

  const handleConfirm = async () => {
    if (!api.confirmLanMode || busy || !canWrite) return
    setBusy('confirm')
    try {
      const next = await api.confirmLanMode()
      publishLanMode(next)
      toast.success('Гибридный TPROXY подтверждён и сохранён', {
        description: 'Таймер автоотката отключён. TCP REDIRECT + UDP TPROXY работают постоянно.',
      })
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Не удалось подтвердить режим TPROXY.')
    } finally {
      setBusy(null)
    }
  }

  const handleRollback = async () => {
    if (!api.rollbackLanMode || busy || !canWrite) return
    setBusy('rollback')
    try {
      const next = await api.rollbackLanMode()
      publishLanMode(next)
      toast.success('Выполнен откат на TCP REDIRECT')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Не удалось откатить режим перехвата LAN.')
    } finally {
      setBusy(null)
    }
  }

  const handleProbe = async () => {
    if (!api.probeTproxy || busy || !canWrite) return
    setBusy('probe')
    try {
      const probe = await api.probeTproxy()
      if (state) {
        publishLanMode({ ...state, tproxy: probe })
      } else {
        void lanMode.refetch()
      }
      if (probe.supported) {
        toast.success('Ядро готово к TPROXY (TCP + UDP)')
      } else {
        toast.warning('TPROXY недоступен в текущем ядре', { description: probe.detail })
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Не удалось проверить модули ядра.')
    } finally {
      setBusy(null)
    }
  }

  const totalTrialSec = trial
    ? Math.max(15, Math.round((Date.parse(trial.expiresAt) - Date.parse(trial.startedAt)) / 1000) || 60)
    : 60
  const trialPct = trial ? Math.max(0, Math.min(100, (remaining / totalTrialSec) * 100)) : 0
  const urgent = trial ? remaining <= 15 : false
  const tproxySupported = Boolean(state?.tproxy?.supported)
  const ipRuleReady = state?.tproxy?.ipRule ?? tproxySupported
  const isTproxyActive = state?.mode === 'tproxy'

  return (
    <div className="mt-5 space-y-3">
      {lanMode.error && (
        <Notice
          tone="warn"
          title="Не удалось получить режим перехвата LAN"
          action={<Button type="button" size="sm" variant="outline" onClick={() => void lanMode.refetch()}>Повторить</Button>}
        >
          {lanMode.error}
        </Notice>
      )}

      {!state && lanMode.loading ? (
        <SkeletonBlock rows={3} />
      ) : state ? (
        <Panel className="space-y-4 rounded-xl p-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <Radio className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                <h2 className="text-[15px] font-semibold">Режим перехвата LAN</h2>
                <StatusBadge tone={isTproxyActive ? 'ok' : 'info'}>
                  {isTproxyActive ? 'TCP + UDP (TPROXY)' : 'Только TCP'}
                </StatusBadge>
                {!state.captureActive && (
                  <StatusBadge tone="warn" dashed>Перехват приостановлен</StatusBadge>
                )}
              </div>
              <p className="text-[12.5px] leading-relaxed text-muted-foreground">
                Выберите режим перехвата домашней сети: только TCP-сайты или гибридный перехват (TCP REDIRECT + UDP TPROXY) для QUIC, Discord Voice, WebRTC и игр.
              </p>
            </div>
            {api.probeTproxy && (
              <WriteButton
                type="button"
                size="sm"
                variant="outline"
                disabled={busy !== null}
                onClick={() => void handleProbe()}
              >
                <RefreshCw className={cn('size-3.5', busy === 'probe' && 'animate-spin')} aria-hidden="true" />
                {busy === 'probe' ? 'Проверяем…' : 'Проверить ядро'}
              </WriteButton>
            )}
          </div>

          {/* 60-second TPROXY Trial Countdown Banner */}
          {trial && (
            <div
              role="alert"
              className={cn(
                'relative overflow-hidden rounded-xl border p-3.5',
                urgent
                  ? 'border-bad/45 bg-bad/8'
                  : 'border-warn/45 bg-warn/10',
              )}
            >
              <div
                className={cn('absolute bottom-0 left-0 h-1 transition-[width] duration-300', urgent ? 'bg-bad' : 'bg-warn')}
                style={{ width: `${trialPct}%` }}
              />
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex min-w-0 flex-1 items-start gap-2.5">
                  <AlertTriangle className={cn('mt-0.5 size-4 shrink-0', urgent ? 'text-bad' : 'text-warn')} aria-hidden="true" />
                  <div className="min-w-0 space-y-1">
                    <p className="text-[13.5px] font-semibold leading-snug">
                      Осталось <span className={cn('tabular', urgent ? 'text-bad' : 'text-foreground')}>{remaining} с</span> — проверьте интернет и подтвердите
                    </p>
                    <p className="text-[12px] leading-relaxed text-muted-foreground">
                      Пробный режим <Mono className="text-[11.5px]">TPROXY (TCP + UDP)</Mono> активен. Если не подтвердить переключение до окончания таймера, роутер автоматически откатится на <Mono className="text-[11.5px]">TCP REDIRECT</Mono> без потери доступа.
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <WriteButton
                    type="button"
                    size="sm"
                    disabled={busy !== null}
                    onClick={() => void handleConfirm()}
                  >
                    {busy === 'confirm' ? <Loader2 className="size-3.5 animate-spin" aria-hidden="true" /> : <CheckCircle2 className="size-3.5" aria-hidden="true" />}
                    Подтвердить TPROXY
                  </WriteButton>
                  <WriteButton
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busy !== null}
                    onClick={() => void handleRollback()}
                  >
                    {busy === 'rollback' ? <Loader2 className="size-3.5 animate-spin" aria-hidden="true" /> : <RotateCcw className="size-3.5" aria-hidden="true" />}
                    Откатить на TCP REDIRECT
                  </WriteButton>
                </div>
              </div>
            </div>
          )}

          {/* Side-by-side comparison cards */}
          <div className="grid gap-3 md:grid-cols-2">
            {/* TCP REDIRECT Card */}
            <article
              className={cn(
                'flex flex-col justify-between gap-3 rounded-xl border p-3.5 transition-colors',
                !isTproxyActive ? 'border-foreground/30 bg-muted/25' : 'border-border bg-card',
              )}
            >
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                    <h3 className="text-[14px] font-semibold">Только TCP</h3>
                  </div>
                  {!isTproxyActive ? (
                    <StatusBadge tone="ok">Активен</StatusBadge>
                  ) : (
                    <span className="text-[11.5px] text-muted-foreground">TCP REDIRECT</span>
                  )}
                </div>
                <p className="text-[12px] leading-relaxed text-muted-foreground">
                  Перехватывает только TCP-сайты и веб-сервисы. Максимальная совместимость на любой прошивке KeeneticOS.
                </p>
                <div className="flex flex-wrap gap-1.5 pt-0.5">
                  <StatusBadge tone="ok" icon={<Check className="size-3" />}>Сайты и TCP-сервисы</StatusBadge>
                  <StatusBadge tone="muted" dashed icon={<X className="size-3" />}>Без UDP (QUIC, Discord Voice, игры)</StatusBadge>
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/80 pt-2.5">
                <span className="text-[11.5px] text-muted-foreground">Максимальная совместимость</span>
                {isTproxyActive ? (
                  trial ? (
                    <WriteButton
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={busy !== null}
                      onClick={() => void handleRollback()}
                    >
                      {busy === 'rollback' ? <Loader2 className="size-3.5 animate-spin" aria-hidden="true" /> : <RotateCcw className="size-3.5" aria-hidden="true" />}
                      Откатить на TCP REDIRECT
                    </WriteButton>
                  ) : (
                    <WriteButton
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={busy !== null}
                      onClick={() => void handleSwitch('redirect-tcp')}
                    >
                      {busy === 'switch-redirect' && <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />}
                      Переключить на TCP REDIRECT
                    </WriteButton>
                  )
                ) : (
                  <span className="text-[12px] font-medium text-ok">Текущий режим</span>
                )}
              </div>
            </article>

            {/* Hybrid TPROXY Card */}
            <article
              className={cn(
                'flex flex-col justify-between gap-3 rounded-xl border p-3.5 transition-colors',
                isTproxyActive ? 'border-ok/40 bg-ok/5' : 'border-border bg-card',
              )}
            >
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Cpu className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                    <h3 className="text-[14px] font-semibold">TCP + UDP (TPROXY)</h3>
                  </div>
                  {isTproxyActive ? (
                    <StatusBadge tone={trial ? 'warn' : 'ok'}>
                      {trial ? `Проба · ${remaining} с` : 'Активен'}
                    </StatusBadge>
                  ) : (
                    <span className="text-[11.5px] text-muted-foreground">Рекомендуется</span>
                  )}
                </div>
                <p className="text-[12px] leading-relaxed text-muted-foreground">
                  Перехватывает TCP и UDP: сайты, QUIC, Discord Voice, звонки и онлайн-игры. При включении действует 60-секундная страховка автоотката.
                </p>
                <div className="flex flex-wrap gap-1.5 pt-0.5">
                  <StatusBadge tone="ok" icon={<Check className="size-3" />}>Сайты и мессенджеры (TCP)</StatusBadge>
                  <StatusBadge
                    tone={tproxySupported ? 'ok' : 'warn'}
                    dashed={!tproxySupported}
                    icon={tproxySupported ? <Check className="size-3" /> : <X className="size-3" />}
                  >
                    QUIC, Discord Voice, игры (UDP)
                  </StatusBadge>
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border/80 pt-2.5">
                <span className="text-[11.5px] text-muted-foreground">Автооткат через 60 с без подтверждения</span>
                {!isTproxyActive ? (
                  <WriteButton
                    type="button"
                    size="sm"
                    disabled={busy !== null || !tproxySupported}
                    reason={!tproxySupported ? (state.tproxy.detail || 'Модуль ядра xt_TPROXY или ip rule недоступен') : undefined}
                    onClick={() => void handleSwitch('tproxy')}
                  >
                    {busy === 'switch-tproxy' && <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />}
                    Включить TPROXY (60 с)
                  </WriteButton>
                ) : trial ? (
                  <span className="text-[12px] font-medium text-warn">Ожидает подтверждения</span>
                ) : (
                  <span className="text-[12px] font-medium text-ok">Текущий режим</span>
                )}
              </div>
            </article>
          </div>

          {/* Pre-flight Kernel Readiness — collapsed when supported, open when unsupported */}
          <details open={!tproxySupported} className="group border-t border-border pt-2.5">
            <summary className="flex min-h-8 cursor-pointer list-none items-center justify-between gap-2 text-[12px] font-medium text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden">
              <span className="flex flex-wrap items-center gap-2">
                <span>Готовность ядра</span>
                <StatusBadge tone={tproxySupported ? 'ok' : 'warn'} className="h-4.5 px-1.5 text-[10.5px]">
                  {tproxySupported ? 'Готово к TPROXY' : 'Требуется проверка'}
                </StatusBadge>
              </span>
              <ChevronDown className="size-3.5 shrink-0 group-open:rotate-180" aria-hidden="true" />
            </summary>
            <div className="mt-2.5 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge
                  tone={state.tproxy.xtTproxy ? 'ok' : 'bad'}
                  icon={state.tproxy.xtTproxy ? <Check className="size-3" /> : <X className="size-3" />}
                >
                  xt_TPROXY: {state.tproxy.xtTproxy ? 'готов' : 'нет'}
                </StatusBadge>
                <StatusBadge
                  tone={ipRuleReady ? 'ok' : 'bad'}
                  icon={ipRuleReady ? <Check className="size-3" /> : <X className="size-3" />}
                >
                  ip rule: {ipRuleReady ? 'готов' : 'нет'}
                </StatusBadge>
                <StatusBadge
                  tone={state.tproxy.xtSocket ? 'ok' : 'muted'}
                  icon={state.tproxy.xtSocket ? <Check className="size-3" /> : undefined}
                >
                  xt_socket: {state.tproxy.xtSocket ? 'готов' : 'не требуется'}
                </StatusBadge>
                {isKnownIso(state.tproxy.checkedAt) && (
                  <span className="text-[11.5px] text-muted-foreground">
                    Проверено <TimeAgo at={state.tproxy.checkedAt} />
                  </span>
                )}
              </div>
              {state.tproxy.detail && (
                <p className="text-[12px] leading-relaxed text-muted-foreground">{state.tproxy.detail}</p>
              )}
            </div>
          </details>
        </Panel>
      ) : null}
    </div>
  )
}

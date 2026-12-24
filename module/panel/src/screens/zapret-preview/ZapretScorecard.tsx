import { Check, CheckCircle2, ChevronDown, Loader2, Sparkles, TriangleAlert, X } from 'lucide-react'
import type { ZapretProbeScore } from '@/api/contract'
import { Mono, WriteButton } from '@/components/rh/controls'
import { Panel } from '@/components/rh/layout'
import { StatusBadge, type Tone } from '@/components/rh/status'
import { bytes as formatBytes } from '@/lib/format'
import { cn } from '@/lib/utils'

function body16kMeta(status: ZapretProbeScore['body16kStatus'] | string | undefined): { label: string; tone: Tone; dashed?: boolean } {
  switch (status) {
    case 'ok':
      return { label: 'OK', tone: 'ok' }
    case 'stalled':
      return { label: 'Зависает 16 КБ', tone: 'bad' }
    case 'small':
      return { label: 'Мало данных', tone: 'warn', dashed: true }
    case 'failed':
      return { label: 'Ошибка', tone: 'bad' }
    case 'skipped':
      return { label: 'Пропущено', tone: 'muted', dashed: true }
    default:
      return { label: status || 'Нет данных', tone: 'muted', dashed: true }
  }
}

function udpMeta(status: ZapretProbeScore['udpStatus'] | string | undefined): { label: string; tone: Tone; dashed?: boolean } {
  switch (status) {
    case 'ok':
      return { label: 'OK', tone: 'ok' }
    case 'timeout':
      return { label: 'Таймаут', tone: 'warn' }
    case 'skipped':
      return { label: 'Пропущено', tone: 'muted', dashed: true }
    default:
      return { label: status || 'Нет данных', tone: 'muted', dashed: true }
  }
}

function humanVerdict(row: ZapretProbeScore): { working: boolean; label: string; tone: Tone; summary: string } {
  if (row.tlsOk && row.body16kStatus === 'ok') {
    const udpNote = row.udpStatus === 'ok'
      ? 'Открывается стабильно, TCP и UDP работают.'
      : row.udpStatus === 'timeout'
        ? 'Страницы и видео открываются, но UDP не ответил.'
        : 'Страницы и загрузка данных проходят стабильно.'
    return { working: true, label: 'Работает', tone: 'ok', summary: udpNote }
  }
  if (row.tlsOk && row.body16kStatus === 'stalled') {
    return { working: false, label: 'Зависает при загрузке', tone: 'warn', summary: 'Соединение устанавливается, но загрузка данных обрывается.' }
  }
  if (row.tlsOk && row.body16kStatus === 'small') {
    return { working: false, label: 'Работает нестабильно', tone: 'warn', summary: 'Ответ получен не полностью.' }
  }
  return { working: false, label: 'Не открывается', tone: 'bad', summary: row.error || 'Соединение не установилось.' }
}

function rowLatencyMs(row: ZapretProbeScore): number | null {
  if (row.tlsHandshakeMs == null && row.bodyDownloadMs == null) return null
  const sum = (row.tlsHandshakeMs ?? 0) + (row.bodyDownloadMs ?? 0)
  return sum > 0 ? Math.round(sum) : null
}

export function ZapretScorecard({
  scores,
  title = 'Результаты подбора',
  recommendedId,
  activeStrategyId,
  applyingId,
  onApply,
  applyTargetControl,
}: {
  scores: ZapretProbeScore[]
  title?: string
  subtitle?: string
  recommendedId?: string
  activeStrategyId?: string
  applyingId?: string | null
  onApply?: (strategyId: string) => void
  applyLabel?: string
  applyTargetControl?: React.ReactNode
}) {
  if (!scores.length) return null

  const best = scores.find((item) => item.strategyId === recommendedId)
    ?? scores.find((item) => item.recommended)
    ?? scores.find((item) => item.tlsOk && item.body16kStatus === 'ok')

  const workingScores = scores.filter((s) => humanVerdict(s).working)
  const failedScores = scores.filter((s) => !humanVerdict(s).working)
  const bestAlreadyActive = Boolean(best && activeStrategyId && best.strategyId === activeStrategyId)
  const bestLatency = best ? rowLatencyMs(best) : null

  const renderCandidateRow = (row: ZapretProbeScore) => {
    const verdict = humanVerdict(row)
    const isBest = Boolean(best && row.strategyId === best.strategyId)
    const isActive = Boolean(activeStrategyId && row.strategyId === activeStrategyId)
    const latency = rowLatencyMs(row)
    return (
      <li
        key={row.strategyId}
        className={cn(
          'flex flex-wrap items-center justify-between gap-x-3 gap-y-2 px-4 py-2.5 text-[13px]',
          isBest && 'bg-ok/5',
        )}
      >
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-medium text-foreground [overflow-wrap:anywhere]">
              {row.strategyName || row.strategyId}
            </span>
            {isBest && (
              <StatusBadge tone="ok" icon={<CheckCircle2 className="size-3" />}>Лучшая</StatusBadge>
            )}
            {isActive && (
              <StatusBadge tone="info">Активна сейчас</StatusBadge>
            )}
          </div>
          {!verdict.working && row.error && (
            <p className="text-[11.5px] text-muted-foreground">{row.error}</p>
          )}
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <StatusBadge tone={verdict.tone}>{verdict.label}</StatusBadge>
          {latency !== null && verdict.working && (
            <span className="tabular text-[12px] text-muted-foreground">~{latency} мс</span>
          )}
          {onApply && (
            isActive ? (
              <span className="inline-flex h-7 items-center gap-1 px-2 text-[11.5px] font-medium text-ok">
                <Check className="size-3.5" aria-hidden="true" />
                Активна
              </span>
            ) : (
              <WriteButton
                type="button"
                size="xs"
                variant={isBest ? 'default' : 'outline'}
                disabled={Boolean(applyingId)}
                onClick={() => onApply(row.strategyId)}
              >
                {applyingId === row.strategyId && <Loader2 className="size-3 animate-spin" aria-hidden="true" />}
                Применить
              </WriteButton>
            )
          )}
        </div>
      </li>
    )
  }

  return (
    <div className="space-y-3">
      {/* Recommendation Hero Card */}
      {best ? (
        <Panel className="space-y-3 rounded-2xl border-ok/35 bg-ok/5 p-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge tone="ok" icon={<Sparkles className="size-3" />}>Рекомендуемая стратегия</StatusBadge>
                {bestLatency !== null && (
                  <span className="tabular text-[12px] text-muted-foreground">~{bestLatency} мс</span>
                )}
              </div>
              <h3 className="text-[16px] font-semibold leading-snug text-foreground [overflow-wrap:anywhere]">
                {best.strategyName || best.strategyId}
              </h3>
              <p className="text-[12.5px] text-muted-foreground">
                {humanVerdict(best).summary}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {applyTargetControl}
              {onApply && (
                bestAlreadyActive ? (
                  <StatusBadge tone="ok" icon={<Check className="size-3.5" />} className="h-8 px-3 text-[12.5px]">
                    Уже активна
                  </StatusBadge>
                ) : (
                  <WriteButton
                    type="button"
                    size="sm"
                    disabled={Boolean(applyingId)}
                    onClick={() => onApply(best.strategyId)}
                  >
                    {applyingId === best.strategyId ? (
                      <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />
                    ) : (
                      <Sparkles className="size-3.5" aria-hidden="true" />
                    )}
                    Применить
                  </WriteButton>
                )
              )}
            </div>
          </div>
        </Panel>
      ) : (
        <Panel className="rounded-2xl border-warn/35 bg-warn/8 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="space-y-0.5">
              <h3 className="text-[14.5px] font-semibold">Рабочая стратегия не найдена</h3>
              <p className="text-[12.5px] text-muted-foreground">
                Ни одна из проверенных стратегий не открыла сайт стабильно. Попробуйте другой домен или используйте VPN.
              </p>
            </div>
            {applyTargetControl}
          </div>
        </Panel>
      )}

      {/* Simplified Human Candidate List */}
      <Panel className="overflow-hidden rounded-2xl">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/35 px-4 py-2.5">
          <h4 className="text-[13.5px] font-semibold">{title}</h4>
          <span className="text-[12px] text-muted-foreground tabular-nums">
            Подошли: {workingScores.length} из {scores.length}
          </span>
        </div>

        {workingScores.length > 0 ? (
          <>
            <ul className="divide-y divide-border/80">
              {workingScores.map(renderCandidateRow)}
            </ul>
            {failedScores.length > 0 && (
              <details className="group border-t border-border">
                <summary className="flex min-h-10 cursor-pointer list-none items-center justify-between gap-2 px-4 py-2 text-[12.5px] font-medium text-muted-foreground hover:bg-surface-2 hover:text-foreground [&::-webkit-details-marker]:hidden">
                  <span>Не подошли ({failedScores.length})</span>
                  <ChevronDown className="size-3.5 shrink-0 group-open:rotate-180" aria-hidden="true" />
                </summary>
                <ul className="divide-y divide-border/70 border-t border-border bg-muted/15">
                  {failedScores.map(renderCandidateRow)}
                </ul>
              </details>
            )}
          </>
        ) : (
          <ul className="divide-y divide-border/80">
            {scores.map(renderCandidateRow)}
          </ul>
        )}
      </Panel>

      {/* Collapsed Full Technical Table for Power Users */}
      <details className="group rounded-xl border border-border bg-card">
        <summary className="flex min-h-10 cursor-pointer list-none items-center justify-between gap-2 rounded-xl px-4 py-2 text-[13px] font-medium text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden">
          <span>Подробности подбора</span>
          <ChevronDown className="size-3.5 shrink-0 group-open:rotate-180" aria-hidden="true" />
        </summary>
        <div className="overflow-x-auto border-t border-border">
          <table className="w-full border-collapse text-left text-[12px]">
            <thead>
              <tr className="border-b border-border bg-muted/20 text-[11px] font-medium text-muted-foreground">
                <th className="px-3.5 py-2">Стратегия</th>
                <th className="px-3 py-2 whitespace-nowrap">TLS + HTTP</th>
                <th className="px-3 py-2 whitespace-nowrap">16–32 КБ тело</th>
                <th className="px-3 py-2 whitespace-nowrap">UDP</th>
                <th className="px-3 py-2 whitespace-nowrap">Очередь</th>
                <th className="px-3 py-2 text-right whitespace-nowrap">Задержка</th>
                <th className="px-3.5 py-2 text-right whitespace-nowrap">Баллы</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/80">
              {scores.map((row) => {
                const body = body16kMeta(row.body16kStatus)
                const udp = udpMeta(row.udpStatus)
                const totalMs = (row.tlsHandshakeMs ?? 0) + (row.bodyDownloadMs ?? 0)
                return (
                  <tr key={row.strategyId} className="hover:bg-surface-2/60">
                    <td className="px-3.5 py-2 align-middle">
                      <div className="font-medium text-foreground">{row.strategyName || row.strategyId}</div>
                      <Mono className="text-[10.5px] text-muted-foreground">{row.strategyId}</Mono>
                    </td>
                    <td className="px-3 py-2 align-middle whitespace-nowrap">
                      <StatusBadge
                        tone={row.tlsOk ? 'ok' : 'bad'}
                        icon={row.tlsOk ? <Check className="size-3" /> : <X className="size-3" />}
                      >
                        {row.tlsOk ? 'OK' : 'Ошибка'}
                      </StatusBadge>
                    </td>
                    <td className="px-3 py-2 align-middle whitespace-nowrap">
                      <div className="flex flex-col items-start gap-0.5">
                        <StatusBadge
                          tone={body.tone}
                          dashed={body.dashed}
                          icon={row.body16kStatus === 'stalled' ? <TriangleAlert className="size-3" /> : undefined}
                        >
                          {body.label}
                        </StatusBadge>
                        {typeof row.bodyBytes === 'number' && row.bodyBytes > 0 && (
                          <span className="text-[10.5px] text-muted-foreground tabular-nums">
                            {formatBytes(row.bodyBytes)}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-3 py-2 align-middle whitespace-nowrap">
                      <StatusBadge tone={udp.tone} dashed={udp.dashed}>
                        {udp.label}
                      </StatusBadge>
                    </td>
                    <td className="px-3 py-2 align-middle whitespace-nowrap">
                      <StatusBadge tone={row.queueVerified ? 'ok' : 'warn'} dashed={!row.queueVerified}>
                        {row.queueVerified ? 'OK' : 'Нет'}
                      </StatusBadge>
                    </td>
                    <td className="px-3 py-2 text-right align-middle whitespace-nowrap tabular-nums">
                      {row.tlsHandshakeMs != null ? (
                        <div>
                          <div>{row.tlsHandshakeMs} мс TLS</div>
                          {row.bodyDownloadMs != null && (
                            <div className="text-[10.5px] text-muted-foreground">{totalMs} мс всего</div>
                          )}
                        </div>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </td>
                    <td className="px-3.5 py-2 text-right align-middle whitespace-nowrap font-mono text-[11px] tabular-nums text-muted-foreground">
                      {row.score} (T{row.tier})
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  )
}

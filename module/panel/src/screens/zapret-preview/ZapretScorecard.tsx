import { Check, CheckCircle2, Loader2, Sparkles, TriangleAlert, X } from 'lucide-react'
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

export function ZapretScorecard({
  scores,
  title = '3-этапная проверка стратегий (очередь 315)',
  subtitle,
  recommendedId,
  applyingId,
  onApply,
  applyLabel = 'Применить лучшую',
  applyTargetControl,
}: {
  scores: ZapretProbeScore[]
  title?: string
  subtitle?: string
  recommendedId?: string
  applyingId?: string | null
  onApply?: (strategyId: string) => void
  applyLabel?: string
  applyTargetControl?: React.ReactNode
}) {
  if (!scores.length) return null

  const best = scores.find((item) => item.strategyId === recommendedId)
    ?? scores.find((item) => item.recommended)
    ?? scores.find((item) => item.tlsOk && item.body16kStatus === 'ok')

  return (
    <Panel className="overflow-hidden rounded-xl">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-muted/35 px-3.5 py-2.5">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-[13.5px] font-semibold">{title}</h3>
            <StatusBadge tone="info" dashed>{scores.length} стратегий</StatusBadge>
          </div>
          {subtitle && <p className="text-[12px] text-muted-foreground">{subtitle}</p>}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {applyTargetControl}
          {onApply && best && (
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
              {applyLabel}
            </WriteButton>
          )}
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-[12.5px]">
          <thead>
            <tr className="border-b border-border bg-muted/20 text-[11.5px] font-medium text-muted-foreground">
              <th className="px-3.5 py-2">Стратегия</th>
              <th className="px-3 py-2 whitespace-nowrap">TLS + HTTP</th>
              <th className="px-3 py-2 whitespace-nowrap">16–32 КБ тело (ТСПУ)</th>
              <th className="px-3 py-2 whitespace-nowrap">UDP (QUIC/STUN)</th>
              <th className="px-3 py-2 whitespace-nowrap">Очередь 315</th>
              <th className="px-3 py-2 text-right whitespace-nowrap">Задержка</th>
              {onApply && <th className="px-3.5 py-2 text-right whitespace-nowrap">Действие</th>}
            </tr>
          </thead>
          <tbody className="divide-y divide-border/80">
            {scores.map((row) => {
              const isRecommended = Boolean(row.recommended || (recommendedId && row.strategyId === recommendedId))
              const body = body16kMeta(row.body16kStatus)
              const udp = udpMeta(row.udpStatus)
              const totalMs = (row.tlsHandshakeMs ?? 0) + (row.bodyDownloadMs ?? 0)
              return (
                <tr
                  key={row.strategyId}
                  className={cn(
                    'hover:bg-surface-2/60',
                    isRecommended && 'bg-ok/5',
                    row.body16kStatus === 'stalled' && 'bg-bad/3',
                  )}
                >
                  <td className="px-3.5 py-2.5 align-middle">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-medium text-foreground">{row.strategyName || row.strategyId}</span>
                      {isRecommended && (
                        <StatusBadge tone="ok" icon={<CheckCircle2 className="size-3" />}>Лучшая</StatusBadge>
                      )}
                      <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10.5px] text-muted-foreground tabular-nums">
                        {row.score} б.
                      </span>
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-muted-foreground">
                      <Mono className="text-[11px]">{row.strategyId}</Mono>
                      <span>· Tier {row.tier}</span>
                    </div>
                    {row.error && (
                      <p className="mt-1 text-[11.5px] leading-snug text-bad">{row.error}</p>
                    )}
                  </td>
                  <td className="px-3 py-2.5 align-middle whitespace-nowrap">
                    <StatusBadge
                      tone={row.tlsOk ? 'ok' : 'bad'}
                      icon={row.tlsOk ? <Check className="size-3" /> : <X className="size-3" />}
                    >
                      {row.tlsOk ? 'OK' : 'Ошибка'}
                    </StatusBadge>
                  </td>
                  <td className="px-3 py-2.5 align-middle whitespace-nowrap">
                    <div className="flex flex-col items-start gap-0.5">
                      <StatusBadge
                        tone={body.tone}
                        dashed={body.dashed}
                        icon={row.body16kStatus === 'stalled' ? <TriangleAlert className="size-3" /> : undefined}
                      >
                        {body.label}
                      </StatusBadge>
                      {typeof row.bodyBytes === 'number' && row.bodyBytes > 0 && (
                        <span className="text-[11px] text-muted-foreground tabular-nums">
                          {formatBytes(row.bodyBytes)}
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="px-3 py-2.5 align-middle whitespace-nowrap">
                    <StatusBadge tone={udp.tone} dashed={udp.dashed}>
                      {udp.label}
                    </StatusBadge>
                  </td>
                  <td className="px-3 py-2.5 align-middle whitespace-nowrap">
                    <StatusBadge
                      tone={row.queueVerified ? 'ok' : 'warn'}
                      dashed={!row.queueVerified}
                    >
                      {row.queueVerified ? 'Подтверждена' : 'Нет'}
                    </StatusBadge>
                  </td>
                  <td className="px-3 py-2.5 text-right align-middle whitespace-nowrap tabular-nums">
                    {row.tlsHandshakeMs != null ? (
                      <div className="space-y-0.5">
                        <div className="font-medium text-foreground">{row.tlsHandshakeMs} мс TLS</div>
                        {row.bodyDownloadMs != null && (
                          <div className="text-[11px] text-muted-foreground">
                            {row.bodyDownloadMs} мс тело ({totalMs} мс)
                          </div>
                        )}
                      </div>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </td>
                  {onApply && (
                    <td className="px-3.5 py-2.5 text-right align-middle whitespace-nowrap">
                      <WriteButton
                        type="button"
                        size="xs"
                        variant={isRecommended ? 'default' : 'outline'}
                        disabled={Boolean(applyingId)}
                        onClick={() => onApply(row.strategyId)}
                      >
                        {applyingId === row.strategyId && <Loader2 className="size-3 animate-spin" aria-hidden="true" />}
                        Применить
                      </WriteButton>
                    </td>
                  )}
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </Panel>
  )
}

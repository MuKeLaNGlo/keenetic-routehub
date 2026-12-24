import { useEffect, useMemo, useState } from 'react'
import { Activity } from 'lucide-react'
import { api } from '@/api'
import type { VpnPingSample } from '@/api/contract'
import { Panel } from '@/components/rh/layout'
import { StatusBadge } from '@/components/rh/status'
import { count } from '@/lib/format'
import { cn } from '@/lib/utils'
import { refetch, useResource, useServerConfig } from '@/state/resource'

const historyKey = 'vpn-history'
const MAX_BARS = 96

function clockLabel(iso: string): string {
  const date = new Date(iso)
  if (!Number.isFinite(date.getTime())) return '—'
  return date.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' })
}

function downsample(samples: VpnPingSample[]): VpnPingSample[] {
  if (samples.length <= MAX_BARS) return samples
  const step = samples.length / MAX_BARS
  const out: VpnPingSample[] = []
  for (let i = 0; i < MAX_BARS; i++) {
    const start = Math.floor(i * step)
    const end = Math.max(start + 1, Math.floor((i + 1) * step))
    const slice = samples.slice(start, end)
    const failed = slice.find((s) => !s.ok)
    if (failed) {
      out.push(failed)
      continue
    }
    const valid = slice.filter((s) => typeof s.latencyMs === 'number')
    const avg = valid.length ? Math.round(valid.reduce((sum, s) => sum + (s.latencyMs ?? 0), 0) / valid.length) : null
    out.push({ ...slice[slice.length - 1], latencyMs: avg })
  }
  return out
}

function LiveVpnHistory() {
  const { data, error } = useResource(historyKey, () => api.getVpnHistory!(), ['runtime'])
  const { data: config } = useServerConfig()
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null)

  useEffect(() => {
    const refresh = () => {
      if (document.visibilityState === 'visible') void refetch(historyKey)
    }
    const timer = window.setInterval(refresh, 60_000)
    document.addEventListener('visibilitychange', refresh)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', refresh)
    }
  }, [])

  const bars = useMemo(() => downsample(data?.samples ?? []), [data?.samples])
  const maxLatency = useMemo(() => {
    const values = bars.map((s) => s.latencyMs ?? 0).filter((v) => v > 0)
    return Math.max(120, ...(values.length ? values : [120]))
  }, [bars])

  const activeSample = hoveredIdx != null ? bars[hoveredIdx] : undefined
  const activeProfileName = useMemo(() => {
    if (!activeSample) return null
    const foundProfile = config?.profiles.find((p) => p.id === activeSample.profileId)
    if (foundProfile) return foundProfile.alias ?? foundProfile.name
    const foundGroup = config?.exitGroups.find((g) => g.id === activeSample.profileId)
    if (foundGroup) return `Группа · ${foundGroup.name}`
    return activeSample.profileId
  }, [activeSample, config?.profiles, config?.exitGroups])

  const uptimePct = data?.uptime24hPct ?? null
  const uptimeTone = uptimePct == null ? 'muted' : uptimePct >= 99 ? 'ok' : uptimePct >= 95 ? 'warn' : 'bad'
  const outagesTone = !data ? 'muted' : data.outages24h === 0 ? 'ok' : data.outages24h <= 2 ? 'warn' : 'bad'

  return (
    <section className="mt-5" aria-labelledby="preview-vpn-history">
      <div className="mb-1 flex min-h-9 flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h2 id="preview-vpn-history" className="text-[15px] font-semibold">Стабильность VPN за 24 ч</h2>
          {uptimePct != null && (
            <StatusBadge tone={uptimeTone} icon={<Activity />} className="tabular h-5 px-2 text-[11px]">
              {uptimePct.toFixed(1)}%
            </StatusBadge>
          )}
        </div>
        {data && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px] text-muted-foreground">
            <span
              className="tabular"
              title={data.p95LatencyMs != null ? `95-й перцентиль (P95): ${Math.round(data.p95LatencyMs)} мс` : undefined}
            >
              Пинг: <strong className="font-medium text-foreground">{data.avgLatencyMs != null ? `${Math.round(data.avgLatencyMs)} мс` : '—'}</strong>
            </span>
            <StatusBadge tone={outagesTone} className="tabular h-5 px-2 text-[10.5px]">
              {data.outages24h === 0 ? 'Без сбоев' : count(data.outages24h, ['сбой', 'сбоя', 'сбоев'])}
            </StatusBadge>
          </div>
        )}
      </div>

      <Panel className="rounded-xl px-3 py-2.5" aria-busy={!data && !error}>
        {bars.length === 0 ? (
          <div className="flex h-12 items-center text-[12px] text-muted-foreground">
            {error ? 'История доступности VPN недоступна.' : 'Сбор истории доступности VPN за последние 24 часа…'}
          </div>
        ) : (
          <div className="space-y-1.5">
            <p className="sr-only" tabIndex={0}>
              История доступности VPN за 24 часа: {uptimePct != null ? `${uptimePct.toFixed(1)}%` : 'нет данных'}
              {data?.avgLatencyMs != null ? `, средний пинг ${Math.round(data.avgLatencyMs)} мс` : ''}
              {data ? `, ${data.outages24h === 0 ? 'без сбоев' : count(data.outages24h, ['сбой', 'сбоя', 'сбоев'])}` : ''}.
            </p>
            <div
              role="group"
              aria-label={`График доступности VPN за 24 часа: ${uptimePct != null ? `${uptimePct.toFixed(1)}%` : 'нет данных'}`}
              className="flex h-12 items-end gap-[2px] border-b border-border/80 pb-0.5"
              onMouseLeave={() => setHoveredIdx(null)}
            >
              {bars.map((sample, index) => {
                const heightPct = !sample.ok
                  ? 100
                  : Math.max(18, Math.min(100, Math.round(((sample.latencyMs ?? 50) / maxLatency) * 100)))
                const toneCls = !sample.ok
                  ? 'bg-bad/85 hover:bg-bad'
                  : (sample.latencyMs ?? 0) > 250
                    ? 'bg-warn/75 hover:bg-warn'
                    : 'bg-ok/70 hover:bg-ok'
                return (
                  <button
                    key={`${sample.at}-${index}`}
                    type="button"
                    tabIndex={-1}
                    onClick={() => setHoveredIdx((curr) => (curr === index ? null : index))}
                    onMouseEnter={() => setHoveredIdx(index)}
                    aria-label={`${clockLabel(sample.at)}: ${sample.ok ? `${sample.latencyMs ?? '—'} мс` : 'нет ответа'}`}
                    className="group flex h-full min-w-0 flex-1 cursor-pointer items-end focus-visible:outline-none"
                  >
                    <span
                      className={cn(
                        'block w-full rounded-t-[2px] transition-opacity',
                        toneCls,
                        hoveredIdx !== null && hoveredIdx !== index && 'opacity-55',
                        hoveredIdx === index && 'ring-1 ring-foreground/40',
                      )}
                      style={{ height: `${heightPct}%` }}
                    />
                  </button>
                )
              })}
            </div>
            <div className="flex min-h-4 flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
              {activeSample ? (
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-foreground">
                  <span className="tabular font-medium">{clockLabel(activeSample.at)}</span>
                  {activeProfileName && <span className="text-muted-foreground">· {activeProfileName}</span>}
                  <span className={cn('tabular font-medium', activeSample.ok ? 'text-ok' : 'text-bad')}>
                    {activeSample.ok
                      ? (activeSample.latencyMs != null ? `${Math.round(activeSample.latencyMs)} мс` : 'Доступен')
                      : 'Нет ответа'}
                  </span>
                </div>
              ) : (
                <>
                  <span>24 ч назад</span>
                  <span>Наведите или нажмите на столбец</span>
                  <span>Сейчас</span>
                </>
              )}
            </div>
          </div>
        )}
      </Panel>
    </section>
  )
}

export function VpnHistoryWidget() {
  return api.getVpnHistory ? <LiveVpnHistory /> : null
}

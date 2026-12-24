import { useCallback, useEffect, useState } from 'react'
import { Copy, FileText, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { ZapretLogsResponse } from '@/api/contract'
import { Mono, Segmented } from '@/components/rh/controls'
import { EmptyState, Notice, Panel, SkeletonBlock } from '@/components/rh/layout'
import { StatusBadge } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { bytes as formatBytes } from '@/lib/format'
import { cn } from '@/lib/utils'

type LineLimit = '100' | '250' | '500'

function lineTone(line: string): string {
  if (/\[ERROR\]|\bERROR\b|\bFATAL\b/i.test(line)) return 'text-bad'
  if (/\[WARN\]|\bWARN\b/i.test(line)) return 'text-warn'
  return 'text-foreground/90'
}

export function ZapretLogsPanel({ active }: { active: boolean }) {
  const [limit, setLimit] = useState<LineLimit>('100')
  const [autoRefresh, setAutoRefresh] = useState(false)
  const [data, setData] = useState<ZapretLogsResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async (opts?: { silent?: boolean }) => {
    if (!api.getZapretLogs) return
    if (!opts?.silent) setLoading(true)
    setError(null)
    try {
      const response = await api.getZapretLogs(Number(limit))
      setData(response)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Не удалось загрузить журнал nfqws2.log.')
    } finally {
      setLoading(false)
    }
  }, [limit])

  useEffect(() => {
    if (!active) return
    void load()
  }, [active, load])

  useEffect(() => {
    if (!active || !autoRefresh || !api.getZapretLogs) return
    const timer = window.setInterval(() => {
      if (!document.hidden) void load({ silent: true })
    }, 4000)
    return () => window.clearInterval(timer)
  }, [active, autoRefresh, load])

  if (!api.getZapretLogs) return null

  const handleCopy = async () => {
    if (!data?.lines.length) return
    try {
      await navigator.clipboard.writeText(data.lines.join('\n'))
      toast.success('Журнал nfqws2.log скопирован в буфер обмена')
    } catch {
      toast.error('Не удалось скопировать журнал в буфер обмена.')
    }
  }

  return (
    <div className="space-y-3">
      <Panel className="flex flex-wrap items-center justify-between gap-2.5 rounded-xl p-3.5">
        <div className="flex flex-wrap items-center gap-2">
          <FileText className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
          <h2 className="text-[14.5px] font-semibold">Журнал <Mono>nfqws2.log</Mono></h2>
          {data && (
            <span className="text-[12px] text-muted-foreground tabular-nums">
              {data.lines.length} строк · {formatBytes(data.sizeBytes)}
            </span>
          )}
          {data?.truncated && (
            <StatusBadge tone="warn" dashed>Показан хвост файла (обрезано)</StatusBadge>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Segmented<LineLimit>
            size="sm"
            aria-label="Количество строк журнала"
            value={limit}
            onChange={setLimit}
            options={[
              { value: '100', label: '100' },
              { value: '250', label: '250' },
              { value: '500', label: '500' },
            ]}
          />

          <label className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border border-border bg-background px-2.5 text-[12px] font-medium select-none">
            <Switch checked={autoRefresh} onCheckedChange={setAutoRefresh} aria-label="Автообновление журнала" />
            <span>Авто (4 с)</span>
          </label>

          <Button type="button" size="sm" variant="outline" className="h-8" disabled={loading} onClick={() => void load()}>
            <RefreshCw className={cn('size-3.5', loading && 'animate-spin')} aria-hidden="true" />
            Обновить
          </Button>

          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-8"
            disabled={!data?.lines.length}
            onClick={() => void handleCopy()}
          >
            <Copy className="size-3.5" aria-hidden="true" />
            Копировать
          </Button>
        </div>
      </Panel>

      {error && (
        <Notice
          tone="warn"
          title="Не удалось прочитать nfqws2.log"
          action={<Button type="button" size="sm" variant="outline" onClick={() => void load()}>Повторить</Button>}
        >
          {error}
        </Notice>
      )}

      {!data && loading ? (
        <SkeletonBlock rows={5} />
      ) : !data?.lines.length ? (
        <EmptyState title="Журнал nfqws2.log пуст">
          Записи появятся после запуска Zapret 2 или выполнения подбора стратегии.
        </EmptyState>
      ) : (
        <Panel className="overflow-hidden rounded-xl">
          <div className="max-h-[30rem] overflow-auto bg-muted/35 p-3.5 font-mono text-[11.5px] leading-relaxed">
            {data.lines.map((line, index) => (
              <div key={index} className={cn('whitespace-pre-wrap break-all py-0.5', lineTone(line))}>
                {line}
              </div>
            ))}
          </div>
        </Panel>
      )}
    </div>
  )
}

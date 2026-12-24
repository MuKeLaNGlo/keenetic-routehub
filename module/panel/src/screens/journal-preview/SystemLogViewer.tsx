import { useCallback, useEffect, useRef, useState } from 'react'
import { Check, Copy, Download, FileText, RefreshCw, Search, X } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { SystemLogResponse, SystemLogSource } from '@/api/contract'
import { Mono, Segmented } from '@/components/rh/controls'
import { EmptyState, Notice, Panel, SkeletonBlock } from '@/components/rh/layout'
import { StatusBadge } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { bytes, plural } from '@/lib/format'
import { cn } from '@/lib/utils'

const SOURCE_OPTIONS: { value: SystemLogSource; label: string }[] = [
  { value: 'routehub', label: 'routehub.log' },
  { value: 'update-helper', label: 'update-helper.log' },
]

const LINE_OPTIONS = [
  { value: '100', label: '100' },
  { value: '200', label: '200' },
  { value: '500', label: '500' },
]

function lineToneClass(line: string): string {
  if (/\b(ERROR|FATAL|PANIC|CRIT)\b/i.test(line)) return 'text-rose-400'
  if (/\bWARN(?:ING)?\b/i.test(line)) return 'text-amber-300'
  return 'text-zinc-200'
}

export function SystemLogViewer({ active = true }: { active?: boolean }) {
  const [source, setSource] = useState<SystemLogSource>('routehub')
  const [lineCount, setLineCount] = useState<'100' | '200' | '500'>('200')
  const [search, setSearch] = useState('')
  const [debouncedSearch, setDebouncedSearch] = useState('')
  const [data, setData] = useState<SystemLogResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const reqId = useRef(0)

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(search.trim()), 220)
    return () => window.clearTimeout(timer)
  }, [search])

  const load = useCallback(async (src: SystemLogSource, lines: number, q: string) => {
    if (!api.getSystemLogs) return
    const id = ++reqId.current
    setLoading(true)
    setError(null)
    try {
      const res = await api.getSystemLogs({
        source: src,
        lines,
        q: q || undefined,
      })
      if (reqId.current === id) setData(res)
    } catch (err) {
      if (reqId.current === id) {
        setError(err instanceof Error ? err.message : 'Не удалось загрузить системный лог.')
      }
    } finally {
      if (reqId.current === id) setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!active) return
    void load(source, Number(lineCount), debouncedSearch)
  }, [active, source, lineCount, debouncedSearch, load])

  if (!api.getSystemLogs) return null

  const activeData = data?.source === source ? data : null
  const lines = activeData?.lines ?? []
  const textContent = lines.join('\n')

  const copyFallback = (text: string): boolean => {
    const el = document.createElement('textarea')
    el.value = text
    el.setAttribute('readonly', '')
    el.style.position = 'fixed'
    el.style.left = '-9999px'
    el.style.opacity = '0'
    document.body.appendChild(el)
    el.select()
    el.setSelectionRange(0, text.length)
    let ok = false
    try {
      ok = document.execCommand('copy')
    } finally {
      el.remove()
    }
    return ok
  }

  const handleCopy = async () => {
    if (!lines.length) return
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(textContent)
      } else if (!copyFallback(textContent)) {
        throw new Error('copy unsupported')
      }
      setCopied(true)
      toast.success('Лог скопирован в буфер обмена')
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      if (copyFallback(textContent)) {
        setCopied(true)
        toast.success('Лог скопирован в буфер обмена')
        window.setTimeout(() => setCopied(false), 1800)
        return
      }
      toast.error('Не удалось скопировать в буфер обмена')
    }
  }

  const handleDownload = () => {
    if (!lines.length) return
    const blob = new Blob([`${textContent}\n`], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `${source}.log`
    document.body.appendChild(link)
    link.click()
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
    toast.success(`Файл ${source}.log сохранён`)
  }

  return (
    <div className="space-y-3">
      {/* Controls bar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <Segmented
            aria-label="Источник системного лога"
            value={source}
            onChange={setSource}
            options={SOURCE_OPTIONS}
          />
          <Segmented
            aria-label="Количество строк"
            size="sm"
            value={lineCount}
            onChange={(value) => setLineCount(value as '100' | '200' | '500')}
            options={LINE_OPTIONS}
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={loading}
            onClick={() => void load(source, Number(lineCount), debouncedSearch)}
          >
            <RefreshCw className={cn('size-3.5', loading && 'animate-spin')} aria-hidden="true" />
            Обновить
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={!lines.length}
            onClick={() => void handleCopy()}
          >
            {copied ? <Check className="size-3.5 text-ok" aria-hidden="true" /> : <Copy className="size-3.5" aria-hidden="true" />}
            {copied ? 'Скопировано' : 'Копировать'}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={!lines.length}
            onClick={handleDownload}
          >
            <Download className="size-3.5" aria-hidden="true" />
            Скачать .log
          </Button>
        </div>
      </div>

      {/* Search filter */}
      <div className="relative">
        <Search className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
        <Input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Фильтр по строкам лога…"
          aria-label="Фильтр по строкам системного лога"
          className="h-9 bg-card pr-8 pl-9"
        />
        {search && (
          <button
            type="button"
            onClick={() => setSearch('')}
            aria-label="Очистить фильтр"
            className="absolute top-1/2 right-2 inline-flex size-5 -translate-y-1/2 items-center justify-center rounded text-muted-foreground hover:text-foreground"
          >
            <X className="size-3.5" aria-hidden="true" />
          </button>
        )}
      </div>

      {error && (
        <Notice
          tone="warn"
          title="Не удалось прочитать системный лог"
          action={<Button variant="outline" size="sm" onClick={() => void load(source, Number(lineCount), debouncedSearch)}>Повторить</Button>}
        >
          {error}
        </Notice>
      )}

      {/* Log viewport */}
      {!activeData && loading ? (
        <SkeletonBlock rows={6} />
      ) : (
        <Panel className="overflow-hidden rounded-2xl">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/40 px-3.5 py-2 text-[12px]">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <FileText className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
              <span className="min-w-0 truncate" title={activeData?.path}>
                <Mono className="text-[12px] text-foreground">
                  {activeData?.path ? (activeData.path.split('/').pop() || activeData.path) : `${source}.log`}
                </Mono>
              </span>
              {activeData && (
                <span className="tabular text-muted-foreground">
                  · {bytes(activeData.totalBytes)} · {lines.length} {plural(lines.length, ['строка', 'строки', 'строк'])}
                </span>
              )}
            </div>
            {activeData?.truncated && (
              <StatusBadge tone="muted" className="h-4.5 px-1.5 text-[10.5px]">
                показан фрагмент (обрезано)
              </StatusBadge>
            )}
          </div>

          {lines.length === 0 ? (
            <div className="p-4">
              <EmptyState
                title={search ? 'Нет строк, подходящих под фильтр' : 'Лог-файл пуст'}
                action={
                  search ? (
                    <Button variant="outline" size="sm" onClick={() => setSearch('')}>
                      Сбросить фильтр
                    </Button>
                  ) : undefined
                }
              >
                {search ? 'Попробуйте изменить или очистить строку поиска.' : 'Записи появятся здесь по мере работы службы.'}
              </EmptyState>
            </div>
          ) : (
            <div
              className="max-h-[60vh] overflow-auto bg-zinc-950 px-3.5 py-3 font-mono text-[12px] leading-relaxed text-zinc-100"
              role="log"
              aria-label={`Содержимое ${source}.log`}
            >
              <pre className="m-0 whitespace-pre-wrap break-words">
                {lines.map((line, index) => (
                  <div key={`${index}-${line.slice(0, 24)}`} className={cn('hover:bg-white/5', lineToneClass(line))}>
                    {line}
                  </div>
                ))}
              </pre>
            </div>
          )}
        </Panel>
      )}
    </div>
  )
}

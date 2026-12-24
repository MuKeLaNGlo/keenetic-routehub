import { useEffect, useState } from 'react'
import { Loader2, Search, Sparkles } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { ZapretDomainProbeResponse, ZapretServiceId } from '@/api/contract'
import { SimpleSelect, WriteButton } from '@/components/rh/controls'
import { Notice, Panel } from '@/components/rh/layout'
import { StatusBadge } from '@/components/rh/status'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { useCanWrite } from '@/state/resource'
import { ZapretScorecard } from './ZapretScorecard'

const QUICK_DOMAINS = ['youtube.com', 'discord.com', 'claude.ai', 'rutracker.org', 'instagram.com'] as const

function guessService(domain: string): ZapretServiceId {
  return /discord/i.test(domain) ? 'discord' : 'youtube'
}

export function ZapretDomainFinder({
  initialDomain,
  onApplyStrategy,
}: {
  initialDomain?: string
  onApplyStrategy: (service: ZapretServiceId, strategyId: string) => Promise<boolean>
}) {
  const canWrite = useCanWrite()
  const [domain, setDomain] = useState(initialDomain ?? '')
  const [includeUdp, setIncludeUdp] = useState(false)
  const [targetService, setTargetService] = useState<ZapretServiceId>(() => guessService(initialDomain ?? ''))
  const [probing, setProbing] = useState(false)
  const [applyingId, setApplyingId] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<ZapretDomainProbeResponse | null>(null)

  useEffect(() => {
    if (!initialDomain) return
    setDomain(initialDomain)
    setTargetService(guessService(initialDomain))
  }, [initialDomain])

  if (!api.probeZapretDomain) return null

  const runProbe = async (overrideDomain?: string) => {
    if (!api.probeZapretDomain || probing || !canWrite) return
    const target = (overrideDomain ?? domain).trim()
    if (!target) {
      toast.error('Введите домен для подбора стратегии (например, youtube.com).')
      return
    }
    setProbing(true)
    setError(null)
    setTargetService(guessService(target))
    try {
      const response = await api.probeZapretDomain({ domain: target, includeUdp })
      setResult(response)
      if (response.recommendedId) {
        const best = response.results.find((r) => r.strategyId === response.recommendedId)
        toast.success(`Подобрана стратегия для ${response.domain}`, {
          description: best?.strategyName ?? response.recommendedId,
        })
      } else {
        toast.warning(`Не удалось найти рабочую стратегию для ${response.domain}`)
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Не удалось выполнить подбор стратегии по домену.'
      setError(msg)
      toast.error(msg)
    } finally {
      setProbing(false)
    }
  }

  const handleApply = async (strategyId: string) => {
    if (applyingId || !canWrite) return
    setApplyingId(strategyId)
    try {
      const ok = await onApplyStrategy(targetService, strategyId)
      if (ok) {
        toast.success(`Стратегия применена к сервису ${targetService === 'youtube' ? 'YouTube' : 'Discord'}`)
      }
    } finally {
      setApplyingId(null)
    }
  }

  return (
    <div className="space-y-3">
      <Panel className="space-y-3.5 rounded-xl p-4">
        <div className="flex flex-wrap items-start justify-between gap-2.5">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <Sparkles className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              <h2 className="text-[15px] font-semibold">Подбор стратегии по домену</h2>
              <StatusBadge tone="ok">Очередь 315 · Без обрыва</StatusBadge>
            </div>
            <p className="text-[12.5px] leading-relaxed text-muted-foreground">
              Прогоняет доступные стратегии через изолированную пробную очередь NFQUEUE 315: проверяет TLS + HTTP, загрузку 16–32 КБ тела (защита от ТСПУ-зависания) и опционально UDP (QUIC/STUN).
            </p>
          </div>
        </div>

        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            void runProbe()
          }}
        >
          <div className="relative min-w-[14rem] flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
            <Input
              value={domain}
              disabled={probing}
              spellCheck={false}
              placeholder="youtube.com, discord.com, claude.ai…"
              aria-label="Домен для подбора Zapret"
              className="h-9 bg-background pl-9 font-mono text-[13px]"
              onChange={(e) => setDomain(e.target.value)}
            />
          </div>

          <label className="inline-flex h-9 cursor-pointer items-center gap-2 rounded-lg border border-border bg-background px-3 text-[12.5px] font-medium select-none">
            <Switch
              checked={includeUdp}
              disabled={probing}
              aria-label="Включить проверку UDP (QUIC/STUN)"
              onCheckedChange={setIncludeUdp}
            />
            <span>Проверять UDP</span>
          </label>

          <WriteButton
            type="submit"
            size="sm"
            className="h-9"
            disabled={probing || !domain.trim()}
            reason={!domain.trim() ? 'Введите домен' : undefined}
          >
            {probing ? <Loader2 className="size-3.5 animate-spin" aria-hidden="true" /> : <Sparkles className="size-3.5" aria-hidden="true" />}
            {probing ? 'Проверяем стратегии…' : 'Подобрать на очереди 315'}
          </WriteButton>
        </form>

        <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
          <span className="text-muted-foreground">Быстрый выбор:</span>
          {QUICK_DOMAINS.map((preset) => (
            <button
              key={preset}
              type="button"
              disabled={probing}
              onClick={() => {
                setDomain(preset)
                setTargetService(guessService(preset))
              }}
              className="rounded-md border border-border bg-muted/40 px-2 py-0.5 font-mono text-[11.5px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:opacity-50"
            >
              {preset}
            </button>
          ))}
        </div>
      </Panel>

      {error && (
        <Notice tone="bad" title="Ошибка подбора стратегии">
          {error}
        </Notice>
      )}

      {result && (
        <ZapretScorecard
          scores={result.results}
          title={`Результаты для ${result.domain}`}
          subtitle="Отсортировано по прохождению TLS, 16–32 КБ тела (ТСПУ), UDP и задержке."
          recommendedId={result.recommendedId}
          applyingId={applyingId}
          onApply={(id) => void handleApply(id)}
          applyLabel="Применить лучшую"
          applyTargetControl={
            <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
              <span>Для:</span>
              <SimpleSelect
                aria-label="Целевой сервис для применения стратегии"
                size="sm"
                className="h-8 min-w-[7.5rem] bg-background"
                value={targetService}
                options={[
                  { value: 'youtube', label: 'YouTube' },
                  { value: 'discord', label: 'Discord' },
                ]}
                onChange={(v) => setTargetService(v as ZapretServiceId)}
              />
            </div>
          }
        />
      )}
    </div>
  )
}

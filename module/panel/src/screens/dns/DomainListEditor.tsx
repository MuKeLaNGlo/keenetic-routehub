import { useMemo, useState, type ClipboardEvent } from 'react'
import { ChevronLeft, ChevronRight, ListPlus, Plus, Search, Trash2, X } from 'lucide-react'
import { Mono, WriteButton } from '@/components/rh/controls'
import { Panel } from '@/components/rh/layout'
import { Modal } from '@/components/rh/sheet'
import { StatusBadge } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { isValidDomain } from '@/lib/dnsAddress'
import { plural } from '@/lib/format'
import { cn } from '@/lib/utils'

const PAGE_SIZE = 50

export function normalizeDomainToken(raw: string): string {
  let value = raw.trim().toLowerCase()
  if (!value || value.startsWith('#')) return ''
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
  value = value.split(/[/?#]/, 1)[0] ?? ''
  value = value.replace(/:\d+$/, '')
  value = value.replace(/^\*+\./, '').replace(/^\.+/, '').replace(/\.+$/, '')
  return value
}

function parseBulkTokens(raw: string, existing: Set<string>) {
  const tokens = raw
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, ''))
    .join('\n')
    .split(/[\r\n,;\s]+/)
    .map(normalizeDomainToken)
    .filter(Boolean)
  const fresh: string[] = []
  const seen = new Set<string>()
  let duplicates = 0
  const invalid: string[] = []
  for (const token of tokens) {
    if (!isValidDomain(token)) {
      invalid.push(token)
      continue
    }
    if (existing.has(token) || seen.has(token)) {
      duplicates += 1
      continue
    }
    seen.add(token)
    fresh.push(token)
  }
  return { fresh, duplicates, invalid }
}

export function DomainListEditor({
  title,
  hint,
  items,
  maxItems,
  placeholder,
  tone = 'neutral',
  disabled,
  clearTitle,
  clearDescription,
  onSave,
}: {
  title: string
  hint?: string
  items: string[]
  maxItems?: number
  placeholder: string
  tone?: 'neutral' | 'bad'
  disabled: boolean
  clearTitle: string
  clearDescription: string
  onSave: (next: string[], label: string) => Promise<boolean>
}) {
  const [singleValue, setSingleValue] = useState('')
  const [bulkMode, setBulkMode] = useState(false)
  const [bulkValue, setBulkValue] = useState('')
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(0)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [confirmClearOpen, setConfirmClearOpen] = useState(false)

  const existingSet = useMemo(() => new Set(items.map((d) => d.toLowerCase())), [items])
  const bulkStats = useMemo(
    () => (bulkMode && bulkValue.trim() ? parseBulkTokens(bulkValue, existingSet) : null),
    [bulkMode, bulkValue, existingSet],
  )

  const filteredItems = useMemo(() => {
    const q = search.trim().toLowerCase()
    if (!q) return items
    return items.filter((item) => item.toLowerCase().includes(q))
  }, [items, search])

  const totalPages = Math.max(1, Math.ceil(filteredItems.length / PAGE_SIZE))
  const safePage = Math.min(page, totalPages - 1)
  const pageStart = safePage * PAGE_SIZE
  const visibleItems = filteredItems.slice(pageStart, pageStart + PAGE_SIZE)

  const atLimit = maxItems !== undefined && items.length >= maxItems

  const commitAdditions = async (candidates: string[]) => {
    if (!candidates.length || saving || disabled) return false
    if (maxItems !== undefined && items.length + candidates.length > maxItems) {
      setError(`Превышен лимит ${maxItems} доменов (доступно ещё ${Math.max(0, maxItems - items.length)}).`)
      return false
    }
    setSaving(true)
    setError(null)
    try {
      const next = [...items, ...candidates]
      const label = candidates.length === 1
        ? `${title.toLowerCase()}: добавлен «${candidates[0]}»`
        : `${title.toLowerCase()}: добавлено ${candidates.length}`
      return await onSave(next, label)
    } finally {
      setSaving(false)
    }
  }

  const handleSingleSubmit = async () => {
    if (saving || disabled) return
    const raw = singleValue.trim()
    if (!raw) return
    if (/[\r\n,;\s]/.test(raw)) {
      setBulkMode(true)
      setBulkValue(raw)
      setSingleValue('')
      setError(null)
      return
    }
    const normalized = normalizeDomainToken(raw)
    if (!isValidDomain(normalized)) {
      setError('Укажите корректный домен, например example.ru')
      return
    }
    if (existingSet.has(normalized)) {
      setError('Этот домен уже есть в списке')
      return
    }
    const ok = await commitAdditions([normalized])
    if (ok) setSingleValue('')
  }

  const handleSinglePaste = (e: ClipboardEvent<HTMLInputElement>) => {
    const text = e.clipboardData.getData('text')
    if (/[\r\n,;]/.test(text)) {
      e.preventDefault()
      setBulkMode(true)
      setBulkValue((prev) => (prev ? `${prev}\n${text}` : text))
      setSingleValue('')
      setError(null)
    }
  }

  const handleBulkSubmit = async () => {
    if (saving || disabled || !bulkStats) return
    if (!bulkStats.fresh.length) {
      setError(
        bulkStats.invalid.length
          ? `Некорректные домены: ${bulkStats.invalid.slice(0, 3).join(', ')}`
          : 'Новых доменов для добавления нет',
      )
      return
    }
    const ok = await commitAdditions(bulkStats.fresh)
    if (ok) {
      setBulkValue('')
      setBulkMode(false)
    }
  }

  const handleRemove = async (domain: string) => {
    if (saving || disabled) return
    setSaving(true)
    setError(null)
    try {
      await onSave(
        items.filter((item) => item !== domain),
        `${title.toLowerCase()}: удалён «${domain}»`,
      )
    } finally {
      setSaving(false)
    }
  }

  const handleClear = async () => {
    if (saving || disabled || !items.length) return
    setSaving(true)
    setError(null)
    try {
      const ok = await onSave([], `${title.toLowerCase()}: список очищен`)
      if (ok) {
        setConfirmClearOpen(false)
        setSearch('')
        setPage(0)
      }
    } finally {
      setSaving(false)
    }
  }

  return (
    <Panel className="@container space-y-3 rounded-2xl p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-[14px] font-semibold">{title}</h3>
            <StatusBadge
              tone={atLimit ? 'warn' : tone === 'bad' && items.length > 0 ? 'bad' : 'muted'}
              className="tabular h-5 px-2 text-[11px]"
            >
              {maxItems !== undefined ? `${items.length} / ${maxItems}` : items.length}
            </StatusBadge>
          </div>
          {hint && <p className="text-[12px] leading-relaxed text-muted-foreground">{hint}</p>}
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <Button
            type="button"
            size="xs"
            variant={bulkMode ? 'secondary' : 'outline'}
            disabled={disabled || saving || atLimit}
            onClick={() => {
              setBulkMode((v) => !v)
              setError(null)
            }}
          >
            <ListPlus className="size-3.5" aria-hidden="true" />
            {bulkMode ? 'По одному' : 'Списком'}
          </Button>
          {items.length > 0 && (
            <Button
              type="button"
              size="xs"
              variant="ghost"
              disabled={disabled || saving}
              onClick={() => setConfirmClearOpen(true)}
              className="text-muted-foreground hover:text-bad"
            >
              <Trash2 className="size-3.5" aria-hidden="true" />
              Очистить
            </Button>
          )}
        </div>
      </div>

      {/* Add input (single or bulk) */}
      {!bulkMode ? (
        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            void handleSingleSubmit()
          }}
        >
          <Input
            value={singleValue}
            onChange={(e) => {
              setSingleValue(e.target.value)
              if (error) setError(null)
            }}
            onPaste={handleSinglePaste}
            placeholder={placeholder}
            disabled={disabled || saving || atLimit}
            spellCheck={false}
            autoComplete="off"
            aria-label={`Добавить в «${title}»`}
            aria-invalid={error ? true : undefined}
            className="h-9 min-w-[12rem] flex-1 bg-background font-mono text-[12.5px]"
          />
          <WriteButton
            type="submit"
            variant="outline"
            size="sm"
            className="h-9"
            disabled={disabled || saving || !singleValue.trim() || atLimit}
          >
            <Plus aria-hidden="true" />
            {saving ? 'Сохраняем…' : 'Добавить'}
          </WriteButton>
        </form>
      ) : (
        <form
          className="space-y-2"
          onSubmit={(e) => {
            e.preventDefault()
            void handleBulkSubmit()
          }}
        >
          <Textarea
            value={bulkValue}
            onChange={(e) => {
              setBulkValue(e.target.value)
              if (error) setError(null)
            }}
            rows={4}
            placeholder={`${placeholder}\nads.example.net\nhttps://*.tracker.org/pixel`}
            disabled={disabled || saving || atLimit}
            spellCheck={false}
            aria-label={`Массовое добавление в «${title}»`}
            className="bg-background font-mono text-[12px]"
          />
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5 text-[11.5px]">
              {bulkStats ? (
                <>
                  <StatusBadge tone={bulkStats.fresh.length > 0 ? 'ok' : 'muted'} className="h-5 px-2 text-[11px]">
                    Новых: {bulkStats.fresh.length}
                  </StatusBadge>
                  {bulkStats.duplicates > 0 && (
                    <StatusBadge tone="muted" dashed className="h-5 px-2 text-[11px]">
                      Дубликатов: {bulkStats.duplicates}
                    </StatusBadge>
                  )}
                  {bulkStats.invalid.length > 0 && (
                    <span title={bulkStats.invalid.slice(0, 8).join(', ')}>
                      <StatusBadge tone="warn" className="h-5 px-2 text-[11px]">
                        Пропущено некорректных: {bulkStats.invalid.length}
                      </StatusBadge>
                    </span>
                  )}
                </>
              ) : (
                <span className="text-muted-foreground">
                  Вставьте домены или URL — по одному в строке, через запятую или пробел.
                </span>
              )}
            </div>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                size="sm"
                variant="ghost"
                disabled={saving}
                onClick={() => {
                  setBulkMode(false)
                  setBulkValue('')
                  setError(null)
                }}
              >
                Отмена
              </Button>
              <WriteButton
                type="submit"
                size="sm"
                disabled={disabled || saving || !bulkStats?.fresh.length || atLimit}
              >
                <Plus aria-hidden="true" />
                {saving
                  ? 'Сохраняем…'
                  : bulkStats?.fresh.length
                    ? `Добавить (${bulkStats.fresh.length})`
                    : 'Добавить'}
              </WriteButton>
            </div>
          </div>
        </form>
      )}

      {error && <p role="alert" className="text-[12px] text-bad">{error}</p>}

      {/* Search when list >= 6 */}
      {items.length >= 6 && (
        <div className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
          <Input
            value={search}
            onChange={(e) => {
              setSearch(e.target.value)
              setPage(0)
            }}
            placeholder={`Поиск среди ${items.length} ${plural(items.length, ['домена', 'доменов', 'доменов'])}…`}
            aria-label={`Поиск в «${title}»`}
            className="h-8 bg-background pr-8 pl-9 text-[12.5px]"
          />
          {search && (
            <button
              type="button"
              onClick={() => {
                setSearch('')
                setPage(0)
              }}
              aria-label="Очистить поиск"
              className="absolute top-1/2 right-2 inline-flex size-5 -translate-y-1/2 items-center justify-center rounded text-muted-foreground hover:text-foreground"
            >
              <X className="size-3.5" aria-hidden="true" />
            </button>
          )}
        </div>
      )}

      {/* Compact 2-column scrollable grid */}
      {items.length === 0 ? (
        <p className="rounded-lg border border-dashed border-border px-3 py-3 text-[12.5px] text-muted-foreground">
          Список пуст.
        </p>
      ) : filteredItems.length === 0 ? (
        <p className="rounded-lg border border-dashed border-border px-3 py-3 text-[12.5px] text-muted-foreground">
          По запросу «{search}» доменов не найдено.
        </p>
      ) : (
        <div className="space-y-2">
          <ul className="grid max-h-[280px] gap-1.5 overflow-y-auto pr-1 @min-[620px]:grid-cols-2">
            {visibleItems.map((domain) => (
              <li
                key={domain}
                className={cn(
                  'flex min-w-0 items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5',
                  tone === 'bad'
                    ? 'border-bad/20 bg-bad/6'
                    : 'border-border/80 bg-muted/30',
                )}
              >
                <span className="min-w-0 truncate" title={domain}>
                  <Mono className="text-[12px] text-foreground">{domain}</Mono>
                </span>
                <button
                  type="button"
                  disabled={disabled || saving}
                  onClick={() => void handleRemove(domain)}
                  aria-label={`Удалить «${domain}»`}
                  className="pressable inline-flex size-5 shrink-0 items-center justify-center rounded text-muted-foreground outline-none hover:bg-background hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 disabled:opacity-40"
                >
                  <X className="size-3" aria-hidden="true" />
                </button>
              </li>
            ))}
          </ul>

          {totalPages > 1 && (
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-2 text-[12px] text-muted-foreground">
              <span className="tabular">
                {pageStart + 1}–{Math.min(pageStart + PAGE_SIZE, filteredItems.length)} из {filteredItems.length}
              </span>
              <div className="flex items-center gap-1">
                <Button
                  type="button"
                  size="icon-xs"
                  variant="outline"
                  disabled={safePage === 0}
                  aria-label="Предыдущая страница"
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                >
                  <ChevronLeft className="size-3.5" aria-hidden="true" />
                </Button>
                <span className="tabular px-1.5 text-[11.5px]">
                  {safePage + 1} / {totalPages}
                </span>
                <Button
                  type="button"
                  size="icon-xs"
                  variant="outline"
                  disabled={safePage >= totalPages - 1}
                  aria-label="Следующая страница"
                  onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
                >
                  <ChevronRight className="size-3.5" aria-hidden="true" />
                </Button>
              </div>
            </div>
          )}
        </div>
      )}

      <Modal
        open={confirmClearOpen}
        onClose={() => setConfirmClearOpen(false)}
        dismissible={!saving}
        size="sm"
        title={clearTitle}
        description={`Будет удалено ${items.length} ${plural(items.length, ['домен', 'домена', 'доменов'])}.`}
        footer={
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={saving}
              onClick={() => setConfirmClearOpen(false)}
            >
              Отмена
            </Button>
            <WriteButton
              type="button"
              variant="destructive"
              size="sm"
              disabled={disabled || saving || !items.length}
              onClick={() => void handleClear()}
            >
              {saving ? 'Очищаем…' : 'Очистить список'}
            </WriteButton>
          </div>
        }
      >
        <p className="text-[13px] leading-relaxed text-muted-foreground">{clearDescription}</p>
      </Modal>
    </Panel>
  )
}

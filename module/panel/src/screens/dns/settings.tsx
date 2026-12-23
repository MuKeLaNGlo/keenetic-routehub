import { useState } from 'react'
import { RefreshCw, X } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { DnsPolicy } from '@/api/contract'
import { isDemo } from '@/api/mode'
import { Input } from '@/components/ui/input'
import { SavingSwitch } from '@/components/ui/switch'
import { Button } from '@/components/ui/button'
import { Mono, SimpleSelect, TimeAgo, WriteButton } from '@/components/rh/controls'
import { Notice, Rows } from '@/components/rh/layout'
import { isValidDomain } from '@/lib/dnsAddress'
import { bytes, plural } from '@/lib/format'
import { useDraft } from '@/state/draft'
import { useCanWrite, useCaps, useRuntime } from '@/state/resource'
import { cn } from '@/lib/utils'

/** A boolean policy field with the line that explains what it changes. */
export function ToggleRow({
  label,
  hint,
  checked,
  disabled,
  disabledReason,
  compact = false,
  onChange,
}: {
  label: string
  hint?: string
  checked: boolean
  disabled?: boolean
  disabledReason?: string
  compact?: boolean
  onChange: (on: boolean) => Promise<boolean>
}) {
  const description = disabled && disabledReason ? disabledReason : hint
  return (
    <div className={cn('flex items-start justify-between gap-4 bg-card', compact ? 'px-3.5 py-2.5' : 'px-4 py-3')}>
      <div className="min-w-0 space-y-0.5">
        <div className="text-[13px] font-medium">{label}</div>
        {description && <p className="text-[12px] leading-relaxed text-muted-foreground">{description}</p>}
      </div>
      <SavingSwitch checked={checked} disabled={disabled} aria-label={label} onSave={onChange} />
    </div>
  )
}

/** Editable list of strings (blocklists, exceptions) with chips and one add field. */
export function ListEditor({
  label,
  hint,
  items,
  placeholder,
  disabled,
  normalize,
  validate,
  onAdd,
  onRemove,
  compact = false,
}: {
  label: string
  hint?: string
  items: string[]
  placeholder: string
  disabled: boolean
  normalize?: (value: string) => string
  validate?: (value: string) => string | null
  onAdd: (value: string) => Promise<boolean> | boolean | void
  onRemove: (value: string) => Promise<boolean> | boolean | void
  compact?: boolean
}) {
  const [value, setValue] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const add = async () => {
    const trimmed = value.trim()
    if (!trimmed || saving || disabled) return
    const next = normalize ? normalize(trimmed) : trimmed
    const validationError = validate?.(next)
    if (validationError) {
      setError(validationError)
      return
    }
    if (items.some((item) => item.toLowerCase() === next.toLowerCase())) {
      setError('Уже есть в списке')
      return
    }
    setSaving(true)
    setError(null)
    try {
      const ok = await onAdd(next)
      if (ok !== false) setValue('')
    } finally {
      setSaving(false)
    }
  }

  const remove = async (item: string) => {
    if (saving || disabled) return
    setSaving(true)
    try {
      await onRemove(item)
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className={cn('space-y-2 bg-card', compact ? 'px-3.5 py-2.5' : 'px-4 py-3')}>
      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
        <span className="text-[13px] font-medium">{label}</span>
        <span className="tabular text-[11.5px] text-muted-foreground">{items.length ? `${items.length} в списке` : 'список пуст'}</span>
      </div>
      {hint && <p className="text-[12px] leading-relaxed text-muted-foreground">{hint}</p>}
      {items.length > 0 && (
        <ul className="flex flex-wrap gap-1.5">
          {items.map((item) => (
            <li key={item} className={compact ? 'min-w-0 max-w-full' : undefined}>
              <span className={cn('inline-flex items-center gap-1 rounded-full bg-muted pr-1 pl-3', compact ? 'min-h-7 max-w-full' : 'h-7')}>
                <Mono className={cn('text-[12px]', compact && 'min-w-0 [overflow-wrap:anywhere]')}>{item}</Mono>
                <button
                  type="button"
                  disabled={disabled || saving}
                  onClick={() => void remove(item)}
                  aria-label={`Убрать «${item}»`}
                  className={cn('pressable inline-flex size-5 items-center justify-center rounded-full text-muted-foreground outline-none hover:bg-background hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 disabled:opacity-40', compact && 'shrink-0')}
                >
                  <X className="size-3" />
                </button>
              </span>
            </li>
          ))}
        </ul>
      )}
      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          void add()
        }}
      >
        <Input
          value={value}
          onChange={(e) => {
            setValue(e.target.value)
            if (error) setError(null)
          }}
          placeholder={placeholder}
          disabled={disabled || saving}
          aria-invalid={error ? true : undefined}
          aria-label={`Добавить в «${label}»`}
          className="h-8 max-w-72"
        />
        <Button type="submit" variant="outline" size="sm" disabled={disabled || saving || !value.trim()}>
          {saving ? 'Сохраняем…' : 'Добавить'}
        </Button>
      </form>
      {error && <p role="alert" className="text-[12px] text-bad">{error}</p>}
    </div>
  )
}

function isKnownIso(iso?: string): iso is string {
  if (!iso || iso === '1970-01-01T00:00:00Z') return false
  const ms = Date.parse(iso)
  return Number.isFinite(ms) && ms > 0
}

export function PolicySettings({ policy, compact = false, disabled = false }: { policy: DnsPolicy; compact?: boolean; disabled?: boolean }) {
  const { edit } = useDraft()
  const canWrite = useCanWrite()
  const { data: caps } = useCaps()
  const runtime = useRuntime()
  const [savingList, setSavingList] = useState(false)
  const [refreshingBlocklist, setRefreshingBlocklist] = useState(false)
  const editable = canWrite && policy.managed && !disabled
  const dnsLAN = caps?.features?.dnsLAN
  const lanChecked = policy.lan ?? false
  const filteringEnabled = policy.filteringEnabled ?? policy.blocklists.length > 0
  const blocklist = runtime.data?.dns[policy.id]?.blocklist
  const blocklistBusy = refreshingBlocklist || Boolean(blocklist?.refreshing)

  const handleRefreshBlocklist = async () => {
    if (!api.refreshDnsBlocklist || !editable || blocklistBusy) return
    setRefreshingBlocklist(true)
    try {
      const updated = await api.refreshDnsBlocklist()
      if (updated.blocklistError) {
        toast.error('Не удалось обновить список блокировки', { description: updated.blocklistError })
      } else if (typeof updated.blocklistEntries === 'number' && updated.blocklistEntries > 0) {
        toast.success(`Список обновлён: ${updated.blocklistEntries.toLocaleString('ru-RU')} ${plural(updated.blocklistEntries, ['запись', 'записи', 'записей'])}`)
      } else {
        toast.success('Список блокировки обновлён')
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Нет ответа от роутера.'
      toast.error('Не удалось обновить список блокировки', { description: message })
    } finally {
      setRefreshingBlocklist(false)
      void runtime.refetch()
    }
  }

  const mutate = (label: string, update: (target: DnsPolicy) => void) =>
    edit(`DNS «${policy.name}»: ${label}`, (draft) => {
      const target = draft.dns.find(({ id }) => id === policy.id)
      if (target) update(target)
    })

  return (
    <Rows>
      {isDemo && <ToggleRow
        compact={compact}
        label="Резерв может идти напрямую"
        hint={compact ? 'Разрешает прямой маршрут резерва при основном DNS через VPN.' : 'Когда основной идёт через VPN, резервный разрешено выпускать напрямую — он продолжит работать при отказе VPN.'}
        disabled={!editable || !policy.fallback}
        disabledReason={!policy.fallback ? (compact ? 'Резервный сервер не настроен.' : 'Резервный сервер не настроен — переключать нечего.') : undefined}
        checked={policy.fallbackDirectAllowed}
        onChange={(on) => mutate(on ? 'резерв разрешён напрямую' : 'резерв только через VPN', (target) => { target.fallbackDirectAllowed = on })}
      />}
      {!isDemo && <ToggleRow
        compact={compact}
        label="Подключить домашнюю сеть"
        hint="Использовать резолвер RouteHub для DNS-запросов клиентов в управляемой сети."
        disabled={!editable || (!dnsLAN?.available && !lanChecked)}
        disabledReason={!dnsLAN?.available && !lanChecked ? dnsLAN?.reason : undefined}
        checked={lanChecked}
        onChange={(on) => mutate(on ? 'резолвер подключён к LAN' : 'резолвер отключён от LAN', (target) => { target.lan = on })}
      />}
      <ToggleRow
        compact={compact}
        label="Кэш DNS"
        hint={compact ? 'Ускоряет повторные запросы. Отключение сбрасывает кэш.' : 'Повторные запросы берутся из кэша роутера. Отключение сбрасывает кэш и увеличивает время ответа.'}
        disabled={!editable}
        checked={policy.cache}
        onChange={(on) => mutate(on ? 'кэш включён' : 'кэш выключен', (target) => { target.cache = on })}
      />
      {compact && (
        <ToggleRow
          compact
          label="Блокировка рекламы через DNS"
          hint="Фильтрация доменов по спискам с учётом исключений."
          checked={filteringEnabled}
          disabled={!editable}
          onChange={(on) => mutate(on ? 'DNS-фильтрация включена' : 'DNS-фильтрация выключена', (target) => { target.filteringEnabled = on })}
        />
      )}
      {isDemo ? <ListEditor
        compact={compact}
        label="Списки блокировок"
        hint={compact ? undefined : 'Источники, по которым имена блокируются на уровне DNS. Список применяется к этой сети.'}
        items={policy.blocklists}
        placeholder="Название списка"
        disabled={!editable}
        onAdd={(value) => mutate(`добавлен список «${value}»`, (target) => {
          if (!target.blocklists.some((item) => item.toLowerCase() === value.toLowerCase())) target.blocklists.push(value)
        })}
        onRemove={(value) => mutate(`удалён список «${value}»`, (target) => { target.blocklists = target.blocklists.filter((item) => item !== value) })}
      /> : <div className={cn('space-y-2 bg-card', compact ? 'px-3.5 py-2.5' : 'px-4 py-3')}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-[13px] font-medium">Список блокировки</div>
          {savingList && <span role="status" className="text-xs text-muted-foreground">Сохраняем…</span>}
        </div>
        <SimpleSelect
          aria-label="Список блокировки"
          value={policy.blocklists[0] ?? 'normal'}
          disabled={!editable || !filteringEnabled || savingList}
          options={[
            { value: 'normal', label: 'HaGeZi Multi Normal' },
            { value: 'pro', label: 'HaGeZi Multi Pro mini' },
            { value: 'proplus', label: 'HaGeZi Multi Pro++ mini' },
          ]}
          onChange={async (value) => {
            setSavingList(true)
            try {
              await mutate('выбран список блокировок', (target) => { target.blocklists = [value] })
            } finally {
              setSavingList(false)
            }
          }}
        />
        {!filteringEnabled && (
          <p className="text-[12px] text-muted-foreground">Включите блокировку рекламы выше, чтобы выбрать список.</p>
        )}
      </div>}
      {filteringEnabled && (blocklist || api.refreshDnsBlocklist) && (
        <div className={cn('space-y-2 bg-card', compact ? 'px-3.5 py-2.5' : 'px-4 py-3')}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0 space-y-0.5">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px]">
                <span className="font-medium">
                  {typeof blocklist?.entries === 'number'
                    ? `${blocklist.entries.toLocaleString('ru-RU')} ${plural(blocklist.entries, ['запись', 'записи', 'записей'])}`
                    : 'Список блокировки'}
                </span>
                {typeof blocklist?.sizeBytes === 'number' && blocklist.sizeBytes > 0 && (
                  <span className="tabular text-muted-foreground">· {bytes(blocklist.sizeBytes)}</span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px] text-muted-foreground">
                <span>
                  Обновлён: {isKnownIso(blocklist?.updatedAt) ? <TimeAgo at={blocklist.updatedAt} /> : '—'}
                </span>
                {isKnownIso(blocklist?.nextRefreshAt) && (
                  <span>· Автообновление: <TimeAgo at={blocklist.nextRefreshAt} /></span>
                )}
              </div>
            </div>
            {api.refreshDnsBlocklist && (
              <WriteButton
                variant="outline"
                size="sm"
                disabled={!editable || blocklistBusy}
                onClick={() => void handleRefreshBlocklist()}
              >
                <RefreshCw className={cn(blocklistBusy && 'animate-spin')} aria-hidden="true" />
                {blocklistBusy ? 'Обновляем…' : 'Обновить список'}
              </WriteButton>
            )}
          </div>
          {blocklist?.error && (
            <Notice tone="warn" title="Ошибка обновления списка">
              {blocklist.error}
            </Notice>
          )}
        </div>
      )}
      <ListEditor
        compact={compact}
        label="Исключения"
        hint={compact ? 'Домены без фильтрации (например, банки и госуслуги).' : 'Имена, которые не блокируются и не перехватываются даже при включённых списках. Нужны для банков и госуслуг — иначе DNS блокирует сам себя.'}
        items={policy.exceptions}
        placeholder="example.ru"
        disabled={!editable}
        normalize={(v) => v.trim().replace(/\.$/, '').toLowerCase()}
        validate={(v) => isValidDomain(v) ? null : 'Укажите домен без схемы, звёздочки и пути, например example.ru'}
        onAdd={(value) => mutate(`добавлено исключение «${value}»`, (target) => {
          if (!target.exceptions.some((item) => item.toLowerCase() === value.toLowerCase())) target.exceptions.push(value)
        })}
        onRemove={(value) => mutate(`удалено исключение «${value}»`, (target) => { target.exceptions = target.exceptions.filter((item) => item !== value) })}
      />
    </Rows>
  )
}

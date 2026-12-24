import { useMemo, useState } from 'react'
import { Check, Copy, FileCode2, Loader2, Pencil, Plus, Search, ShieldCheck, Trash2, X } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { ZapretStrategyInfo, ZapretStrategyInput, ZapretValidateResult } from '@/api/contract'
import { Mono, Segmented, TimeAgo, WriteButton } from '@/components/rh/controls'
import { EmptyState, Notice, Panel, SkeletonBlock } from '@/components/rh/layout'
import { DetailSheet } from '@/components/rh/sheet'
import { StatusBadge } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { cn } from '@/lib/utils'
import { refetch, useCanWrite, useZapretStrategies } from '@/state/resource'

type FilterKind = 'all' | 'builtin' | 'custom'

interface EditorForm {
  mode: 'create' | 'edit'
  editingId?: string
  id: string
  name: string
  description: string
  services: string[]
  protos: string[]
  requiresConnbytes: boolean
  args: string
}

const emptyForm = (): EditorForm => ({
  mode: 'create',
  id: '',
  name: '',
  description: '',
  services: ['youtube', 'discord'],
  protos: ['tcp', 'udp'],
  requiresConnbytes: true,
  args: '--filter-tcp=443\n--lua-desync=fake:blob=fake_default_tls:repeats=6',
})

const SERVICE_LABEL: Record<string, string> = {
  youtube: 'YouTube',
  discord: 'Discord',
}

export function ZapretStrategyEditor() {
  const catalog = useZapretStrategies()
  const canWrite = useCanWrite()

  const [filter, setFilter] = useState<FilterKind>('all')
  const [search, setSearch] = useState('')
  const [editor, setEditor] = useState<EditorForm | null>(null)
  const [validating, setValidating] = useState(false)
  const [validation, setValidation] = useState<ZapretValidateResult | null>(null)
  const [saving, setSaving] = useState(false)
  const [deletingId, setDeletingId] = useState<string | null>(null)

  const strategies = catalog.data?.strategies ?? []

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return strategies.filter((item) => {
      if (filter === 'builtin' && !item.builtIn) return false
      if (filter === 'custom' && item.builtIn) return false
      if (!q) return true
      const itemServices = Array.isArray(item.services) ? item.services : []
      const hay = `${item.id} ${item.name} ${item.description ?? ''} ${item.args ?? ''} ${itemServices.join(' ')}`.toLowerCase()
      return hay.includes(q)
    })
  }, [strategies, filter, search])

  const openCreate = () => {
    setValidation(null)
    setEditor(emptyForm())
  }

  const openClone = (item: ZapretStrategyInfo) => {
    setValidation(null)
    const itemServices = Array.isArray(item.services) ? item.services : []
    const itemProtos = Array.isArray(item.protos) ? item.protos : []
    setEditor({
      mode: 'create',
      id: '',
      name: `${item.name} (копия)`,
      description: item.description ?? '',
      services: itemServices.length ? [...itemServices] : ['youtube', 'discord'],
      protos: itemProtos.length ? [...itemProtos] : ['tcp'],
      requiresConnbytes: Boolean(item.requiresConnbytes),
      args: item.args ?? '',
    })
  }

  const openEdit = (item: ZapretStrategyInfo) => {
    setValidation(null)
    const itemServices = Array.isArray(item.services) ? item.services : []
    const itemProtos = Array.isArray(item.protos) ? item.protos : []
    setEditor({
      mode: 'edit',
      editingId: item.id,
      id: item.id,
      name: item.name,
      description: item.description ?? '',
      services: itemServices.length ? [...itemServices] : ['youtube', 'discord'],
      protos: itemProtos.length ? [...itemProtos] : ['tcp'],
      requiresConnbytes: Boolean(item.requiresConnbytes),
      args: item.args ?? '',
    })
  }

  const toggleItem = (list: string[], value: string) =>
    list.includes(value) ? list.filter((v) => v !== value) : [...list, value]

  const handleValidate = async () => {
    if (!editor || !api.validateZapretStrategy || validating) return
    setValidating(true)
    try {
      const res = await api.validateZapretStrategy(editor.args)
      setValidation(res)
      if (res.valid) {
        toast.success(`Синтаксис корректен (блоков: ${res.blocks})`)
      } else {
        toast.error('Ошибка синтаксиса nfqws2', { description: res.error })
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Не удалось выполнить --dry-run проверку.'
      setValidation({ valid: false, blocks: 0, error: msg })
      toast.error(msg)
    } finally {
      setValidating(false)
    }
  }

  const handleSave = async () => {
    if (!editor || saving || !canWrite) return
    if (!editor.name.trim()) {
      toast.error('Укажите название стратегии.')
      return
    }
    if (!editor.args.trim()) {
      toast.error('Укажите аргументы nfqws2.')
      return
    }
    const payload: ZapretStrategyInput = {
      ...(editor.mode === 'create' && editor.id.trim() ? { id: editor.id.trim() } : {}),
      name: editor.name.trim(),
      description: editor.description.trim() || undefined,
      services: editor.services.length ? editor.services : ['youtube', 'discord'],
      protos: editor.protos.length ? editor.protos : ['tcp'],
      requiresConnbytes: editor.requiresConnbytes,
      args: editor.args.trim(),
    }
    setSaving(true)
    try {
      if (editor.mode === 'edit' && editor.editingId) {
        if (!api.updateZapretStrategy) throw new Error('Редактирование стратегий недоступно.')
        await api.updateZapretStrategy(editor.editingId, payload)
        toast.success(`Стратегия «${payload.name}» обновлена`)
      } else {
        if (!api.createZapretStrategy) throw new Error('Создание стратегий недоступно.')
        await api.createZapretStrategy(payload)
        toast.success(`Стратегия «${payload.name}» создана`)
      }
      setEditor(null)
      setValidation(null)
      await Promise.all([refetch('zapret-strategies'), refetch('strategies')])
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Не удалось сохранить стратегию.')
    } finally {
      setSaving(false)
    }
  }

  const handleDelete = async (item: ZapretStrategyInfo) => {
    if (!api.deleteZapretStrategy || deletingId || !canWrite) return
    setDeletingId(item.id)
    try {
      await api.deleteZapretStrategy(item.id)
      toast.success(`Стратегия «${item.name}» удалена`)
      await Promise.all([refetch('zapret-strategies'), refetch('strategies')])
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Не удалось удалить стратегию.')
    } finally {
      setDeletingId(null)
    }
  }

  return (
    <div className="space-y-3">
      {/* Toolbar */}
      <Panel className="space-y-2.5 rounded-xl p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2.5">
          <div className="min-w-0 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-[15px] font-semibold">Каталог стратегий Zapret 2</h2>
              {catalog.data?.bundledVersion && (
                <StatusBadge tone="info">nfqws2 v{catalog.data.bundledVersion.replace(/^v/i, '')}</StatusBadge>
              )}
              {catalog.data?.luaBundleVersion && (
                <StatusBadge tone="muted" dashed>Lua {catalog.data.luaBundleVersion} · {catalog.data.blobCount} блобов</StatusBadge>
              )}
            </div>
            <p className="text-[12px] text-muted-foreground">
              Встроенные пресеты 2026 года и пользовательские стратегии с проверкой синтаксиса <Mono className="text-[11.5px]">nfqws2 --dry-run</Mono>.
            </p>
          </div>
          {api.createZapretStrategy && (
            <WriteButton type="button" size="sm" onClick={openCreate}>
              <Plus className="size-3.5" aria-hidden="true" />
              Создать стратегию
            </WriteButton>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[12rem] flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Поиск по названию, ID или флагам nfqws2…"
              aria-label="Поиск стратегий Zapret"
              className="h-9 bg-background pr-8 pl-9"
            />
            {search && (
              <button
                type="button"
                onClick={() => setSearch('')}
                aria-label="Очистить поиск"
                className="absolute top-1/2 right-2 inline-flex size-5 -translate-y-1/2 items-center justify-center rounded text-muted-foreground hover:text-foreground"
              >
                <X className="size-3.5" aria-hidden="true" />
              </button>
            )}
          </div>
          <Segmented<FilterKind>
            size="sm"
            aria-label="Фильтр стратегий"
            value={filter}
            onChange={setFilter}
            options={[
              { value: 'all', label: `Все (${strategies.length})` },
              { value: 'builtin', label: `Пресеты 2026 (${strategies.filter((s) => s.builtIn).length})` },
              { value: 'custom', label: `Мои (${strategies.filter((s) => !s.builtIn).length})` },
            ]}
          />
        </div>
      </Panel>

      {catalog.error && (
        <Notice
          tone="warn"
          title="Не удалось загрузить каталог стратегий"
          action={<Button type="button" size="sm" variant="outline" onClick={() => void catalog.refetch()}>Повторить</Button>}
        >
          {catalog.error}
        </Notice>
      )}

      {!catalog.data && catalog.loading ? (
        <SkeletonBlock rows={4} />
      ) : filtered.length === 0 ? (
        <EmptyState
          title="Стратегии не найдены"
          action={search || filter !== 'all' ? (
            <Button type="button" size="sm" variant="outline" onClick={() => { setSearch(''); setFilter('all') }}>
              Сбросить фильтры
            </Button>
          ) : undefined}
        >
          Попробуйте изменить фильтр или создайте собственную стратегию.
        </EmptyState>
      ) : (
        <div className="space-y-2.5">
          {filtered.map((item) => {
            const inUse = Array.isArray(item.inUseBy) ? item.inUseBy : []
            const itemServices = Array.isArray(item.services) ? item.services : []
            const itemProtos = Array.isArray(item.protos) && item.protos.length > 0 ? item.protos : ['tcp']
            const canDelete = !item.builtIn && item.editable && inUse.length === 0
            return (
              <article key={item.id} className="rounded-xl border border-border bg-card p-3.5 space-y-2.5">
                <div className="flex flex-wrap items-start justify-between gap-2.5">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <h3 className="text-[14px] font-semibold">{item.name}</h3>
                      <StatusBadge tone={item.builtIn ? 'muted' : 'info'} dashed={item.builtIn}>
                        {item.builtIn ? 'Встроенная 2026' : 'Пользовательская'}
                      </StatusBadge>
                      {inUse.map((svc) => (
                        <StatusBadge key={svc} tone="ok">
                          Используется: {SERVICE_LABEL[svc] ?? svc}
                        </StatusBadge>
                      ))}
                    </div>
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11.5px] text-muted-foreground">
                      <Mono className="text-[11.5px]">{item.id}</Mono>
                      <span>·</span>
                      <span>Сервисы: {itemServices.map((s) => SERVICE_LABEL[s] ?? s).join(', ') || 'общие'}</span>
                      <span>·</span>
                      <span>Протоколы: {itemProtos.map((p) => p.toUpperCase()).join(' + ')}</span>
                      {item.requiresConnbytes && (
                        <>
                          <span>·</span>
                          <Mono className="text-[11px]">xt_connbytes</Mono>
                        </>
                      )}
                      {item.updatedAt && (
                        <>
                          <span>·</span>
                          <span>Обновлено <TimeAgo at={item.updatedAt} /></span>
                        </>
                      )}
                    </div>
                    {item.description && (
                      <p className="text-[12.5px] leading-relaxed text-muted-foreground">{item.description}</p>
                    )}
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    {api.createZapretStrategy && (
                      <WriteButton type="button" size="xs" variant="outline" onClick={() => openClone(item)}>
                        <Copy className="size-3" aria-hidden="true" />
                        Клонировать
                      </WriteButton>
                    )}
                    {item.editable && !item.builtIn && api.updateZapretStrategy && (
                      <WriteButton type="button" size="xs" variant="outline" onClick={() => openEdit(item)}>
                        <Pencil className="size-3" aria-hidden="true" />
                        Изменить
                      </WriteButton>
                    )}
                    {item.editable && !item.builtIn && api.deleteZapretStrategy && (
                      <WriteButton
                        type="button"
                        size="xs"
                        variant="ghost"
                        disabled={!canDelete || deletingId === item.id}
                        reason={inUse.length > 0 ? `Используется сервисом: ${inUse.map((s) => SERVICE_LABEL[s] ?? s).join(', ')}` : undefined}
                        onClick={() => void handleDelete(item)}
                      >
                        {deletingId === item.id ? <Loader2 className="size-3 animate-spin" aria-hidden="true" /> : <Trash2 className="size-3 text-bad" aria-hidden="true" />}
                        Удалить
                      </WriteButton>
                    )}
                  </div>
                </div>

                {item.args && (
                  <pre className="overflow-x-auto rounded-lg border border-border/80 bg-muted/40 px-3 py-2 font-mono text-[11.5px] leading-relaxed text-foreground whitespace-pre-wrap break-all">
                    {item.args}
                  </pre>
                )}
              </article>
            )
          })}
        </div>
      )}

      {/* Create / Clone / Edit Drawer */}
      <DetailSheet
        open={Boolean(editor)}
        onClose={() => { if (!saving) setEditor(null) }}
        title={editor?.mode === 'edit' ? 'Редактировать стратегию' : 'Новая стратегия Zapret 2'}
        description="Параметры передаются напрямую в nfqws2 v1.0.9. Перед сохранением рекомендуем выполнить --dry-run проверку."
        width="lg"
        footer={editor && (
          <div className="flex flex-wrap items-center justify-between gap-2">
            {api.validateZapretStrategy ? (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={validating || saving || !editor.args.trim()}
                onClick={() => void handleValidate()}
              >
                {validating ? <Loader2 className="size-3.5 animate-spin" aria-hidden="true" /> : <ShieldCheck className="size-3.5" aria-hidden="true" />}
                Проверить синтаксис (--dry-run)
              </Button>
            ) : <span />}
            <div className="flex items-center gap-2">
              <Button type="button" size="sm" variant="ghost" disabled={saving} onClick={() => setEditor(null)}>
                Отмена
              </Button>
              <WriteButton
                type="button"
                size="sm"
                disabled={saving || !editor.name.trim() || !editor.args.trim()}
                onClick={() => void handleSave()}
              >
                {saving && <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />}
                {editor.mode === 'edit' ? 'Сохранить изменения' : 'Создать стратегию'}
              </WriteButton>
            </div>
          </div>
        )}
      >
        {editor && (
          <div className="space-y-4">
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="grid gap-1.5 text-[12.5px] font-medium">
                Название стратегии
                <Input
                  value={editor.name}
                  disabled={!canWrite || saving}
                  placeholder="Например, Мой профиль · МТС 2026"
                  onChange={(e) => setEditor((prev) => prev ? { ...prev, name: e.target.value } : prev)}
                />
              </label>
              <label className="grid gap-1.5 text-[12.5px] font-medium">
                <span>ID стратегии <span className="font-normal text-muted-foreground">(опционально, латиница)</span></span>
                <Input
                  value={editor.id}
                  disabled={!canWrite || saving || editor.mode === 'edit'}
                  placeholder="Оставьте пустым для автогенерации"
                  spellCheck={false}
                  className="font-mono text-[12.5px]"
                  onChange={(e) => setEditor((prev) => prev ? { ...prev, id: e.target.value } : prev)}
                />
              </label>
            </div>

            <label className="grid gap-1.5 text-[12.5px] font-medium">
              Описание
              <Input
                value={editor.description}
                disabled={!canWrite || saving}
                placeholder="Краткая заметка, для какого провайдера или сервиса подходит"
                onChange={(e) => setEditor((prev) => prev ? { ...prev, description: e.target.value } : prev)}
              />
            </label>

            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <span className="block text-[12.5px] font-medium">Сервисы</span>
                <div className="flex flex-wrap gap-2">
                  {(['youtube', 'discord'] as const).map((svc) => {
                    const checked = editor.services.includes(svc)
                    return (
                      <button
                        key={svc}
                        type="button"
                        disabled={!canWrite || saving}
                        onClick={() => setEditor((prev) => prev ? { ...prev, services: toggleItem(prev.services, svc) } : prev)}
                        className={cn(
                          'inline-flex h-8 items-center gap-1.5 rounded-lg border px-3 text-[12.5px] font-medium transition-colors',
                          checked ? 'border-foreground/35 bg-muted text-foreground' : 'border-border bg-card text-muted-foreground hover:text-foreground',
                        )}
                      >
                        {checked && <Check className="size-3.5" aria-hidden="true" />}
                        {SERVICE_LABEL[svc]}
                      </button>
                    )
                  })}
                </div>
              </div>

              <div className="space-y-1.5">
                <span className="block text-[12.5px] font-medium">Протоколы</span>
                <div className="flex flex-wrap gap-2">
                  {(['tcp', 'udp'] as const).map((proto) => {
                    const checked = editor.protos.includes(proto)
                    return (
                      <button
                        key={proto}
                        type="button"
                        disabled={!canWrite || saving}
                        onClick={() => setEditor((prev) => prev ? { ...prev, protos: toggleItem(prev.protos, proto) } : prev)}
                        className={cn(
                          'inline-flex h-8 items-center gap-1.5 rounded-lg border px-3 text-[12.5px] font-medium transition-colors',
                          checked ? 'border-foreground/35 bg-muted text-foreground' : 'border-border bg-card text-muted-foreground hover:text-foreground',
                        )}
                      >
                        {checked && <Check className="size-3.5" aria-hidden="true" />}
                        {proto.toUpperCase()}
                      </button>
                    )
                  })}
                </div>
              </div>
            </div>

            <label className="flex cursor-pointer items-center justify-between gap-3 rounded-lg border border-border bg-muted/25 px-3 py-2.5">
              <div className="space-y-0.5">
                <span className="block text-[13px] font-medium">Требует модуль ядра <Mono className="text-[12px]">xt_connbytes</Mono></span>
                <span className="block text-[11.5px] text-muted-foreground">
                  Ограничивает обработку первыми пакетами соединения для минимальной нагрузки на CPU.
                </span>
              </div>
              <Switch
                checked={editor.requiresConnbytes}
                disabled={!canWrite || saving}
                onCheckedChange={(requiresConnbytes) => setEditor((prev) => prev ? { ...prev, requiresConnbytes } : prev)}
              />
            </label>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <label htmlFor="zapret-args-textarea" className="inline-flex items-center gap-1.5 text-[12.5px] font-medium">
                  <FileCode2 className="size-3.5 text-muted-foreground" aria-hidden="true" />
                  Аргументы <Mono className="text-[12px]">nfqws2</Mono>
                </label>
                <span className="text-[11.5px] text-muted-foreground">Разделитель профилей: <Mono className="text-[11px]">--new</Mono></span>
              </div>
              <Textarea
                id="zapret-args-textarea"
                rows={5}
                spellCheck={false}
                disabled={!canWrite || saving}
                value={editor.args}
                onChange={(e) => {
                  setValidation(null)
                  setEditor((prev) => prev ? { ...prev, args: e.target.value } : prev)
                }}
                placeholder={'--filter-tcp=443\n--lua-desync=fake:blob=fake_default_tls:repeats=6\n--new\n--filter-udp=443\n--lua-desync=fake:blob=quic_initial_google'}
                className="font-mono text-[12px] leading-relaxed"
              />
              <p className="text-[11.5px] text-muted-foreground">
                По одному флагу <Mono className="text-[11px]">--ключ=значение</Mono> на строку; блоки разделяются строкой <Mono className="text-[11px]">--new</Mono>.
              </p>
            </div>

            {validation && (
              <Notice
                tone={validation.valid ? 'ok' : 'bad'}
                title={validation.valid ? `Синтаксис корректен · блоков: ${validation.blocks}` : 'Синтаксическая ошибка (--dry-run)'}
              >
                {validation.valid
                  ? 'Проверка nfqws2 --dry-run успешно пройдена. Стратегию можно сохранять.'
                  : validation.error || 'Недопустимые аргументы nfqws2.'}
              </Notice>
            )}
          </div>
        )}
      </DetailSheet>
    </div>
  )
}

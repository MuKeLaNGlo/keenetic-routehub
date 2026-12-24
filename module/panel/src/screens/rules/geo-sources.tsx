import { useState, type FormEvent } from 'react'
import { ChevronDown, Pencil, Plus, RefreshCw } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { Config, GeoSource, GeoSourceInput, GeoSourceStatus, Policy } from '@/api/contract'
import { Mono, TimeAgo, WriteButton } from '@/components/rh/controls'
import { EmptyState, Gate, KV, Notice, Panel, Section, SkeletonBlock } from '@/components/rh/layout'
import { Modal } from '@/components/rh/sheet'
import { StatusBadge, type Tone } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { newId } from '@/lib/entities'
import { bytes, count } from '@/lib/format'
import { cn } from '@/lib/utils'
import { refetch, useCanWrite, useGeo } from '@/state/resource'
import { href } from '@/state/router'

const PERIODS = [6, 12, 24, 48, 168]
const EPOCH_ISO = '1970-01-01T00:00:00Z'

const newSource = (): GeoSourceInput => ({
  id: newId('geo'),
  name: '',
  repository: '',
  asset: '',
  frequency: 24,
  auto: false,
})

function isKnownTime(iso?: string): iso is string {
  if (!iso || iso === EPOCH_ISO) return false
  const ms = Date.parse(iso)
  return Number.isFinite(ms) && ms > 0
}

function formatRepo(url?: string): string | null {
  if (!url) return null
  try {
    const parsed = new URL(url)
    const cleanPath = parsed.pathname.replace(/^\/+|\/+$/g, '')
    return cleanPath ? `${parsed.host}/${cleanPath}` : parsed.host
  } catch {
    return url
  }
}

function formatGeoSize(source: GeoSource): string {
  if (typeof source.sizeBytes === 'number' && Number.isFinite(source.sizeBytes) && source.sizeBytes > 0) {
    return bytes(source.sizeBytes)
  }
  if (source.sizeKb > 0) {
    return bytes(source.sizeKb * 1024)
  }
  return '—'
}

const GEO_STATUS: Record<GeoSourceStatus, { tone: Tone; label: string; dashed?: boolean }> = {
  ok: { tone: 'ok', label: 'Актуально' },
  ready: { tone: 'ok', label: 'Актуально' },
  missing: { tone: 'warn', label: 'Нет базы', dashed: true },
  stale: { tone: 'warn', label: 'Устарело', dashed: true },
  failed: { tone: 'bad', label: 'Ошибка' },
}

const geoUsers = (config: Config, kind: 'geosite' | 'geoip', tag: string): Policy[] =>
  config.policies.filter((p) => p.rules.some((r) => r.matches.some((m) => m.type === kind && m.value === tag)))

function countSourceRules(config: Config, source: GeoSource): number {
  if (typeof source.usedByCount === 'number' && Number.isFinite(source.usedByCount)) {
    return source.usedByCount
  }
  let total = 0
  for (const policy of config.policies) {
    for (const rule of policy.rules) {
      const matched = rule.matches.some((m) => {
        if (m.geoSource) return m.geoSource === source.id
        return m.type === source.kind && source.usedTags.includes(m.value)
      })
      if (matched) total += 1
    }
  }
  return total
}

export function GeoSources({
  config,
  compact = false,
  rulesPath = '/rules',
}: {
  config?: Config
  compact?: boolean
  rulesPath?: string
}) {
  const geo = useGeo()
  const canWrite = useCanWrite()
  const [selected, setSelected] = useState<{ input: GeoSourceInput; existing: boolean } | null>(null)
  const [updatingId, setUpdatingId] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [actionError, setActionError] = useState<string>()
  const [formError, setFormError] = useState<string>()

  const busy = updatingId !== null || saving
  const canManage = Boolean(api.saveGeoSource && api.deleteGeoSource)
  const canUpdate = Boolean(api.updateGeoSource)

  async function refreshAllCaches() {
    await Promise.all([refetch('geo'), refetch('config'), refetch('runtime'), refetch('revisions')])
  }

  function openEditor(source?: GeoSource) {
    setFormError(undefined)
    if (!source) {
      setSelected({ input: newSource(), existing: false })
      return
    }
    setSelected({
      existing: true,
      input: {
        id: source.id,
        name: source.name,
        repository: source.repository ?? '',
        asset: source.asset ?? '',
        auto: Boolean(source.auto),
        frequency: source.frequency ?? 24,
      },
    })
  }

  async function handleUpdate(id: string) {
    if (!api.updateGeoSource || busy || !canWrite) return
    setUpdatingId(id)
    setActionError(undefined)
    try {
      const res = await api.updateGeoSource(id)
      await refreshAllCaches()
      if (res && typeof res.failed === 'number' && res.failed > 0) {
        const updatedCount = res.updated ?? 0
        const unchangedCount = res.unchanged ?? 0
        const summary = id === '*'
          ? `Обновлено: ${updatedCount}${unchangedCount > 0 ? `, без изменений: ${unchangedCount}` : ''}, ошибок: ${res.failed}`
          : 'Источник не удалось обновить — подробности указаны в карточке'
        if (updatedCount > 0) {
          toast.warning('Геоданные обновлены частично', { description: summary })
        } else {
          toast.error('Не удалось обновить геоданные', { description: summary })
        }
      } else if (res && res.updated === 0 && (res.unchanged ?? 0) > 0 && !res.failed) {
        toast.info(id === '*' ? 'Все источники уже актуальны' : 'Источник уже актуален')
      } else {
        toast.success(id === '*' ? 'Источники геоданных обновлены' : 'Источник геоданных обновлён')
      }
    } catch (issue) {
      const message = issue instanceof Error ? issue.message : 'Не удалось обновить геоданные.'
      setActionError(message)
      toast.error('Ошибка обновления геоданных', { description: message })
    } finally {
      setUpdatingId(null)
    }
  }

  async function handleSave(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!selected || busy || !canWrite) return
    const data = new FormData(event.currentTarget)
    const command = (event.nativeEvent as SubmitEvent).submitter?.getAttribute('value')
    setSaving(true)
    setFormError(undefined)
    try {
      if (command === 'remove') {
        if (!api.deleteGeoSource) throw new Error('Удаление источников недоступно.')
        await api.deleteGeoSource(selected.input.id)
        toast.success('Источник геоданных удалён')
      } else {
        if (!api.saveGeoSource) throw new Error('Сохранение источников недоступно.')
        const next: GeoSourceInput = {
          id: selected.input.id,
          name: String(data.get('name') ?? '').trim(),
          repository: String(data.get('repository') ?? '').trim(),
          asset: String(data.get('asset') ?? '').trim(),
          frequency: Number(data.get('frequency')) || 24,
          auto: data.has('auto'),
        }
        await api.saveGeoSource(next)
        toast.success(selected.existing ? 'Настройки источника сохранены' : 'Источник геоданных добавлен')
      }
      setSelected(null)
      await refreshAllCaches()
    } catch (issue) {
      setFormError(issue instanceof Error ? issue.message : 'Не удалось сохранить источник.')
    } finally {
      setSaving(false)
    }
  }

  const headerActions = (
    <div className="flex flex-wrap items-center gap-2">
      {canUpdate && (
        <WriteButton
          size="sm"
          variant="outline"
          disabled={busy || !geo.data?.length}
          onClick={() => void handleUpdate('*')}
        >
          <RefreshCw className={cn(updatingId === '*' && 'animate-spin')} aria-hidden="true" />
          {updatingId === '*' ? 'Обновляем…' : 'Обновить все'}
        </WriteButton>
      )}
      {canManage && (
        <WriteButton size="sm" variant="outline" disabled={busy} onClick={() => openEditor()}>
          <Plus aria-hidden="true" /> Добавить источник
        </WriteButton>
      )}
    </div>
  )

  const body = (
    <div className="space-y-3">
      {compact && (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold">Источники GeoIP и GeoSite</h2>
          {headerActions}
        </div>
      )}

      {actionError && (
        <Notice tone="warn" title="Не удалось обновить геоданные">
          {actionError}
        </Notice>
      )}

      <Gate res={geo} skeleton={<SkeletonBlock rows={3} />}>
        {(list) =>
          list.length === 0 ? (
            <EmptyState
              title="Источников геоданных пока нет"
              action={
                canManage ? (
                  <WriteButton size="sm" variant="outline" disabled={busy} onClick={() => openEditor()}>
                    <Plus aria-hidden="true" /> Добавить источник
                  </WriteButton>
                ) : undefined
              }
            >
              Добавьте источник GitHub Releases с файлом geoip.dat или geosite.dat для правил по странам и категориям.
            </EmptyState>
          ) : (
            <div className="space-y-3">
              {list.map((source) => (
                <GeoSourceCard
                  key={source.id}
                  source={source}
                  config={config}
                  rulesPath={rulesPath}
                  busy={busy}
                  updating={updatingId === source.id || updatingId === '*'}
                  canEdit={canManage}
                  canRefresh={canUpdate}
                  onEdit={() => openEditor(source)}
                  onRefresh={() => void handleUpdate(source.id)}
                />
              ))}
            </div>
          )
        }
      </Gate>

      <Modal
        open={selected !== null}
        onClose={() => { if (!saving) setSelected(null) }}
        dismissible={!saving}
        title={selected?.existing ? 'Настройки источника' : 'Добавить источник геоданных'}
      >
        {selected && (
          <form key={selected.input.id} autoComplete="off" onSubmit={(event) => void handleSave(event)} className="space-y-3">
            <label className="block space-y-1 text-xs font-medium">
              <span>Название источника</span>
              <Input name="name" defaultValue={selected.input.name} required maxLength={100} disabled={saving} />
            </label>
            <label className="block space-y-1 text-xs font-medium">
              <span>Репозиторий GitHub</span>
              <Input
                type="url"
                name="repository"
                defaultValue={selected.input.repository}
                placeholder="https://github.com/owner/repo"
                required
                disabled={saving}
              />
            </label>
            <label className="block space-y-1 text-xs font-medium">
              <span>Файл релиза</span>
              <Input
                name="asset"
                defaultValue={selected.input.asset}
                placeholder="geoip.dat"
                required
                maxLength={120}
                disabled={saving}
              />
            </label>
            <label className="flex items-center gap-2 text-xs font-medium">
              <input type="checkbox" name="auto" defaultChecked={selected.input.auto} disabled={saving} />
              Обновлять автоматически
            </label>
            <label className="block space-y-1 text-xs font-medium">
              <span>Интервал обновления</span>
              <select
                name="frequency"
                defaultValue={selected.input.frequency}
                disabled={saving}
                className="block h-9 rounded-md border bg-background px-2 text-sm"
              >
                {PERIODS.map((hours) => (
                  <option key={hours} value={hours}>Каждые {hours} ч</option>
                ))}
              </select>
            </label>
            {formError && <p role="alert" className="text-xs text-bad">{formError}</p>}
            <div className="flex flex-wrap justify-end gap-2">
              {selected.existing && (
                <WriteButton
                  type="submit"
                  value="remove"
                  formNoValidate
                  variant="outline"
                  disabled={saving}
                  className="mr-auto text-bad"
                >
                  Удалить источник
                </WriteButton>
              )}
              <Button type="button" variant="outline" onClick={() => setSelected(null)} disabled={saving}>
                Отмена
              </Button>
              <WriteButton type="submit" disabled={saving}>
                {saving ? 'Сохраняем…' : 'Сохранить'}
              </WriteButton>
            </div>
          </form>
        )}
      </Modal>
    </div>
  )

  if (compact) return body

  return (
    <Section
      title="Геоданные"
      description="Источники GeoIP и GeoSite, актуальность локальных баз, расписание автообновления и использование в правилах."
      actions={headerActions}
    >
      {body}
    </Section>
  )
}

function GeoSourceCard({
  source,
  config,
  rulesPath,
  busy,
  updating,
  canEdit,
  canRefresh,
  onEdit,
  onRefresh,
}: {
  source: GeoSource
  config?: Config
  rulesPath: string
  busy: boolean
  updating: boolean
  canEdit: boolean
  canRefresh: boolean
  onEdit: () => void
  onRefresh: () => void
}) {
  const badge = GEO_STATUS[source.status] ?? GEO_STATUS.missing
  const repoLabel = formatRepo(source.repository)
  const scheduleLabel = source.auto && source.frequency ? `авто · каждые ${source.frequency} ч` : source.auto === false ? 'вручную' : null
  const updatedTime = isKnownTime(source.updatedAt) ? source.updatedAt : isKnownTime(source.lastCheck) ? source.lastCheck : undefined
  const nextTime = isKnownTime(source.nextUpdateAt) ? source.nextUpdateAt : undefined
  const usedRules = config ? countSourceRules(config, source) : (source.usedByCount ?? 0)
  const errorText = source.lastError ?? source.error

  return (
    <Panel className="space-y-3 p-3.5">
      <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-2">
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <StatusBadge tone="muted">{source.kind === 'geosite' ? 'GeoSite' : 'GeoIP'}</StatusBadge>
            <h3 className="text-[14px] font-semibold [overflow-wrap:anywhere]">{source.name}</h3>
            <StatusBadge tone={badge.tone} dashed={badge.dashed}>{badge.label}</StatusBadge>
          </div>
          {(repoLabel || source.asset || scheduleLabel) && (
            <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[12px] text-muted-foreground">
              {repoLabel && <Mono className="text-[11.5px] [overflow-wrap:anywhere]">{repoLabel}</Mono>}
              {source.asset && (
                <>
                  {repoLabel && <span aria-hidden="true">·</span>}
                  <Mono className="text-[11.5px] [overflow-wrap:anywhere]">{source.asset}</Mono>
                </>
              )}
              {scheduleLabel && (
                <>
                  {(repoLabel || source.asset) && <span aria-hidden="true">·</span>}
                  <span>{scheduleLabel}</span>
                </>
              )}
            </div>
          )}
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-1">
          {canEdit && (
            <WriteButton size="sm" variant="ghost" disabled={busy} onClick={onEdit}>
              <Pencil aria-hidden="true" /> Изменить
            </WriteButton>
          )}
          {canRefresh && (
            <WriteButton size="sm" variant="outline" disabled={busy} onClick={onRefresh}>
              <RefreshCw className={cn(updating && 'animate-spin')} aria-hidden="true" />
              {updating ? 'Обновляем…' : 'Обновить'}
            </WriteButton>
          )}
        </div>
      </div>

      <KV
        cols={2}
        items={[
          [
            'Версия',
            <span className="inline-flex flex-wrap items-center gap-1.5">
              <Mono>{source.version || '—'}</Mono>
              {source.lastDiff && (source.lastDiff.added > 0 || source.lastDiff.removed > 0) && (
                <span
                  title={`Было ${source.lastDiff.prevTotal.toLocaleString('ru-RU')}, стало ${source.lastDiff.total.toLocaleString('ru-RU')}`}
                  className="inline-flex items-center gap-1 rounded-full bg-muted px-1.5 py-0.5 font-mono text-[10.5px] font-medium tabular-nums"
                >
                  <span className="text-ok">+{source.lastDiff.added.toLocaleString('ru-RU')}</span>
                  <span className="text-muted-foreground">/</span>
                  <span className="text-bad">−{source.lastDiff.removed.toLocaleString('ru-RU')}</span>
                </span>
              )}
            </span>,
          ],
          ['Размер', <span className="tabular">{formatGeoSize(source)}</span>],
          ['Обновлено', updatedTime ? <TimeAgo at={updatedTime} /> : '—'],
          ['Следующее обновление', nextTime ? <TimeAgo at={nextTime} /> : (source.auto && source.frequency ? `Каждые ${source.frequency} ч` : 'Вручную')],
          ['Меток в базе', source.tags > 0 ? <span className="tabular">{source.tags.toLocaleString('ru-RU')}</span> : '—'],
          ['Используется', usedRules > 0 ? count(usedRules, ['правило', 'правила', 'правил']) : 'Не используется'],
        ]}
      />

      {config && source.usedTags.length > 0 && (
        <div className="flex flex-wrap items-center gap-1">
          <span className="mr-1 text-[11.5px] text-muted-foreground">Используемые метки:</span>
          {source.usedTags.map((tag) => {
            const users = geoUsers(config, source.kind, tag)
            return users.length ? (
              <a
                key={tag}
                href={href(rulesPath, { policy: users[0].id })}
                className="pressable inline-flex h-6 items-center gap-1 rounded-full bg-muted px-2 text-[12px] hover:bg-accent"
                title={users.map((p) => p.name).join(', ')}
              >
                {tag}
                <span className="text-[10.5px] text-muted-foreground">{users.length}</span>
              </a>
            ) : (
              <StatusBadge key={tag} tone="muted" dashed>
                {tag} · не используется
              </StatusBadge>
            )
          })}
        </div>
      )}

      {source.history && source.history.length > 0 && (
        <details className="group rounded-lg border border-border/80 bg-muted/20">
          <summary className="flex min-h-9 cursor-pointer list-none items-center justify-between gap-2 px-3 py-1.5 text-[12px] font-medium text-muted-foreground hover:text-foreground [&::-webkit-details-marker]:hidden">
            <span>История обновлений ({source.history.length})</span>
            <ChevronDown className="size-3.5 shrink-0 group-open:rotate-180" aria-hidden="true" />
          </summary>
          <ul className="divide-y divide-border/70 border-t border-border/80 px-3">
            {source.history.map((entry, idx) => {
              const outcomeBadge = entry.outcome === 'applied'
                ? { tone: 'ok' as Tone, label: 'Применено' }
                : entry.outcome === 'rolledBack'
                  ? { tone: 'warn' as Tone, label: 'Откат' }
                  : { tone: 'bad' as Tone, label: 'Ошибка' }
              return (
                <li key={`${entry.at}-${idx}`} className="flex flex-wrap items-center justify-between gap-2 py-2 text-[11.5px]">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <StatusBadge tone={outcomeBadge.tone} className="h-4.5 px-1.5 text-[10.5px]">
                        {outcomeBadge.label}
                      </StatusBadge>
                      {(entry.fromVersion || entry.toVersion) && (
                        <Mono className="text-[11px] text-foreground">
                          {entry.fromVersion ? `${entry.fromVersion} → ` : ''}{entry.toVersion ?? '—'}
                        </Mono>
                      )}
                      {entry.outcome === 'applied' && (entry.added > 0 || entry.removed > 0) && (
                        <span className="font-mono text-[10.5px] tabular-nums">
                          <span className="text-ok">+{entry.added}</span>
                          <span className="text-muted-foreground"> / </span>
                          <span className="text-bad">−{entry.removed}</span>
                        </span>
                      )}
                    </div>
                    {entry.error && <p className="text-[11px] text-bad">{entry.error}</p>}
                  </div>
                  <span className="tabular text-muted-foreground">
                    <TimeAgo at={entry.at} />
                  </span>
                </li>
              )
            })}
          </ul>
        </details>
      )}

      {errorText && (
        <Notice tone={source.status === 'failed' ? 'bad' : 'warn'} title="Ошибка обновления источника">
          {errorText}
        </Notice>
      )}
    </Panel>
  )
}

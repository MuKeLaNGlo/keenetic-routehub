import { useState } from 'react'
import { ChevronDown, HardDrive, Loader2, RefreshCw, Sparkles, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type {
  StorageCleanupRequest,
  StorageMount,
  StorageReclaimableBreakdown,
  SystemStorageReport,
} from '@/api/contract'
import { Mono, Segmented, TimeAgo, WriteButton } from '@/components/rh/controls'
import { Gate, Notice, Panel, Section, SkeletonBlock } from '@/components/rh/layout'
import { Modal } from '@/components/rh/sheet'
import { StatusBadge } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { bytes } from '@/lib/format'
import { cn } from '@/lib/utils'
import { publishSystemStorage, refetch, useCanWrite, useSystemStorage } from '@/state/resource'

type CleanupKey = 'allSafe' | 'rollback' | 'revisions' | 'logs' | 'temp' | 'backups' | 'xrayCore'

interface BreakdownRow {
  id: string
  label: string
  description: string
  hint?: string
  hintTone?: 'muted' | 'warn'
  extraBadge?: { label: string; tone: 'muted' | 'warn' | 'info' }
  bytes: number
  dotClass: string
  reclaimable: number
  reclaimLabel?: string
  actionLabel?: string
  cleanupKey?: CleanupKey
  cleanupReq?: StorageCleanupRequest
  confirmKind?: 'rollback' | 'managedXray'
}

interface StackedSegment {
  id: string
  label: string
  bytes: number
  colorClass: string
}

const INTERVAL_OPTIONS = [
  { value: '6', label: '6 ч' },
  { value: '12', label: '12 ч' },
  { value: '24', label: '24 ч' },
]

const READ_ONLY_REASON = 'Доступ только на чтение: этот ключ панели не может вносить изменения'

function formatFreed(freedBytes: number): string {
  if (freedBytes <= 0) return '0 МБ'
  if (freedBytes < 1024 * 1024) return bytes(freedBytes)
  return `${(freedBytes / (1024 * 1024)).toFixed(1)} МБ`
}

function formatShare(part: number, total: number): string {
  if (part <= 0 || total <= 0) return '0%'
  const pct = (part / total) * 100
  if (pct < 0.1) return '<0.1%'
  if (pct < 10) return `${pct.toFixed(1)}%`
  return `${Math.round(pct)}%`
}

function mountPercent(mount: StorageMount): number {
  if (!Number.isFinite(mount.totalBytes) || mount.totalBytes <= 0) return 0
  return Math.max(0, Math.min(100, Math.round((mount.usedBytes / mount.totalBytes) * 100)))
}

function formatRamMb(n: number): string {
  const mb = Math.max(0.1, n / (1024 * 1024))
  return mb >= 10 ? String(Math.round(mb)) : mb.toFixed(1)
}

function resolveReclaimable(data: SystemStorageReport): StorageReclaimableBreakdown {
  if (data.reclaimableByCategory) {
    return {
      ...data.reclaimableByCategory,
      xrayCoreBytes:
        data.reclaimableByCategory.xrayCoreBytes
        ?? (data.xrayCore?.managedRedundant ? data.xrayCore.managedArchiveBytes : 0),
    }
  }
  const backups = data.breakdown.backupsBytes ?? 0
  const xrayRedundant = data.xrayCore?.managedRedundant ? data.xrayCore.managedArchiveBytes : 0
  const fallbackSafe =
    data.safeReclaimableBytes
    ?? (data.breakdown.revisionsBytes + data.breakdown.logsBytes + data.breakdown.tempBytes + backups + xrayRedundant)
  const revisions = Math.max(0, fallbackSafe - data.breakdown.logsBytes - data.breakdown.tempBytes - backups - xrayRedundant)
  return {
    revisionsBytes: revisions,
    logsBytes: data.breakdown.logsBytes,
    tempBytes: data.breakdown.tempBytes,
    backupsBytes: backups,
    rollbackBytes: data.rollbackAvailable ? data.breakdown.rollbackBytes : 0,
    xrayCoreBytes: xrayRedundant,
  }
}

export function StorageCard({ compact = false }: { compact?: boolean }) {
  if (!api.getSystemStorage) return null
  return <StorageCardInner compact={compact} />
}

function StorageCardInner({ compact }: { compact: boolean }) {
  const res = useSystemStorage()

  const content = (
    <Gate res={res} skeleton={<SkeletonBlock rows={2} />}>
      {(data) => <StoragePanel data={data} compact={compact} onRefresh={res.refetch} refreshing={res.loading} />}
    </Gate>
  )

  if (compact) return content

  return (
    <Section
      title="Память и хранилище"
      description="Занятое место в хранилище и RAM, разбивка по компонентам и безопасная очистка."
    >
      {content}
    </Section>
  )
}

function StoragePanel({
  data,
  compact,
  onRefresh,
  refreshing,
}: {
  data: SystemStorageReport
  compact: boolean
  onRefresh: () => Promise<void>
  refreshing: boolean
}) {
  const canWrite = useCanWrite()
  const [cleaning, setCleaning] = useState<CleanupKey | null>(null)
  const [confirmRollback, setConfirmRollback] = useState(false)
  const [confirmManagedXray, setConfirmManagedXray] = useState(false)
  const [savingAuto, setSavingAuto] = useState(false)

  const installMount = data.mounts.find((m) => m.id === 'install') ?? data.mounts[0]
  const tmpMount = data.mounts.find((m) => m.id === 'tmp')
  const extraMounts = data.mounts.filter((m) => m !== installMount && m !== tmpMount)
  const backupsBytes = data.breakdown.backupsBytes ?? 0
  const knownFlashBytes =
    data.breakdown.xrayCoreBytes
    + data.breakdown.binaryBytes
    + data.breakdown.geoipBytes
    + data.breakdown.dnsBlocklistBytes
    + data.breakdown.rollbackBytes
    + data.breakdown.revisionsBytes
    + data.breakdown.logsBytes
    + backupsBytes
  const otherBytes =
    data.breakdown.otherBytes
    ?? (installMount ? Math.max(0, installMount.usedBytes - knownFlashBytes) : 0)

  const reclaimable = resolveReclaimable(data)
  const safeReclaimable =
    data.safeReclaimableBytes
    ?? (reclaimable.revisionsBytes + reclaimable.logsBytes + reclaimable.tempBytes + reclaimable.backupsBytes + (reclaimable.xrayCoreBytes ?? 0))

  const hasSeparateTmpMount = data.mounts.some((m) => m.id === 'tmp')
  const maintenanceBytes =
    data.breakdown.revisionsBytes
    + data.breakdown.logsBytes
    + (hasSeparateTmpMount ? 0 : data.breakdown.tempBytes)
    + backupsBytes

  const segments: StackedSegment[] = [
    { id: 'xray', label: 'Xray', bytes: data.breakdown.xrayCoreBytes, colorClass: 'bg-sky-500' },
    { id: 'binary', label: 'Бинарь', bytes: data.breakdown.binaryBytes, colorClass: 'bg-indigo-500' },
    { id: 'geoip', label: 'GeoIP', bytes: data.breakdown.geoipBytes, colorClass: 'bg-emerald-500' },
    { id: 'adblock', label: 'Adblock', bytes: data.breakdown.dnsBlocklistBytes, colorClass: 'bg-teal-500' },
    { id: 'rollback', label: 'Откат', bytes: data.breakdown.rollbackBytes, colorClass: 'bg-amber-500' },
    {
      id: 'maintenance',
      label: hasSeparateTmpMount ? 'Ревизии / логи / бэкапы' : 'Ревизии / логи / временные / бэкапы',
      bytes: maintenanceBytes,
      colorClass: 'bg-rose-500',
    },
    { id: 'other', label: 'Прочее на разделе', bytes: otherBytes, colorClass: 'bg-zinc-400 dark:bg-zinc-500' },
  ]

  const stackedTotal = segments.reduce((sum, seg) => sum + Math.max(0, seg.bytes), 0)
  const visibleSegments = segments.filter((seg) => seg.bytes > 0)

  const xrayCore = data.xrayCore
  const xrayVersionParts: string[] = []
  if (xrayCore?.systemVersion) xrayVersionParts.push(`системный v${xrayCore.systemVersion}`)
  if (xrayCore?.managedVersion) xrayVersionParts.push(`managed v${xrayCore.managedVersion}`)
  const xrayDescription = xrayVersionParts.length ? xrayVersionParts.join(' · ') : 'Ядро Xray'
  const xrayRedundant = Boolean(xrayCore?.managedRedundant)
  const xrayManagedActiveWithArchive = Boolean(xrayCore?.managedActive && xrayCore.managedArchiveBytes > 0)
  const xrayRamHint =
    xrayCore?.managedActive && xrayCore.managedTmpBytes > 0
      ? `занимает ~${formatRamMb(xrayCore.managedTmpBytes)} МБ в RAM /tmp`
      : undefined
  const xrayReclaimable = xrayRedundant
    ? (reclaimable.xrayCoreBytes || xrayCore?.managedArchiveBytes || 0)
    : xrayManagedActiveWithArchive
      ? (xrayCore?.managedArchiveBytes ?? 0)
      : 0

  const rows: BreakdownRow[] = [
    {
      id: 'xray',
      label: 'Xray',
      description: xrayDescription,
      hint: xrayRamHint,
      hintTone: 'warn',
      extraBadge: xrayRedundant ? { label: 'дублирует системный', tone: 'warn' } : undefined,
      bytes: data.breakdown.xrayCoreBytes,
      dotClass: 'bg-sky-500',
      reclaimable: xrayReclaimable,
      reclaimLabel: xrayRedundant ? 'мусор' : xrayManagedActiveWithArchive ? 'managed-архив' : undefined,
      actionLabel: xrayManagedActiveWithArchive ? 'Удалить' : 'Очистить',
      cleanupKey: xrayRedundant || xrayManagedActiveWithArchive ? 'xrayCore' : undefined,
      cleanupReq: xrayRedundant || xrayManagedActiveWithArchive ? { discardManagedXray: true } : undefined,
      confirmKind: xrayManagedActiveWithArchive ? 'managedXray' : undefined,
    },
    {
      id: 'binary',
      label: 'Бинарь',
      description: 'Бинарь RouteHub',
      bytes: data.breakdown.binaryBytes,
      dotClass: 'bg-indigo-500',
      reclaimable: 0,
    },
    {
      id: 'geoip',
      label: 'GeoIP',
      description: 'Базы GeoIP / GeoSite',
      bytes: data.breakdown.geoipBytes,
      dotClass: 'bg-emerald-500',
      reclaimable: 0,
    },
    {
      id: 'adblock',
      label: 'Adblock',
      description: 'Фильтр рекламы HaGeZi',
      bytes: data.breakdown.dnsBlocklistBytes,
      dotClass: 'bg-teal-500',
      reclaimable: 0,
    },
    {
      id: 'rollback',
      label: 'Копия отката',
      description: 'Резервная копия отката',
      bytes: data.breakdown.rollbackBytes,
      dotClass: 'bg-amber-500',
      reclaimable: data.rollbackAvailable ? reclaimable.rollbackBytes : 0,
      reclaimLabel: 'можно удалить',
      cleanupKey: 'rollback',
      cleanupReq: { discardRollback: true },
      confirmKind: 'rollback',
    },
    {
      id: 'revisions',
      label: 'Ревизии',
      description: 'Ревизии конфигурации',
      bytes: data.breakdown.revisionsBytes,
      dotClass: 'bg-rose-500',
      reclaimable: reclaimable.revisionsBytes,
      cleanupKey: 'revisions',
      cleanupReq: { pruneRevisions: true },
    },
    {
      id: 'logs',
      label: 'Логи',
      description: 'Журналы работы и ротированные логи',
      bytes: data.breakdown.logsBytes,
      dotClass: 'bg-rose-500',
      reclaimable: reclaimable.logsBytes,
      cleanupKey: 'logs',
      cleanupReq: { cleanLogs: true },
    },
    {
      id: 'temp',
      label: 'Временные',
      description: 'Временные файлы',
      bytes: data.breakdown.tempBytes,
      dotClass: 'bg-rose-500',
      reclaimable: reclaimable.tempBytes,
      cleanupKey: 'temp',
      cleanupReq: { cleanTemp: true },
    },
    {
      id: 'backups',
      label: 'Старые бэкапы',
      description: 'Архивные резервные копии',
      bytes: backupsBytes,
      dotClass: 'bg-rose-500',
      reclaimable: reclaimable.backupsBytes,
      cleanupKey: 'backups',
      cleanupReq: { cleanBackups: true },
    },
    {
      id: 'other',
      label: 'Прочее на разделе',
      description: 'Другие пакеты и файлы раздела',
      bytes: otherBytes,
      dotClass: 'bg-zinc-400 dark:bg-zinc-500',
      reclaimable: 0,
    },
  ]

  const busy = cleaning !== null
  const disabledByUpdate = data.updateBusy
  const rollbackDisabled = busy || disabledByUpdate || !data.rollbackAvailable
  const safeDisabled = busy || disabledByUpdate || safeReclaimable <= 0

  const safeReason = disabledByUpdate
    ? 'Очистка недоступна во время обновления RouteHub'
    : safeReclaimable <= 0
      ? 'Нет старых ревизий, логов, временных файлов и бэкапов для очистки'
      : busy
        ? 'Выполняется очистка'
        : undefined

  const runCleanup = async (kind: CleanupKey, req: StorageCleanupRequest) => {
    if (!api.cleanupSystemStorage || busy || disabledByUpdate) return
    setCleaning(kind)
    try {
      const result = await api.cleanupSystemStorage(req)
      publishSystemStorage(result.storage)
      void Promise.all([refetch('system-update'), refetch('revisions')])
      if (kind === 'rollback') setConfirmRollback(false)
      if (kind === 'xrayCore') setConfirmManagedXray(false)
      toast.success(
        result.freedBytes > 0
          ? `Очистка выполнена: освобождено ${formatFreed(result.freedBytes)}`
          : 'Очистка выполнена, освобождать нечего',
      )
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Нет ответа от роутера.'
      toast.error('Не удалось очистить хранилище', { description: message })
    } finally {
      setCleaning(null)
    }
  }

  const updateAutoCleanup = async (enabled: boolean, intervalHours: number) => {
    if (!api.updateStorageSettings || !canWrite || savingAuto) return
    setSavingAuto(true)
    try {
      const report = await api.updateStorageSettings({ enabled, intervalHours })
      publishSystemStorage(report)
      toast.success(
        enabled
          ? `Автоочистка включена (каждые ${intervalHours} ч)`
          : 'Автоочистка мусора отключена',
      )
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Нет ответа от роутера.'
      toast.error('Не удалось сохранить настройки автоочистки', { description: message })
    } finally {
      setSavingAuto(false)
    }
  }

  const auto = data.autoCleanup
  const intervalValue = auto ? String(auto.intervalHours) : '24'
  const intervalOptions = auto && !INTERVAL_OPTIONS.some((o) => o.value === intervalValue)
    ? [...INTERVAL_OPTIONS, { value: intervalValue, label: `${auto.intervalHours} ч` }]
    : INTERVAL_OPTIONS

  const visibleRows = rows.filter((row) => row.bytes > 0 || row.reclaimable > 0)
  const installPct = installMount ? mountPercent(installMount) : null
  const installTone = installPct == null ? 'muted' : installPct >= 90 ? 'bad' : installPct >= 75 ? 'warn' : 'ok'
  const installBarTone = installPct == null ? 'bg-info' : installPct >= 90 ? 'bg-bad' : installPct >= 75 ? 'bg-warn' : 'bg-info'
  const tmpPct = tmpMount ? mountPercent(tmpMount) : null
  const tmpHigh = tmpPct != null && tmpPct >= 75

  return (
    <Panel className={cn('space-y-4', compact ? 'p-3.5 sm:p-4' : 'p-4')}>
      {/* Row 1: Header + primary mount progress bar + slim /tmp note */}
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <HardDrive className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
            <h2 className="text-[15px] font-semibold">Хранилище</h2>
            {installPct != null && (
              <StatusBadge tone={installTone} className="tabular">{installPct}% занято</StatusBadge>
            )}
          </div>
          <Button
            type="button"
            variant="ghost"
            size="sm"
            disabled={refreshing || busy}
            onClick={() => void onRefresh()}
            aria-label="Обновить сведения о хранилище"
          >
            <RefreshCw className={cn('size-3.5', refreshing && 'animate-spin')} aria-hidden="true" />
            Обновить
          </Button>
        </div>

        {installMount && installPct != null && (
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-0.5 text-[12px]">
              <span className="flex min-w-0 items-center gap-1.5 font-medium text-foreground">
                <span className="[overflow-wrap:anywhere]">{installMount.label}</span>
                <Mono className="text-[11px] font-normal text-muted-foreground">{installMount.path}</Mono>
              </span>
              <span className="tabular text-muted-foreground">
                Занято {bytes(installMount.usedBytes)} из {bytes(installMount.totalBytes)} · свободно {bytes(installMount.availableBytes)}
              </span>
            </div>
            <div
              className="h-2 w-full overflow-hidden rounded-full bg-muted"
              role="progressbar"
              aria-valuenow={installPct}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label={`${installMount.label} (${installMount.path})`}
            >
              <div className={cn('h-full rounded-full transition-all', installBarTone)} style={{ width: `${installPct}%` }} />
            </div>
          </div>
        )}

        {tmpMount && tmpPct != null && (
          tmpHigh ? (
            <div className="space-y-1.5 rounded-lg border border-warn/40 bg-warn/10 px-3 py-2">
              <div className="flex flex-wrap items-baseline justify-between gap-2 text-[12px]">
                <span className="font-medium text-foreground">
                  {tmpMount.label} <Mono className="text-[11px] font-normal text-muted-foreground">{tmpMount.path}</Mono>
                </span>
                <span className={cn('tabular font-medium', tmpPct >= 90 ? 'text-bad' : 'text-warn')}>
                  {tmpPct}% · свободно {bytes(tmpMount.availableBytes)}
                </span>
              </div>
              <div
                className="h-1.5 w-full overflow-hidden rounded-full bg-muted"
                role="progressbar"
                aria-valuenow={tmpPct}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-label={`${tmpMount.label} (${tmpMount.path})`}
              >
                <div className={cn('h-full rounded-full transition-all', tmpPct >= 90 ? 'bg-bad' : 'bg-warn')} style={{ width: `${tmpPct}%` }} />
              </div>
            </div>
          ) : (
            <p className="tabular text-[12px] text-muted-foreground">
              {tmpMount.label} (<Mono className="text-[11.5px]">{tmpMount.path}</Mono>): занято {bytes(tmpMount.usedBytes)} из {bytes(tmpMount.totalBytes)} ({tmpPct}%)
            </p>
          )
        )}

        {extraMounts.map((mount) => {
          const pct = mountPercent(mount)
          return (
            <p key={mount.id} className="tabular text-[12px] text-muted-foreground">
              {mount.label} (<Mono className="text-[11.5px]">{mount.path}</Mono>): занято {bytes(mount.usedBytes)} из {bytes(mount.totalBytes)} ({pct}%)
            </p>
          )
        })}

        {disabledByUpdate && (
          <Notice tone="info" title="Идёт обновление RouteHub">
            Очистка хранилища временно заблокирована до завершения операции обновления.
          </Notice>
        )}
      </div>

      {/* Row 2: Single action strip (1-click cleanup + inline Auto-cleanup switch & interval) */}
      {(api.cleanupSystemStorage || auto) && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border/80 bg-muted/25 px-3.5 py-2.5">
          <div className="flex flex-wrap items-center gap-2">
            {api.cleanupSystemStorage && (
              safeReclaimable > 0 ? (
                <WriteButton
                  variant="default"
                  size="sm"
                  disabled={safeDisabled}
                  reason={safeReason}
                  onClick={() =>
                    void runCleanup(
                      'allSafe',
                      data.reclaimableByCategory !== undefined
                        ? { allSafe: true }
                        : { pruneRevisions: true, cleanLogs: true, cleanTemp: true },
                    )
                  }
                >
                  {cleaning === 'allSafe'
                    ? <Loader2 className="animate-spin" aria-hidden="true" />
                    : <Sparkles aria-hidden="true" />}
                  <span>
                    Очистить мусор · <span className="tabular">{bytes(safeReclaimable)}</span>
                  </span>
                </WriteButton>
              ) : (
                <StatusBadge tone="ok">Мусора нет</StatusBadge>
              )
            )}
          </div>

          {auto && (
            <div className="flex flex-wrap items-center gap-2.5">
              <div className="flex items-center gap-2">
                <span className="text-[12.5px] font-medium text-foreground">Автоочистка</span>
                {savingAuto && <Loader2 className="size-3.5 animate-spin text-muted-foreground" aria-hidden="true" />}
                {(() => {
                  const switchDisabled = !canWrite || savingAuto || !api.updateStorageSettings
                  const toggle = (
                    <Switch
                      checked={auto.enabled}
                      disabled={switchDisabled}
                      aria-label="Автоочистка мусора"
                      onCheckedChange={(checked) => void updateAutoCleanup(checked, auto.intervalHours)}
                    />
                  )
                  if (!canWrite) {
                    return (
                      <Tooltip>
                        <TooltipTrigger render={<span className="inline-flex" tabIndex={0} />}>{toggle}</TooltipTrigger>
                        <TooltipContent className="max-w-64">{READ_ONLY_REASON}</TooltipContent>
                      </Tooltip>
                    )
                  }
                  return toggle
                })()}
              </div>
              <Segmented
                size="sm"
                aria-label="Интервал автоочистки"
                value={intervalValue}
                onChange={(v) => {
                  const hours = Number(v)
                  if (Number.isFinite(hours) && hours !== auto.intervalHours) {
                    void updateAutoCleanup(auto.enabled, hours)
                  }
                }}
                options={intervalOptions.map((opt) => ({
                  ...opt,
                  disabled: !canWrite || savingAuto || !auto.enabled || !api.updateStorageSettings,
                  hint: !canWrite
                    ? READ_ONLY_REASON
                    : !auto.enabled
                      ? 'Включите автоочистку, чтобы выбрать интервал'
                      : undefined,
                }))}
              />
            </div>
          )}
        </div>
      )}

      {auto?.lastError && (
        <Notice tone="warn" title="Ошибка последней автоочистки">
          {auto.lastError}
        </Notice>
      )}

      {/* Row 3: Single collapsible details (closed by default) */}
      <details className="group rounded-xl border border-border/80 bg-card">
        <summary className="flex min-h-10 cursor-pointer list-none items-center justify-between gap-2 px-3.5 py-2 text-[13px] font-medium text-foreground hover:bg-surface-2 [&::-webkit-details-marker]:hidden">
          <span>Подробная разбивка и файлы</span>
          <span className="flex items-center gap-2 text-[12px] font-normal text-muted-foreground">
            {data.rollbackAvailable && data.breakdown.rollbackBytes > 0 && (
              <span className="hidden sm:inline">Копия отката {bytes(data.breakdown.rollbackBytes)}</span>
            )}
            <ChevronDown className="size-4 shrink-0 transition-transform group-open:rotate-180" aria-hidden="true" />
          </span>
        </summary>

        <div className="space-y-4 border-t border-border/80 p-3.5">
          {stackedTotal > 0 && (
            <div className="space-y-2">
              <div className="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-0.5 text-[12px]">
                <span className="font-medium text-foreground">
                  Занято по категориям{installMount ? ` (${installMount.path})` : ''}
                </span>
                <span className="tabular text-[11.5px] text-muted-foreground">
                  Учтено {bytes(stackedTotal)}
                </span>
              </div>
              <div
                className="flex h-2.5 w-full gap-0.5 overflow-hidden rounded-full bg-muted p-0.5"
                role="img"
                aria-label="Диаграмма занятого места по категориям"
              >
                {visibleSegments.map((seg) => {
                  const pct = (seg.bytes / stackedTotal) * 100
                  return (
                    <Tooltip key={seg.id}>
                      <TooltipTrigger
                        render={
                          <span
                            className={cn(
                              'h-full min-w-[3px] first:rounded-l-full last:rounded-r-full transition-all',
                              seg.colorClass,
                            )}
                            style={{ width: `${pct}%` }}
                          />
                        }
                      />
                      <TooltipContent>
                        <span className="font-medium">{seg.label}</span>
                        <span className="ml-1.5 tabular">
                          {bytes(seg.bytes)} ({formatShare(seg.bytes, stackedTotal)})
                        </span>
                      </TooltipContent>
                    </Tooltip>
                  )
                })}
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                {visibleSegments.map((seg) => (
                  <span key={seg.id} className="inline-flex items-center gap-1.5">
                    <span className={cn('size-2 shrink-0 rounded-full', seg.colorClass)} aria-hidden="true" />
                    <span>{seg.label}</span>
                    <span className="tabular text-foreground/80">{formatShare(seg.bytes, stackedTotal)}</span>
                  </span>
                ))}
              </div>
            </div>
          )}

          {visibleRows.length > 0 && (
            <ul className="divide-y divide-border/80 overflow-hidden rounded-lg border border-border/80 bg-background">
              {visibleRows.map((row) => {
                const share = formatShare(row.bytes, stackedTotal)
                const canCleanRow = Boolean(api.cleanupSystemStorage && row.cleanupKey && row.reclaimable > 0)
                const isRowCleaning = cleaning === row.cleanupKey
                const rowDisabled = busy || disabledByUpdate
                const rowReason = disabledByUpdate
                  ? 'Очистка недоступна во время обновления RouteHub'
                  : busy
                    ? 'Выполняется очистка'
                    : undefined
                return (
                  <li
                    key={row.id}
                    className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 px-3 py-2 text-[12.5px]"
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2.5">
                      <span className={cn('size-2.5 shrink-0 rounded-full', row.dotClass)} aria-hidden="true" />
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-medium text-foreground">{row.label}</span>
                          {row.reclaimable > 0 && (
                            <StatusBadge
                              tone={row.confirmKind ? 'warn' : 'muted'}
                              className="h-4.5 px-1.5 text-[10.5px]"
                            >
                              {row.reclaimLabel ?? 'мусор'}: {bytes(row.reclaimable)}
                            </StatusBadge>
                          )}
                          {row.extraBadge && (
                            <StatusBadge
                              tone={row.extraBadge.tone}
                              className="h-4.5 px-1.5 text-[10.5px]"
                            >
                              {row.extraBadge.label}
                            </StatusBadge>
                          )}
                        </div>
                        {row.description !== row.label && (
                          <div className="text-[11.5px] text-muted-foreground">{row.description}</div>
                        )}
                        {row.hint && (
                          <div className={cn('text-[11.5px]', row.hintTone === 'warn' ? 'text-warn' : 'text-muted-foreground')}>
                            {row.hint}
                          </div>
                        )}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2.5">
                      <div className="text-right tabular">
                        <span className="font-medium text-foreground">{bytes(row.bytes)}</span>
                        <span className="ml-1.5 text-[11.5px] text-muted-foreground">{share}</span>
                      </div>
                      {canCleanRow && row.cleanupKey && row.cleanupReq && (
                        <WriteButton
                          variant="outline"
                          size="xs"
                          disabled={rowDisabled}
                          reason={rowReason}
                          onClick={() => {
                            if (row.confirmKind === 'rollback') {
                              setConfirmRollback(true)
                            } else if (row.confirmKind === 'managedXray') {
                              setConfirmManagedXray(true)
                            } else {
                              void runCleanup(row.cleanupKey!, row.cleanupReq!)
                            }
                          }}
                        >
                          {isRowCleaning
                            ? <Loader2 className="animate-spin" aria-hidden="true" />
                            : <Trash2 aria-hidden="true" />}
                          {row.actionLabel ?? 'Очистить'}
                        </WriteButton>
                      )}
                    </div>
                  </li>
                )
              })}
            </ul>
          )}

          {auto && (
            <div className="space-y-1 border-t border-border/70 pt-2.5 text-[11.5px] text-muted-foreground">
              <p>
                Автоочистка безопасно удаляет старые ревизии, ротированные логи, осиротевшие временные файлы и бэкапы. Активная копия отката не удаляется автоматически.
              </p>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                <span>
                  Последняя проверка:{' '}
                  <span className="text-foreground/90">
                    {auto.lastRunAt ? <TimeAgo at={auto.lastRunAt} /> : 'ещё не запускалась'}
                  </span>
                </span>
                {auto.enabled && auto.nextRunAt && (
                  <span>
                    Следующая:{' '}
                    <span className="text-foreground/90">
                      <TimeAgo at={auto.nextRunAt} />
                    </span>
                  </span>
                )}
                <span className="tabular">
                  Освобождено всего:{' '}
                  <span className="font-medium text-foreground/90">{bytes(auto.totalFreedBytes)}</span>
                  {auto.lastFreedBytes > 0 && (
                    <span className="ml-1 text-muted-foreground">
                      (последний раз {bytes(auto.lastFreedBytes)})
                    </span>
                  )}
                </span>
              </div>
            </div>
          )}
        </div>
      </details>

      {/* Rollback delete confirmation modal */}
      <Modal
        open={confirmRollback}
        onClose={() => { if (!busy) setConfirmRollback(false) }}
        dismissible={!busy}
        title="Удалить копию отката?"
        footer={
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="outline" disabled={busy} onClick={() => setConfirmRollback(false)}>
              Отмена
            </Button>
            <WriteButton
              variant="destructive"
              disabled={rollbackDisabled}
              onClick={() => void runCleanup('rollback', { discardRollback: true })}
            >
              {cleaning === 'rollback' ? 'Удаляем…' : 'Удалить копию'}
            </WriteButton>
          </div>
        }
      >
        <p className="text-[13px] text-muted-foreground">
          Будет удалена резервная копия предыдущей версии RouteHub ({bytes(data.breakdown.rollbackBytes)}). После этого кнопка «Откатить» станет недоступна до следующего обновления.
        </p>
      </Modal>

      {/* Managed Xray delete confirmation modal */}
      <Modal
        open={confirmManagedXray}
        onClose={() => { if (!busy) setConfirmManagedXray(false) }}
        dismissible={!busy}
        title="Удалить архив xray-managed.gz?"
        footer={
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="outline" disabled={busy} onClick={() => setConfirmManagedXray(false)}>
              Отмена
            </Button>
            <WriteButton
              variant="destructive"
              disabled={busy || disabledByUpdate}
              onClick={() => void runCleanup('xrayCore', { discardManagedXray: true })}
            >
              {cleaning === 'xrayCore' ? 'Удаляем…' : 'Удалить архив'}
            </WriteButton>
          </div>
        }
      >
        <p className="text-[13px] leading-relaxed text-muted-foreground">
          Файл <Mono>xray-managed.gz</Mono> ({bytes(xrayCore?.managedArchiveBytes ?? 0)}) будет удалён из хранилища. При следующей перезагрузке RouteHub переключится на системный Xray
          {xrayCore?.systemVersion ? ` v${xrayCore.systemVersion}` : ''}, не прерывая текущее активное VPN-соединение.
        </p>
      </Modal>
    </Panel>
  )
}

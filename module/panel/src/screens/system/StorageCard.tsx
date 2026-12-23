import { useState } from 'react'
import { HardDrive, Loader2, RefreshCw, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { StorageCleanupRequest, StorageMount, SystemStorageReport } from '@/api/contract'
import { Mono, WriteButton } from '@/components/rh/controls'
import { Gate, Notice, Panel, Section, SkeletonBlock } from '@/components/rh/layout'
import { Modal } from '@/components/rh/sheet'
import { StatusBadge } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { bytes } from '@/lib/format'
import { cn } from '@/lib/utils'
import { publishSystemStorage, refetch, useSystemStorage } from '@/state/resource'

function formatFreedMib(freedBytes: number): string {
  if (freedBytes <= 0) return '0 МБ'
  if (freedBytes < 1024 * 1024) return bytes(freedBytes)
  return `${(freedBytes / (1024 * 1024)).toFixed(1)} МБ`
}

function mountPercent(mount: StorageMount): number {
  if (!Number.isFinite(mount.totalBytes) || mount.totalBytes <= 0) return 0
  return Math.max(0, Math.min(100, Math.round((mount.usedBytes / mount.totalBytes) * 100)))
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
  const [cleaning, setCleaning] = useState<'rollback' | 'safe' | null>(null)
  const [confirmRollback, setConfirmRollback] = useState(false)

  const breakdownItems: [string, number][] = [
    ['Бинарь', data.breakdown.binaryBytes],
    ['Откат', data.breakdown.rollbackBytes],
    ['GeoIP', data.breakdown.geoipBytes],
    ['Adblock', data.breakdown.dnsBlocklistBytes],
    ['Ревизии', data.breakdown.revisionsBytes],
    ['Xray', data.breakdown.xrayCoreBytes],
    ['Логи', data.breakdown.logsBytes],
    ['Временные', data.breakdown.tempBytes],
  ]

  const safeBytes = data.breakdown.revisionsBytes + data.breakdown.logsBytes + data.breakdown.tempBytes
  const safeReclaimable = data.safeReclaimableBytes ?? safeBytes
  const busy = cleaning !== null
  const disabledByUpdate = data.updateBusy
  const rollbackDisabled = busy || disabledByUpdate || !data.rollbackAvailable
  const safeDisabled = busy || disabledByUpdate || safeReclaimable <= 0

  const rollbackReason = disabledByUpdate
    ? 'Очистка недоступна во время обновления RouteHub'
    : !data.rollbackAvailable
      ? 'Копия для отката отсутствует'
      : busy
        ? 'Выполняется очистка'
        : undefined

  const safeReason = disabledByUpdate
    ? 'Очистка недоступна во время обновления RouteHub'
    : safeReclaimable <= 0
      ? 'Нет старых ревизий, логов и временных файлов для очистки'
      : busy
        ? 'Выполняется очистка'
        : undefined

  const runCleanup = async (kind: 'rollback' | 'safe', req: StorageCleanupRequest) => {
    if (!api.cleanupSystemStorage || busy || disabledByUpdate) return
    setCleaning(kind)
    try {
      const result = await api.cleanupSystemStorage(req)
      publishSystemStorage(result.storage)
      void Promise.all([refetch('system-update'), refetch('revisions')])
      if (kind === 'rollback') setConfirmRollback(false)
      toast.success(
        result.freedBytes > 0
          ? `Очистка выполнена: освобождено ${formatFreedMib(result.freedBytes)}`
          : 'Очистка выполнена, освобождать нечего',
      )
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Нет ответа от роутера.'
      toast.error('Не удалось очистить хранилище', { description: message })
    } finally {
      setCleaning(null)
    }
  }

  return (
    <Panel className={cn('space-y-4', compact ? 'p-3.5 sm:p-4' : 'p-4')}>
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <HardDrive className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
            <h2 className="text-[15px] font-semibold">Хранилище</h2>
            {data.reclaimableBytes > 0 && (
              <StatusBadge tone="muted">можно освободить {bytes(data.reclaimableBytes)}</StatusBadge>
            )}
          </div>
          <p className="text-[12px] text-muted-foreground">
            Разделы установки и временной памяти, разбивка файлов RouteHub.
          </p>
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

      {data.mounts.length > 0 && (
        <div className="grid gap-3 sm:grid-cols-2">
          {data.mounts.map((mount) => {
            const pct = mountPercent(mount)
            const barTone = pct >= 90 ? 'bg-bad' : pct >= 75 ? 'bg-warn' : 'bg-info'
            return (
              <div key={mount.id} className="space-y-1.5 rounded-lg bg-muted/45 px-3 py-2.5">
                <div className="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-0.5">
                  <div className="min-w-0 flex items-center gap-1.5">
                    <span className="text-[12.5px] font-medium [overflow-wrap:anywhere]">{mount.label}</span>
                    <Mono className="text-[11px] text-muted-foreground">{mount.path}</Mono>
                  </div>
                  <span className="tabular text-[11.5px] font-medium text-muted-foreground">{pct}%</span>
                </div>
                <div className="h-2 w-full overflow-hidden rounded-full bg-muted" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={`${mount.label} (${mount.path})`}>
                  <div className={cn('h-full rounded-full transition-all', barTone)} style={{ width: `${pct}%` }} />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-x-2 text-[11.5px] text-muted-foreground tabular">
                  <span>Занято {bytes(mount.usedBytes)} из {bytes(mount.totalBytes)}</span>
                  <span>Свободно {bytes(mount.availableBytes)}</span>
                </div>
              </div>
            )
          })}
        </div>
      )}

      <div className="space-y-1.5">
        <div className="text-[12px] font-medium text-muted-foreground">Разбивка данных RouteHub</div>
        <dl className="grid grid-cols-2 gap-2 sm:grid-cols-4">
          {breakdownItems.map(([label, size]) => (
            <div key={label} className="rounded-lg border border-border/80 bg-muted/25 px-2.5 py-2">
              <dt className="text-[11px] text-muted-foreground">{label}</dt>
              <dd className="mt-0.5 text-[12.5px] font-medium tabular">{bytes(size)}</dd>
            </div>
          ))}
        </dl>
      </div>

      {disabledByUpdate && (
        <Notice tone="info" title="Идёт обновление RouteHub">
          Очистка хранилища временно заблокирована до завершения операции обновления.
        </Notice>
      )}

      {api.cleanupSystemStorage && (
        <div className="flex flex-wrap items-center gap-2">
          <WriteButton
            variant="outline"
            size="sm"
            disabled={rollbackDisabled}
            reason={rollbackReason}
            onClick={() => setConfirmRollback(true)}
          >
            {cleaning === 'rollback' ? <Loader2 className="animate-spin" aria-hidden="true" /> : <Trash2 aria-hidden="true" />}
            Удалить копию отката
          </WriteButton>
          <WriteButton
            variant="outline"
            size="sm"
            disabled={safeDisabled}
            reason={safeReason}
            onClick={() => void runCleanup('safe', { pruneRevisions: true, cleanLogs: true, cleanTemp: true })}
          >
            {cleaning === 'safe' ? <Loader2 className="animate-spin" aria-hidden="true" /> : <Trash2 aria-hidden="true" />}
            Очистить старые ревизии и временные файлы
          </WriteButton>
        </div>
      )}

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
    </Panel>
  )
}

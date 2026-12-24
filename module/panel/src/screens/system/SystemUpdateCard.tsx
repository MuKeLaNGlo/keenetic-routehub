import { useEffect, useRef, useState, type ReactNode } from 'react'
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Download,
  ExternalLink,
  Loader2,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import { RequestError } from '@/api/http'
import type {
  SystemUpdateChannel,
  SystemUpdateHistoryEntry,
  SystemUpdateInstallMode,
  SystemUpdateState,
  SystemUpdateStatus,
} from '@/api/contract'
import { isDemo } from '@/api/mode'
import { Mono, Segmented, TimeAgo, WriteButton } from '@/components/rh/controls'
import { Gate, Notice, Panel, Section, SkeletonBlock } from '@/components/rh/layout'
import { Modal } from '@/components/rh/sheet'
import { StatusBadge, type Tone } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { bytes, count, dateTime } from '@/lib/format'
import { cn } from '@/lib/utils'
import { publishSystemUpdate, useSystemUpdate } from '@/state/resource'
import { href } from '@/state/router'

const GITHUB_RELEASES_BASE = 'https://github.com/MuKeLaNGlo/keenetic-routehub/releases/tag/'
const MAX_VISIBLE_NOTES = 5

function parseReleaseNotes(raw: string): string[] {
  const items: string[] = []
  for (const rawLine of raw.split(/\r?\n/)) {
    const line = rawLine.trim()
    if (!line) continue
    if (/^#+\s*/.test(line)) continue
    if (/^[-*_]{3,}$/.test(line)) continue
    const cleaned = line.replace(/^[-*•–—]\s+/, '').trim()
    if (cleaned) items.push(cleaned)
  }
  return items
}

function renderInlineBold(text: string): ReactNode {
  const parts: ReactNode[] = []
  const pattern = /\*\*([^*]+)\*\*/g
  let lastIndex = 0
  let match: RegExpExecArray | null
  let key = 0
  while ((match = pattern.exec(text)) !== null) {
    if (match.index > lastIndex) {
      parts.push(text.slice(lastIndex, match.index))
    }
    parts.push(
      <strong key={`b-${key++}`} className="font-medium text-foreground">
        {match[1]}
      </strong>,
    )
    lastIndex = pattern.lastIndex
  }
  if (lastIndex < text.length) {
    parts.push(text.slice(lastIndex))
  }
  return parts.length === 1 ? parts[0] : parts
}

const ACTIVE_STATES = new Set<SystemUpdateState>([
  'checking',
  'downloading',
  'verifying',
  'applying',
  'restarting',
  'verifying-restart',
])

const STATE_META: Record<SystemUpdateState, { tone: Tone; label: string; dashed?: boolean; spinning?: boolean }> = {
  idle: { tone: 'muted', label: 'Проверки не было', dashed: true },
  checking: { tone: 'info', label: 'Проверяется', spinning: true },
  available: { tone: 'info', label: 'Доступно обновление' },
  'up-to-date': { tone: 'ok', label: 'Актуальная версия' },
  downloading: { tone: 'info', label: 'Загрузка пакета', spinning: true },
  verifying: { tone: 'info', label: 'Проверка подписи и хеша', spinning: true },
  applying: { tone: 'info', label: 'Установка файлов', spinning: true },
  restarting: { tone: 'info', label: 'Перезапуск без разрыва VPN', spinning: true },
  'verifying-restart': { tone: 'info', label: 'Подтверждение запуска', spinning: true },
  succeeded: { tone: 'ok', label: 'Обновлено' },
  'rolled-back': { tone: 'warn', label: 'Автооткат' },
  failed: { tone: 'bad', label: 'Ошибка' },
}

const INSTALL_MODE_LABEL: Record<SystemUpdateInstallMode, string> = {
  entware: 'Entware /opt',
  'offline-storage': 'Внутренняя память',
  unsupported: 'Неподдерживаемая установка',
}

const CHANNEL_OPTIONS: { value: SystemUpdateChannel; label: string }[] = [
  { value: 'stable', label: 'Стабильный' },
  { value: 'prerelease', label: 'Предрелиз' },
]

const HISTORY_RESULT: Record<SystemUpdateHistoryEntry['result'], { tone: Tone; label: string }> = {
  ok: { tone: 'ok', label: 'успешно' },
  'rolled-back': { tone: 'warn', label: 'откат' },
  failed: { tone: 'bad', label: 'ошибка' },
}

const HISTORY_ACTION: Record<SystemUpdateHistoryEntry['action'], string> = {
  check: 'Проверка',
  apply: 'Обновление',
  rollback: 'Откат',
}

const RECONNECT_POLL_MS = 1500
const RECONNECT_TIMEOUT_MS = 90_000

const sleep = (ms: number) => new Promise<void>((resolve) => window.setTimeout(resolve, ms))

async function readDaemonStatus(): Promise<{ version: string; startedAt?: string }> {
  if (api.getDaemonStatus) return api.getDaemonStatus()
  const response = await fetch('/api/status', { cache: 'no-store', credentials: 'same-origin' })
  if (!response.ok) throw new Error(`HTTP ${response.status}`)
  return response.json() as Promise<{ version: string; startedAt?: string }>
}

export function SystemUpdateCard({ compact = false }: { compact?: boolean }) {
  const res = useSystemUpdate()

  const content = (
    <Gate res={res} skeleton={<SkeletonBlock rows={2} />}>
      {(data) => <SystemUpdatePanel data={data} compact={compact} refetch={res.refetch} />}
    </Gate>
  )

  if (compact) return content

  return (
    <Section
      title="Обновление RouteHub"
      description="Текущая версия, канал релизов, установка без разрыва VPN и откат."
    >
      {content}
    </Section>
  )
}

function SystemUpdatePanel({
  data,
  compact,
  refetch,
}: {
  data: SystemUpdateStatus
  compact: boolean
  refetch: () => Promise<void>
}) {
  const [channelOverride, setChannelOverride] = useState<SystemUpdateChannel | null>(null)
  const [notesExpanded, setNotesExpanded] = useState(false)
  const [confirmAction, setConfirmAction] = useState<'apply' | 'rollback' | null>(null)
  const [submitting, setSubmitting] = useState<'check' | 'apply' | 'rollback' | null>(null)
  const [reconnecting, setReconnecting] = useState<{
    action: 'apply' | 'rollback'
    targetVersion: string
  } | null>(null)
  const [reconnectError, setReconnectError] = useState<string | null>(null)

  const mountedRef = useRef(true)
  const runIdRef = useRef(0)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      runIdRef.current += 1
    }
  }, [])

  // If the page opened while an apply/rollback is already running on the daemon, poll until settled.
  useEffect(() => {
    if (!ACTIVE_STATES.has(data.state) || reconnecting || submitting) return
    const timer = window.setTimeout(() => {
      void refetch()
    }, RECONNECT_POLL_MS)
    return () => window.clearTimeout(timer)
  }, [data.state, data.lastOperation?.stage, reconnecting, submitting, refetch])

  const selectedChannel = channelOverride ?? data.channel
  const busy = submitting !== null || reconnecting !== null || ACTIVE_STATES.has(data.state)
  const stateMeta = reconnecting
    ? { tone: 'info' as const, label: 'Перезапуск RouteHub…', spinning: true, dashed: false }
    : STATE_META[data.state]

  const installLabel = data.installRoot
    ? `${INSTALL_MODE_LABEL[data.installMode]} (${data.installRoot})`
    : INSTALL_MODE_LABEL[data.installMode]

  const waitForRestart = async (
    action: 'apply' | 'rollback',
    targetVersion: string,
    beforeStartedAt: string | undefined,
  ) => {
    const runId = ++runIdRef.current
    const deadline = Date.now() + RECONNECT_TIMEOUT_MS
    setReconnecting({ action, targetVersion })
    setReconnectError(null)

    const isCancelled = () => !mountedRef.current || runIdRef.current !== runId

    try {
      const startedAtMs = Date.now()
      while (Date.now() < deadline) {
        await sleep(RECONNECT_POLL_MS)
        if (isCancelled()) return

        let daemonUp = false
        let restarted = false
        let statusVersion: string | undefined
        try {
          const status = await readDaemonStatus()
          if (isCancelled()) return
          daemonUp = true
          statusVersion = status.version
          restarted = status.version === targetVersion ||
            (Boolean(beforeStartedAt) && Boolean(status.startedAt) && status.startedAt !== beforeStartedAt)
        } catch {
          // Expected briefly while execve() replaces the process.
        }

        if (!restarted && !(daemonUp && Date.now() - startedAtMs >= 5000)) {
          continue
        }

        try {
          const latest = await api.getSystemUpdate()
          if (isCancelled()) return
          publishSystemUpdate(latest)

          if (ACTIVE_STATES.has(latest.state)) {
            continue
          }

          if (latest.state === 'rolled-back' || latest.state === 'failed') {
            const detail = latest.lastOperation?.error ?? latest.error ?? 'Операция завершилась с ошибкой.'
            toast.error(
              latest.state === 'rolled-back' ? 'Выполнен автоматический откат' : 'Обновление не удалось',
              { description: detail },
            )
            return
          }

          if (latest.currentVersion === targetVersion || latest.state === 'succeeded') {
            toast.success(
              action === 'apply'
                ? `RouteHub обновлён до ${targetVersion}`
                : `Выполнен откат RouteHub на ${targetVersion}`,
            )
            if (!isDemo) {
              window.setTimeout(() => {
                if (mountedRef.current) window.location.reload()
              }, 450)
            }
            return
          }
        } catch (error) {
          const unauthorized = error instanceof RequestError
            ? error.status === 401
            : typeof error === 'object' && error !== null && 'status' in error && (error as { status?: unknown }).status === 401
          if (restarted && statusVersion === targetVersion && unauthorized) {
            if (!isDemo) window.location.reload()
            return
          }
          // State file or HTTP listener may still be settling; continue polling within deadline.
        }
      }

      if (isCancelled()) return
      try {
        const fallback = await api.getSystemUpdate()
        if (!isCancelled()) publishSystemUpdate(fallback)
      } catch {
        /* ignore */
      }
      if (!isCancelled()) {
        setReconnectError('Роутер не подтвердил завершение перезапуска за 90 с. Проверьте состояние кнопкой «Проверить».')
      }
    } finally {
      if (!isCancelled()) {
        setReconnecting(null)
      }
    }
  }

  const handleCheck = async () => {
    if (busy) return
    setSubmitting('check')
    setReconnectError(null)
    try {
      const next = await api.checkSystemUpdate(selectedChannel)
      publishSystemUpdate(next)
      setChannelOverride(null)
      if (next.state === 'failed' && next.error) {
        toast.error('Не удалось проверить обновления', { description: next.error })
      } else if (next.available) {
        toast.info(`Доступно обновление RouteHub ${next.available.version}`)
      } else {
        toast.success('Установлена актуальная версия RouteHub')
      }
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Нет ответа от роутера.'
      toast.error('Проверка не выполнена', { description: message })
    } finally {
      if (mountedRef.current) setSubmitting(null)
    }
  }

  const handleApplyOrRollback = async (action: 'apply' | 'rollback') => {
    if (busy || !data.canApply) return
    setSubmitting(action)
    setReconnectError(null)

    let beforeStartedAt: string | undefined
    try {
      const currentStatus = await readDaemonStatus()
      beforeStartedAt = currentStatus.startedAt
    } catch {
      beforeStartedAt = undefined
    }

    try {
      const response = action === 'apply'
        ? await api.applySystemUpdate(data.available?.version, selectedChannel)
        : await api.rollbackSystemUpdate()
      publishSystemUpdate(response.status)
      setConfirmAction(null)
      setSubmitting(null)
      void waitForRestart(action, response.toVersion, beforeStartedAt)
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Нет ответа от роутера.'
      toast.error(action === 'apply' ? 'Обновление не запущено' : 'Откат не запущен', { description: message })
      if (mountedRef.current) setSubmitting(null)
    }
  }

  const available = data.available
  const rollbackTarget = data.rollback.available ? data.rollback.version : null
  const applyReason = !data.canApply
    ? (data.unsupportedReason ?? 'Установка недоступна для этого типа окружения')
    : busy
      ? 'Дождитесь завершения текущей операции'
      : undefined
  const rollbackReason = !data.canApply
    ? (data.unsupportedReason ?? 'Откат недоступен для этого типа окружения')
    : busy
      ? 'Дождитесь завершения текущей операции'
      : undefined

  return (
    <Panel className={cn('space-y-4', compact ? 'p-3.5 sm:p-4' : 'p-4')}>
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div className="min-w-0 space-y-0.5">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-[15px] font-semibold">RouteHub</h2>
            <span
              className="text-[12px] text-muted-foreground"
              title={`Архитектура: ${data.arch}`}
            >
              {installLabel}
            </span>
          </div>
          <div className="text-[12px] text-muted-foreground">
            {data.checkedAt ? (
              <>Проверено <TimeAgo at={data.checkedAt} /></>
            ) : (
              'Проверка обновлений ещё не запускалась'
            )}
          </div>
        </div>
        <StatusBadge
          tone={stateMeta.tone}
          dashed={stateMeta.dashed}
          icon={stateMeta.spinning ? <Loader2 className="animate-spin" aria-hidden="true" /> : undefined}
        >
          {stateMeta.label}
        </StatusBadge>
      </div>

      <div className="grid items-center gap-2 sm:grid-cols-[1fr_auto_1fr]">
        <div className="rounded-lg bg-muted/50 px-3 py-2">
          <div className="text-[11.5px] text-muted-foreground">Установлена сейчас</div>
          <Mono className="text-[13px] font-medium tabular-nums">{data.currentVersion}</Mono>
        </div>
        <ArrowRight className="hidden size-4 justify-self-center text-muted-foreground sm:block" aria-hidden="true" />
        <div className="rounded-lg bg-muted/50 px-3 py-2">
          <div className="text-[11.5px] text-muted-foreground">Доступная версия</div>
          <div className="flex flex-wrap items-center gap-2">
            <Mono className="text-[13px] font-medium tabular-nums">{available?.version ?? '—'}</Mono>
            {available?.channel === 'prerelease' && (
              <StatusBadge tone="draft" className="h-4.5 px-1.5 text-[10.5px]">prerelease</StatusBadge>
            )}
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg bg-muted/40 px-3 py-2">
        <div className="min-w-0">
          <div className="text-[12.5px] font-medium">Канал обновлений</div>
          <div className="text-[11.5px] text-muted-foreground">
            {channelOverride && channelOverride !== data.channel
              ? `Выбран канал «${channelOverride === 'stable' ? 'Стабильный' : 'Предрелиз'}» — нажмите «Проверить»`
              : selectedChannel === 'stable'
                ? 'Только стабильные релизы'
                : 'Стабильные и тестовые предрелизы'}
          </div>
        </div>
        <Segmented
          size="sm"
          aria-label="Канал обновлений RouteHub"
          value={selectedChannel}
          onChange={(next) => {
            if (!busy) setChannelOverride(next)
          }}
          options={CHANNEL_OPTIONS.map((option) => ({ ...option, disabled: busy }))}
        />
      </div>

      {!data.canApply && (
        <Notice tone="warn" title="Установка из панели недоступна">
          {data.unsupportedReason ?? 'Самообновление поддерживается только для установок Entware (/opt) и внутренней памяти (/storage/routehub/opt).'}
        </Notice>
      )}

      {data.state === 'rolled-back' && (
        <Notice tone="warn" title="Возвращена прежняя версия">
          {data.lastOperation?.error ?? data.error ?? 'Новый запуск не подтвердился.'} Сейчас работает <Mono>{data.currentVersion}</Mono>.
        </Notice>
      )}

      {(data.state === 'failed' || (data.error && data.state !== 'rolled-back')) && (
        <Notice tone="bad" title="Не удалось выполнить операцию">
          {data.error ?? data.lastOperation?.error ?? 'Проверьте подключение к интернету и повторите попытку.'}
        </Notice>
      )}

      {reconnectError && (
        <Notice tone="warn" title="Ожидание ответа истекло">
          {reconnectError}
        </Notice>
      )}

      {(reconnecting || (ACTIVE_STATES.has(data.state) && data.lastOperation)) && (
        <div className="flex items-start gap-2.5 rounded-lg bg-info/8 px-3 py-2.5 text-[12.5px] ring-1 ring-info/20 ring-inset">
          <Loader2 className="mt-0.5 size-4 shrink-0 animate-spin text-info" aria-hidden="true" />
          <div className="min-w-0 space-y-0.5">
            <div className="font-medium text-foreground">
              {reconnecting
                ? reconnecting.action === 'apply'
                  ? `Переключение на ${reconnecting.targetVersion} без разрыва VPN…`
                  : `Откат на ${reconnecting.targetVersion} без разрыва VPN…`
                : data.lastOperation?.message}
            </div>
            <div className="text-[12px] text-muted-foreground">
              Туннель Xray и активные соединения сохраняются. Панель автоматически обновится после подтверждения запуска.
            </div>
          </div>
        </div>
      )}

      {data.spaceWarning && data.spaceWarning.availableBytes < data.spaceWarning.requiredBytes && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warn/40 bg-warn/10 px-3 py-2 text-[12px]"
        >
          <span className="flex min-w-0 items-center gap-2 text-foreground">
            <AlertTriangle className="size-3.5 shrink-0 text-warn" aria-hidden="true" />
            <span className="min-w-0">
              Недостаточно места на <Mono className="text-[11.5px]">{data.spaceWarning.mount}</Mono>: свободно{' '}
              <span className="tabular font-medium">{bytes(data.spaceWarning.availableBytes)}</span>, нужно{' '}
              <span className="tabular font-medium">{bytes(data.spaceWarning.requiredBytes)}</span>.
            </span>
          </span>
          <a
            href={href(compact ? '/system-preview' : '/system', { tab: 'storage' })}
            className="shrink-0 font-medium text-foreground underline underline-offset-4 hover:text-primary"
          >
            Освободить место →
          </a>
        </div>
      )}

      {available && (() => {
        const noteItems = available.notes ? parseReleaseNotes(available.notes) : []
        const hasMoreNotes = noteItems.length > MAX_VISIBLE_NOTES
        const visibleNotes = notesExpanded ? noteItems : noteItems.slice(0, MAX_VISIBLE_NOTES)
        const releaseUrl = `${GITHUB_RELEASES_BASE}${encodeURIComponent(available.tag)}`
        return (
          <div className="space-y-2.5 rounded-lg border border-border bg-muted/25 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <Mono className="text-[13px] font-semibold">{available.tag}</Mono>
                <span className="text-[12px] text-muted-foreground">{dateTime(available.publishedAt)}</span>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-[11.5px] text-muted-foreground">
                <span className="tabular-nums">{bytes(available.size)}</span>
                <span className="inline-flex items-center gap-1 text-ok" title={`Контрольная сумма SHA-256: ${available.sha256}`}>
                  <ShieldCheck className="size-3.5" aria-hidden="true" />
                  <span>Проверено</span>
                </span>
              </div>
            </div>
            {noteItems.length > 0 && (
              <div className="space-y-1.5 border-t border-border/70 pt-2">
                <h3 className="text-[12px] font-semibold text-foreground">Что нового</h3>
                <ul className="space-y-1 text-[12.5px] leading-relaxed text-muted-foreground">
                  {visibleNotes.map((item, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span aria-hidden="true" className="mt-2 size-1 shrink-0 rounded-full bg-muted-foreground/70" />
                      <span className="min-w-0 [overflow-wrap:anywhere]">{renderInlineBold(item)}</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5 text-[12px]">
              {hasMoreNotes ? (
                <button
                  type="button"
                  onClick={() => setNotesExpanded((v) => !v)}
                  className="cursor-pointer font-medium text-foreground underline-offset-4 hover:underline"
                >
                  {notesExpanded ? 'Свернуть' : `Показать полностью (ещё ${noteItems.length - MAX_VISIBLE_NOTES})`}
                </button>
              ) : (
                <span />
              )}
              <a
                href={releaseUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-medium text-muted-foreground underline-offset-4 hover:text-foreground hover:underline"
              >
                Подробнее на GitHub
                <ExternalLink className="size-3" aria-hidden="true" />
              </a>
            </div>
          </div>
        )
      })()}

      <div className="flex flex-wrap items-center gap-2">
        <WriteButton
          variant="outline"
          disabled={busy}
          reason={busy ? 'Дождитесь завершения текущей операции' : undefined}
          onClick={() => void handleCheck()}
        >
          <RefreshCw className={cn(submitting === 'check' && 'animate-spin')} aria-hidden="true" />
          Проверить
        </WriteButton>

        {available && (
          <WriteButton
            disabled={!data.canApply || busy}
            reason={applyReason}
            onClick={() => setConfirmAction('apply')}
          >
            <Download aria-hidden="true" />
            Обновить до {available.version}
          </WriteButton>
        )}

        {rollbackTarget && (
          <WriteButton
            variant="outline"
            disabled={!data.canApply || busy}
            reason={rollbackReason}
            onClick={() => setConfirmAction('rollback')}
          >
            <RotateCcw aria-hidden="true" />
            Откатить на {rollbackTarget}
          </WriteButton>
        )}
      </div>

      {data.lastOperation?.status === 'succeeded' && data.state === 'succeeded' && !reconnecting && (
        <div className="flex items-center gap-2 text-[12px] text-ok">
          <CheckCircle2 className="size-3.5 shrink-0" aria-hidden="true" />
          <span>{data.lastOperation.message}</span>
        </div>
      )}

      {data.history.length > 0 && (
        <details className="rounded-lg border border-border px-3">
          <summary className="min-h-9 cursor-pointer py-2 text-[12.5px] font-medium">
            История обновлений ({count(data.history.length, ['запись', 'записи', 'записей'])})
          </summary>
          <ul className="divide-y border-t border-border">
            {data.history.map((entry, index) => {
              const badge = HISTORY_RESULT[entry.result]
              return (
                <li key={`${entry.at}-${index}`} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 py-2 text-[12px]">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">{HISTORY_ACTION[entry.action]}</span>
                      <Mono className="text-[11.5px] tabular-nums">{entry.from} → {entry.to}</Mono>
                    </div>
                    {entry.detail && <div className="text-[11.5px] text-muted-foreground">{entry.detail}</div>}
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[11.5px] text-muted-foreground tabular-nums">
                      <TimeAgo at={entry.at} /> · {dateTime(entry.at)}
                    </span>
                    <StatusBadge tone={badge.tone}>{badge.label}</StatusBadge>
                  </div>
                </li>
              )
            })}
          </ul>
        </details>
      )}

      <Modal
        open={confirmAction !== null}
        onClose={() => {
          if (!submitting) setConfirmAction(null)
        }}
        dismissible={!submitting}
        title={
          confirmAction === 'apply'
            ? `Обновить RouteHub до ${available?.version ?? ''}?`
            : `Откатить RouteHub на ${rollbackTarget ?? ''}?`
        }
        footer={
          <div className="flex flex-wrap justify-end gap-2">
            <Button variant="outline" disabled={submitting !== null} onClick={() => setConfirmAction(null)}>
              Отмена
            </Button>
            <WriteButton
              disabled={busy || !data.canApply || (confirmAction === 'apply' && !available) || (confirmAction === 'rollback' && !rollbackTarget)}
              onClick={() => {
                if (confirmAction) void handleApplyOrRollback(confirmAction)
              }}
            >
              {confirmAction === 'apply' ? 'Установить обновление' : 'Выполнить откат'}
            </WriteButton>
          </div>
        }
      >
        <div className="space-y-2.5 text-[13px] text-muted-foreground">
          {confirmAction === 'apply' ? (
            <>
              <p title="Бесшовная передача процесса (SIGUSR2) с проверкой SHA-256">
                RouteHub скачает пакет <Mono>{available?.filename}</Mono>, проверит целостность и выполнит бесшовный перезапуск без разрыва активных VPN-туннелей.
              </p>
              <p>
                Панель на 1–2 секунды потеряет связь и обновится автоматически. Если новый процесс не пройдёт проверку запуска, роутер сам вернёт <Mono>{data.currentVersion}</Mono>.
              </p>
            </>
          ) : (
            <p title="Бесшовная передача процесса (SIGUSR2)">
              Будут восстановлены сохранённые файлы версии <Mono>{rollbackTarget}</Mono>, после чего RouteHub выполнит бесшовный перезапуск. Панель обновится автоматически.
            </p>
          )}
        </div>
      </Modal>
    </Panel>
  )
}

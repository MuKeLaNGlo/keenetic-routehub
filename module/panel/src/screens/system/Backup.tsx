import { useRef, useState } from 'react'
import { toast } from 'sonner'
import { ChevronDown, Download, Eye, EyeOff, FileJson, FileUp, KeyRound, Lock, ShieldAlert, ShieldCheck, Upload, X } from 'lucide-react'
import { api, type Config, type EncryptedBackupRestoreResult } from '@/api'
import { saveConfigChange } from '@/state/live-config'
import { useCanWrite, useRuntime, useServerConfig, useTopology } from '@/state/resource'
import { Notice, Panel, Section } from '@/components/rh/layout'
import { StatusBadge, type Tone } from '@/components/rh/status'
import { SimpleSelect, WriteButton } from '@/components/rh/controls'
import { ReadOnlyHint } from '@/components/rh/coverage'
import { DetailSheet, Modal } from '@/components/rh/sheet'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { bytes, count } from '@/lib/format'
import { COLLECTION_LABEL, fieldLabels } from '@/lib/configDiff'
import {
  applyCopyToConfig,
  copyFileName,
  detectEncryptedBackup,
  downloadBlob,
  downloadJson,
  encryptedBackupFileName,
  exportCopy,
  inspectCopy,
  parseCopy,
  type CopyInspection,
  type EncryptedBackupEnvelopeMeta,
  type ParsedCopy,
} from './backupFile'

const OP: Record<CopyInspection['changes'][number]['op'], { tone: Tone; label: string }> = {
  add: { tone: 'ok', label: 'добавится' },
  change: { tone: 'info', label: 'изменится' },
  remove: { tone: 'bad', label: 'удалится' },
}

interface Candidate {
  fileName: string
  copy: ParsedCopy
  inspection: CopyInspection
  baseRevision: number
}

interface EncryptedCandidate {
  fileName: string
  backup: Record<string, unknown>
  meta: EncryptedBackupEnvelopeMeta
  baseRevision: number
}

export function Backup({ compact = false }: { compact?: boolean }) {
  const { data: server, refetch } = useServerConfig()
  const { refetch: refetchRuntime } = useRuntime()
  const canWrite = useCanWrite()
  const fileRef = useRef<HTMLInputElement>(null)
  const fileRequest = useRef(0)
  const [candidate, setCandidate] = useState<Candidate | null>(null)
  const [encryptedCandidate, setEncryptedCandidate] = useState<EncryptedCandidate | null>(null)
  const [exportModalOpen, setExportModalOpen] = useState(false)
  const [reading, setReading] = useState(false)
  const [fileError, setFileError] = useState<string | null>(null)
  const [restoring, setRestoring] = useState(false)
  const [restoreError, setRestoreError] = useState<string | null>(null)
  const [exported, setExported] = useState<{ bytes: number; masked: number } | null>(null)

  if (!server) return <div className="h-40 animate-pulse rounded-xl bg-card ring-1 ring-border" />
  const stale = !!candidate && candidate.baseRevision !== server.revision

  const exportNow = () => {
    const e = exportCopy(server)
    downloadJson(copyFileName(), e.text)
    setExported({ bytes: e.bytes, masked: e.masked })
    toast.success('Копия сохранена', { description: `Секреты замаскированы: ${count(e.masked, ['поле', 'поля', 'полей'])}` })
  }

  const previewCopy = (fileName: string, copy: ParsedCopy) => {
    setRestoreError(null)
    setCandidate({ fileName, copy, inspection: inspectCopy(copy.config, server, copy.meta, copy.maskedFields), baseRevision: server.revision })
  }

  const readFile = async (file: File | undefined) => {
    if (!file || restoring) return
    const request = ++fileRequest.current
    setReading(true)
    setFileError(null)
    setRestoreError(null)
    setCandidate(null)
    setEncryptedCandidate(null)
    try {
      const text = await file.text()
      if (request !== fileRequest.current) return
      const encrypted = detectEncryptedBackup(text)
      if (encrypted) {
        if (!api.restoreEncryptedBackup) {
          setFileError('Восстановление зашифрованных копий (.rhbackup) не поддерживается текущим демоном.')
          return
        }
        setEncryptedCandidate({
          fileName: file.name,
          backup: encrypted.raw,
          meta: encrypted.meta,
          baseRevision: server.revision,
        })
        return
      }
      const parsed: ParsedCopy | { error: string } = parseCopy(text)
      if ('error' in parsed) {
        setFileError(parsed.error)
        return
      }
      previewCopy(file.name, parsed)
    } catch (e) {
      if (request === fileRequest.current) setFileError((e as Error).message)
    } finally {
      if (request === fileRequest.current) setReading(false)
    }
  }

  const restore = async () => {
    if (!candidate || !canWrite || restoring || stale || candidate.inspection.problems.length || !candidate.inspection.changes.length) return
    setRestoring(true)
    setRestoreError(null)
    try {
      await saveConfigChange((config) => {
        if (config.revision !== candidate.baseRevision) throw new Error('Настройки изменились. Обновите предпросмотр копии.')
        applyCopyToConfig(config, candidate.copy.config)
      })
      setCandidate(null)
      toast.success('Настройки восстановлены из копии')
    } catch (error) {
      setRestoreError(error instanceof Error ? error.message : 'Повторите восстановление.')
      void refetch()
    } finally {
      setRestoring(false)
    }
  }

  const discard = () => { if (!restoring) setCandidate(null) }
  const preview = candidate && (
    <CopyPreview
      candidate={candidate}
      compact={compact}
      restoring={restoring}
      error={restoreError}
      stale={stale}
      onRefresh={() => previewCopy(candidate.fileName, candidate.copy)}
      onDiscard={discard}
      onRestore={() => void restore()}
    />
  )

  if (compact) {
    return (
      <div className="space-y-3.5">
        <input
          ref={fileRef}
          type="file"
          accept="application/json,.json,.rhbackup"
          className="sr-only"
          tabIndex={-1}
          aria-hidden="true"
          onChange={(event) => {
            const file = event.currentTarget.files?.[0]
            event.currentTarget.value = ''
            void readFile(file)
          }}
        />
        <div className="grid items-stretch gap-3 @min-[620px]:grid-cols-2">
          <Panel className="flex flex-col items-start gap-2.5 p-3.5">
            <h2 className="text-sm font-semibold">Скачать копию</h2>
            <p className="min-w-0 flex-1 text-[12.5px] text-muted-foreground">
              Копия сохранённой конфигурации r{server.revision}. Зашифрованный файл <span className="font-mono">.rhbackup</span> включает ключи VPN, DNS, параметры запуска и уведомления.
            </p>
            <div className="flex flex-wrap gap-2">
              {api.exportEncryptedBackup && (
                <WriteButton className="min-h-9" onClick={() => setExportModalOpen(true)}>
                  <ShieldCheck aria-hidden="true" /> Полная зашифрованная копия (.rhbackup)
                </WriteButton>
              )}
              <Button variant={api.exportEncryptedBackup ? 'outline' : 'default'} className="min-h-9" onClick={exportNow}>
                <Download aria-hidden="true" /> Скачать JSON
              </Button>
            </div>
            {exported && (
              <p className="text-[12px] text-muted-foreground" role="status">
                {bytes(exported.bytes)} · замаскировано {count(exported.masked, ['поле', 'поля', 'полей'])}.
              </p>
            )}
          </Panel>
          <Panel className="flex flex-col items-start gap-2.5 p-3.5">
            <h2 className="text-sm font-semibold">Восстановить из файла</h2>
            <p className="flex-1 text-[12.5px] text-muted-foreground">
              Поддерживаются зашифрованные копии <span className="font-mono">.rhbackup</span> и обычные <span className="font-mono">.json</span>. Перед применением показывается предпросмотр изменений.
            </p>
            <Button variant="outline" className="min-h-9" disabled={reading || restoring} onClick={() => fileRef.current?.click()}>
              <FileUp aria-hidden="true" /> {reading ? 'Читаем файл…' : 'Выбрать файл…'}
            </Button>
            {!canWrite && <ReadOnlyHint />}
          </Panel>
        </div>
        {api.exportBackup && <RouterBackup config={server} exportBackup={api.exportBackup.bind(api)} canWrite={canWrite} />}
        {fileError && <Notice tone="bad" title="Файл не принят">{fileError}</Notice>}
        <DetailSheet open={!!preview} title="Предпросмотр копии" width="lg" onClose={discard}>
          {preview}
        </DetailSheet>
        {api.exportEncryptedBackup && (
          <EncryptedExportModal
            open={exportModalOpen}
            onClose={() => setExportModalOpen(false)}
            canWrite={canWrite}
          />
        )}
        {encryptedCandidate && api.restoreEncryptedBackup && (
          <EncryptedRestoreModal
            candidate={encryptedCandidate}
            currentRevision={server.revision}
            canWrite={canWrite}
            onClose={() => setEncryptedCandidate(null)}
            onRestored={() => {
              setEncryptedCandidate(null)
              void refetch()
              void refetchRuntime()
            }}
          />
        )}
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <Section
        title="Экспорт копии"
        description="Полная конфигурация: политики, правила, профили, группы, DNS, Zapret, игровые пресеты и автозапуск. Зашифрованный файл (.rhbackup) сохраняет все секреты под паролем AES-256-GCM."
      >
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            {api.exportEncryptedBackup && (
              <WriteButton onClick={() => setExportModalOpen(true)}>
                <ShieldCheck /> Полная зашифрованная копия (.rhbackup)
              </WriteButton>
            )}
            <Button variant={api.exportEncryptedBackup ? 'outline' : 'default'} onClick={exportNow}>
              <Download /> Скачать копию (JSON)
            </Button>
            <span className="inline-flex items-center gap-1.5 text-[12px] text-muted-foreground">
              <Lock className="size-3" /> в JSON секреты маскируются
            </span>
            <ReadOnlyHint className="sm:ml-auto" />
          </div>
          {exported && (
            <p className="text-[12px] text-muted-foreground">
              Последний файл: {bytes(exported.bytes)} · замаскировано {count(exported.masked, ['поле', 'поля', 'полей'])}.
            </p>
          )}
        </div>
      </Section>

      {api.exportBackup && <RouterBackup config={server} exportBackup={api.exportBackup.bind(api)} canWrite={canWrite} />}

      <Section
        title="Восстановление из файла"
        description="Поддерживаются зашифрованные копии (.rhbackup) и JSON. Проверьте изменения в предпросмотре перед применением."
      >
        <div className="space-y-4">
          <input
            ref={fileRef}
            type="file"
            accept="application/json,.json,.rhbackup"
            className="sr-only"
            onChange={(event) => {
              const file = event.currentTarget.files?.[0]
              event.currentTarget.value = ''
              void readFile(file)
            }}
            aria-label="Файл копии конфигурации"
          />
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="outline" disabled={reading || restoring} onClick={() => fileRef.current?.click()}>
              <FileUp /> Выбрать файл…
            </Button>
            <span className="text-[12px] text-muted-foreground">.rhbackup (AES-256-GCM) или .json</span>
          </div>

          {fileError && (
            <Notice tone="bad" title="Файл не принят">
              {fileError}. Ничего не изменено.
            </Notice>
          )}

          {preview}
        </div>
      </Section>

      {api.exportEncryptedBackup && (
        <EncryptedExportModal
          open={exportModalOpen}
          onClose={() => setExportModalOpen(false)}
          canWrite={canWrite}
        />
      )}
      {encryptedCandidate && api.restoreEncryptedBackup && (
        <EncryptedRestoreModal
          candidate={encryptedCandidate}
          currentRevision={server.revision}
          canWrite={canWrite}
          onClose={() => setEncryptedCandidate(null)}
          onRestored={() => {
            setEncryptedCandidate(null)
            void refetch()
            void refetchRuntime()
          }}
        />
      )}
    </div>
  )
}

function SecretInput({
  id,
  label,
  value,
  onChange,
  placeholder,
  disabled,
  autoComplete = 'new-password',
}: {
  id: string
  label: string
  value: string
  onChange: (value: string) => void
  placeholder?: string
  disabled?: boolean
  autoComplete?: 'new-password' | 'current-password'
}) {
  const [visible, setVisible] = useState(false)
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>{label}</Label>
      <div className="relative">
        <Input
          id={id}
          type={visible ? 'text' : 'password'}
          autoComplete={autoComplete}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          placeholder={placeholder}
          disabled={disabled}
          className="h-9 pr-9"
        />
        <button
          type="button"
          disabled={disabled}
          onClick={() => setVisible((v) => !v)}
          aria-label={visible ? 'Скрыть пароль' : 'Показать пароль'}
          className="absolute inset-y-0 right-1 my-auto inline-flex size-7 items-center justify-center rounded-md text-muted-foreground hover:text-foreground"
        >
          {visible ? <EyeOff className="size-3.5" aria-hidden="true" /> : <Eye className="size-3.5" aria-hidden="true" />}
        </button>
      </div>
    </div>
  )
}

function EncryptedExportModal({
  open,
  onClose,
  canWrite,
}: {
  open: boolean
  onClose: () => void
  canWrite: boolean
}) {
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [includeDns, setIncludeDns] = useState(true)
  const [includeRuntime, setIncludeRuntime] = useState(true)
  const [includeAlerts, setIncludeAlerts] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const tooShort = password.length > 0 && password.length < 8
  const mismatch = confirm.length > 0 && password !== confirm
  const valid = password.length >= 8 && password === confirm

  const resetAndClose = () => {
    if (busy) return
    setPassword('')
    setConfirm('')
    setError(null)
    onClose()
  }

  const handleExport = async () => {
    if (!api.exportEncryptedBackup || !canWrite || !valid || busy) return
    setBusy(true)
    setError(null)
    try {
      const blob = await api.exportEncryptedBackup({
        password,
        includeDns,
        includeRuntime,
        includeAlerts,
      })
      downloadBlob(encryptedBackupFileName(), blob)
      toast.success('Зашифрованная копия (.rhbackup) сохранена')
      setPassword('')
      setConfirm('')
      onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Не удалось создать зашифрованную копию.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      open={open}
      onClose={resetAndClose}
      dismissible={!busy}
      title="Полная зашифрованная копия (.rhbackup)"
      description="Файл шифруется алгоритмом AES-256-GCM с защитой паролем."
      footer={
        <div className="flex justify-end gap-2">
          <Button variant="outline" disabled={busy} onClick={resetAndClose}>Отмена</Button>
          <WriteButton type="submit" form="encrypted-export-form" disabled={!canWrite || !valid || busy}>
            <Download aria-hidden="true" /> {busy ? 'Шифруем…' : 'Скачать .rhbackup'}
          </WriteButton>
        </div>
      }
    >
      <form
        id="encrypted-export-form"
        onSubmit={(event) => {
          event.preventDefault()
          void handleExport()
        }}
        className="space-y-4"
      >
        <Notice tone="info" icon={<KeyRound />} title="Что входит в копию">
          Полная конфигурация маршрутизации и ключи VPN-профилей, а также выбранные ниже разделы. Пароль и административный ключ веб-панели в файл не включаются.
        </Notice>

        <div className="space-y-3">
          <SecretInput
            id="enc-backup-password"
            label="Пароль шифрования (минимум 8 символов)"
            value={password}
            onChange={(v) => { setPassword(v); if (error) setError(null) }}
            placeholder="Введите надёжный пароль"
            disabled={busy}
          />
          {tooShort && <p className="text-[12px] text-bad">Минимум 8 символов.</p>}
          <SecretInput
            id="enc-backup-confirm"
            label="Подтверждение пароля"
            value={confirm}
            onChange={(v) => { setConfirm(v); if (error) setError(null) }}
            placeholder="Повторите пароль"
            disabled={busy}
          />
          {mismatch && <p className="text-[12px] text-bad">Пароли не совпадают.</p>}
        </div>

        <div className="space-y-2 rounded-xl border border-border bg-card p-3">
          <div className="text-[12.5px] font-medium">Дополнительные разделы</div>
          <label className="flex cursor-pointer items-center gap-2.5 text-[13px]">
            <Checkbox checked={includeDns} onCheckedChange={(v) => setIncludeDns(Boolean(v))} disabled={busy} />
            <span>Настройки DNS, списки и локальные записи</span>
          </label>
          <label className="flex cursor-pointer items-center gap-2.5 text-[13px]">
            <Checkbox checked={includeRuntime} onCheckedChange={(v) => setIncludeRuntime(Boolean(v))} disabled={busy} />
            <span>Автозапуск и сервисы (VPN, Zapret, автозапуск)</span>
          </label>
          <label className="flex cursor-pointer items-center gap-2.5 text-[13px]">
            <Checkbox checked={includeAlerts} onCheckedChange={(v) => setIncludeAlerts(Boolean(v))} disabled={busy} />
            <span>Настройки уведомлений (Telegram / Webhook)</span>
          </label>
        </div>

        {error && <Notice tone="bad" title="Ошибка экспорта">{error}</Notice>}
      </form>
    </Modal>
  )
}

function EncryptedRestoreModal({
  candidate,
  currentRevision,
  canWrite,
  onClose,
  onRestored,
}: {
  candidate: EncryptedCandidate
  currentRevision: number
  canWrite: boolean
  onClose: () => void
  onRestored: () => void
}) {
  const [password, setPassword] = useState('')
  const [preserveNetwork, setPreserveNetwork] = useState(true)
  const [preview, setPreview] = useState<EncryptedBackupRestoreResult | null>(null)
  const [previewRevision, setPreviewRevision] = useState<number>(currentRevision)
  const [checking, setChecking] = useState(false)
  const [restoring, setRestoring] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const stale = preview !== null && previewRevision !== currentRevision
  const blocked = Boolean(preview && (!preview.ok || (preview.errors?.length ?? 0) > 0))

  const runDryRun = async () => {
    if (!api.restoreEncryptedBackup || !password || checking || restoring) return
    setChecking(true)
    setError(null)
    try {
      const result = await api.restoreEncryptedBackup({
        backup: candidate.backup,
        password,
        dryRun: true,
        baseRevision: String(currentRevision),
        preserveNetwork,
      })
      setPreview(result)
      setPreviewRevision(currentRevision)
    } catch (err) {
      setPreview(null)
      setError(err instanceof Error ? err.message : 'Не удалось расшифровать файл резервной копии.')
    } finally {
      setChecking(false)
    }
  }

  const runRestore = async () => {
    if (!api.restoreEncryptedBackup || !canWrite || !preview || blocked || stale || restoring) return
    setRestoring(true)
    setError(null)
    try {
      const result = await api.restoreEncryptedBackup({
        backup: candidate.backup,
        password,
        dryRun: false,
        baseRevision: String(previewRevision),
        preserveNetwork,
      })
      if (!result.ok) {
        setError(result.errors?.join(' ') || 'Восстановление отклонено роутером.')
        return
      }
      toast.success('Зашифрованная резервная копия восстановлена')
      onRestored()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Не удалось восстановить резервную копию.')
    } finally {
      setRestoring(false)
    }
  }

  const diffLines: string[] = []
  if (preview?.diff) {
    const d = preview.diff
    if (d.profiles) {
      diffLines.push(`Профили VPN: ${d.profiles.before} → ${d.profiles.after}`)
    } else if (d.profilesAdded || d.profilesRemoved || d.profilesChanged) {
      diffLines.push(`Профили VPN: +${d.profilesAdded ?? 0} / −${d.profilesRemoved ?? 0} / ~${d.profilesChanged ?? 0}`)
    }
    if (d.rules) {
      diffLines.push(`Правила маршрутизации: ${d.rules.before} → ${d.rules.after}`)
    } else if (d.rulesBefore != null && d.rulesAfter != null) {
      diffLines.push(`Правила маршрутизации: ${d.rulesBefore} → ${d.rulesAfter}`)
    }
    if (d.devices) {
      diffLines.push(`Устройства: ${d.devices.before} → ${d.devices.after}`)
    } else if (d.devicesBefore != null && d.devicesAfter != null) {
      diffLines.push(`Устройства: ${d.devicesBefore} → ${d.devicesAfter}`)
    }
    if (d.exitGroups) {
      diffLines.push(`Группы выходов: ${d.exitGroups.before} → ${d.exitGroups.after}`)
    } else if (d.exitGroupsBefore != null && d.exitGroupsAfter != null) {
      diffLines.push(`Группы выходов: ${d.exitGroupsBefore} → ${d.exitGroupsAfter}`)
    }
    if (d.subscriptions) {
      diffLines.push(`Подписки: ${d.subscriptions.before} → ${d.subscriptions.after}`)
    }
    if (d.dnsChanged) diffLines.push('Настройки DNS будут обновлены')
    if (d.runtimeChanged) diffLines.push('Автозапуск и сервисы будут обновлены')
    if (d.alertsChanged) diffLines.push('Настройки уведомлений будут обновлены')
    if (d.networkPreserved) diffLines.push('Сетевые настройки роутера сохранены')
  }
  const summaryLines = preview?.diff?.summary ?? preview?.summary ?? []
  const createdAt = preview?.createdAt ?? preview?.exportedAt ?? candidate.meta.createdAt
  const appVersion = preview?.appVersion ?? preview?.routehubVersion ?? candidate.meta.appVersion

  return (
    <Modal
      open
      onClose={onClose}
      dismissible={!checking && !restoring}
      size="lg"
      title="Восстановление зашифрованной копии"
      description={candidate.fileName}
      footer={
        <div className="flex flex-wrap items-center justify-end gap-2">
          <Button variant="outline" disabled={checking || restoring} onClick={onClose}>Отмена</Button>
          {!preview || stale ? (
            <Button type="submit" form="encrypted-restore-form" disabled={!password || checking || restoring}>
              <KeyRound aria-hidden="true" /> {checking ? 'Расшифровываем…' : 'Проверить и расшифровать'}
            </Button>
          ) : (
            <WriteButton
              disabled={!canWrite || blocked || restoring}
              reason={blocked ? 'Есть ошибки проверки резервной копии' : undefined}
              onClick={() => void runRestore()}
            >
              <Upload aria-hidden="true" /> {restoring ? 'Восстанавливаем…' : 'Восстановить настройки'}
            </WriteButton>
          )}
        </div>
      }
    >
      <form
        id="encrypted-restore-form"
        onSubmit={(event) => {
          event.preventDefault()
          if (!preview || stale) void runDryRun()
        }}
        className="space-y-4"
      >
        <div className="flex flex-wrap items-center gap-2 text-[12px] text-muted-foreground">
          <StatusBadge tone="info">AES-256-GCM (.rhbackup)</StatusBadge>
          {candidate.meta.formatVersion != null && <span>Формат v{candidate.meta.formatVersion}</span>}
          {appVersion && <span>· RouteHub {appVersion}</span>}
          {createdAt && <span>· {new Date(createdAt).toLocaleString('ru-RU')}</span>}
        </div>

        <SecretInput
          id="enc-restore-password"
          label="Пароль от резервной копии"
          value={password}
          onChange={(v) => {
            setPassword(v)
            setPreview(null)
            if (error) setError(null)
          }}
          placeholder="Введите пароль шифрования"
          disabled={checking || restoring}
          autoComplete="current-password"
        />

        <label className="flex cursor-pointer items-start justify-between gap-3 rounded-xl border border-border bg-card px-3.5 py-2.5">
          <span className="min-w-0">
            <span className="block text-[13px] font-medium">Сохранить сетевые настройки роутера</span>
            <span className="block text-[12px] text-muted-foreground">
              Оставляет текущие интерфейсы LAN, адреса панели и сегменты этого роутера (рекомендуется при переносе на другой роутер).
            </span>
          </span>
          <Switch
            checked={preserveNetwork}
            disabled={checking || restoring}
            onCheckedChange={(checked) => {
              setPreserveNetwork(checked)
              setPreview(null)
            }}
          />
        </label>

        {error && <Notice tone="bad" title="Не удалось выполнить проверку">{error}</Notice>}

        {stale && (
          <Notice tone="warn" title="Конфигурация изменилась">
            Повторите проверку перед восстановлением.
          </Notice>
        )}

        {preview && (
          <div className="space-y-3 rounded-xl border border-border bg-card p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[13px] font-semibold">Предпросмотр восстановления</span>
              <div className="flex flex-wrap gap-1.5">
                {preview.included?.config !== false && <StatusBadge tone="ok">Конфигурация</StatusBadge>}
                {preview.included?.dns && <StatusBadge tone="info">DNS</StatusBadge>}
                {preview.included?.runtime && <StatusBadge tone="info">Автозапуск и сервисы</StatusBadge>}
                {preview.included?.alerts && <StatusBadge tone="info">Уведомления</StatusBadge>}
              </div>
            </div>

            {preview.errors && preview.errors.length > 0 && (
              <Notice tone="bad" title="Ошибки проверки">
                <ul className="list-disc space-y-1 pl-4">
                  {preview.errors.map((item) => <li key={item}>{item}</li>)}
                </ul>
              </Notice>
            )}

            {preview.warnings.map((w) => (
              <Notice key={w} tone="warn" icon={<ShieldAlert />}>
                {w}
              </Notice>
            ))}

            {diffLines.length > 0 && (
              <ul className="space-y-1 text-[12.5px] text-muted-foreground">
                {diffLines.map((line) => (
                  <li key={line}>• {line}</li>
                ))}
              </ul>
            )}

            {preview.changes && preview.changes.length > 0 ? (
              <div className="divide-y overflow-hidden rounded-lg ring-1 ring-border">
                {preview.changes.slice(0, 40).map((ch) => {
                  const op = OP[ch.op]
                  return (
                    <div key={`${ch.collection}/${ch.id}`} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 bg-background px-3 py-1.5 text-[12px]">
                      <div className="min-w-0 [overflow-wrap:anywhere]">
                        <span className="text-muted-foreground">{COLLECTION_LABEL[ch.collection]}</span>
                        <span className="mx-1.5 text-border">·</span>
                        <span className="font-medium">{ch.label}</span>
                      </div>
                      <StatusBadge tone={op.tone}>{op.label}</StatusBadge>
                    </div>
                  )
                })}
              </div>
            ) : summaryLines.length > 0 ? (
              <ul className="space-y-1 rounded-lg bg-muted/40 px-3 py-2 text-[12px] text-foreground/90">
                {summaryLines.map((line) => <li key={line}>{line}</li>)}
              </ul>
            ) : (
              <p className="text-[12.5px] text-muted-foreground">Предпросмотр успешно расшифрован и готов к восстановлению.</p>
            )}
          </div>
        )}
      </form>
    </Modal>
  )
}

function RouterBackup({ config, exportBackup, canWrite }: {
  config: Config
  exportBackup: NonNullable<typeof api.exportBackup>
  canWrite: boolean
}) {
  const topology = useTopology()
  const [device, setDevice] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const choices = config.devicePolicies.flatMap((policy) => {
    const device = topology.data?.devices.find(({ id }) => id === policy.deviceId)
    const mac = device?.mac || policy.deviceId
    return /^(?:[\da-f]{2}:){5}[\da-f]{2}$/i.test(mac)
      ? [{ value: mac, label: policy.alias || device?.hostname || mac }]
      : []
  })
  const activeDevice = choices.some((choice) => choice.value === device) ? device : ''

  const download = async (scope: 'rules' | 'configuration') => {
    if (busy || !canWrite) return
    setBusy(true)
    try {
      const contents = await exportBackup(scope, scope === 'rules' && activeDevice ? activeDevice : undefined)
      downloadJson(scope === 'configuration' ? 'routehub-config.json' : 'routehub-rules.json', await contents.text())
      setConfirm(false)
      toast.success('Файл скачан')
    } catch (error) {
      toast.error('Не удалось скачать файл', { description: error instanceof Error ? error.message : undefined })
    } finally {
      setBusy(false)
    }
  }

  return (
    <details className="group rounded-xl border border-border bg-card">
      <summary className="flex min-h-10 cursor-pointer list-none items-center justify-between gap-2 px-3.5 py-2 text-[13px] font-medium text-foreground hover:bg-surface-2 [&::-webkit-details-marker]:hidden">
        <span>Дополнительный экспорт (правила / открытый JSON)</span>
        <ChevronDown className="size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-180" aria-hidden="true" />
      </summary>
      <div className="space-y-3 border-t border-border p-3.5">
        <div className="flex flex-wrap items-center gap-2">
          <SimpleSelect
            className="w-full min-w-36 sm:w-auto"
            aria-label="Область экспорта правил"
            value={activeDevice}
            options={[{ value: '', label: 'Общие правила' }, ...choices]}
            onChange={setDevice}
            disabled={busy}
          />
          <WriteButton variant="outline" disabled={!canWrite || busy} onClick={() => void download('rules')}><Download /> Скачать правила</WriteButton>
          <WriteButton variant="outline" disabled={!canWrite || busy} onClick={() => setConfirm(true)}><Lock /> Скачать конфигурацию с ключами</WriteButton>
        </div>
      </div>
      <Modal
        open={confirm}
        onClose={() => setConfirm(false)}
        dismissible={!busy}
        title="Полная копия конфигурации"
        description="JSON содержит параметры подключения, пароли и приватные ключи VPN. Храните файл в защищённом месте."
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="outline" disabled={busy} onClick={() => setConfirm(false)}>Отмена</Button>
            <WriteButton disabled={!canWrite || busy} onClick={() => void download('configuration')}><Download /> {busy ? 'Готовим…' : 'Скачать JSON'}</WriteButton>
          </div>
        }
      >{null}</Modal>
    </details>
  )
}

function CopyPreview({ candidate, onDiscard, onRestore, onRefresh, compact, restoring, stale, error }: {
  candidate: Candidate
  onDiscard: () => void
  onRestore: () => void
  onRefresh: () => void
  compact: boolean
  restoring: boolean
  stale: boolean
  error: string | null
}) {
  const { copy, inspection, fileName } = candidate
  const blocked = inspection.problems.length > 0
  const shown = inspection.changes.slice(0, 60)
  const changeCount = count(inspection.changes.length, ['изменение', 'изменения', 'изменений'])
  const sameConfig = inspection.changes.length === 0

  return (
    <Panel tone={blocked ? 'bad' : undefined} className={compact ? 'space-y-3 bg-transparent ring-0' : 'space-y-4 p-4'}>
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div className="flex min-w-0 items-start gap-2.5">
          <FileJson className="mt-0.5 size-4 shrink-0 text-muted-foreground" />
          <div className="min-w-0">
            <div className="truncate text-[13.5px] font-medium">{fileName}</div>
            <div className="text-[12px] text-muted-foreground">
              Копия r{copy.config.revision}
              {copy.meta.exportedAt ? ` · ${new Date(copy.meta.exportedAt).toLocaleString('ru-RU')}` : ''}
              {copy.meta.formatVersion ? ` · формат ${copy.meta.formatVersion}` : ''}
            </div>
          </div>
        </div>
        {!compact && <Button variant="ghost" size="sm" disabled={restoring} onClick={onDiscard}>
          <X /> Закрыть
        </Button>}
      </div>

      {inspection.problems.length > 0 && (
        <Notice tone="bad" title="Копию нельзя восстановить">
          <ul className="list-disc space-y-1 pl-4">
            {inspection.problems.slice(0, 8).map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
          {inspection.problems.length > 8 && <p className="mt-1">И ещё {inspection.problems.length - 8}.</p>}
        </Notice>
      )}

      {inspection.warnings.map((w) => (
        <Notice key={w} tone="warn" icon={<ShieldAlert />}>
          {w}
        </Notice>
      ))}

      {stale && !restoring && (
        <Notice tone="warn" title="Настройки изменились" action={<Button variant="outline" size="sm" onClick={onRefresh}>Обновить предпросмотр</Button>}>
          Проверьте разницу с текущими настройками перед восстановлением.
        </Notice>
      )}

      <CopyChanges compact={compact} summary={changeCount} collapsed={!sameConfig}>
        {!compact && <div className="flex flex-wrap items-baseline justify-between gap-2">
          <span className="text-[12.5px] font-medium">Что изменится относительно текущей конфигурации</span>
          <span className="text-[11.5px] text-muted-foreground">{changeCount}</span>
        </div>}
        {sameConfig ? (
          <p className="rounded-lg border border-dashed px-3 py-2 text-[12.5px] text-muted-foreground">
            Копия совпадает с сохранённой конфигурацией.
          </p>
        ) : (
          <div className="divide-y overflow-hidden rounded-lg ring-1 ring-border">
            {shown.map((ch) => {
              const op = OP[ch.op]
              return (
                <div key={`${ch.collection}/${ch.id}`} className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 bg-card px-3 py-2 text-[12.5px]">
                  <div className="min-w-0 [overflow-wrap:anywhere]">
                    <span className="text-muted-foreground">{COLLECTION_LABEL[ch.collection]}</span>
                    <span className="mx-1.5 text-border">·</span>
                    <span className="font-medium">{ch.label}</span>
                    {ch.fields && ch.fields.length > 0 && (
                      <span className="ml-2 text-[11.5px] text-muted-foreground">
                        {fieldLabels(ch.fields).slice(0, 4).join(', ')}
                        {fieldLabels(ch.fields).length > 4 ? '…' : ''}
                      </span>
                    )}
                  </div>
                  <StatusBadge tone={op.tone}>{op.label}</StatusBadge>
                </div>
              )
            })}
          </div>
        )}
        {inspection.changes.length > shown.length && <p className="text-[11.5px] text-muted-foreground">Показаны первые {shown.length}.</p>}
      </CopyChanges>

      {error && <Notice tone="bad" title="Не удалось восстановить копию">{error}</Notice>}

      <div className="flex flex-wrap items-center gap-2 border-t pt-3">
        <WriteButton
          disabled={blocked || sameConfig || stale || restoring}
          reason={blocked ? 'Сначала исправьте проблемы в файле' : undefined}
          onClick={onRestore}
        >
          <Upload /> {restoring ? 'Восстанавливаем…' : 'Восстановить'}
        </WriteButton>
      </div>
    </Panel>
  )
}

function CopyChanges({ compact, collapsed, summary, children }: { compact: boolean; collapsed: boolean; summary: string; children: React.ReactNode }) {
  if (!compact || !collapsed) return <div className="space-y-2">{children}</div>
  return (
    <details className="rounded-xl border border-border bg-card px-3">
      <summary className="min-h-10 cursor-pointer rounded py-2.5 text-[13px] font-medium focus-visible:outline-2 focus-visible:outline-ring">{summary}</summary>
      <div className="space-y-2 pb-3">{children}</div>
    </details>
  )
}

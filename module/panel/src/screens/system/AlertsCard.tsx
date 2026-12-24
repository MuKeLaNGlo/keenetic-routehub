import { useCallback, useEffect, useState } from 'react'
import { Bell, Eye, EyeOff, Loader2, Save, Send, Trash2 } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { AlertEventsSettings, AlertSettings } from '@/api/contract'
import { SimpleSelect, WriteButton } from '@/components/rh/controls'
import { ReadOnlyHint } from '@/components/rh/coverage'
import { Notice, Panel, SkeletonBlock } from '@/components/rh/layout'
import { StatusBadge } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { useCanWrite } from '@/state/resource'

const COOLDOWN_OPTIONS = [
  { value: '60', label: '1 минута (60 с)' },
  { value: '300', label: '5 минут (300 с)' },
  { value: '900', label: '15 минут (900 с)' },
  { value: '1800', label: '30 минут (1800 с)' },
  { value: '3600', label: '1 час (3600 с)' },
]

const EVENT_ROWS: { key: keyof AlertEventsSettings; label: string; hint: string }[] = [
  { key: 'vpnDown', label: 'Падение VPN', hint: 'Активный профиль перестал отвечать на проверки.' },
  { key: 'vpnRecovered', label: 'Восстановление VPN', hint: 'Связь через VPN восстановилась после сбоя.' },
  { key: 'failover', label: 'Переключение резервного VPN', hint: 'Группа выходов переключилась на резервный профиль или вернулась на основной.' },
  { key: 'xrayCrash', label: 'Перезапуск Xray', hint: 'Ядро Xray аварийно завершилось и было перезапущено.' },
  { key: 'conntrackHigh', label: 'Много активных соединений', hint: 'Таблица соединений роутера заполнена выше порога.' },
  { key: 'tempHigh', label: 'Перегрев', hint: 'Температура процессора роутера превысила безопасный порог.' },
  { key: 'diskLow', label: 'Мало места на диске', hint: 'Свободного места в хранилище роутера осталось ниже безопасного порога.' },
  { key: 'geoUpdateFailed', label: 'Ошибка обновления geo-списков', hint: 'Не удалось загрузить или проверить обновление баз GeoIP / GeoSite.' },
  { key: 'updateAvailable', label: 'Новые обновления', hint: 'Найдена новая версия RouteHub в выбранном канале.' },
]

export function AlertsCard({ compact = false }: { compact?: boolean }) {
  const canWrite = useCanWrite()
  const [server, setServer] = useState<AlertSettings | null>(null)
  const [draft, setDraft] = useState<AlertSettings | null>(null)
  const [botTokenInput, setBotTokenInput] = useState('')
  const [clearBotToken, setClearBotToken] = useState(false)
  const [showBotToken, setShowBotToken] = useState(false)
  const [webhookSecretInput, setWebhookSecretInput] = useState('')
  const [clearWebhookSecret, setClearWebhookSecret] = useState(false)
  const [showWebhookSecret, setShowWebhookSecret] = useState(false)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    if (!api.getAlertSettings) {
      setLoading(false)
      return
    }
    setLoading(true)
    setError(null)
    try {
      const data = await api.getAlertSettings()
      setServer(data)
      setDraft(structuredClone(data))
      setBotTokenInput('')
      setClearBotToken(false)
      setWebhookSecretInput('')
      setClearWebhookSecret(false)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Не удалось загрузить настройки уведомлений.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  if (!api.getAlertSettings || !api.saveAlertSettings) {
    return (
      <Notice tone="info" title="Уведомления недоступны">
        Текущая версия демона RouteHub не поддерживает настройку уведомлений.
      </Notice>
    )
  }

  if (loading && !draft) return <SkeletonBlock rows={5} />

  if (!draft) {
    return (
      <Notice
        tone="warn"
        title="Не удалось загрузить настройки уведомлений"
        action={<Button variant="outline" size="sm" onClick={() => void load()}>Повторить</Button>}
      >
        {error}
      </Notice>
    )
  }

  const busy = saving || testing
  const editable = canWrite && !busy
  const dirty =
    JSON.stringify(draft) !== JSON.stringify(server)
    || botTokenInput.trim().length > 0
    || clearBotToken
    || webhookSecretInput.trim().length > 0
    || clearWebhookSecret

  const update = (fn: (next: AlertSettings) => void) => {
    setDraft((prev) => {
      if (!prev) return prev
      const next = structuredClone(prev)
      fn(next)
      return next
    })
  }

  const handleSave = async () => {
    if (!api.saveAlertSettings || !editable) return
    setSaving(true)
    setError(null)
    try {
      const payload: AlertSettings = {
        ...draft,
        telegram: {
          enabled: draft.telegram.enabled,
          chatId: draft.telegram.chatId.trim(),
          botTokenConfigured: draft.telegram.botTokenConfigured,
          ...(clearBotToken
            ? { botToken: '' }
            : botTokenInput.trim()
              ? { botToken: botTokenInput.trim() }
              : {}),
        },
        webhook: {
          enabled: draft.webhook.enabled,
          url: draft.webhook.url.trim(),
          secretConfigured: draft.webhook.secretConfigured,
          ...(clearWebhookSecret
            ? { secret: '' }
            : webhookSecretInput.trim()
              ? { secret: webhookSecretInput.trim() }
              : {}),
        },
      }
      const saved = await api.saveAlertSettings(payload)
      setServer(saved)
      setDraft(structuredClone(saved))
      setBotTokenInput('')
      setClearBotToken(false)
      setWebhookSecretInput('')
      setClearWebhookSecret(false)
      toast.success('Настройки уведомлений сохранены')
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Не удалось сохранить настройки уведомлений.'
      setError(message)
      toast.error('Ошибка сохранения уведомлений', { description: message })
    } finally {
      setSaving(false)
    }
  }

  const handleTest = async () => {
    if (!api.testAlertSettings || !editable) return
    setTesting(true)
    try {
      const result = await api.testAlertSettings()
      if (result.ok) {
        const parts: string[] = []
        if (result.telegram) parts.push(`Telegram: ${result.telegram.ok ? 'OK' : result.telegram.error ?? 'ошибка'}`)
        if (result.webhook) parts.push(`Webhook: ${result.webhook.ok ? 'OK' : result.webhook.error ?? 'ошибка'}`)
        toast.success(result.message ?? 'Тестовое уведомление отправлено', {
          description: parts.length ? parts.join(' · ') : undefined,
        })
      } else {
        const details = [
          result.message,
          result.telegram?.error ? `Telegram: ${result.telegram.error}` : undefined,
          result.webhook?.error ? `Webhook: ${result.webhook.error}` : undefined,
        ].filter(Boolean).join(' · ')
        toast.error('Тест уведомлений не прошёл', { description: details || undefined })
      }
    } catch (err) {
      toast.error('Не удалось отправить тест', {
        description: err instanceof Error ? err.message : String(err),
      })
    } finally {
      setTesting(false)
    }
  }

  const cooldownOptions = COOLDOWN_OPTIONS.some((o) => Number(o.value) === draft.cooldownSec)
    ? COOLDOWN_OPTIONS
    : [{ value: String(draft.cooldownSec), label: `${draft.cooldownSec} с` }, ...COOLDOWN_OPTIONS]

  return (
    <div className={compact ? 'space-y-3.5' : 'space-y-5'}>
      {error && (
        <Notice tone="bad" title="Ошибка уведомлений">
          {error}
        </Notice>
      )}

      {/* Master toggle + Cooldown */}
      <Panel className="space-y-3 p-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-0.5">
            <div className="flex items-center gap-2">
              <Bell className="size-4 text-muted-foreground" aria-hidden="true" />
              <h2 className="text-[14.5px] font-semibold">Уведомления о событиях</h2>
              <StatusBadge tone={draft.enabled ? 'ok' : 'muted'}>
                {draft.enabled ? 'Включены' : 'Выключены'}
              </StatusBadge>
            </div>
            <p className="text-[12.5px] text-muted-foreground">
              Отправка оповещений при сбоях VPN, переключении резервного профиля, перегреве и большом числе активных соединений.
            </p>
          </div>
          <Switch
            checked={draft.enabled}
            disabled={!editable}
            aria-label="Включить уведомления"
            onCheckedChange={(checked) => update((next) => { next.enabled = checked })}
          />
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3">
          <div className="min-w-0">
            <div className="text-[13px] font-medium">Пауза между повторами</div>
            <div className="text-[12px] text-muted-foreground">Защита от частых повторных уведомлений.</div>
          </div>
          <SimpleSelect
            aria-label="Пауза между повторами уведомлений"
            size="sm"
            className="min-w-[11rem] bg-card"
            value={String(draft.cooldownSec)}
            disabled={!editable}
            options={cooldownOptions}
            onChange={(value) => update((next) => { next.cooldownSec = Number(value) })}
          />
        </div>
      </Panel>

      {/* Channels: Telegram + Webhook (stacked vertically for balanced layout) */}
      <div className="space-y-3">
        <Panel className="space-y-3 p-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-[14px] font-semibold">Telegram</h3>
              <p className="text-[12px] text-muted-foreground">Отправка через Bot API напрямую с роутера.</p>
            </div>
            <Switch
              checked={draft.telegram.enabled}
              disabled={!editable}
              aria-label="Включить Telegram-уведомления"
              onCheckedChange={(checked) => update((next) => { next.telegram.enabled = checked })}
            />
          </div>

          {draft.telegram.enabled && (
            <div className="space-y-3 border-t border-border pt-3">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <Label htmlFor="alerts-tg-token">Токен бота (Bot Token)</Label>
                  {draft.telegram.botTokenConfigured && !clearBotToken && (
                    <div className="flex items-center gap-1">
                      <StatusBadge tone="ok" className="h-4.5 px-1.5 text-[10.5px]">Токен сохранён</StatusBadge>
                      <button
                        type="button"
                        disabled={!editable}
                        onClick={() => { setClearBotToken(true); setBotTokenInput('') }}
                        title="Очистить сохранённый токен"
                        aria-label="Очистить сохранённый токен"
                        className="inline-flex size-8 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-bad disabled:opacity-40"
                      >
                        <Trash2 className="size-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  )}
                  {clearBotToken && (
                    <StatusBadge tone="warn" className="h-4.5 px-1.5 text-[10.5px]">Будет очищен</StatusBadge>
                  )}
                </div>
                <div className="relative">
                  <Input
                    id="alerts-tg-token"
                    type={showBotToken ? 'text' : 'password'}
                    autoComplete="new-password"
                    spellCheck={false}
                    value={botTokenInput}
                    disabled={!editable}
                    placeholder={draft.telegram.botTokenConfigured && !clearBotToken ? 'Токен сохранён' : '123456:ABC-DEF…'}
                    onChange={(e) => {
                      setBotTokenInput(e.target.value)
                      if (clearBotToken) setClearBotToken(false)
                    }}
                    className="h-9 pr-10 font-mono text-[12.5px]"
                  />
                  <button
                    type="button"
                    disabled={!editable}
                    onClick={() => setShowBotToken((v) => !v)}
                    aria-label={showBotToken ? 'Скрыть токен' : 'Показать токен'}
                    className="absolute inset-y-0 right-0.5 my-auto inline-flex size-8 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
                  >
                    {showBotToken ? <EyeOff className="size-4" aria-hidden="true" /> : <Eye className="size-4" aria-hidden="true" />}
                  </button>
                </div>
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="alerts-tg-chat">ID чата (Chat ID)</Label>
                <Input
                  id="alerts-tg-chat"
                  value={draft.telegram.chatId}
                  disabled={!editable}
                  placeholder="-1001234567890 или 123456789"
                  spellCheck={false}
                  onChange={(e) => update((next) => { next.telegram.chatId = e.target.value })}
                  className="h-9 font-mono text-[12.5px]"
                />
              </div>
            </div>
          )}
        </Panel>

        <Panel className="space-y-3 p-4">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-[14px] font-semibold">Webhook</h3>
              <p className="text-[12px] text-muted-foreground">HTTP POST JSON на произвольный URL.</p>
            </div>
            <Switch
              checked={draft.webhook.enabled}
              disabled={!editable}
              aria-label="Включить Webhook-уведомления"
              onCheckedChange={(checked) => update((next) => { next.webhook.enabled = checked })}
            />
          </div>

          {draft.webhook.enabled && (
            <div className="space-y-3 border-t border-border pt-3">
              <div className="space-y-1.5">
                <Label htmlFor="alerts-wh-url">Адрес Webhook (URL)</Label>
                <Input
                  id="alerts-wh-url"
                  type="url"
                  value={draft.webhook.url}
                  disabled={!editable}
                  placeholder="https://hooks.example.com/routehub"
                  spellCheck={false}
                  onChange={(e) => update((next) => { next.webhook.url = e.target.value })}
                  className="h-9 font-mono text-[12.5px]"
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <Label htmlFor="alerts-wh-secret">Секрет подписи (опционально)</Label>
                  {draft.webhook.secretConfigured && !clearWebhookSecret && (
                    <div className="flex items-center gap-1">
                      <StatusBadge tone="ok" className="h-4.5 px-1.5 text-[10.5px]">Секрет сохранён</StatusBadge>
                      <button
                        type="button"
                        disabled={!editable}
                        onClick={() => { setClearWebhookSecret(true); setWebhookSecretInput('') }}
                        title="Очистить сохранённый секрет"
                        aria-label="Очистить сохранённый секрет"
                        className="inline-flex size-8 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-bad disabled:opacity-40"
                      >
                        <Trash2 className="size-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  )}
                  {clearWebhookSecret && (
                    <StatusBadge tone="warn" className="h-4.5 px-1.5 text-[10.5px]">Будет очищен</StatusBadge>
                  )}
                </div>
                <div className="relative">
                  <Input
                    id="alerts-wh-secret"
                    type={showWebhookSecret ? 'text' : 'password'}
                    autoComplete="new-password"
                    spellCheck={false}
                    value={webhookSecretInput}
                    disabled={!editable}
                    placeholder={draft.webhook.secretConfigured && !clearWebhookSecret ? 'Секрет сохранён' : 'Не задан'}
                    onChange={(e) => {
                      setWebhookSecretInput(e.target.value)
                      if (clearWebhookSecret) setClearWebhookSecret(false)
                    }}
                    className="h-9 pr-10 font-mono text-[12.5px]"
                  />
                  <button
                    type="button"
                    disabled={!editable}
                    onClick={() => setShowWebhookSecret((v) => !v)}
                    aria-label={showWebhookSecret ? 'Скрыть секрет' : 'Показать секрет'}
                    className="absolute inset-y-0 right-0.5 my-auto inline-flex size-8 items-center justify-center rounded-md text-muted-foreground hover:bg-muted hover:text-foreground"
                  >
                    {showWebhookSecret ? <EyeOff className="size-4" aria-hidden="true" /> : <Eye className="size-4" aria-hidden="true" />}
                  </button>
                </div>
              </div>
            </div>
          )}
        </Panel>
      </div>

      {/* Events */}
      <Panel className="overflow-hidden">
        <div className="border-b border-border px-4 py-3">
          <h3 className="text-[14px] font-semibold">События для отправки</h3>
        </div>
        <div className="divide-y divide-border">
          {EVENT_ROWS.map((row) => (
            <div key={row.key} className="flex items-start justify-between gap-4 px-4 py-2.5">
              <div className="min-w-0">
                <div className="text-[13px] font-medium">{row.label}</div>
                <p className="text-[12px] text-muted-foreground">{row.hint}</p>
              </div>
              <Switch
                checked={draft.events[row.key]}
                disabled={!editable}
                aria-label={row.label}
                onCheckedChange={(checked) => update((next) => { next.events[row.key] = checked })}
              />
            </div>
          ))}
        </div>
      </Panel>

      {/* Actions */}
      <div className="flex flex-wrap items-center gap-2">
        <WriteButton
          disabled={!dirty || busy}
          reason={!dirty ? 'Нет несохранённых изменений' : undefined}
          onClick={() => void handleSave()}
        >
          {saving ? <Loader2 className="animate-spin" aria-hidden="true" /> : <Save aria-hidden="true" />}
          {saving ? 'Сохраняем…' : 'Сохранить'}
        </WriteButton>
        {api.testAlertSettings && (
          <WriteButton
            variant="outline"
            disabled={busy || dirty}
            reason={dirty ? 'Сохраните изменения перед тестом' : undefined}
            onClick={() => void handleTest()}
          >
            {testing ? <Loader2 className="animate-spin" aria-hidden="true" /> : <Send aria-hidden="true" />}
            {testing ? 'Отправляем тест…' : 'Отправить тест'}
          </WriteButton>
        )}
        {dirty && api.testAlertSettings && (
          <span className="text-[12px] text-muted-foreground">Сохраните изменения перед тестом</span>
        )}
        {!canWrite && <ReadOnlyHint className="sm:ml-auto" />}
      </div>
    </div>
  )
}

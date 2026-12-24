import { useState, type FormEvent } from 'react'
import { Loader2 } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { Profile } from '@/api/contract'
import { ImportFiles } from '@/components/rh/import-files'
import { WriteButton } from '@/components/rh/controls'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { publishServerConfig, useServerConfig } from '@/state/resource'
import { ConnectionFields, readConnection } from './connection-fields'

export function ProfileConnection({ profile }: { profile: Profile }) {
  const [file, setFile] = useState<File>()
  const [text, setText] = useState('')
  const [manual, setManual] = useState(false)
  const [working, setWorking] = useState(false)
  const [error, setError] = useState<string>()
  const replace = api.replaceProfileConnection?.bind(api)
  if (!replace) return null

  async function update(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!replace || working) return
    const form = event.currentTarget
    setWorking(true)
    setError(undefined)
    try {
      if (file && file.size > 512 * 1024) throw new Error('Размер файла не должен превышать 512 КиБ.')
      const data = manual ? readConnection(form, 'replace') : { text: file ? '' : text }
      const [candidate, ...extra] = await api.previewProfileImport(data.text, {
        file: manual ? undefined : file,
        interface: data.interface,
      })
      if (!candidate || extra.length || candidate.status !== 'ok' || candidate.protocol !== profile.protocol) {
        throw new Error('Вставьте одну конфигурацию того же протокола.')
      }
      publishServerConfig(await replace(profile.id, candidate.key))
      form.reset()
      setText('')
      setFile(undefined)
      setManual(false)
      toast.success('Параметры подключения обновлены')
    } catch (issue) {
      setError(issue instanceof Error ? issue.message : 'Не удалось заменить конфигурацию.')
    } finally {
      setWorking(false)
    }
  }

  return (
    <form onSubmit={(event) => void update(event)} className="space-y-3">
      <p className="text-xs text-muted-foreground">Новая конфигурация заменит параметры профиля. Правила маршрутизации сохранят ссылки на этот профиль.</p>
      <label className="flex cursor-pointer items-center gap-2 text-xs font-medium">
        <Checkbox
          checked={manual}
          disabled={working}
          onCheckedChange={(checked) => {
            setManual(Boolean(checked))
            setError(undefined)
          }}
        />
        Ввести параметры вручную
      </label>
      {manual ? <ConnectionFields protocol={profile.protocol} prefix="replace" disabled={working} /> : <>
        <ImportFiles label="Выбрать файл конфигурации" accept=".json,.conf,.txt,.uri,.url,.wg,.awg,.yaml,.yml"
          files={file ? [file] : []} disabled={working} onChange={(files) => setFile(files[0])} />
        {!file && <Textarea aria-label="Новая конфигурация подключения" placeholder="Вставьте ссылку или конфигурацию"
          value={text} rows={3} disabled={working} onChange={(event) => setText(event.target.value)} spellCheck={false} />}
      </>}
      {error && <p role="alert" className="text-xs text-bad">{error}</p>}
      <WriteButton type="submit" size="sm" disabled={working || (!manual && !file && !text.trim())}>
        {working ? 'Проверяем и сохраняем…' : 'Заменить конфигурацию'}
      </WriteButton>
    </form>
  )
}

export function AwgParamsEditor({ profile }: { profile: Profile }) {
  const serverConfig = useServerConfig()
  const [mtuInput, setMtuInput] = useState(profile.awgMtu != null ? String(profile.awgMtu) : '')
  const [keepaliveInput, setKeepaliveInput] = useState(profile.awgKeepaliveSec != null ? String(profile.awgKeepaliveSec) : '')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (profile.protocol !== 'awg' || profile.adapter.engine !== 'awg-routehub' || !api.updateAwgParams) return null

  const parseField = (raw: string, min: number, max: number, label: string): { value: number | null; error?: string } => {
    const trimmed = raw.trim()
    if (!trimmed) return { value: null }
    if (!/^\d+$/.test(trimmed)) return { value: null, error: `${label}: введите целое число от ${min} до ${max}` }
    const num = Number(trimmed)
    if (!Number.isInteger(num) || num < min || num > max) {
      return { value: null, error: `${label}: допустимый диапазон ${min}–${max}` }
    }
    return { value: num }
  }

  const mtuParsed = parseField(mtuInput, 576, 1500, 'MTU')
  const keepaliveParsed = parseField(keepaliveInput, 0, 3600, 'Keepalive')
  const validationError = mtuParsed.error ?? keepaliveParsed.error ?? null
  const unchanged = mtuParsed.value === (profile.awgMtu ?? null) && keepaliveParsed.value === (profile.awgKeepaliveSec ?? null)

  async function handleSave(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!api.updateAwgParams || saving) return
    if (validationError) {
      setError(validationError)
      return
    }
    setSaving(true)
    setError(null)
    try {
      await api.updateAwgParams(profile.id, {
        mtu: mtuParsed.value,
        keepaliveSec: keepaliveParsed.value,
      })
      await serverConfig.refetch()
      toast.success('Параметры AWG сохранены')
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Не удалось сохранить параметры AWG.'
      setError(msg)
      toast.error(msg)
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={(event) => void handleSave(event)} className="space-y-3">
      <p className="text-xs text-muted-foreground">
        Тонкая настройка туннеля AmneziaWG. Оставьте поле пустым, чтобы использовать значение из исходного конфига.
      </p>
      <div className="grid gap-2.5 sm:grid-cols-2">
        <label className="grid gap-1 text-xs font-medium">
          <span>MTU (576–1500)</span>
          <Input
            type="number"
            min={576}
            max={1500}
            step={1}
            placeholder="По умолчанию (напр. 1280)"
            value={mtuInput}
            disabled={saving}
            aria-invalid={Boolean(mtuParsed.error) || undefined}
            onChange={(event) => {
              setMtuInput(event.target.value)
              setError(null)
            }}
            className="h-9 bg-background font-mono text-[13px]"
          />
        </label>
        <label className="grid gap-1 text-xs font-medium">
          <span>Keepalive, сек (0–3600)</span>
          <Input
            type="number"
            min={0}
            max={3600}
            step={1}
            placeholder="По умолчанию (напр. 25)"
            value={keepaliveInput}
            disabled={saving}
            aria-invalid={Boolean(keepaliveParsed.error) || undefined}
            onChange={(event) => {
              setKeepaliveInput(event.target.value)
              setError(null)
            }}
            className="h-9 bg-background font-mono text-[13px]"
          />
        </label>
      </div>
      {(error || validationError) && (
        <p role="alert" className="text-xs text-bad">{error ?? validationError}</p>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <WriteButton type="submit" size="sm" disabled={saving || Boolean(validationError) || unchanged}>
          {saving && <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />}
          {saving ? 'Сохраняем…' : 'Сохранить'}
        </WriteButton>
        {(mtuInput !== '' || keepaliveInput !== '') && (
          <Button
            type="button"
            size="sm"
            variant="ghost"
            disabled={saving}
            onClick={() => {
              setMtuInput('')
              setKeepaliveInput('')
              setError(null)
            }}
          >
            Сбросить к умолчанию
          </Button>
        )}
      </div>
    </form>
  )
}

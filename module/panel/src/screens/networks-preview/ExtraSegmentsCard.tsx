import { useCallback, useEffect, useRef, useState } from 'react'
import { Check, ChevronDown, Cpu, Loader2, Network, Plus, RefreshCw, Trash2, X } from 'lucide-react'
import { toast } from 'sonner'
import { api } from '@/api'
import type { ExtraLanSegment, TproxyProbe } from '@/api/contract'
import { Mono, TimeAgo, WriteButton } from '@/components/rh/controls'
import { Notice, Panel, SkeletonBlock } from '@/components/rh/layout'
import { StatusBadge } from '@/components/rh/status'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { useCanWrite, useCaps } from '@/state/resource'

const MAX_EXTRA_SEGMENTS = 8
const IFACE_RE = /^br[1-9][0-9]?$/

function parseIpv4(value: string): number | null {
  const parts = value.trim().split('.')
  if (parts.length !== 4) return null
  let acc = 0
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null
    const octet = Number(part)
    if (octet > 255) return null
    acc = ((acc << 8) | octet) >>> 0
  }
  return acc
}

function isPrivateIpv4(ip: number): boolean {
  const first = ip >>> 24
  const second = (ip >>> 16) & 0xff
  if (first === 10) return true
  if (first === 172 && second >= 16 && second <= 31) return true
  if (first === 192 && second === 168) return true
  return false
}

interface ParsedCidr {
  network: number
  broadcast: number
  mask: number
  prefix: number
}

function parsePrivateIpv4Cidr(value: string): { cidr: ParsedCidr } | { error: string } {
  const trimmed = value.trim()
  const slash = trimmed.indexOf('/')
  if (slash <= 0 || trimmed.indexOf('/', slash + 1) !== -1) {
    return { error: 'укажите корректную IPv4-подсеть в формате CIDR (например, 192.168.2.0/24).' }
  }
  const ipStr = trimmed.slice(0, slash)
  const prefixStr = trimmed.slice(slash + 1)
  if (!/^\d{1,2}$/.test(prefixStr)) {
    return { error: 'укажите маску подсети от /8 до /30 (например, 192.168.2.0/24).' }
  }
  const prefix = Number(prefixStr)
  const ip = parseIpv4(ipStr)
  if (ip === null || prefix < 8 || prefix > 30) {
    return { error: 'укажите корректную IPv4-подсеть с маской от /8 до /30 (например, 192.168.2.0/24).' }
  }
  const mask = (0xffffffff << (32 - prefix)) >>> 0
  const network = (ip & mask) >>> 0
  const broadcast = (network | (~mask >>> 0)) >>> 0
  if (ip !== network) {
    return { error: 'укажите адрес сети, а не хоста (например, 192.168.2.0/24 вместо 192.168.2.1/24).' }
  }
  if (!isPrivateIpv4(network) || !isPrivateIpv4(broadcast)) {
    return { error: 'подсеть должна находиться в частном диапазоне IPv4 (10.0.0.0/8, 172.16.0.0/12 или 192.168.0.0/16).' }
  }
  return { cidr: { network, broadcast, mask, prefix } }
}

function validateSegments(segments: ExtraLanSegment[]): string | null {
  if (segments.length > MAX_EXTRA_SEGMENTS) {
    return `Поддерживается не более ${MAX_EXTRA_SEGMENTS} дополнительных сегментов LAN.`
  }
  const seenIfaces = new Set<string>()
  const seenRouterIps = new Set<number>()
  const seenNets: { iface: string; cidr: ParsedCidr }[] = []
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i]
    const row = i + 1
    const iface = seg.iface.trim()
    if (!IFACE_RE.test(iface)) {
      return `Строка ${row}: интерфейс должен иметь вид br1…br99 и отличаться от основного моста br0.`
    }
    if (seenIfaces.has(iface)) return `Интерфейс «${iface}» указан более одного раза.`
    seenIfaces.add(iface)

    const parsedCidr = parsePrivateIpv4Cidr(seg.cidr)
    if ('error' in parsedCidr) return `Строка ${row} (${iface}): ${parsedCidr.error}`
    const { cidr } = parsedCidr

    const routerIp = parseIpv4(seg.routerIp)
    if (routerIp === null) {
      return `Строка ${row} (${iface}): укажите корректный IPv4-адрес роутера (например, 192.168.2.1).`
    }
    if ((routerIp & cidr.mask) >>> 0 !== cidr.network || routerIp === cidr.network || routerIp === cidr.broadcast) {
      return `Строка ${row} (${iface}): IP роутера должен быть хост-адресом строго внутри подсети ${seg.cidr.trim()} (не адрес сети и не broadcast).`
    }
    if (seenRouterIps.has(routerIp)) {
      return `Строка ${row} (${iface}): IP роутера ${seg.routerIp.trim()} уже используется в другом сегменте.`
    }
    seenRouterIps.add(routerIp)

    const overlap = seenNets.find(
      (other) => other.cidr.network <= cidr.broadcast && cidr.network <= other.cidr.broadcast,
    )
    if (overlap) {
      return `Строка ${row} (${iface}): подсеть пересекается с сегментом ${overlap.iface}.`
    }
    seenNets.push({ iface, cidr })
  }
  return null
}

function isKnownIso(iso?: string | null): iso is string {
  if (!iso || iso === '1970-01-01T00:00:00Z') return false
  const ms = Date.parse(iso)
  return Number.isFinite(ms) && ms > 0
}

interface SegmentRow extends ExtraLanSegment {
  _rowId: string
}

function stripRowIds(rows: SegmentRow[]): ExtraLanSegment[] {
  return rows.map(({ iface, cidr, routerIp, enabled }) => ({ iface, cidr, routerIp, enabled }))
}

export function ExtraSegmentsCard() {
  const { data: caps } = useCaps()
  const canWrite = useCanWrite()

  const showMultiSegment = caps?.features?.multiSegmentLan?.available !== false
  const hasLanModeSwitcher = Boolean(api.getLanMode) && caps?.features?.lanModeSwitch?.available !== false
  const showTproxy = !hasLanModeSwitcher && caps?.features?.tproxyProbe?.available !== false

  const nextRowIdRef = useRef(1)
  const attachRowIds = useCallback(
    (list: ExtraLanSegment[]): SegmentRow[] =>
      list.map((item) => ({ ...item, _rowId: `seg-${nextRowIdRef.current++}` })),
    [],
  )

  const [savedSegments, setSavedSegments] = useState<ExtraLanSegment[]>([])
  const [segments, setSegments] = useState<SegmentRow[]>([])
  const [tproxy, setTproxy] = useState<TproxyProbe | null>(null)
  const [loading, setLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const [probing, setProbing] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(async () => {
    if (!api.getExtraSegments) return
    setLoading(true)
    setError(null)
    try {
      const response = await api.getExtraSegments()
      const list = response.segments ?? []
      setSavedSegments(list)
      setSegments(attachRowIds(list))
      setTproxy(response.tproxy ?? null)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Не удалось загрузить данные о дополнительных сегментах и TPROXY.')
    } finally {
      setLoading(false)
    }
  }, [attachRowIds])

  useEffect(() => {
    if (!showMultiSegment && !showTproxy) return
    void load()
  }, [showMultiSegment, showTproxy, load])

  if (!api.getExtraSegments || (!showMultiSegment && !showTproxy)) return null

  const dirty = JSON.stringify(stripRowIds(segments)) !== JSON.stringify(savedSegments)
  const validationError = validateSegments(segments)

  const updateRow = (rowId: string, patch: Partial<ExtraLanSegment>) => {
    setSegments((prev) => prev.map((item) => (item._rowId === rowId ? { ...item, ...patch } : item)))
  }

  const addRow = () => {
    if (segments.length >= MAX_EXTRA_SEGMENTS) return
    const usedNums = new Set(
      segments
        .map((s) => s.iface.match(/^br([1-9][0-9]?)$/)?.[1])
        .filter(Boolean)
        .map(Number),
    )
    let nextNum = 2
    while (usedNums.has(nextNum) && nextNum < 99) nextNum += 1
    setSegments((prev) => [
      ...prev,
      {
        _rowId: `seg-${nextRowIdRef.current++}`,
        iface: `br${nextNum}`,
        cidr: `192.168.${nextNum}.0/24`,
        routerIp: `192.168.${nextNum}.1`,
        enabled: true,
      },
    ])
  }

  const removeRow = (rowId: string) => {
    setSegments((prev) => prev.filter((item) => item._rowId !== rowId))
  }

  const handleSave = async () => {
    if (!api.saveExtraSegments || saving || !canWrite) return
    const normalized = segments.map((s) => ({
      iface: s.iface.trim(),
      cidr: s.cidr.trim(),
      routerIp: s.routerIp.trim(),
      enabled: Boolean(s.enabled),
    }))
    const issue = validateSegments(normalized)
    if (issue) {
      toast.error(issue)
      return
    }
    setSaving(true)
    try {
      const response = await api.saveExtraSegments(normalized)
      setSavedSegments(response.segments)
      setSegments(attachRowIds(response.segments))
      if (response.tproxy) setTproxy(response.tproxy)
      toast.success('Дополнительные сегменты LAN сохранены')
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Не удалось сохранить дополнительные сегменты.')
    } finally {
      setSaving(false)
    }
  }

  const handleProbeTproxy = async () => {
    if (!api.probeTproxy || probing || !canWrite) return
    setProbing(true)
    try {
      const result = await api.probeTproxy()
      setTproxy(result)
      if (result.supported) {
        toast.success('TPROXY поддерживается ядром')
      } else {
        toast.warning('TPROXY недоступен в текущем ядре', { description: result.detail })
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Не удалось проверить поддержку TPROXY.')
    } finally {
      setProbing(false)
    }
  }

  return (
    <div className="mt-5 space-y-3.5">
      {error && (
        <Notice
          tone="warn"
          title="Не удалось загрузить дополнительные параметры сети"
          action={<Button type="button" size="sm" variant="outline" onClick={() => void load()}>Повторить</Button>}
        >
          {error}
        </Notice>
      )}

      {loading && !tproxy && segments.length === 0 ? (
        <SkeletonBlock rows={3} />
      ) : (
        <>
          {showTproxy && (
            <Panel className="space-y-3 rounded-xl p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Cpu className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                    <h2 className="text-[14.5px] font-semibold">Статус TPROXY ядра</h2>
                    {tproxy ? (
                      <StatusBadge tone={tproxy.supported ? 'ok' : 'warn'}>
                        {tproxy.supported ? 'Поддерживается' : 'Не поддерживается'}
                      </StatusBadge>
                    ) : (
                      <StatusBadge tone="muted" dashed>Не проверено</StatusBadge>
                    )}
                  </div>
                  <p className="text-[12px] text-muted-foreground">
                    Проверка модуля ядра <Mono className="text-[11.5px]">xt_TPROXY</Mono> и <Mono className="text-[11.5px]">ip rule</Mono> для гибридного перехвата (<Mono className="text-[11.5px]">TCP REDIRECT + UDP TPROXY</Mono>).
                  </p>
                </div>
                {api.probeTproxy && (
                  <WriteButton
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={probing}
                    onClick={() => void handleProbeTproxy()}
                  >
                    <RefreshCw className={probing ? 'size-3.5 animate-spin' : 'size-3.5'} aria-hidden="true" />
                    {probing ? 'Проверяем…' : 'Проверить ядро'}
                  </WriteButton>
                )}
              </div>

              {tproxy && (
                <div className="space-y-2 border-t border-border pt-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge
                      tone={tproxy.xtTproxy ? 'ok' : 'bad'}
                      icon={tproxy.xtTproxy ? <Check className="size-3" /> : <X className="size-3" />}
                    >
                      xt_TPROXY: {tproxy.xtTproxy ? 'готов' : 'отсутствует'}
                    </StatusBadge>
                    <StatusBadge
                      tone={(tproxy.ipRule ?? tproxy.supported) ? 'ok' : 'bad'}
                      icon={(tproxy.ipRule ?? tproxy.supported) ? <Check className="size-3" /> : <X className="size-3" />}
                    >
                      ip rule: {(tproxy.ipRule ?? tproxy.supported) ? 'готов' : 'нет'}
                    </StatusBadge>
                    <StatusBadge
                      tone={tproxy.xtSocket ? 'ok' : 'muted'}
                      icon={tproxy.xtSocket ? <Check className="size-3" /> : undefined}
                    >
                      xt_socket: {tproxy.xtSocket ? 'готов' : 'не требуется'}
                    </StatusBadge>
                    {isKnownIso(tproxy.checkedAt) && (
                      <span className="text-[11.5px] text-muted-foreground">
                        Проверено <TimeAgo at={tproxy.checkedAt} />
                      </span>
                    )}
                  </div>
                  {tproxy.detail && (
                    <p className="text-[12px] leading-relaxed text-muted-foreground">{tproxy.detail}</p>
                  )}
                </div>
              )}
            </Panel>
          )}

          {showMultiSegment && (
            segments.length === 0 && !dirty ? (
              <details className="group rounded-xl border border-border bg-card">
                <summary className="flex min-h-11 cursor-pointer list-none items-center justify-between gap-2 rounded-xl px-4 py-2.5 text-[13.5px] font-medium hover:bg-surface-2 [&::-webkit-details-marker]:hidden">
                  <span className="flex items-center gap-2">
                    <Network className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                    <span>Дополнительные сегменты LAN</span>
                    <span className="text-[12px] font-normal text-muted-foreground">· не настроены</span>
                  </span>
                  <ChevronDown className="size-3.5 shrink-0 text-muted-foreground group-open:rotate-180" aria-hidden="true" />
                </summary>
                <div className="flex flex-wrap items-center justify-between gap-3 border-t border-border px-4 py-3">
                  <p className="min-w-0 flex-1 text-[12px] leading-relaxed text-muted-foreground">
                    Подключите дополнительные мосты Keenetic (гостевая сеть, IoT, рабочая подсеть) помимо основного <Mono className="text-[11.5px]">br0</Mono>.
                  </p>
                  <WriteButton
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={saving}
                    onClick={addRow}
                  >
                    <Plus aria-hidden="true" />
                    Добавить сегмент
                  </WriteButton>
                </div>
              </details>
            ) : (
            <Panel className="space-y-3 rounded-xl p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Network className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                    <h2 className="text-[14.5px] font-semibold">Дополнительные сегменты LAN (br2, br3, …)</h2>
                  </div>
                  <p className="text-[12px] leading-relaxed text-muted-foreground">
                    Подключение дополнительных мостов Keenetic (гостевая сеть, IoT, рабочая подсеть) к прозрачному перехвату RouteHub помимо основного <Mono className="text-[11.5px]">br0</Mono>. Работает в обоих режимах: <Mono className="text-[11.5px]">TCP REDIRECT</Mono> и <Mono className="text-[11.5px]">TPROXY</Mono>.
                  </p>
                </div>
                <WriteButton
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={saving || segments.length >= MAX_EXTRA_SEGMENTS}
                  reason={segments.length >= MAX_EXTRA_SEGMENTS ? `Максимум ${MAX_EXTRA_SEGMENTS} дополнительных сегментов` : undefined}
                  onClick={addRow}
                >
                  <Plus aria-hidden="true" />
                  Добавить сегмент
                </WriteButton>
              </div>

              {segments.length === 0 ? (
                <p className="rounded-lg border border-dashed border-border px-3.5 py-3 text-[12.5px] text-muted-foreground">
                  Дополнительные сегменты не настроены — перехватывается только основной сегмент LAN.
                </p>
              ) : (
                <div className="space-y-2">
                  {segments.map((seg, index) => (
                    <div
                      key={seg._rowId}
                      className="grid items-center gap-2 rounded-lg border border-border bg-muted/20 p-2.5 sm:grid-cols-[minmax(5.5rem,0.7fr)_minmax(9rem,1.2fr)_minmax(8.5rem,1fr)_auto]"
                    >
                      <label className="grid gap-1 text-[11px] font-medium text-muted-foreground">
                        Интерфейс
                        <Input
                          value={seg.iface}
                          disabled={!canWrite || saving}
                          placeholder="br2"
                          spellCheck={false}
                          onChange={(e) => updateRow(seg._rowId, { iface: e.target.value })}
                          className="h-8 bg-card font-mono text-[12.5px] text-foreground"
                        />
                      </label>
                      <label className="grid gap-1 text-[11px] font-medium text-muted-foreground">
                        Подсеть (CIDR)
                        <Input
                          value={seg.cidr}
                          disabled={!canWrite || saving}
                          placeholder="192.168.2.0/24"
                          spellCheck={false}
                          onChange={(e) => updateRow(seg._rowId, { cidr: e.target.value })}
                          className="h-8 bg-card font-mono text-[12.5px] text-foreground"
                        />
                      </label>
                      <label className="grid gap-1 text-[11px] font-medium text-muted-foreground">
                        IP роутера
                        <Input
                          value={seg.routerIp}
                          disabled={!canWrite || saving}
                          placeholder="192.168.2.1"
                          spellCheck={false}
                          onChange={(e) => updateRow(seg._rowId, { routerIp: e.target.value })}
                          className="h-8 bg-card font-mono text-[12.5px] text-foreground"
                        />
                      </label>
                      <div className="flex items-center justify-between gap-2 self-end pb-0.5 sm:justify-end">
                        <label className="inline-flex cursor-pointer items-center gap-1.5 text-[12px] text-muted-foreground">
                          <Switch
                            checked={seg.enabled}
                            disabled={!canWrite || saving}
                            aria-label={`Включить сегмент ${seg.iface || index + 1}`}
                            onCheckedChange={(enabled) => updateRow(seg._rowId, { enabled })}
                          />
                          <span className="sm:hidden">{seg.enabled ? 'Вкл' : 'Выкл'}</span>
                        </label>
                        <WriteButton
                          type="button"
                          size="icon-sm"
                          variant="ghost"
                          disabled={saving}
                          aria-label={`Удалить сегмент ${seg.iface || index + 1}`}
                          onClick={() => removeRow(seg._rowId)}
                        >
                          <Trash2 className="size-3.5" aria-hidden="true" />
                        </WriteButton>
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {validationError && (
                <p role="alert" className="text-[12px] text-bad">{validationError}</p>
              )}

              <div className="flex flex-wrap items-center justify-end gap-2 border-t border-border pt-2.5">
                {dirty && (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    disabled={saving}
                    onClick={() => setSegments(attachRowIds(savedSegments))}
                  >
                    Отменить
                  </Button>
                )}
                <WriteButton
                  type="button"
                  size="sm"
                  disabled={saving || !dirty || Boolean(validationError)}
                  reason={!dirty ? 'Нет несохранённых изменений' : validationError ?? undefined}
                  onClick={() => void handleSave()}
                >
                  {saving && <Loader2 className="size-3.5 animate-spin" aria-hidden="true" />}
                  {saving ? 'Сохраняем…' : 'Сохранить'}
                </WriteButton>
              </div>
            </Panel>
            )
          )}
        </>
      )}
    </div>
  )
}

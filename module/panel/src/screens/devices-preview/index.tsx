import { useState } from 'react'
import { ChevronDown, ChevronRight, Filter, Gamepad2, Globe, RotateCcw, Search, Shield } from 'lucide-react'
import type { Config, Device, Topology } from '@/api/contract'
import { Mono, Segmented, SimpleSelect, TimeAgo } from '@/components/rh/controls'
import { Gate, Page, Panel, SkeletonBlock } from '@/components/rh/layout'
import { PreviewHeader } from '@/components/rh/preview-header'
import { Modal } from '@/components/rh/sheet'
import { StatusBadge, StatusDot } from '@/components/rh/status'
import { DraftMark } from '@/components/rh/truth'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { deviceIp, deviceName, segmentName } from '@/lib/entities'
import { actionLabel } from '@/lib/labels'
import { cn } from '@/lib/utils'
import {
  activeQuickPreset,
  applyQuickPresetMutation,
  DeviceSheet,
  KIND_ICON,
  MODE_META,
  QUICK_DEVICE_PRESETS,
  useDeviceChange,
  type QuickDevicePreset,
} from '@/screens/devices/DeviceSheet'
import { useDraft } from '@/state/draft'
import { useCanWrite, useCaps, useTopology } from '@/state/resource'
import { href, setQuery, useRoute } from '@/state/router'
import './devices-preview.css'

type DevicesFilter = 'all' | 'online' | 'attention'

const addressOptions = [
  { value: 'all', label: 'Любой IPv4' },
  { value: 'reserved', label: 'Есть резерв IPv4' },
  { value: 'unreserved', label: 'IPv4 без резерва' },
  { value: 'unknown', label: 'Нет данных об IPv4' },
] as const

const policyOptions = [
  { value: 'all', label: 'Любая политика' },
  { value: 'personal', label: 'Личная политика' },
  { value: 'network', label: 'Без личной политики' },
] as const

const BINDING: Record<Device['binding'], { label: string; tone: string }> = {
  confirmed: { label: 'Привязка подтверждена', tone: 'text-muted-foreground' },
  observed: { label: 'IPv4 не закреплён', tone: 'text-muted-foreground' },
  ambiguous: { label: 'Адрес неоднозначен', tone: 'text-warn' },
  lost: { label: 'Привязка потеряна', tone: 'text-bad' },
}
const order = new Intl.Collator('ru', { numeric: true, sensitivity: 'base' })
const needsAttention = ({ binding }: Device) => binding === 'ambiguous' || binding === 'lost'

function addressType({ addresses }: Device) {
  if (addresses.some(({ family, confirmed }) => family === 'v4' && confirmed)) return 'reserved'
  if (addresses.some(({ family, source }) => family === 'v4' && source !== 'static')) return 'unreserved'
  return 'unknown'
}

function devicePolicy(device: Device, config: Config | undefined): string {
  if (!config) return '—'
  const network = config.segmentPolicies.find(({ segmentId }) => segmentId === device.segmentId)
  if (!network || network.mode === 'excluded') return 'Штатный Keenetic'
  const settings = config.devicePolicies.find(({ deviceId }) => deviceId === device.id)
  if (!settings || device.binding !== 'confirmed' || settings.mode === 'inherit-actual') return 'По умолчанию'
  if (settings.mode === 'fixed-exit' && settings.fixedExit?.kind === 'vpn') return 'Весь VPN'
  if (settings.mode === 'fixed-exit' && settings.fixedExit?.kind === 'direct') return 'Только напрямую'
  if (settings.mode === 'local-overrides') return 'Игры / свои'
  return settings.mode === 'fixed-exit' && settings.fixedExit ? actionLabel({ config }, settings.fixedExit) : MODE_META[settings.mode].label
}

function hasDistinctLastSeen(lastSeen: string | undefined, fetchedAt: string | undefined): boolean {
  if (!lastSeen || lastSeen === '1970-01-01T00:00:00Z' || lastSeen === fetchedAt) return false
  const seenMs = Date.parse(lastSeen)
  if (!Number.isFinite(seenMs) || seenMs <= 0) return false
  if (fetchedAt) {
    const fetchedMs = Date.parse(fetchedAt)
    if (Number.isFinite(fetchedMs) && seenMs === fetchedMs) return false
  }
  return true
}

const presetIcons: Record<QuickDevicePreset, typeof Shield> = {
  default: RotateCcw,
  'all-vpn': Shield,
  'direct-only': Globe,
  gaming: Gamepad2,
}

function DeviceRow({
  device,
  topo,
  config,
  to,
  canWrite,
  singleNetwork,
  hasVpnExit,
  onQuickPreset,
}: {
  device: Device
  topo: Topology
  config?: Config
  to: string
  canWrite: boolean
  singleNetwork: boolean
  hasVpnExit: boolean
  onQuickPreset: (device: Device, preset: QuickDevicePreset) => void
}) {
  const change = useDeviceChange(device.id)
  const name = deviceName(device, config)
  const ssid = topo.ssids.find(({ id }) => id === device.ssidId)
  const binding = BINDING[device.binding]
  const hasOnline = (device.onlineKnown ?? device.connectionKnown) !== false
  const mediumLabel = ssid?.name ?? (device.connectionKnown !== false && topo.ssids.length > 0 ? 'Кабель' : null)
  const showLastSeen = hasOnline && !device.online && hasDistinctLastSeen(device.lastSeen, topo.fetchedAt)
  const ip = deviceIp(device) ?? deviceIp(device, 'v6')
  const seg = topo.segments.find((s) => s.id === device.segmentId)
  const dp = config?.devicePolicies.find((p) => p.deviceId === device.id)
  const currentPreset = activeQuickPreset(dp)
  const canQuickSwitch = Boolean(config && canWrite && seg?.routable.available !== false && (!singleNetwork || device.binding === 'confirmed'))
  const policyText = devicePolicy(device, config)
  const showBindingNote = device.binding !== 'confirmed'

  return (
    <li className="devices-preview__row-wrap flex items-center gap-1 pr-2 hover:bg-surface-2">
      <a
        href={to}
        aria-haspopup="dialog"
        className="devices-preview__columns devices-preview__row min-h-13 min-w-0 flex-1 px-3.5 py-2 text-left focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-ring"
      >
        <span className="devices-preview__identity flex min-w-0 items-center gap-2.5">
          <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-muted text-muted-foreground [&>svg]:size-4" aria-hidden="true">
            {KIND_ICON[device.kind]}
          </span>
          <span className="min-w-0">
            <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5">
              <span className="min-w-0 text-[13.5px] leading-snug font-medium [overflow-wrap:anywhere]">{name}</span>
              <DraftMark change={change} />
            </span>
            {ip && <Mono className="block text-[11.5px] text-muted-foreground [overflow-wrap:anywhere]">{ip}</Mono>}
          </span>
        </span>
        <span className="devices-preview__network min-w-0 text-[12.5px] leading-snug">
          <span className="block [overflow-wrap:anywhere]">{segmentName(topo, device.segmentId)}</span>
          {mediumLabel && (
            <span className="block truncate text-[11.5px] text-muted-foreground" title={ssid?.name}>{mediumLabel}</span>
          )}
        </span>
        <span className="devices-preview__status min-w-0 text-[12px] leading-snug">
          <span className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
            <StatusDot tone={hasOnline && device.online ? 'ok' : 'muted'} />
            <span>{hasOnline ? device.online ? 'В сети' : 'Не в сети' : 'Нет данных'}</span>
            {showLastSeen && <TimeAgo at={device.lastSeen} className="text-[11.5px] text-muted-foreground" />}
          </span>
          {showBindingNote && (
            <span className={cn('block text-[11.5px] [overflow-wrap:anywhere]', binding.tone)}>{binding.label}</span>
          )}
        </span>
      </a>

      {/* Sibling quick-mode trigger (never nested inside <a>!) */}
      <div className="flex shrink-0 items-center gap-1">
        {canQuickSwitch ? (
          <DropdownMenu>
            <DropdownMenuTrigger
              render={
                <button
                  type="button"
                  aria-label={`Быстрый режим для ${name}: ${policyText}`}
                  className={cn(
                    'pressable inline-flex h-7 items-center gap-1 rounded-full border px-2.5 text-[11.5px] font-medium transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/60',
                    currentPreset === 'all-vpn'
                      ? 'border-info/35 bg-info/10 text-info'
                      : currentPreset === 'direct-only'
                        ? 'border-ok/35 bg-ok/10 text-ok'
                        : currentPreset === 'gaming'
                          ? 'border-warn/35 bg-warn/10 text-warn'
                          : 'border-border bg-card text-muted-foreground hover:bg-muted hover:text-foreground',
                  )}
                >
                  <span className="max-w-[7.5rem] truncate">{policyText}</span>
                  <ChevronDown className="size-3 shrink-0 opacity-75" aria-hidden="true" />
                </button>
              }
            />
            <DropdownMenuContent align="end" className="min-w-44">
              {QUICK_DEVICE_PRESETS.map((preset) => {
                const Icon = presetIcons[preset.id]
                const disabledItem = preset.id === 'all-vpn' && !hasVpnExit
                return (
                  <DropdownMenuItem
                    key={preset.id}
                    disabled={disabledItem}
                    onClick={() => onQuickPreset(device, preset.id)}
                  >
                    <Icon className="size-3.5 text-muted-foreground" aria-hidden="true" />
                    <span className={cn(currentPreset === preset.id && 'font-semibold text-foreground')}>
                      {preset.label}
                    </span>
                  </DropdownMenuItem>
                )
              })}
            </DropdownMenuContent>
          </DropdownMenu>
        ) : (
          <span
            className="px-2 text-[12px] text-muted-foreground"
            title={device.binding !== 'confirmed' ? 'Закрепите постоянный IPv4 в KeeneticOS для переключения режима' : undefined}
          >
            {policyText}
          </span>
        )}
        <a
          href={to}
          aria-label={`Открыть настройки ${name}`}
          className="inline-flex size-7 items-center justify-center rounded-md text-muted-foreground hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring"
        >
          <ChevronRight className="size-3.5" aria-hidden="true" />
        </a>
      </div>
    </li>
  )
}

export default function DevicesPreview() {
  const topology = useTopology()
  const { config, edit } = useDraft()
  const { data: caps } = useCaps()
  const canWrite = useCanWrite()
  const route = useRoute()
  const [query, setQueryText] = useState('')
  const [confirmSwitch, setConfirmSwitch] = useState<{ device: Device; preset: QuickDevicePreset; rulesCount: number } | null>(null)
  const [switching, setSwitching] = useState(false)

  const segment = route.query.get('seg') ?? 'all'
  const filterParam = route.query.get('status')
  const filter: DevicesFilter = filterParam === 'online' || filterParam === 'attention' ? filterParam : 'all'
  const address = addressOptions.find(({ value }) => value === route.query.get('ip4'))?.value ?? 'all'
  const policy = policyOptions.find(({ value }) => value === route.query.get('policy'))?.value ?? 'all'
  const personal = new Set(config?.devicePolicies.filter(({ mode }) => mode !== 'inherit-actual').map(({ deviceId }) => deviceId))
  const deviceId = route.query.get('d')
  const topo = topology.data
  const segments = topo?.segments.filter(({ state }) => state !== 'removed') ?? []
  const needle = query.trim().toLocaleLowerCase('ru')
  const matching = (topo?.devices ?? []).filter((device) => (
    (segment === 'all' || device.segmentId === segment) &&
    (address === 'all' || addressType(device) === address) &&
    (policy === 'all' || !!config && personal.has(device.id) === (policy === 'personal')) &&
    (!needle || [deviceName(device, config), device.hostname, device.vendor, device.mac, ...device.addresses.map(({ addr }) => addr)]
      .some((value) => value.toLocaleLowerCase('ru').includes(needle)))
  ))
  const online = matching.filter(({ online: isOnline, onlineKnown, connectionKnown }) => (onlineKnown ?? connectionKnown) !== false && isOnline)
  const attention = matching.filter(needsAttention)
  const visible = [...(filter === 'online' ? online : filter === 'attention' ? attention : matching)]
    .sort((left, right) => {
      const rightOn = Number((right.onlineKnown ?? right.connectionKnown) !== false && right.online)
      const leftOn = Number((left.onlineKnown ?? left.connectionKnown) !== false && left.online)
      return rightOn - leftOn || order.compare(deviceName(left, config), deviceName(right, config))
    })
  const secondaryFilterCount = Number(address !== 'all') + Number(policy !== 'all') + Number(segment !== 'all' && segments.length > 1)
  const filtered = segment !== 'all' || filter !== 'all' || address !== 'all' || policy !== 'all' || !!needle
  const queryParams = Object.fromEntries(route.query)
  const singleNetwork = caps?.features?.segments?.available === false
  const hasVpnExit = Boolean(config && (config.profiles.some((p) => p.lifecycle !== 'missing-upstream') || config.exitGroups.length > 0))
  const uplinkId = caps?.ispUplinks[0]?.id ?? 'isp-main'

  function reset() {
    setQueryText('')
    setQuery({ seg: null, status: null, ip4: null, policy: null }, { replace: true })
  }

  function applyQuickPreset(device: Device, preset: QuickDevicePreset) {
    if (!config || !canWrite || switching) return
    const dp = config.devicePolicies.find((p) => p.deviceId === device.id)
    if (activeQuickPreset(dp) === preset) return
    const name = deviceName(device, config)
    const segPolicyId = config.segmentPolicies.find((s) => s.segmentId === device.segmentId)?.policyId
    const meta = QUICK_DEVICE_PRESETS.find((p) => p.id === preset)!
    setSwitching(true)
    void edit(`Быстрый режим «${name}»: ${meta.label}`, (c) => {
      applyQuickPresetMutation(c, device.id, name, preset, {
        uplinkId,
        singleNetwork,
        actualPolicyId: segPolicyId,
      })
    }).finally(() => {
      setSwitching(false)
      setConfirmSwitch(null)
    })
  }

  function handleQuickPreset(device: Device, preset: QuickDevicePreset) {
    if (!config) return
    const dp = config.devicePolicies.find((p) => p.deviceId === device.id)
    if (activeQuickPreset(dp) === preset) return
    const own = dp?.policyId ? config.policies.find((p) => p.id === dp.policyId) : undefined
    const usesOwn = dp?.mode === 'local-overrides' || dp?.mode === 'independent'
    const rulesCount = own?.rules.length ?? 0
    if (usesOwn && rulesCount > 0 && preset !== 'gaming') {
      setConfirmSwitch({ device, preset, rulesCount })
      return
    }
    applyQuickPreset(device, preset)
  }

  return (
    <Page className="devices-preview pb-24 md:pb-14">
      <PreviewHeader title="Устройства" />

      {topo && (
        <div className="mb-3 flex flex-wrap items-center gap-2" role="group" aria-label="Фильтры устройств">
          <div className="relative min-w-[12rem] flex-1">
            <Search className="pointer-events-none absolute top-1/2 left-3 size-3.5 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
            <Input
              type="search"
              aria-label="Поиск устройств"
              placeholder="Имя, IP или MAC"
              value={query}
              onChange={(event) => setQueryText(event.target.value)}
              className="h-9 bg-card pl-9"
            />
          </div>

          <Segmented
            aria-label="Состояние устройства"
            size="sm"
            value={filter}
            onChange={(value) => setQuery({ status: value === 'all' ? null : value }, { replace: true })}
            className="[&>button]:h-8"
            options={[
              { value: 'all', label: <>Все <span className="tabular opacity-75">{matching.length}</span></> },
              { value: 'online', label: <>В сети <span className="tabular opacity-75">{online.length}</span></> },
              { value: 'attention', label: <>Проблемы <span className="tabular opacity-75">{attention.length}</span></> },
            ]}
          />

          <Popover>
            <PopoverTrigger
              render={
                <Button type="button" variant="outline" size="sm" className="h-9 bg-card">
                  <Filter className="size-3.5" aria-hidden="true" />
                  <span>Фильтры</span>
                  {secondaryFilterCount > 0 && (
                    <StatusBadge tone="info" className="h-4.5 px-1.5 text-[10.5px]">
                      {secondaryFilterCount}
                    </StatusBadge>
                  )}
                </Button>
              }
            />
            <PopoverContent align="end" className="w-72 space-y-3 p-3.5">
              {segments.length > 1 && (
                <div className="space-y-1">
                  <span className="text-[12px] font-medium text-muted-foreground">Сеть</span>
                  <SimpleSelect
                    aria-label="Сеть"
                    value={segment}
                    onChange={(value) => setQuery({ seg: value === 'all' ? null : value }, { replace: true })}
                    className="w-full min-w-0 bg-background text-[13px]"
                    options={[
                      { value: 'all', label: 'Все сети' },
                      ...segments.map(({ id, name }) => ({ value: id, label: name })),
                      ...(segment !== 'all' && !segments.some(({ id }) => id === segment) ? [{ value: segment, label: segmentName(topo, segment) }] : []),
                    ]}
                  />
                </div>
              )}
              <div className="space-y-1">
                <span className="text-[12px] font-medium text-muted-foreground">Резерв IPv4</span>
                <SimpleSelect
                  aria-label="Резерв IPv4"
                  value={address}
                  options={[...addressOptions]}
                  onChange={(value) => setQuery({ ip4: value === 'all' ? null : value }, { replace: true })}
                  className="w-full min-w-0 bg-background text-[13px]"
                />
              </div>
              <div className="space-y-1">
                <span className="text-[12px] font-medium text-muted-foreground">Политика</span>
                <SimpleSelect
                  aria-label="Наличие личной политики"
                  value={policy}
                  options={[...policyOptions]}
                  disabled={!config}
                  onChange={(value) => setQuery({ policy: value === 'all' ? null : value }, { replace: true })}
                  className="w-full min-w-0 bg-background text-[13px]"
                />
              </div>
              {secondaryFilterCount > 0 && (
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="w-full"
                  onClick={() => setQuery({ seg: null, ip4: null, policy: null }, { replace: true })}
                >
                  Сбросить фильтры
                </Button>
              )}
            </PopoverContent>
          </Popover>
        </div>
      )}

      <Gate res={topology} skeleton={<SkeletonBlock rows={6} />}>
        {(data) => visible.length ? (
          <Panel className="overflow-hidden rounded-2xl">
            <div aria-hidden="true" className="devices-preview__column-labels border-b border-border bg-muted/40 px-3.5 py-2 text-xs text-muted-foreground">
              <div className="devices-preview__columns flex-1">
                <span>Устройство</span><span>Сеть</span><span>Состояние</span>
              </div>
              <span className="w-[10.5rem] shrink-0 text-right pr-7">Режим</span>
            </div>
            <ul className="divide-y divide-border" aria-label="Устройства">
              {visible.map((device) => (
                <DeviceRow
                  key={device.id}
                  device={device}
                  topo={data}
                  config={config}
                  to={href(route.path, { ...queryParams, d: device.id, rule: null })}
                  canWrite={canWrite}
                  singleNetwork={singleNetwork}
                  hasVpnExit={hasVpnExit}
                  onQuickPreset={handleQuickPreset}
                />
              ))}
            </ul>
          </Panel>
        ) : (
          <Panel className="rounded-2xl px-4 py-7 text-center">
            <p className="text-sm text-muted-foreground" role="status">{filtered ? 'По этим фильтрам устройств нет' : 'Устройства пока не обнаружены'}</p>
            {filtered && <Button type="button" variant="ghost" className="mt-2" onClick={reset}>Сбросить фильтры</Button>}
          </Panel>
        )}
      </Gate>

      {topo && <DeviceSheet deviceId={deviceId} topo={topo} />}

      <Modal
        open={confirmSwitch !== null}
        onClose={() => { if (!switching) setConfirmSwitch(null) }}
        dismissible={!switching}
        size="sm"
        title="Отключить личные правила устройства?"
        description={confirmSwitch ? `У «${deviceName(confirmSwitch.device, config)}» настроено личных правил: ${confirmSwitch.rulesCount}.` : undefined}
        footer={
          <div className="flex justify-end gap-2">
            <Button variant="outline" disabled={switching} onClick={() => setConfirmSwitch(null)}>Отмена</Button>
            <Button
              disabled={switching || !confirmSwitch}
              onClick={() => { if (confirmSwitch) applyQuickPreset(confirmSwitch.device, confirmSwitch.preset) }}
            >
              Переключить режим
            </Button>
          </div>
        }
      >
        <p className="text-[13px] leading-relaxed text-muted-foreground">
          В выбранном режиме личные правила перестанут применяться, но <strong>не будут удалены</strong>.
        </p>
      </Modal>
    </Page>
  )
}

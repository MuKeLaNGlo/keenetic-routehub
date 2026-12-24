/**
 * Fictional but internally consistent install: a Keenetic Hopper KN‑3811 with
 * four segments, a dozen clients, two subscriptions and the policies the spec's
 * verification scenarios need. Every name/address here is invented.
 */
import type {
  AlertSettings,
  Capabilities,
  ClassifiedFlow,
  Config,
  DnsLogEntry,
  EngineInfo,
  ExtraLanSegment,
  GeoSource,
  HitLogEntry,
  JournalEvent,
  LanModeState,
  Revision,
  RouterResources,
  Rule,
  Runtime,
  SubscriptionStatus,
  SystemLogSource,
  SystemStorageReport,
  SystemUpdateStatus,
  Topology,
  TproxyProbe,
  UpdateInfo,
  VpnHistoryResponse,
  VpnPingSample,
  ZapretStrategy,
  ZapretStrategyInfo,
} from '../contract'

export const ago = (min: number) => new Date(Date.now() - min * 60_000).toISOString()
export const inMin = (min: number) => new Date(Date.now() + min * 60_000).toISOString()

/**
 * Config is versioned: the same revision must always have the same content,
 * or a draft based on "r148" diffs against a different "r148" after a reset.
 * So config never uses `ago()`. Its timestamps (import provenance) are fixed
 * relative to this install's epoch.
 */
const SEED_EPOCH = Date.parse('2026-11-19T09:00:00Z')
const atSeed = (minBefore: number) => new Date(SEED_EPOCH - minBefore * 60_000).toISOString()

/* ───────────────────────────── capabilities ─────────────────────────── */

export function seedCapabilities(): Capabilities {
  return {
    access: 'write',
    device: { model: 'Keenetic Hopper KN‑3811', name: 'Hopper‑Дом', firmware: 'KeeneticOS 5.0.4', arch: 'aarch64', entware: 'Entware 2026.09' },
    routehub: { version: '0.1.2', build: 'b1212' },
    interception: {
      mode: 'transparent-v4-tcp',
      label: 'Прозрачный перехват IPv4 TCP',
      coverage: {
        v4tcp: { state: 'verified', note: 'Проверено трафиком на сегменте «Дом»' },
        v4udp: { state: 'partial', note: 'Только через TPROXY и локальный SOCKS5; прозрачный перехват UDP не испытан' },
        v6tcp: { state: 'untested', note: 'Записи IPv6 принимаются в правилах, но перехват IPv6 на этой установке не испытан' },
        v6udp: { state: 'untested', note: 'Не испытано' },
      },
      notes: [
        'Перехват работает на сегменте «Дом». Для «Гости» и IoT применяется после испытания.',
        'IPv4 TPROXY (TCP+UDP) есть в коде, требует испытания на KN‑3811.',
      ],
    },
    actions: {
      keenetic: { available: true },
      direct: { available: true },
      vpn: { available: true },
      zapret: { available: true },
      block: { available: true },
      inherit: { available: true },
    },
    perSsidPolicy: {
      available: false,
      reason: 'SSID «RouteHub‑Home» и «RouteHub‑Home‑5G» входят в один мост Bridge0. Клиенты двух сетей неразличимы для маршрутизации: нет проверяемого признака подключения.',
      remedy: 'Вынесите второй SSID в отдельный сегмент в KeeneticOS — тогда у него появится своя политика.',
    },
    perDeviceDns: { available: false, reason: 'Перенаправление DNS по устройству требует подтверждённой IPv4-привязки и не испытано на этой прошивке.' },
    zapret: { available: true },
    gameRouting: {
      routeAtOpen: { available: true },
      udpRouteAtOpen: { available: true },
      lateSignalPriority: { available: true },
      intelliQos: { available: true },
      strictPriority: { available: false, reason: 'Строгий приоритет отдельных потоков требует отдельно проверенной интеграции с IntelliQoS.' },
    },
    ipv6: { available: false, reason: 'Перехват IPv6 не испытан на этой установке' },
    trialApply: { available: true },
    liveObservation: { available: true },
    ispUplinks: [
      { id: 'isp-main', name: 'Ростелеком (оптика)', iface: 'GigabitEthernet1' },
      { id: 'isp-lte', name: 'LTE резерв', iface: 'UsbLte0' },
    ],
    features: {
      hitLog: { available: true },
      zapretZeroDowntime: { available: true },
      zapretPro: { available: true },
      profilePause: { available: true },
      awgTuning: { available: true },
      dnsViaVpn: { available: true },
      dnsCustomBlacklist: { available: true },
      multiSegmentLan: { available: true },
      tproxyProbe: { available: true },
      lanModeSwitch: { available: true },
    },
  }
}

/* ───────────────────────────── topology ─────────────────────────────── */

export function seedTopology(): Topology {
  return {
    fetchedAt: ago(0.2),
    segments: [
      {
        id: 'Bridge0', name: 'Дом', iface: 'Bridge0', kind: 'bridge', v4: ['192.168.1.0/24'], v6: ['fd12:3456:1::/64'],
        ssidIds: ['ssid-home-24', 'ssid-home-5'], state: 'up', routable: { available: true }, isolation: 'Доступ ко всем сегментам',
      },
      {
        id: 'Bridge1', name: 'Гости', iface: 'Bridge1', kind: 'bridge', vlan: 20, v4: ['10.10.0.0/24'], v6: [],
        ssidIds: ['ssid-guest'], state: 'up', routable: { available: true }, isolation: 'Изолирован от «Дом» и IoT правилами Keenetic',
      },
      {
        id: 'Bridge2', name: 'IoT', iface: 'Bridge2', kind: 'bridge', vlan: 30, v4: ['10.20.0.0/24'], v6: [],
        ssidIds: ['ssid-iot'], state: 'up', routable: { available: true }, isolation: 'Нет доступа в «Дом»; «Дом» видит IoT',
      },
      {
        id: 'Vlan40', name: 'Офис', iface: 'GigabitEthernet0/Vlan40', kind: 'l3', vlan: 40, v4: ['172.16.40.0/24'], v6: [],
        ssidIds: [], state: 'up', routable: { available: true }, isolation: 'Изолирован полностью',
      },
    ],
    ssids: [
      { id: 'ssid-home-24', name: 'RouteHub‑Home', band: '2.4 ГГц', segmentId: 'Bridge0', distinguishable: { available: false, reason: 'Общий мост Bridge0' } },
      { id: 'ssid-home-5', name: 'RouteHub‑Home‑5G', band: '5 ГГц', segmentId: 'Bridge0', distinguishable: { available: false, reason: 'Общий мост Bridge0' } },
      { id: 'ssid-guest', name: 'RouteHub‑Guest', band: '5 ГГц', segmentId: 'Bridge1', distinguishable: { available: true } },
      { id: 'ssid-iot', name: 'RouteHub‑IoT', band: '2.4 ГГц', segmentId: 'Bridge2', distinguishable: { available: true } },
    ],
    devices: [
      dev('d-pixel', 'Pixel‑8', 'Google', 'phone', 'Bridge1', 'ssid-guest', '10.10.0.23', 'confirmed', true, 0.1, 'a4:c3:61:2e:10:8f', 'fd12:3456:2::23'),
      dev('d-mbp', 'MacBook‑Pro', 'Apple', 'laptop', 'Bridge0', 'ssid-home-5', '192.168.1.20', 'confirmed', true, 0.2, '3c:22:fb:91:aa:01', 'fd12:3456:1::20'),
      dev('d-pc', 'demo‑pc', 'MSI', 'desktop', 'Bridge0', undefined, '192.168.1.10', 'confirmed', true, 0.1, 'd8:43:ae:5f:00:12'),
      dev('d-ps5', 'PS5', 'Sony', 'console', 'Bridge0', 'ssid-home-5', '192.168.1.41', 'confirmed', true, 0.4, '78:c8:81:0b:7e:33'),
      dev('d-tv', 'LG‑OLED', 'LG', 'tv', 'Bridge0', 'ssid-home-5', '192.168.1.55', 'confirmed', true, 1, '64:cb:e9:12:4d:90'),
      dev('d-ipad', 'iPad‑Kids', 'Apple', 'tablet', 'Bridge0', 'ssid-home-24', '192.168.1.77', 'observed', true, 2, '9c:fc:e8:30:21:aa', undefined,
        'Адрес наблюдается по ARP, но DHCP-привязка не подтверждена — личные правила не исполняются, пока привязка не подтверждена.'),
      dev('d-oldphone', 'Galaxy‑A52', 'Samsung', 'phone', 'Bridge0', 'ssid-home-24', '192.168.1.80', 'lost', false, 340, 'f0:6b:ca:44:19:02', undefined,
        'Не появлялся 5 ч 40 мин. Привязка снята — при возвращении применится политика фактического сегмента.'),
      dev('d-vacuum', 'Roborock‑S8', 'Roborock', 'iot', 'Bridge2', 'ssid-iot', '10.20.0.31', 'confirmed', true, 0.5, '50:ec:50:7a:31:c0'),
      dev('d-plug', 'Розетка‑кухня', 'Tuya', 'iot', 'Bridge2', 'ssid-iot', '10.20.0.40', 'confirmed', true, 0.6, '84:e3:42:11:2a:9b'),
      dev('d-cam', 'Камера‑двор', 'Ezviz', 'iot', 'Bridge2', 'ssid-iot', '10.20.0.52', 'ambiguous', true, 0.3, 'c0:6d:ed:aa:01:5e', undefined,
        'Адрес 10.20.0.52 за последний час был у двух MAC-адресов. Применяется политика сегмента IoT.'),
      dev('d-echo', 'Колонка', 'Yandex', 'speaker', 'Bridge2', 'ssid-iot', '10.20.0.60', 'confirmed', true, 0.2, '1c:53:f9:0e:77:21'),
      dev('d-guest', 'Неизвестное устройство', '—', 'unknown', 'Bridge1', 'ssid-guest', '10.10.0.88', 'observed', true, 3, '2a:11:7f:00:9e:3c', undefined,
        'Новое устройство. Действует политика сегмента «Гости».'),
      dev('d-worklap', 'ThinkPad‑work', 'Lenovo', 'laptop', 'Vlan40', undefined, '172.16.40.12', 'confirmed', true, 0.3, '54:e1:ad:6c:02:91'),
    ],
  }
}

function dev(
  id: string, hostname: string, vendor: string, kind: Topology['devices'][number]['kind'], segmentId: string, ssidId: string | undefined,
  v4: string, binding: Topology['devices'][number]['binding'], online: boolean, seenMinAgo: number, mac: string, v6?: string, bindingNote?: string,
): Topology['devices'][number] {
  const addresses: Topology['devices'][number]['addresses'] = [
    { addr: v4, family: 'v4', source: binding === 'observed' ? 'arp' : 'dhcp', confirmed: binding === 'confirmed' },
  ]
  if (v6) addresses.push({ addr: v6, family: 'v6', source: 'ndp', confirmed: false })
  return { id, hostname, vendor, kind, mac, segmentId, ssidId, addresses, binding, bindingNote, online, onlineKnown: true, connectionKnown: true, lastSeen: ago(seenMinAgo) }
}

/* ───────────────────────────── config ───────────────────────────────── */

const r = (
  id: string, name: string, matches: Rule['matches'], action: Rule['action'], extra: Partial<Rule> = {},
): Rule => ({
  id, name, matches, action, families: ['v4', 'v6'], protos: ['tcp', 'udp'], enabled: true,
  source: { type: 'manual' }, ...extra,
})

const NL_EE = { kind: 'vpn', target: { type: 'group', groupId: 'grp-nl-ee' } } as const
const STREAM = { kind: 'vpn', target: { type: 'group', groupId: 'grp-stream' } } as const
const DIRECT = { kind: 'direct', uplinkId: 'isp-main' } as const

export function seedConfig(): Config {
  return {
    revision: 148,
    primaryProfileId: 'p-nl-ams',
    policies: [
      {
        id: 'pol-global', name: 'Общие правила', kind: 'global', parentId: null,
        description: 'Действуют во всех управляемых сетях после правил сети и шаблона.',
        defaultAction: { kind: 'keenetic' }, fallbackOverride: null, disabledParentRuleIds: [],
        rules: [
          r('g-gosuslugi', 'Госуслуги напрямую', [{ type: 'suffix', value: 'gosuslugi.ru' }], DIRECT, { group: 'Россия · напрямую', source: { type: 'migration', label: 'Перенесено из 2.3' } }),
          r('g-banks', 'Банки напрямую', [{ type: 'set', value: 'set-banks' }], DIRECT, { group: 'Россия · напрямую', source: { type: 'migration', label: 'Перенесено из 2.3' } }),
          r('g-blocked', 'Заблокированные ресурсы', [{ type: 'set', value: 'set-blocked' }, { type: 'geosite', value: 'ru-blocked' }], NL_EE, { group: 'Заблокированные' }),
          r('g-ai', 'ChatGPT и Claude', [{ type: 'suffix', value: 'openai.com' }, { type: 'suffix', value: 'chatgpt.com' }, { type: 'suffix', value: 'claude.ai' }], NL_EE, { group: 'AI · ИИ-сервисы' }),
          r('g-ads', 'Реклама и трекеры', [{ type: 'geosite', value: 'category-ads-all' }], { kind: 'block' }),
          r('g-media-cdn', 'CDN медиа-сайта напрямую', [{ type: 'cidr', value: '151.101.0.0/16' }], DIRECT, {
            families: ['v4'], note: 'Общий CDN: адреса обслуживают много доменов',
            source: { type: 'import', label: 'Импорт «cdn.txt»', at: atSeed(60 * 24 * 3) },
          }),
        ],
      },
      {
        id: 'pol-tpl-home', name: 'Домашний шаблон', kind: 'template', parentId: 'pol-global',
        description: 'Общий набор для домашних сетей. На него ссылаются «Дом» и устройства IoT.',
        defaultAction: { kind: 'inherit' }, fallbackOverride: null, disabledParentRuleIds: [],
        rules: [
          r('t-stream', 'Стриминг через VPN', [{ type: 'geosite', value: 'netflix' }, { type: 'geosite', value: 'disney' }], STREAM),
          r('t-media', 'Медиа-сайт через VPN', [{ type: 'suffix', value: 'media-site.example' }], NL_EE),
          r('t-smart', 'Облака умного дома через VPN', [{ type: 'suffix', value: 'tuya.com' }, { type: 'suffix', value: 'roborock.com' }], NL_EE),
          r('t-torrent', 'Торренты напрямую', [{ type: 'port', value: '6881-6889' }], DIRECT, { protos: ['tcp', 'udp'] }),
        ],
      },
      {
        id: 'pol-seg-home', name: 'Дом', kind: 'segment', parentId: 'pol-tpl-home',
        defaultAction: { kind: 'inherit' }, fallbackOverride: null, disabledParentRuleIds: [],
        rules: [
          r('h-discord-voice', 'Discord голос через VPN', [{ type: 'geosite', value: 'discord' }], NL_EE, { protos: ['udp'], families: ['v4'] }),
          r('h-steam', 'Steam загрузки напрямую', [{ type: 'suffix', value: 'steamcontent.com' }], DIRECT),
        ],
      },
      {
        id: 'pol-seg-guest', name: 'Гости', kind: 'segment', parentId: 'pol-global',
        defaultAction: { kind: 'keenetic' }, fallbackOverride: null, disabledParentRuleIds: ['g-ai'],
        rules: [r('gu-torrent', 'Торренты заблокированы', [{ type: 'port', value: '6881-6889' }], { kind: 'block' })],
      },
      {
        id: 'pol-seg-iot', name: 'IoT', kind: 'segment', parentId: 'pol-global',
        defaultAction: { kind: 'keenetic' }, fallbackOverride: null, disabledParentRuleIds: [],
        rules: [r('i-mi', 'Облако Xiaomi напрямую', [{ type: 'suffix', value: 'mi.com' }, { type: 'suffix', value: 'xiaomi.com' }], DIRECT)],
      },
      {
        id: 'pol-seg-office', name: 'Офис', kind: 'segment', parentId: 'pol-global',
        defaultAction: { kind: 'keenetic' }, fallbackOverride: null, disabledParentRuleIds: [], rules: [],
      },
      {
        id: 'pol-dev-pixel', name: 'Телефон Миши · личные правила', kind: 'device', parentId: null,
        defaultAction: { kind: 'inherit' }, fallbackOverride: null, disabledParentRuleIds: [],
        rules: [r('dp-work', 'Рабочий портал', [{ type: 'suffix', value: 'portal.work-example.ru' }], { kind: 'vpn', target: { type: 'profile', profileId: 'p-awg-office' } })],
      },
      {
        id: 'pol-dev-vacuum', name: 'Пылесос · личные правила', kind: 'device', parentId: null,
        defaultAction: { kind: 'inherit' }, fallbackOverride: null, disabledParentRuleIds: ['t-stream'],
        rules: [r('dv-robo', 'Облако Roborock напрямую', [{ type: 'suffix', value: 'roborock.com' }], DIRECT, { note: 'Переопределяет «Облака умного дома через VPN» для roborock.com' })],
      },
      {
        id: 'pol-grp-kids', name: 'Детские устройства', kind: 'device', parentId: null,
        defaultAction: { kind: 'inherit' }, fallbackOverride: null, disabledParentRuleIds: [],
        rules: [r('k-tiktok', 'TikTok заблокирован', [{ type: 'geosite', value: 'tiktok' }], { kind: 'block' })],
      },
    ],
    segmentPolicies: [
      { segmentId: 'Bridge0', mode: 'managed', policyId: 'pol-seg-home' },
      { segmentId: 'Bridge1', mode: 'managed', policyId: 'pol-seg-guest' },
      { segmentId: 'Bridge2', mode: 'managed', policyId: 'pol-seg-iot' },
      { segmentId: 'Vlan40', mode: 'excluded', policyId: 'pol-seg-office' },
    ],
    devicePolicies: [
      { deviceId: 'd-pixel', alias: 'Телефон Миши', mode: 'local-overrides', sourcePolicyId: 'pol-seg-home', policyId: 'pol-dev-pixel' },
      { deviceId: 'd-mbp', alias: 'Ноутбук', mode: 'inherit-actual' },
      { deviceId: 'd-pc', alias: 'Игровой ПК', mode: 'inherit-actual' },
      { deviceId: 'd-tv', alias: 'Телевизор', mode: 'fixed-exit', fixedExit: STREAM },
      { deviceId: 'd-vacuum', alias: 'Пылесос', mode: 'local-overrides', sourcePolicyId: 'pol-tpl-home', policyId: 'pol-dev-vacuum' },
      { deviceId: 'd-ipad', mode: 'inherit-actual' },
    ],
    deviceGroups: [{ id: 'grp-kids', name: 'Детские устройства', deviceIds: ['d-ipad', 'd-oldphone'], policyId: 'pol-grp-kids', priority: 1 }],
    sets: [
      {
        id: 'set-banks', name: 'Банки', kind: 'domains', source: { type: 'manual' },
        entries: ['sberbank.ru', 'online.sberbank.ru', 'tbank.ru', 'vtb.ru', 'alfabank.ru', 'gazprombank.ru', 'raiffeisen.ru', 'mos.ru'],
      },
      {
        id: 'set-blocked', name: 'Список блокировок (IPLIST)', kind: 'domains',
        entries: ['instagram.com', 'facebook.com', 'x.com', 'linkedin.com', 'medium.com', 'soundcloud.com', 'notion.so', '… ещё 4 812'],
        source: {
          type: 'url', url: 'https://iplist.example/lists/ru-blocked.txt', format: 'IPLIST (домены)',
        },
      },
      {
        id: 'set-cdn', name: 'CDN игровых сервисов', kind: 'cidrs',
        entries: ['162.254.192.0/21', '155.133.224.0/19', '185.25.180.0/22'],
        source: {
          type: 'url', url: 'https://lists.example/game-cdn.json', format: 'sing-box rule-set (JSON)',
        },
      },
    ],
    profiles: [
      prof('p-nl-ams', 'NL Amsterdam', 'vless', 'REALITY · TCP', 'nl', 'sub-vpnbox', 'NL-AMS-01 ⚡', 'xray', 'Проверенный действующий адаптер для REALITY', { favorite: true, primary: true }),
      prof('p-ee-tll', 'EE Tallinn', 'vless', 'REALITY · TCP', 'ee', 'sub-vpnbox', 'EE-TLL-02', 'xray', 'Проверенный действующий адаптер для REALITY', { favorite: true }),
      prof('p-nl-rtm', 'NL Rotterdam', 'vless', 'XHTTP · TLS', 'nl', 'sub-vpnbox', 'NL-RTM-XHTTP', 'xray', 'XHTTP поддерживается подтверждённым адаптером Xray'),
      prof('p-us-nyc', 'US New York', 'vless', 'REALITY · gRPC', 'us', 'sub-vpnbox', 'US-NYC-04', 'xray', 'Проверенный действующий адаптер'),
      prof('p-de-fra', 'DE Frankfurt', 'hysteria2', 'QUIC · salamander', 'de', null, '', 'sing-box',
        'Xray 25.9 не поддерживает obfs «salamander» для Hysteria2; sing-box 1.13 поддерживает', { tags: ['стриминг'] }),
      prof('p-fi-hel', 'FI Helsinki', 'trojan', 'TLS · WS', 'fi', null, '', 'xray', 'Совместим с действующим адаптером Xray'),
      prof('p-fi-auto', '🇫🇮 LTE АВТО', 'vless', '', 'fi', 'sub-vpnbox', '🇫🇮 LTE АВТО', 'xray', 'Балансировщик Xray (5 узлов)', { xrayGroup: true, groupSize: 5, server: '' }),
      {
        id: 'p-awg-office', name: 'Офис AWG', protocol: 'awg', transport: 'AWG 2.0 · UDP', server: 'vpn.work-example.ru:51820', country: 'ru',
        origin: { type: 'file', fileName: 'office-awg2.conf', importedAt: atSeed(60 * 24 * 20) }, tags: ['работа'],
        adapter: { mode: 'auto', engine: 'awg-routehub', reason: 'Файл AWG 2.0 из локального импорта; встроенный адаптер поддерживает это поколение' },
        enabled: true, disabled: false, awgMtu: 1280, awgKeepaliveSec: 25, favorite: false, lifecycle: 'active', note: 'Только для рабочего портала',
      },
      {
        id: 'p-awg-kn', name: 'Keenetic WG‑ASC', protocol: 'awg', transport: 'AWG 1.5 · UDP', server: 'Wireguard1 (KeeneticOS)', country: 'se',
        origin: { type: 'manual' }, tags: [],
        adapter: { mode: 'manual', engine: 'awg-keenetic', reason: 'Использует существующий интерфейс Wireguard1 с ASC' },
        enabled: false, disabled: true, favorite: false, lifecycle: 'active', note: 'Отключён: проверяется после обновления прошивки',
      },
    ],
    exitGroups: [
      {
        id: 'grp-nl-ee', name: 'Нидерланды / Эстония', memberIds: ['p-nl-ams', 'p-ee-tll'], mode: 'failover', pin: null,
        probe: { url: 'https://cp.cloudflare.com/generate_204', intervalSec: 60, samples: 5, minAdvantageMs: 30, switchPauseSec: 120, failThreshold: 3 },
        failAction: { kind: 'suspend' }, revertToPreferred: { enabled: true, delaySec: 300, successStreak: 5 }, autoInclude: null,
      },
      {
        id: 'grp-stream', name: 'Стриминг', memberIds: ['p-de-fra', 'p-fi-hel', 'p-nl-rtm', 'p-us-nyc'], mode: 'best', pin: null,
        probe: { url: 'https://www.netflix.com/favicon.ico', intervalSec: 120, samples: 7, minAdvantageMs: 40, switchPauseSec: 300, failThreshold: 3 },
        failAction: { kind: 'direct', uplinkId: 'isp-main' }, revertToPreferred: { enabled: false, delaySec: 0, successStreak: 0 },
        autoInclude: { subscriptionId: 'sub-vpnbox', filter: 'имя содержит «STREAM»', includeFuture: false },
      },
    ],
    subscriptions: [
      { id: 'sub-vpnbox', name: 'VPNBox', type: 'vless-list', url: 'https://sub.vpnbox.example/api/v1/••••••••3f9a', intervalHours: 12, enabled: true },
      { id: 'sub-lite', name: 'Резерв Lite', type: 'vless-list', url: 'https://lite-vpn.example/s/••••••••c0de', intervalHours: 24, enabled: true },
    ],
    dns: [
      {
        id: 'dns-main', name: 'Домашний DNS', segmentIds: ['Bridge0', 'Bridge1', 'Bridge2'], managed: true,
        primary: { protocol: 'doh', address: 'https://cloudflare-dns.com/dns-query', via: NL_EE },
        fallback: { protocol: 'doh', address: 'https://dns.quad9.net/dns-query', via: DIRECT },
        directUpstream: 'https://common.dot.dns.yandex.net/dns-query',
        fallbackDirectAllowed: true, cache: true, ipv6Guard: 'vpn-only', blocklists: ['HaGeZi Pro', 'HaGeZi TIF'], exceptions: ['*.sberbank.ru', 'gosuslugi.ru'],
        blockedDomains: ['telemetry.roborock.com', 'ads.smarttv.example'],
        viaVpn: true,
        fallbackDirect: true,
        rewrites: [
          { domain: 'proxmox.lan', match: 'exact', ip: '192.168.1.100' },
          { domain: 'home.lan', match: 'suffix', ip: '192.168.1.50' },
        ],
      },
      {
        id: 'dns-office', name: 'Офис (штатный Keenetic)', segmentIds: ['Vlan40'], managed: false,
        primary: { protocol: 'udp', address: 'Штатный резолвер KeeneticOS', via: { kind: 'keenetic' } },
        fallback: null, fallbackDirectAllowed: false, cache: false, blocklists: [], exceptions: [], rewrites: [],
      },
    ],
    zapret: [
      { id: 'youtube', enabled: true, segmentIds: ['Bridge0'], strategyId: 'youtube-2026-multisplit', failAction: { kind: 'inherit' } },
      { id: 'discord', enabled: true, segmentIds: [], strategyId: 'discord-2026-tls-stun', failAction: NL_EE },
    ],
    games: [
      {
        id: 'gp-cs2', name: 'Counter‑Strike 2', signatureSources: ['Valve SDR relay list', 'RouteHub signatures'], version: '2026.11.04', confidence: 'high',
        families: ['v4'], scenarios: ['match', 'voice', 'update', 'login'], exclusions: ['Steam загрузки (steamcontent.com)'], enabled: true,
        scope: { segmentIds: [], deviceIds: ['d-pc'] }, routeAction: DIRECT, priority: 'intelliqos',
      },
      {
        id: 'gp-valorant', name: 'Valorant', signatureSources: ['RouteHub signatures'], version: '2026.10.21', confidence: 'medium',
        families: ['v4'], scenarios: ['match', 'login', 'launcher'], exclusions: [], enabled: true,
        scope: { segmentIds: [], deviceIds: ['d-pc'] }, routeAction: DIRECT, priority: 'intelliqos',
      },
      {
        id: 'gp-psn', name: 'PlayStation Network', signatureSources: ['IntelliQoS категория «Игры»'], version: 'KeeneticOS', confidence: 'medium',
        families: ['v4'], scenarios: ['match', 'download', 'voice'], exclusions: [], enabled: false,
        scope: { segmentIds: [], deviceIds: ['d-ps5'] }, routeAction: { kind: 'inherit' }, priority: 'intelliqos',
      },
    ],
    checks: [
      { id: 'chk-bank', name: 'Банк из «Дом» напрямую', source: { type: 'segment', segmentId: 'Bridge0' }, target: 'online.sberbank.ru', family: 'v4', proto: 'tcp', port: 443, expect: 'direct', required: true },
      { id: 'chk-gos', name: 'Госуслуги с телефона напрямую', source: { type: 'device', deviceId: 'd-pixel' }, target: 'www.gosuslugi.ru', family: 'v4', proto: 'tcp', port: 443, expect: 'direct', required: true },
      { id: 'chk-ai', name: 'ChatGPT из «Дом» через VPN', source: { type: 'segment', segmentId: 'Bridge0' }, target: 'chatgpt.com', family: 'v4', proto: 'tcp', port: 443, expect: 'vpn', required: true },
      { id: 'chk-yt', name: 'YouTube из «Дом» через Zapret', source: { type: 'segment', segmentId: 'Bridge0' }, target: 'www.youtube.com', family: 'v4', proto: 'tcp', port: 443, expect: 'zapret', required: false },
      { id: 'chk-work', name: 'Рабочий портал с телефона через VPN', source: { type: 'device', deviceId: 'd-pixel' }, target: 'portal.work-example.ru', family: 'v4', proto: 'tcp', port: 443, expect: 'vpn', required: false },
    ],
    autostart: { vpn: true, zapret: true, dns: true, initialPolicy: 'suspend-until-vpn', waitForWanSec: 30 },
  }
}

function prof(
  id: string, name: string, protocol: Config['profiles'][number]['protocol'], transport: string, country: string,
  subscriptionId: string | null, upstreamName: string, engine: Config['profiles'][number]['adapter']['engine'], reason: string,
  extra: Partial<Config['profiles'][number]> = {},
): Config['profiles'][number] {
  return {
    id, name, protocol, transport, country, tags: [], server: `${country}-••••.example:443`,
    origin: subscriptionId
      ? { type: 'subscription', subscriptionId, upstreamName, upstreamKey: `uuid:${id.slice(2)}-7f3c` }
      : { type: 'manual' },
    adapter: { mode: 'auto', engine, reason }, enabled: true, favorite: false, lifecycle: 'active', ...extra,
  }
}

/* ───────────────────────────── runtime ──────────────────────────────── */

export function seedEngines(): EngineInfo[] {
  return [
    { id: 'xray', name: 'Xray', installed: '25.9.11', available: '25.11.2', source: 'GitHub XTLS/Xray-core · подпись SHA-256', ramMb: 38, diskMb: 31, status: 'running', usedBy: 5, capabilities: ['VLESS', 'REALITY', 'XHTTP', 'Trojan', 'gRPC', 'TPROXY'] },
    { id: 'sing-box', name: 'sing-box', installed: '1.13.2', available: '1.13.4', source: 'GitHub SagerNet/sing-box · подпись SHA-256', ramMb: 29, diskMb: 24, status: 'running', usedBy: 1, capabilities: ['Hysteria2', 'VLESS', 'Trojan', 'TUIC'] },
    { id: 'awg-keenetic', name: 'AmneziaWG KeeneticOS', installed: 'встроено (5.0.4)', available: null, source: 'KeeneticOS', ramMb: null, diskMb: null, status: 'stopped', usedBy: 0, capabilities: ['AWG 1.0', 'AWG 1.5', 'ASC'] },
    { id: 'awg-routehub', name: 'Встроенный адаптер AmneziaWG', installed: '0.9.3', available: '0.9.3', source: 'RouteHub', ramMb: 6, diskMb: 3, status: 'running', usedBy: 1, capabilities: ['AWG 2.0', 'AWG 3.1'] },
  ]
}

export function seedRuntime(): Runtime {
  const ok = (ms: number, j: number, at = 1): Runtime['profiles'][string] => ({
    state: 'ok', method: 'https', medianMs: ms, jitterMs: j, lossPct: 0, samples: 5, measuredAt: ago(at),
  })
  return {
    link: { state: 'online', latencyMs: 4, lastSyncAt: ago(0.05) },
    wan: { state: 'up', uplinkId: 'isp-main', publicIp: '95.••.••.17' },
    loadedRevision: 148,
    lastApply: { revision: 148, at: ago(60 * 26), result: 'ok' },
    networkChecks: { passed: 4, failed: 0, untested: 1, at: ago(12) },
    services: {
      core: { state: 'running', label: 'Xray 25.9.11 + sing-box 1.13.2', detail: 'Конфигурация r148 загружена' },
      zapret: { state: 'running', label: 'Zapret 2', detail: 'nfqws2 v1.0.9' },
      dns: { state: 'running', label: 'DoH через «Нидерланды / Эстония»' },
      collector: { state: 'running', label: 'Сбор телеметрии', detail: 'Каждые 5 с, в памяти' },
    },
    profiles: {
      'p-nl-ams': ok(84, 6),
      'p-ee-tll': ok(97, 9),
      'p-nl-rtm': { state: 'degraded', method: 'https', medianMs: 212, jitterMs: 88, lossPct: 20, samples: 5, measuredAt: ago(2), note: '1 из 5 проб не прошла' },
      'p-us-nyc': ok(161, 14, 9),
      'p-de-fra': ok(71, 4),
      'p-fi-hel': { state: 'stale', method: 'https', medianMs: 102, jitterMs: 11, lossPct: 0, samples: 5, measuredAt: ago(60 * 7), note: 'Последний замер 7 ч назад' },
      'p-fi-auto': { state: 'ok', method: 'https', medianMs: 92, jitterMs: 7, lossPct: 0, samples: 5, measuredAt: ago(2), note: 'Доступно 4 из 5 узлов · fi-02.example' },
      'p-awg-office': ok(23, 2, 3),
      'p-awg-kn': { state: 'disabled', method: 'handshake' },
    },
    groups: {
      'grp-nl-ee': { selectedProfileId: 'p-nl-ams', reason: 'Первый доступный по порядку', since: ago(60 * 9), state: 'ok', fallback: null },
      'grp-stream': { selectedProfileId: 'p-de-fra', reason: 'Лучший результат: 71 мс, разброс 4 мс, потерь нет', since: ago(60 * 3), state: 'ok', fallback: null },
    },
    sets: {
      'set-blocked': { version: '2026-11-19.2', lastAttempt: ago(42), lastSuccess: ago(42), nextRun: inMin(318), status: 'ok' },
      'set-cdn': {
        version: '2026-11-12', lastAttempt: ago(95), lastSuccess: ago(60 * 24 * 7), nextRun: inMin(25), status: 'failed',
        error: 'HTTP 503 от источника.',
      },
    },
    dns: {
      'dns-main': {
        primary: { state: 'ok', method: 'https', medianMs: 31, samples: 3, measuredAt: ago(1) },
        fallback: { state: 'ok', method: 'https', medianMs: 18, samples: 3, measuredAt: ago(1) },
        direct: { state: 'ok', method: 'https', medianMs: 14, samples: 3, measuredAt: ago(1) },
        directStatus: { ok: true, state: 'ok', latencyMs: 14, consecutiveFailures: 0 },
        active: 'primary',
        ipv6Guard: 'vpn-only',
        ipv6DnsMode: 'nat6',
        vpnFallbackCount: 0,
        blocklist: {
          entries: 177_587,
          sampleBlocked: true,
          updatedAt: ago(180),
          nextRefreshAt: inMin(60 * 21),
          sizeBytes: 3_420_160,
          refreshing: false,
        },
      },
      'dns-office': { primary: { state: 'untested', method: 'https' }, fallback: null, active: 'none' },
    },
    zapret: {
      youtube: {
        engine: 'running', packetsSeen: true, payloadCheck: 'ok', effective: 'Zapret · стратегия «YouTube 2026 · Multisplit + Fake TLS»',
        packets: 1428, bytes: 1_840_320, queueSeq: 200, mode: 'connbytes', udpReachable: false, lanMode: 'redirect-tcp',
        nfqws2Version: '1.0.9', bundledVersion: '1.0.9', luaBundleVersion: '2026.11', blobCount: 14, usingBundledBinary: true,
        pid: 4128, rssKb: 3840, uptimeSec: 18_420, trialActive: false, trialQueue: 315, replyHookActive: true,
        tcpPackets: 1428, tcpBytes: 1_840_320, udpPackets: 612, udpBytes: 428_960,
      },
      discord: {
        engine: 'running', packetsSeen: true, payloadCheck: 'ok', effective: 'Zapret · стратегия «Discord 2026 · TLS + STUN UDP»',
        packets: 1428, bytes: 1_840_320, queueSeq: 200, mode: 'connbytes', udpReachable: false, lanMode: 'redirect-tcp',
        nfqws2Version: '1.0.9', bundledVersion: '1.0.9', luaBundleVersion: '2026.11', blobCount: 14, usingBundledBinary: true,
        pid: 4128, rssKb: 3840, uptimeSec: 18_420, trialActive: false, trialQueue: 315, replyHookActive: true,
        tcpPackets: 1428, tcpBytes: 1_840_320, udpPackets: 612, udpBytes: 428_960,
      },
    },
    zapretTelemetry: {
      packets: 2040, bytes: 2_269_280, queueSeq: 200, packetsSeen: true, mode: 'connbytes', udpReachable: false, lanMode: 'redirect-tcp',
      nfqws2Version: '1.0.9', bundledVersion: '1.0.9', luaBundleVersion: '2026.11', blobCount: 14, usingBundledBinary: true,
      pid: 4128, rssKb: 3840, uptimeSec: 18_420, trialActive: false, trialQueue: 315, replyHookActive: true,
      tcpPackets: 1428, tcpBytes: 1_840_320, udpPackets: 612, udpBytes: 428_960,
    },
    engines: seedEngines(),
    trial: null,
  }
}

/* ───────────────────────────── catalogues ───────────────────────────── */

export function seedZapretStrategyCatalog(): ZapretStrategyInfo[] {
  return [
    {
      id: 'youtube-2026-multisplit',
      name: 'YouTube 2026 · Multisplit + Fake TLS',
      description: 'Разделение ClientHello по SNI + фейковый TLS 1.3 с автоподбором TTL и обходом 16 КБ ТСПУ.',
      builtIn: true,
      editable: false,
      services: ['youtube'],
      protos: ['tcp', 'udp'],
      requiresConnbytes: true,
      args: '--filter-tcp=443 --lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=6 --lua-desync=multisplit:pos=1,sniext+1:seqovl=681:seqovl_pattern=tls_google --new --filter-udp=443 --lua-desync=fake:blob=quic_initial_google:repeats=4',
      updatedAt: atSeed(60 * 24 * 2),
    },
    {
      id: 'youtube-2026-fakedsplit',
      name: 'YouTube 2026 · Fakedsplit TCP',
      description: 'Комбинированный fakedsplit для провайдеров с агрессивным DPI на googlevideo.com.',
      builtIn: true,
      editable: false,
      services: ['youtube'],
      protos: ['tcp'],
      requiresConnbytes: true,
      args: '--filter-tcp=443 --lua-desync=fakedsplit:blob=fake_default_tls:pos=midsld:badsum --lua-desync=multidisorder:pos=1,midsld',
      updatedAt: atSeed(60 * 24 * 2),
    },
    {
      id: 'youtube-2026-quic-google',
      name: 'YouTube 2026 · QUIC + Disorder',
      description: 'Усиленный обход HTTP/3 QUIC (UDP 443) + TCP disorder для 4K-потоков YouTube.',
      builtIn: true,
      editable: false,
      services: ['youtube'],
      protos: ['tcp', 'udp'],
      requiresConnbytes: true,
      args: '--filter-tcp=443 --lua-desync=multidisorder:pos=1,sniext+1 --new --filter-udp=443 --lua-desync=fake:blob=quic_initial_google:repeats=6:ip_autottl=-2,3-20',
      updatedAt: atSeed(60 * 24 * 2),
    },
    {
      id: 'discord-2026-tls-stun',
      name: 'Discord 2026 · TLS + STUN UDP',
      description: 'Обход блокировки веб-клиента, Gateway WSS и голосовых каналов STUN/WebRTC UDP 50000-65535.',
      builtIn: true,
      editable: false,
      services: ['discord'],
      protos: ['tcp', 'udp'],
      requiresConnbytes: true,
      args: '--filter-tcp=443 --lua-desync=fake:blob=fake_default_tls:tcp_ts_up:repeats=4 --lua-desync=multisplit:pos=midsld --new --filter-udp=50000-65535 --lua-desync=fake:blob=stun_discord:repeats=6',
      updatedAt: atSeed(60 * 24 * 2),
    },
    {
      id: 'discord-2026-fake-syndata',
      name: 'Discord 2026 · Fake Syndata + Disorder',
      description: 'Резервная стратегия Discord для сетей с жёсткой фильтрацией TCP-рукопожатий.',
      builtIn: true,
      editable: false,
      services: ['discord'],
      protos: ['tcp', 'udp'],
      requiresConnbytes: true,
      args: '--filter-tcp=443 --lua-desync=syndata:blob=tls_clienthello_www_google_com --lua-desync=multidisorder:pos=1,midsld --new --filter-udp=443,50000-65535 --lua-desync=fake:repeats=4',
      updatedAt: atSeed(60 * 24 * 2),
    },
    {
      id: 'cloudflare-16kb-2026',
      name: 'Cloudflare 16KB · Анти-ТСПУ 2026',
      description: 'Снимает зависание HTTPS-потоков на 16–20 КБ за Cloudflare/CDN (seqovl + reply-hook autottl).',
      builtIn: true,
      editable: false,
      services: ['youtube', 'discord'],
      protos: ['tcp'],
      requiresConnbytes: true,
      args: '--filter-tcp=443 --lua-desync=multisplit:pos=1,2,midsld:seqovl=652:seqovl_pattern=tls_clienthello_max_ru --lua-desync=fake:blob=fake_default_tls:ip_autottl=-1,3-20:badseq',
      updatedAt: atSeed(60 * 24 * 2),
    },
    {
      id: 'universal-ru-2026',
      name: 'Universal RU 2026 · Баланс',
      description: 'Универсальный профиль 2026 для большинства российских ISP: TLS 1.3 multisplit + QUIC fake.',
      builtIn: true,
      editable: false,
      services: ['youtube', 'discord'],
      protos: ['tcp', 'udp'],
      requiresConnbytes: true,
      args: '--filter-tcp=80,443 --lua-desync=fake:blob=fake_default_tls:badseq:repeats=4 --lua-desync=multisplit:pos=1,midsld --new --filter-udp=443 --lua-desync=fake:blob=quic_initial_google:repeats=4',
      updatedAt: atSeed(60 * 24 * 2),
    },
    {
      id: 'custom-rostelecom-2026',
      name: 'Мой профиль · Ростелеком дом',
      description: 'Пользовательская стратегия с мягким autottl=-2 и защитой от обрыва 16 КБ.',
      builtIn: false,
      editable: true,
      services: ['youtube', 'discord'],
      protos: ['tcp', 'udp'],
      requiresConnbytes: true,
      args: '--filter-tcp=443 --lua-desync=multisplit:pos=1,sniext+1:seqovl=512 --lua-desync=fake:blob=fake_default_tls:ip_autottl=-2,4-18 --new --filter-udp=443 --lua-desync=fake:blob=quic_initial_google:repeats=3',
      updatedAt: atSeed(60 * 4),
    },
  ]
}

export function seedStrategies(): ZapretStrategy[] {
  return seedZapretStrategyCatalog().flatMap((item) =>
    item.services
      .filter((s): s is 'youtube' | 'discord' => s === 'youtube' || s === 'discord')
      .map((service): ZapretStrategy => ({
        id: item.id,
        name: item.name,
        service,
        protos: item.protos.filter((p): p is 'tcp' | 'udp' => p === 'tcp' || p === 'udp'),
        readiness: 'ready',
        kernelDependency: item.requiresConnbytes ? 'nfnetlink_queue, xt_connbytes' : 'nfnetlink_queue',
        queueOwner: 'nfqws2 (очередь 314)',
      })),
  )
}

export function seedZapretLogs(): string[] {
  return [
    '2026-11-19T08:52:04Z [INFO]  nfqws2 v1.0.9 (bundled aarch64) starting pid=4128 qnum=200',
    '2026-11-19T08:52:04Z [INFO]  lua: loaded bundle zapret-lib v2026.11 (14 binary blobs: fake_default_tls, quic_initial_google, stun_discord, ...)',
    '2026-11-19T08:52:04Z [INFO]  iptables: chain RH_ZAPRET_OUT attached (TCP 80,443 + UDP 443,50000-65535)',
    '2026-11-19T08:52:04Z [INFO]  iptables: chain RH_ZAPRET_IN reply-hook active (autottl SYN-ACK tracking enabled)',
    '2026-11-19T08:52:05Z [INFO]  profile youtube=youtube-2026-multisplit (2 blocks) discord=discord-2026-tls-stun (2 blocks)',
    '2026-11-19T08:53:12Z [INFO]  desync tcp 192.168.1.55:51420 -> rr3---sn-jvhnu5g-n8vs.googlevideo.com:443 [multisplit+fake_tls, autottl=7]',
    '2026-11-19T08:54:01Z [INFO]  desync tcp 192.168.1.20:49218 -> www.youtube.com:443 [seqovl=681, reply-hook ttl=57]',
    '2026-11-19T08:55:27Z [INFO]  desync udp 192.168.1.10:53104 -> gateway.discord.gg:50008 [stun_discord x6]',
    '2026-11-19T08:56:44Z [WARN]  conntrack: 16KB stall guard triggered on 104.18.32.7:443 — switched to seqovl_pattern=tls_clienthello_max_ru',
    '2026-11-19T08:58:19Z [INFO]  trial-queue 315 ready (zero-downtime probe isolation verified)',
    '2026-11-19T08:59:42Z [INFO]  stats: RH_ZAPRET_OUT tcp=1428 pkts (1.84 MB) udp=612 pkts (429 KB) rss=3840 KB',
  ]
}

export function seedGeo(): GeoSource[] {
  return [
    {
      id: 'geosite',
      kind: 'geosite',
      name: 'v2fly domain-list-community',
      repository: 'https://github.com/v2fly/domain-list-community',
      asset: 'dlc.dat',
      version: '2026-11-18',
      sizeKb: 2240,
      sizeBytes: 2_293_760,
      tags: 1412,
      lastCheck: ago(60 * 5),
      updatedAt: ago(60 * 5),
      lastCheckedAt: ago(60 * 5),
      nextUpdateAt: inMin(60 * 19),
      status: 'ready',
      auto: true,
      frequency: 24,
      usedTags: ['ru-blocked', 'category-ads-all', 'netflix', 'disney', 'discord', 'tiktok'],
      usedByCount: 5,
      lastDiff: { added: 24, removed: 6, total: 1412, prevTotal: 1394 },
      history: [
        { at: ago(60 * 5), fromVersion: '2026-11-17', toVersion: '2026-11-18', added: 24, removed: 6, total: 1412, outcome: 'applied' },
        { at: ago(60 * 29), fromVersion: '2026-11-16', toVersion: '2026-11-17', added: 11, removed: 2, total: 1394, outcome: 'applied' },
      ],
    },
    {
      id: 'geoip',
      kind: 'geoip',
      name: 'Loyalsoldier geoip',
      repository: 'https://github.com/Loyalsoldier/v2ray-rules-dat',
      asset: 'geoip.dat',
      version: '2026-11-14',
      sizeKb: 5120,
      sizeBytes: 5_242_880,
      tags: 251,
      lastCheck: ago(60 * 5),
      updatedAt: ago(60 * 24 * 4),
      lastCheckedAt: ago(60 * 5),
      lastAttemptAt: ago(60 * 5),
      nextUpdateAt: inMin(60 * 19),
      status: 'stale',
      error: 'Новая версия не прошла проверку подписи — используется 2026-11-14',
      lastError: 'Новая версия не прошла проверку подписи — используется 2026-11-14',
      auto: true,
      frequency: 24,
      usedTags: [],
      usedByCount: 0,
      lastDiff: { added: 3, removed: 1, total: 251, prevTotal: 249 },
      history: [
        { at: ago(60 * 5), fromVersion: '2026-11-14', toVersion: '2026-11-19', added: 0, removed: 0, total: 251, outcome: 'failed', error: 'Проверка подписи не пройдена' },
        { at: ago(60 * 24 * 4), fromVersion: '2026-11-10', toVersion: '2026-11-14', added: 3, removed: 1, total: 251, outcome: 'applied' },
      ],
    },
  ]
}

export function seedSubscriptionStatus(): SubscriptionStatus[] {
  return [
    { subscriptionId: 'sub-vpnbox', lastSuccess: { at: ago(60 * 4), revision: 'snap-0042', profiles: 4 }, lastAttempt: { at: ago(60 * 4), ok: true }, nextRun: inMin(60 * 8) },
    { subscriptionId: 'sub-lite', lastSuccess: { at: ago(60 * 30), revision: 'snap-0007', profiles: 0 }, lastAttempt: { at: ago(60 * 6), ok: false, code: 'EMPTY_RESPONSE', reason: 'Поставщик вернул пустой список. Сохранён предыдущий снимок snap-0007.' }, nextRun: inMin(60 * 18) },
  ]
}

export function seedFlows(): ClassifiedFlow[] {
  return [
    { id: 'f-cs-match', deviceId: 'd-pc', app: 'Counter‑Strike 2', category: 'match', confidence: 'high', detectedAt: 'open', dst: '155.133.252.37:27031', proto: 'udp', route: 'Напрямую · Ростелеком', priority: 'IntelliQoS «Игры»', note: 'Сигнатура Valve SDR при открытии соединения → прямой маршрут для этого потока. Остальной трафик ПК по своей политике.' },
    { id: 'f-cs-update', deviceId: 'd-pc', app: 'Counter‑Strike 2', category: 'update', confidence: 'high', detectedAt: 'open', dst: 'cache4-fra1.steamcontent.com:443', proto: 'tcp', route: 'По политике: правило «Steam загрузки напрямую»', priority: 'Обычный', note: 'Обновление игры не входит в автоматику — идёт по штатной политике устройства.' },
    { id: 'f-val-late', deviceId: 'd-pc', app: 'Valorant', category: 'match', confidence: 'medium', detectedAt: 'late', dst: '43.229.65.10:7120', proto: 'udp', route: 'Без изменений (поток уже открыт)', priority: 'IntelliQoS «Игры»', note: 'Сигнал появился после открытия соединения: доступен только приоритет и диагностика. Новые соединения матча получат прямой маршрут.' },
    { id: 'f-val-blocked', deviceId: 'd-pc', app: 'Valorant', category: 'login', confidence: 'medium', detectedAt: 'open', dst: 'auth.riotgames.com:443', proto: 'tcp', route: 'VPN «Нидерланды / Эстония»', priority: 'Обычный', note: 'Явное VPN-правило «Заблокированные ресурсы» сохраняет приоритет над игровым сигналом.' },
    { id: 'f-ps5-unknown', deviceId: 'd-ps5', app: 'Неизвестно', category: 'unknown', confidence: 'none', detectedAt: 'open', dst: '52.40.••.••:3478', proto: 'udp', route: 'По политике сегмента «Дом»', priority: 'Обычный', note: 'Классификация недоступна для этого устройства: пресет PSN выключен, общий UDP сам по себе не даёт права на переключение.' },
  ]
}

export function seedUpdates(): UpdateInfo[] {
  return [
    {
      component: 'routehub', name: 'RouteHub', current: '2.4.0', target: '2.5.0-beta.2', channel: 'beta', state: 'available', signature: 'verified', autoUpdate: false,
      checks: [], history: [{ at: ago(60 * 24 * 12), from: '2.3.4', to: '2.4.0', result: 'ok' }],
    },
    {
      component: 'xray', name: 'Ядро Xray', current: '25.9.11', target: '25.11.2', channel: 'stable', state: 'available', signature: 'verified', autoUpdate: false,
      checks: [], history: [{ at: ago(60 * 24 * 40), from: '25.7.26', to: '25.9.11', result: 'ok' }, { at: ago(60 * 24 * 41), from: '25.7.26', to: '25.9.10', result: 'rolled-back' }],
    },
    {
      component: 'sing-box', name: 'Ядро sing-box', current: '1.13.2', target: '1.13.4', channel: 'stable', state: 'available', signature: 'verified', autoUpdate: false,
      checks: [], history: [],
    },
    {
      component: 'zapret', name: 'Zapret', current: '71.4', target: null, channel: 'stable', state: 'up-to-date', signature: 'verified', autoUpdate: true,
      checks: [], history: [{ at: ago(60 * 24 * 5), from: '71.3', to: '71.4', result: 'ok' }],
    },
    {
      component: 'geodata', name: 'GeoIP / GeoSite', current: '2026-11-18', target: '2026-11-19', channel: 'stable', state: 'available', signature: 'unverified', autoUpdate: true,
      checks: [], history: [{ at: ago(60 * 5), from: '2026-11-14', to: '2026-11-19', result: 'failed' }],
    },
  ]
}

export function seedSystemUpdate(): SystemUpdateStatus {
  return {
    currentVersion: '0.1.0-alpha.10',
    arch: 'aarch64-3.10',
    channel: 'prerelease',
    installMode: 'entware',
    installRoot: '/opt',
    canApply: true,
    unsupportedReason: null,
    state: 'available',
    checkedAt: ago(18),
    available: {
      version: '0.1.0',
      tag: 'v0.1.0',
      channel: 'stable',
      publishedAt: ago(120),
      notes: [
        '### Что нового в v0.1.0',
        '- **Первый стабильный релиз RouteHub:** полный цикл маршрутизации для Keenetic ARM64 (VLESS/Reality, Trojan, Shadowsocks, AmneziaWG 2.0/3.1, гибридный TPROXY, DNS-резолвер DoH/DoT, Zapret2 v1.0.9 Pro).',
        '- **Надёжный холодный старт:** автоматическая подгрузка `xt_TPROXY.ko` и резервный откат `TPROXY → redirect-tcp → панель` гарантируют доступность веб-панели после перезагрузки роутера.',
        '- **Безопасное OTA-обновление внутренней памяти:** `service.sh` автоматически обновляется и корректно разворачивает `.lua.gz` и ассеты Zapret2 без ручного вмешательства.',
      ].join('\n'),
      filename: 'routehub-0.1.0-aarch64-3.10.ipk',
      url: 'https://github.com/MuKeLaNGlo/keenetic-routehub/releases/download/v0.1.0/routehub-0.1.0-aarch64-3.10.ipk',
      sha256: '4f9c2e8a71b03d5f1c9a0e6b4d2f8a1c3e5b7d9f0a2c4e6b8d0f1a3c5e7b9d01',
      size: 12_845_056,
      binarySha256: '8b1d4f6a9c2e0b3d5f7a9c1e3b5d7f9a0c2e4b6d8f0a1c3e5b7d9f1a3c5e7b9d',
      binarySize: 24_117_248,
      staged: false,
    },
    rollback: {
      available: true,
      version: '0.1.0-alpha.1',
      backedUpAt: ago(60 * 24 * 3),
    },
    lastOperation: {
      id: 'upd-0123456789abcdef',
      action: 'apply',
      fromVersion: '0.1.0-alpha.1',
      toVersion: '0.1.0-alpha.2',
      startedAt: ago(60 * 24 * 3),
      finishedAt: ago(60 * 24 * 3),
      status: 'succeeded',
      stage: 'verified',
      message: 'Обновление до 0.1.0-alpha.2 подтверждено',
      error: null,
    },
    error: null,
    history: [
      {
        at: ago(60 * 24 * 3),
        action: 'apply',
        from: '0.1.0-alpha.1',
        to: '0.1.0-alpha.2',
        result: 'ok',
        detail: 'SIGUSR2 handoff verified',
      },
    ],
  }
}

export function seedSystemStorage(): SystemStorageReport {
  const xrayCore = {
    systemVersion: '26.11.9',
    managedVersion: '26.11.9',
    managedActive: false,
    managedArchiveBytes: 14_147_451,
    managedTmpBytes: 0,
    managedRedundant: true,
  }
  const breakdown = {
    binaryBytes: 24_310_528,
    rollbackBytes: 24_117_248,
    geoipBytes: 7_536_640,
    dnsBlocklistBytes: 3_420_160,
    revisionsBytes: 1_245_184,
    xrayCoreBytes: 18_874_368,
    logsBytes: 2_202_009,
    tempBytes: 430_080,
    backupsBytes: 1_654_784,
    otherBytes: 15_205_223,
  }
  const reclaimableByCategory = {
    revisionsBytes: Math.round(breakdown.revisionsBytes * 0.85),
    logsBytes: 1_916_928,
    tempBytes: breakdown.tempBytes,
    backupsBytes: breakdown.backupsBytes,
    rollbackBytes: breakdown.rollbackBytes,
    xrayCoreBytes: xrayCore.managedRedundant ? xrayCore.managedArchiveBytes : 0,
  }
  const safeReclaimableBytes =
    reclaimableByCategory.revisionsBytes
    + reclaimableByCategory.logsBytes
    + reclaimableByCategory.tempBytes
    + reclaimableByCategory.backupsBytes
    + reclaimableByCategory.xrayCoreBytes
  const reclaimableBytes = reclaimableByCategory.rollbackBytes + safeReclaimableBytes
  return {
    mounts: [
      {
        id: 'install',
        label: 'Хранилище Entware',
        path: '/opt',
        totalBytes: 268_435_456,
        usedBytes: 98_566_144,
        availableBytes: 169_869_312,
      },
      {
        id: 'tmp',
        label: 'Оперативная память (tmpfs)',
        path: '/tmp',
        totalBytes: 134_217_728,
        usedBytes: 14_680_064,
        availableBytes: 119_537_664,
      },
    ],
    breakdown,
    rollbackAvailable: true,
    reclaimableBytes,
    safeReclaimableBytes,
    reclaimableByCategory,
    autoCleanup: {
      enabled: true,
      intervalHours: 24,
      lastRunAt: ago(60 * 6),
      nextRunAt: inMin(60 * 18),
      lastFreedBytes: 1_420_288,
      totalFreedBytes: 18_743_296,
      lastError: null,
    },
    xrayCore,
    updateBusy: false,
  }
}

export function seedRevisions(): Revision[] {
  return [
    { revision: 148, at: ago(60 * 26), by: 'Панель · 192.168.1.20', summary: 'Пылесос: локальные переопределения', result: 'ok', changes: 2 },
    { revision: 147, at: ago(60 * 50), by: 'Панель · 192.168.1.20', summary: 'Группа «Стриминг»: временный прямой выход при отказе', result: 'ok', changes: 1 },
    { revision: 146, at: ago(60 * 52), by: 'Панель · 192.168.1.20', summary: 'Пробное применение на Pixel‑8 (истекло)', result: 'trial-expired', changes: 1 },
    { revision: 145, at: ago(60 * 24 * 3), by: 'Импорт · cdn.txt', summary: 'Импорт: 1 правило CIDR в «Общие правила»', result: 'ok', changes: 1 },
    { revision: 144, at: ago(60 * 24 * 4), by: 'Обновление 2.4.0', summary: 'Миграция порядка правил из 2.3.4', result: 'ok', changes: 12 },
    { revision: 143, at: ago(60 * 24 * 4.1), by: 'Панель · 192.168.1.20', summary: 'DNS: резервный DoH напрямую', result: 'rolled-back', changes: 1 },
  ]
}

export function seedEvents(): JournalEvent[] {
  return [
    { id: 'e1', at: ago(9), type: 'profile', severity: 'warn', object: { kind: 'profile', id: 'p-nl-rtm', name: 'NL Rotterdam' }, title: 'Профиль работает с ухудшением', detail: '1 из 5 HTTPS-проб не прошла, медиана 212 мс.' },
    { id: 'e2', at: ago(42), type: 'subscription', severity: 'ok', object: { kind: 'set', id: 'set-blocked', name: 'Список блокировок' }, title: 'Набор обновлён до 2026-11-19.2', detail: '+38 записей, −4. Обязательные проверки пройдены.' },
    { id: 'e3', at: ago(95), type: 'subscription', severity: 'error', object: { kind: 'set', id: 'set-cdn', name: 'CDN игровых сервисов' }, title: 'Не удалось обновить набор', detail: 'HTTP 503. Используется последняя пригодная версия от 12 ноября.' },
    { id: 'e4', at: ago(60 * 3), type: 'failover', severity: 'info', object: { kind: 'group', id: 'grp-stream', name: 'Стриминг' }, title: 'Выбран DE Frankfurt', facts: [['Было', 'FI Helsinki'], ['Стало', 'DE Frankfurt'], ['Причина', 'Замер FI устарел; DE — лучший из подтверждённых (71 мс)'], ['Правил затронуто', '2']] },
    { id: 'e5', at: ago(60 * 4), type: 'subscription', severity: 'ok', object: { kind: 'subscription', id: 'sub-vpnbox', name: 'VPNBox' }, title: 'Подписка обновлена · snap-0042', detail: '4 профиля, изменений нет.' },
    { id: 'e6', at: ago(60 * 6), type: 'subscription', severity: 'warn', object: { kind: 'subscription', id: 'sub-lite', name: 'Резерв Lite' }, title: 'Пустой ответ подписки', detail: 'Сохранён предыдущий снимок snap-0007.' },
    { id: 'e7', at: ago(60 * 26), type: 'apply', severity: 'ok', object: { kind: 'revision', name: 'r148' }, title: 'Применена ревизия r148', detail: 'Проверка конфигурации, доступ к панели и контрольный трафик — успешно.' },
    { id: 'e8', at: ago(60 * 52), type: 'trial', severity: 'warn', object: { kind: 'device', id: 'd-pixel', name: 'Pixel‑8' }, title: 'Пробное применение истекло — восстановлена r145', detail: 'Подтверждение не получено за 120 с. Сервер вернул прежнюю конфигурацию.' },
    { id: 'e9', at: ago(60 * 24 * 4.1), type: 'rollback', severity: 'error', object: { kind: 'revision', name: 'r143' }, title: 'Откат r143: DNS недоступен после применения', detail: 'Контрольное разрешение имён не прошло. Восстановлена r142, откат проверен.' },
    { id: 'e10', at: ago(60 * 5), type: 'update', severity: 'error', object: { kind: 'component', name: 'GeoIP' }, title: 'GeoIP 2026-11-19 не прошёл проверку подписи', detail: 'Используется 2026-11-14.' },
  ]
}

export function seedDnsLog(): DnsLogEntry[] {
  return [
    { id: 1022, at: ago(0.05), client: '192.168.1.20', deviceId: 'd-mbp', deviceName: 'Ноутбук', domain: 'chatgpt.com', qtype: 'AAAA', outcome: 'aaaa-suppressed', latencyMs: 1, answer: 'NODATA (IPv6 Guard)', routeAction: 'vpn', matchedRuleName: 'ChatGPT и Claude' },
    { id: 1021, at: ago(0.08), client: '192.168.1.10', deviceId: 'd-pc', deviceName: 'Игровой ПК', domain: 'www.youtube.com', qtype: 'AAAA', outcome: 'aaaa-suppressed', latencyMs: 1, answer: 'NODATA (IPv6 Guard)', routeAction: 'zapret', matchedRuleName: 'Zapret · YouTube' },
    { id: 1020, at: ago(0.1), client: '192.168.1.55', deviceId: 'd-tv', deviceName: 'Телевизор', domain: 'ads.youtube.com', qtype: 'A', outcome: 'blocked', latencyMs: 1, answer: '0.0.0.0', routeAction: 'block', matchedRuleName: 'HaGeZi Adblock' },
    { id: 1019, at: ago(0.2), client: '192.168.1.20', deviceId: 'd-mbp', deviceName: 'Ноутбук', domain: 'proxmox.lan', qtype: 'A', outcome: 'rewrite', latencyMs: 0, answer: '192.168.1.100', routeAction: 'direct' },
    { id: 1018, at: ago(0.3), client: '10.20.0.31', deviceId: 'd-vacuum', deviceName: 'Пылесос', domain: 'telemetry.roborock.com', qtype: 'A', outcome: 'blocked', latencyMs: 1, answer: '0.0.0.0', routeAction: 'block' },
    { id: 1017, at: ago(0.5), client: '192.168.1.20', deviceId: 'd-mbp', deviceName: 'Ноутбук', domain: 'api.github.com', qtype: 'A', outcome: 'cached', latencyMs: 1, answer: '140.82.121.6', routeAction: 'direct' },
    { id: 1016, at: ago(0.8), client: '192.168.1.10', deviceId: 'd-pc', deviceName: 'Игровой ПК', domain: 'doubleclick.net', qtype: 'A', outcome: 'blocked', latencyMs: 1, answer: '0.0.0.0', routeAction: 'block' },
    { id: 1015, at: ago(1.1), client: '192.168.1.20', deviceId: 'd-mbp', deviceName: 'Ноутбук', domain: 'chatgpt.com', qtype: 'AAAA', outcome: 'allowed', latencyMs: 28, upstream: 'cloudflare-dns.com', answer: '2606:4700::6812:202f', routeAction: 'vpn', matchedRuleName: 'ChatGPT и Claude' },
    { id: 1014, at: ago(1.4), client: '192.168.1.55', deviceId: 'd-tv', deviceName: 'Телевизор', domain: 'lgad.cjpowercast.com', qtype: 'A', outcome: 'blocked', latencyMs: 1, answer: '0.0.0.0', routeAction: 'block' },
    { id: 1013, at: ago(1.7), client: '192.168.1.20', deviceId: 'd-mbp', deviceName: 'Ноутбук', domain: 'nas.home.lan', qtype: 'A', outcome: 'rewrite', latencyMs: 0, answer: '192.168.1.50', routeAction: 'direct' },
    { id: 1012, at: ago(2.0), client: '10.10.0.23', deviceId: 'd-pixel', deviceName: 'Телефон Миши', domain: 'app-measurement.com', qtype: 'A', outcome: 'blocked', latencyMs: 1, answer: '0.0.0.0', routeAction: 'block' },
    { id: 1011, at: ago(2.3), client: '192.168.1.10', deviceId: 'd-pc', deviceName: 'Игровой ПК', domain: 'online.sberbank.ru', qtype: 'A', outcome: 'cached', latencyMs: 1, answer: '194.54.14.131', routeAction: 'direct', matchedRuleName: 'Банки напрямую' },
    { id: 1010, at: ago(2.6), client: '192.168.1.20', deviceId: 'd-mbp', deviceName: 'Ноутбук', domain: 'keenetic.home.arpa', qtype: 'A', outcome: 'native', latencyMs: 2, upstream: 'KeeneticOS', answer: '192.168.1.1', routeAction: 'direct' },
    { id: 1009, at: ago(3.0), client: '10.20.0.40', domain: 'data.mistat.xiaomi.com', qtype: 'A', outcome: 'blocked', latencyMs: 1, answer: '0.0.0.0', routeAction: 'block' },
    { id: 1008, at: ago(3.4), client: '192.168.1.55', deviceId: 'd-tv', deviceName: 'Телевизор', domain: 'doubleclick.net', qtype: 'HTTPS', outcome: 'blocked', latencyMs: 1, answer: '0.0.0.0', routeAction: 'block' },
    { id: 1007, at: ago(4.0), client: '192.168.1.10', deviceId: 'd-pc', deviceName: 'Игровой ПК', domain: 'steamcontent.com', qtype: 'A', outcome: 'allowed', latencyMs: 19, upstream: 'cloudflare-dns.com', answer: '155.133.248.34', routeAction: 'direct', matchedRuleName: 'Steam загрузки напрямую' },
    { id: 1006, at: ago(4.5), client: '10.20.0.31', deviceId: 'd-vacuum', deviceName: 'Пылесос', domain: 'telemetry.roborock.com', qtype: 'A', outcome: 'blocked', latencyMs: 1, answer: '0.0.0.0', routeAction: 'block' },
    { id: 1005, at: ago(5.1), client: '10.10.0.23', deviceId: 'd-pixel', deviceName: 'Телефон Миши', domain: 'app-measurement.com', qtype: 'AAAA', outcome: 'blocked', latencyMs: 1, answer: '::', routeAction: 'block' },
    { id: 1004, at: ago(5.8), client: '192.168.1.41', deviceId: 'd-ps5', deviceName: 'PlayStation 5', domain: 'update.playstation.net', qtype: 'A', outcome: 'allowed', latencyMs: 32, upstream: 'cloudflare-dns.com', answer: '23.45.182.11', routeAction: 'direct' },
    { id: 1003, at: ago(6.2), client: '192.168.1.10', deviceId: 'd-pc', deviceName: 'Игровой ПК', domain: 'doubleclick.net', qtype: 'A', outcome: 'blocked', latencyMs: 1, answer: '0.0.0.0', routeAction: 'block' },
    { id: 1002, at: ago(7.4), client: '192.168.1.20', deviceId: 'd-mbp', deviceName: 'Ноутбук', domain: 'broken-upstream.invalid', qtype: 'A', outcome: 'error', latencyMs: 2004, upstream: 'cloudflare-dns.com', answer: 'SERVFAIL' },
    { id: 1001, at: ago(8.1), client: '192.168.1.55', deviceId: 'd-tv', deviceName: 'Телевизор', domain: 'lgad.cjpowercast.com', qtype: 'A', outcome: 'blocked', latencyMs: 1, answer: '0.0.0.0', routeAction: 'block' },
  ]
}

export function seedSystemLogs(source: SystemLogSource): string[] {
  if (source === 'update-helper') {
    return [
      '2026-11-19T06:00:01Z INFO  update-helper: started (pid=4812, target=0.1.0-alpha.10, install_root=/opt)',
      '2026-11-19T06:00:02Z INFO  update-helper: verifying sha256 for routehub-0.1.0-alpha.10-aarch64-3.10.ipk',
      '2026-11-19T06:00:04Z INFO  update-helper: checksum OK (4f9c2e8a…7b9d01)',
      '2026-11-19T06:00:05Z INFO  update-helper: backing up current binary to /opt/var/lib/routehub/rollback/routehub',
      '2026-11-19T06:00:07Z INFO  update-helper: staging new binary into /opt/sbin/routehub.new',
      '2026-11-19T06:00:08Z INFO  update-helper: atomic rename /opt/sbin/routehub.new -> /opt/sbin/routehub',
      '2026-11-19T06:00:08Z INFO  update-helper: sending SIGUSR2 to active daemon (pid=2104)',
      '2026-11-19T06:00:11Z INFO  update-helper: health check /api/status OK (version=0.1.0-alpha.10, uptime=2s)',
      '2026-11-19T06:00:11Z INFO  update-helper: upgrade completed cleanly',
    ]
  }
  return [
    '2026-11-19T08:52:01Z INFO  routehub: starting RouteHub 0.1.0-alpha.10 (aarch64-3.10, entware=/opt)',
    '2026-11-19T08:52:01Z INFO  config: loaded revision r148 (policies=9, profiles=9, devices=6)',
    '2026-11-19T08:52:02Z INFO  xray: system xray v26.11.9 detected at /opt/sbin/xray (managed archive redundant: 13.5 MiB)',
    '2026-11-19T08:52:02Z INFO  xray: started transparent proxy listener on 127.0.0.1:10808 (active=p-nl-ams)',
    '2026-11-19T08:52:03Z INFO  dns: local resolver bound to 127.0.0.1:18955 (protocol=doh, cache=on, rewrites=2)',
    '2026-11-19T08:52:04Z INFO  dns: loaded HaGeZi blocklist (177587 entries, 3.26 MiB)',
    '2026-11-19T08:52:04Z INFO  zapret: nfqws2 v1.0.9 queue 200 active (youtube=youtube-2026-multisplit, discord=discord-2026-tls-stun)',
    '2026-11-19T08:53:10Z WARN  probe: profile p-nl-rtm degraded (median=212ms, loss=20%, 4/5 ok)',
    '2026-11-19T08:55:00Z INFO  dns: query proxmox.lan (A) from 192.168.1.20 -> rewrite 192.168.1.100 (0ms)',
    '2026-11-19T08:56:12Z INFO  dns: query ads.youtube.com (A) from 192.168.1.55 -> blocked HaGeZi (1ms)',
    '2026-11-19T08:57:40Z WARN  dns: upstream cloudflare-dns.com returned SERVFAIL for broken-upstream.invalid (2004ms)',
    '2026-11-19T08:58:00Z INFO  storage: auto-cleanup check scheduled (interval=24h, reclaimable=18.2 MiB)',
    '2026-11-19T08:59:15Z INFO  panel: HTTP API listening on 192.168.1.1:8088 (sessions=1)',
  ]
}

export function seedRouterResources(): RouterResources {
  const nowMs = Date.now()
  const samples = Array.from({ length: 31 }, (_, i) => {
    const offsetSec = (30 - i) * 2
    const t = nowMs - offsetSec * 1000
    const wave = Math.sin(t / 7000) * 6 + Math.cos(t / 13000) * 4
    const cpu = Math.max(4, Math.min(95, Math.round((18 + wave) * 10) / 10))
    const ram = Math.max(25, Math.min(92, Math.round((54.2 + Math.sin(t / 19000) * 1.4) * 10) / 10))
    return { at: new Date(t).toISOString(), cpu, ram }
  })
  const last = samples[samples.length - 1]
  const ramTotal = 536_870_912
  const ramUsed = Math.round(ramTotal * ((last.ram ?? 54) / 100))
  const diskTotal = 268_435_456
  const diskUsed = 98_566_144
  const conntrackMax = 16_384
  const conntrackCount = 1_842 + Math.round(Math.sin(nowMs / 15_000) * 120)
  return {
    at: new Date(nowMs).toISOString(),
    windowSec: 60,
    intervalSec: 2,
    cpu: last.cpu,
    ram: { used: ramUsed, total: ramTotal, available: ramTotal - ramUsed },
    sharedRam: 14_680_064,
    disk: { used: diskUsed, total: diskTotal, available: diskTotal - diskUsed },
    routeHubRss: 26_214_400,
    xrayRss: 39_845_888,
    conntrack: {
      count: conntrackCount,
      max: conntrackMax,
      percent: Math.round((conntrackCount / conntrackMax) * 1000) / 10,
    },
    temperatureC: Math.round((58.2 + Math.sin(nowMs / 30_000) * 1.1) * 10) / 10,
    samples,
  }
}

export function seedVpnHistory(primaryProfileId = 'p-nl-ams', outageNow = false): VpnHistoryResponse {
  const count = 96
  const stepMin = 15
  const nowMs = Date.now()
  const samples: VpnPingSample[] = []
  let okCount = 0
  let outages = 0
  let prevOk = true
  const latencies: number[] = []
  for (let i = count - 1; i >= 0; i--) {
    const at = new Date(nowMs - i * stepMin * 60_000).toISOString()
    // Simulate one short 15-min outage ~7 hours ago, plus optional live outage
    const down = i === 29 || (outageNow && i < 2)
    if (down) {
      if (prevOk) outages += 1
      prevOk = false
      samples.push({ at, profileId: primaryProfileId, ok: false, latencyMs: null })
    } else {
      prevOk = true
      okCount += 1
      const base = 78 + Math.round(Math.sin(i * 0.45) * 11 + (i % 7 === 0 ? 22 : 0) + (i % 13 === 0 ? 18 : 0))
      const latencyMs = Math.max(42, base)
      latencies.push(latencyMs)
      samples.push({
        at,
        profileId: i === 28 ? 'p-ee-tll' : primaryProfileId,
        ok: true,
        latencyMs,
      })
    }
  }
  latencies.sort((a, b) => a - b)
  const avgLatencyMs = latencies.length ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length) : null
  const p95LatencyMs = latencies.length ? latencies[Math.min(latencies.length - 1, Math.floor(latencies.length * 0.95))] : null
  return {
    uptime24hPct: Math.round((okCount / count) * 1000) / 10,
    avgLatencyMs,
    p95LatencyMs,
    outages24h: outages,
    samples,
  }
}

export function seedAlertSettings(): AlertSettings {
  return {
    enabled: false,
    cooldownSec: 300,
    telegram: {
      enabled: false,
      chatId: '',
      botTokenConfigured: false,
    },
    webhook: {
      enabled: false,
      url: '',
      secretConfigured: false,
    },
    events: {
      vpnDown: true,
      vpnRecovered: true,
      failover: true,
      xrayCrash: true,
      conntrackHigh: true,
      tempHigh: true,
      diskLow: true,
      geoUpdateFailed: true,
      updateAvailable: false,
    },
  }
}

export function seedHitLog(): HitLogEntry[] {
  return [
    {
      id: 'hl-1012',
      at: ago(0.05),
      domain: 'chatgpt.com',
      port: 443,
      proto: 'tcp',
      clientIp: '192.168.1.20',
      deviceId: 'd-mbp',
      deviceName: 'Ноутбук',
      outboundTag: 'p-nl-ams',
      action: 'vpn',
      matchedRuleId: 'g-ai',
      matchedRuleName: 'ChatGPT и Claude',
    },
    {
      id: 'hl-1011',
      at: ago(0.12),
      domain: 'www.youtube.com',
      port: 443,
      proto: 'tcp',
      clientIp: '192.168.1.55',
      deviceId: 'd-tv',
      deviceName: 'Телевизор',
      outboundTag: 'zapret-youtube',
      action: 'zapret',
      matchedRuleName: 'Zapret · YouTube',
    },
    {
      id: 'hl-1010',
      at: ago(0.25),
      domain: 'online.sberbank.ru',
      port: 443,
      proto: 'tcp',
      clientIp: '10.10.0.23',
      deviceId: 'd-pixel',
      deviceName: 'Телефон Миши',
      outboundTag: 'direct',
      action: 'direct',
      matchedRuleId: 'g-banks',
      matchedRuleName: 'Банки напрямую',
    },
    {
      id: 'hl-1009b',
      at: ago(0.32),
      domain: '104.18.32.7',
      resolvedDomain: 'cdn.openai.com',
      resolvedDomainAmbiguous: true,
      port: 443,
      proto: 'tcp',
      clientIp: '192.168.1.20',
      deviceId: 'd-mbp',
      deviceName: 'Ноутбук',
      outboundTag: 'p-nl-ams',
      action: 'vpn',
      matchedRuleId: 'g-ai',
      matchedRuleName: 'ChatGPT и Claude',
    },
    {
      id: 'hl-1009',
      at: ago(0.4),
      domain: 'api.github.com',
      port: 443,
      proto: 'tcp',
      clientIp: '192.168.1.20',
      deviceId: 'd-mbp',
      deviceName: 'Ноутбук',
      outboundTag: 'direct',
      action: 'direct',
    },
    {
      id: 'hl-1008',
      at: ago(0.65),
      domain: 'doubleclick.net',
      port: 443,
      proto: 'tcp',
      clientIp: '192.168.1.55',
      deviceId: 'd-tv',
      deviceName: 'Телевизор',
      outboundTag: 'block',
      action: 'block',
      matchedRuleId: 'g-ads',
      matchedRuleName: 'Реклама и трекеры',
    },
    {
      id: 'hl-1007',
      at: ago(0.9),
      domain: 'discord.gg',
      port: 443,
      proto: 'udp',
      clientIp: '192.168.1.10',
      deviceId: 'd-pc',
      deviceName: 'Игровой ПК',
      outboundTag: 'p-nl-ams',
      action: 'vpn',
      matchedRuleId: 'h-discord-voice',
      matchedRuleName: 'Discord голос через VPN',
    },
    {
      id: 'hl-1006',
      at: ago(1.2),
      domain: 'steamcontent.com',
      port: 443,
      proto: 'tcp',
      clientIp: '192.168.1.10',
      deviceId: 'd-pc',
      deviceName: 'Игровой ПК',
      outboundTag: 'direct',
      action: 'direct',
      matchedRuleId: 'h-steam',
      matchedRuleName: 'Steam загрузки напрямую',
    },
    {
      id: 'hl-1005',
      at: ago(1.8),
      domain: 'claude.ai',
      port: 443,
      proto: 'tcp',
      clientIp: '192.168.1.20',
      deviceId: 'd-mbp',
      deviceName: 'Ноутбук',
      outboundTag: 'p-nl-ams',
      action: 'vpn',
      matchedRuleId: 'g-ai',
      matchedRuleName: 'ChatGPT и Claude',
    },
    {
      id: 'hl-1004',
      at: ago(2.4),
      domain: 'telemetry.roborock.com',
      port: 443,
      proto: 'tcp',
      clientIp: '10.20.0.31',
      deviceId: 'd-vacuum',
      deviceName: 'Пылесос',
      outboundTag: 'block',
      action: 'block',
    },
    {
      id: 'hl-1003',
      at: ago(3.1),
      domain: 'portal.work-example.ru',
      port: 443,
      proto: 'tcp',
      clientIp: '10.10.0.23',
      deviceId: 'd-pixel',
      deviceName: 'Телефон Миши',
      outboundTag: 'p-awg-office',
      action: 'vpn',
      matchedRuleId: 'dp-work',
      matchedRuleName: 'Рабочий портал',
    },
  ]
}

export function seedExtraSegments(): ExtraLanSegment[] {
  return [
    { iface: 'br2', cidr: '10.20.0.0/24', routerIp: '10.20.0.1', enabled: true },
    { iface: 'br3', cidr: '10.30.0.0/24', routerIp: '10.30.0.1', enabled: false },
  ]
}

export function seedTproxyProbe(): TproxyProbe {
  return {
    supported: true,
    xtTproxy: true,
    xtSocket: true,
    ipRule: true,
    detail: 'Гибридный TPROXY (TCP REDIRECT + UDP TPROXY) готов: xt_TPROXY и iproute2 (ip rule) доступны.',
    checkedAt: ago(4),
  }
}

export function seedLanModeState(): LanModeState {
  return {
    captureActive: true,
    mode: 'redirect-tcp',
    configuredMode: 'redirect-tcp',
    tproxy: seedTproxyProbe(),
    trial: null,
  }
}

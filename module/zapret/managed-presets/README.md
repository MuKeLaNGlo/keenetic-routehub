# Встроенные стратегии Zapret2 (2026)

IPK устанавливает файлы стратегий в `/opt/etc/routehub/zapret-strategies/` с правами `0644` (они **не** входят в `conffiles`, поэтому `opkg upgrade` и self-update обновляют их без конфликтов, сохраняя пользовательские `config.json`, `zapret.conf` и `zapret.args`).

В пакет RouteHub встроены проверенные артефакты официального релиза [bol-van/zapret2 v1.0.9](https://github.com/bol-van/zapret2/releases/tag/v1.0.9) (Lua compat 6) в `/opt/lib/routehub/zapret2/`:

| Артефакт | Путь в IPK | SHA-256 |
| --- | --- | --- |
| `zapret2-v1.0.9-openwrt-embedded.tar.gz` | исходный архив сборки | `7a4e11eba9ba0927581db591b5055e56bbca8376f43e7bd2b6a9fa696b753be0` |
| `binaries/linux-arm64/nfqws2` | `/opt/lib/routehub/zapret2/bin/nfqws2` (`0755`) | `adfab62bed1d16c8994968413efbfabef399eca09f6f542466d44857eb2f0484` |
| `lua/*.lua.gz` (`zapret-lib`, `zapret-antidpi`, `zapret-auto`, `zapret-obfs`) | `/opt/lib/routehub/zapret2/lua/*.lua.gz` (`0644`) | проверяется при сборке |
| 10 fake-блобов (`.bin`) | `/opt/lib/routehub/zapret2/fake/*.bin` (`0644`) | проверяется при сборке |

## Доступные пресеты

Совместимые базовые пресеты:
- `youtube-variant-1.args`, `youtube-variant-2.args`, `youtube-variant-3.args`
- `discord-variant-1.args`, `discord-variant-2.args`, `discord-variant-3.args`

Расширенные многоблочные (`--new`) пресеты 2026:
- `youtube-2026-multisplit.args` — TLS `multisplit` + `seqovl` + QUIC fake
- `youtube-2026-hostfakesplit.args` — TLS `hostfakesplit` + QUIC fake
- `youtube-2026-multidisorder.args` — fake TLS (`tcp_md5`) + `multidisorder` + QUIC fake
- `youtube-2026-autottl.args` — TLS `ip_autottl` (с использованием ограниченного ответного хука `RH_ZAPRET_IN`) + `multisplit` + QUIC fake
- `discord-2026-tcp-udp.args` — TLS `multisplit` + QUIC + UDP Voice (`19294-19344,50000-50100`, STUN / Discord IP discovery)
- `discord-2026-disorder-voice.args` — fake TLS Kyber + `multidisorder` + QUIC + UDP Voice STUN / Discord IP discovery
- `cloudflare-16kb-2026.args` — TLS `fakedsplit` для порта 443 и альт-портов Cloudflare (`2053,2083,2087,2096,8443`) + QUIC fake
- `universal-ru-2026.args` — комбинированный многоблочный профиль HTTP + TLS (`autottl` + `multisplit`) + QUIC + UDP Voice

Если в `/opt/etc/routehub/zapret.conf` параметр `NFQWS` не задан или равен устаревшему значению по умолчанию `/opt/usr/bin/nfqws2`, `routehub-zapret` автоматически выбирает встроенный `/opt/lib/routehub/zapret2/bin/nfqws2` (с откатом на `/opt/usr/bin/nfqws2`), сохраняя поддержку явных пользовательских путей `NFQWS`.

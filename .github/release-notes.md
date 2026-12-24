## RouteHub v0.1.0-alpha.12

Гибридный режим TPROXY (`TCP REDIRECT + UDP TPROXY`) для полной совместимости с Keenetic PPE, Telegram на порту 443 и нативного UDP/QUIC.

<!-- panel-notes-start -->
### Улучшения и исправления
- **Гибридный TPROXY (`TCP REDIRECT + UDP TPROXY`):** TCP-трафик теперь перехватывается через `nat PREROUTING` (`REDIRECT`), а UDP — через `mangle PREROUTING` (`TPROXY`). Это полностью исправляет загрузку медиа в Telegram (MTProto Obfuscated2 на TCP-порту 443) и сохраняет аппаратное ускорение Keenetic PPE без отключения QUIC.
- **Нативный UDP, QUIC и игры:** Discord Voice, Chrome Remote Desktop (STUN), HTTP/3 QUIC и WebRTC продолжают работать нативно через UDP TPROXY без принудительной блокировки UDP/443.
- **Дополнительные сегменты LAN в TPROXY:** дополнительные мосты (`br1`, `br2`, …) теперь полноценно обслуживаются по TCP и UDP в гибридном режиме TPROXY, а входящие проброшенные порты (homelab) остаются нетронутыми.
<!-- panel-notes-end -->

### Обновление
Обновитесь в один клик через раздел **Обновления** в панели RouteHub — настройки и активный VPN сохранятся.

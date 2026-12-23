#!/bin/sh
case "${type:-}:${table:-}" in
    iptables:nat|ip6tables:nat|ip6tables:filter) ;;
    *) exit 0 ;;
esac
[ -s /opt/var/run/routehub-dns/active ] || exit 0
[ -x /tmp/routehub-live/helpers/routehub-dns ] || exit 0
exec /tmp/routehub-live/helpers/routehub-dns refresh

#!/bin/sh
case "${type:-}:${table:-}" in
    iptables:nat|ip6tables:nat|ip6tables:filter) ;;
    *) exit 0 ;;
esac
[ -s /opt/var/run/routehub-dns/active ] || exit 0
exec /opt/lib/routehub/routehub-dns refresh

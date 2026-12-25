#!/bin/sh
# routehub-service-internal
# RouteHub offline-storage service script for Keenetic internal flash (/storage/routehub).
set -eu

PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077

root="${ROUTEHUB_INTERNAL_ROOT:-/storage/routehub}"
runtime="${ROUTEHUB_LIVE_DIR:-/tmp/routehub-live}"
panel_host="${ROUTEHUB_PANEL_HOST:-}"
panel_port="${ROUTEHUB_PANEL_PORT:-}"
dns_listen="${ROUTEHUB_DNS_LISTEN:-}"
log="${ROUTEHUB_LOG_FILE:-$runtime/routehub.log}"

config="$root/opt/etc/routehub/config.json"
pidfile="$runtime/routehub.pid"
lock="${ROUTEHUB_SERVICE_LOCK:-/tmp/routehub-internal-service.lock}"

stage_file() {
    sf_src="$1"
    sf_dst="$2"
    sf_mode="$3"
    [ -f "$sf_src" ] || return 1
    mkdir -p "$(dirname "$sf_dst")"
    sf_tmp="${sf_dst}.tmp.$$"
    cp "$sf_src" "$sf_tmp"
    chmod "$sf_mode" "$sf_tmp"
    mv -f "$sf_tmp" "$sf_dst"
}

stage_tree() {
    st_src="$1"
    st_dst="$2"
    st_default_mode="$3"
    [ -d "$st_src" ] || return 0
    mkdir -p "$st_dst"
    for st_item in "$st_src"/*; do
        [ -e "$st_item" ] || continue
        st_name=$(basename "$st_item")
        if [ -d "$st_item" ]; then
            (stage_tree "$st_item" "$st_dst/$st_name" "$st_default_mode")
        elif [ -f "$st_item" ]; then
            if [ "$st_default_mode" = "preserve" ]; then
                if [ -x "$st_item" ]; then
                    st_mode=0755
                else
                    st_mode=0644
                fi
            else
                st_mode="$st_default_mode"
            fi
            stage_file "$st_item" "$st_dst/$st_name" "$st_mode"
        fi
    done
}

prune_stale_dir_files() {
    ps_src="$1"
    ps_dst="$2"
    [ -d "$ps_src" ] && [ -d "$ps_dst" ] || return 0
    for ps_old in "$ps_dst"/*; do
        [ -f "$ps_old" ] || continue
        ps_name=$(basename "$ps_old")
        if [ ! -f "$ps_src/$ps_name" ]; then
            rm -f "$ps_old"
        fi
    done
}

prepare_runtime() {
    mkdir -p "$runtime" "$runtime/helpers"
    chmod 0700 "$runtime"

    stage_file "$root/opt/sbin/routehub" "$runtime/routehub" 0700
    if [ -f "$root/opt/sbin/xray" ]; then
        stage_file "$root/opt/sbin/xray" "$runtime/xray" 0700
    fi

    if [ -d "$root/opt/lib/routehub" ]; then
        for pr_file in "$root/opt/lib/routehub"/*; do
            [ -f "$pr_file" ] || continue
            pr_name=$(basename "$pr_file")
            if [ -x "$pr_file" ]; then
                pr_mode=0755
            else
                pr_mode=0644
            fi
            stage_file "$pr_file" "$runtime/helpers/$pr_name" "$pr_mode"
        done
    fi

    pr_z2_src="$root/opt/lib/routehub/zapret2"
    pr_z2_dst="$runtime/helpers/zapret2"
    if [ -d "$pr_z2_src" ]; then
        mkdir -p "$pr_z2_dst"
        if [ -d "$pr_z2_src/bin" ]; then
            stage_tree "$pr_z2_src/bin" "$pr_z2_dst/bin" 0755
        fi
        if [ -d "$pr_z2_src/lua" ]; then
            stage_tree "$pr_z2_src/lua" "$pr_z2_dst/lua" 0644
            prune_stale_dir_files "$pr_z2_src/lua" "$pr_z2_dst/lua"
        fi
        if [ -d "$pr_z2_src/fake" ]; then
            stage_tree "$pr_z2_src/fake" "$pr_z2_dst/fake" 0644
        fi
        if [ -d "$pr_z2_src/blobs" ]; then
            stage_tree "$pr_z2_src/blobs" "$pr_z2_dst/blobs" 0644
        fi
        if [ -d "$pr_z2_src/presets" ]; then
            stage_tree "$pr_z2_src/presets" "$pr_z2_dst/presets" 0644
        fi
        for pr_meta in "$pr_z2_src"/*; do
            [ -f "$pr_meta" ] || continue
            pr_meta_name=$(basename "$pr_meta")
            if [ -x "$pr_meta" ]; then
                pr_meta_mode=0755
            else
                pr_meta_mode=0644
            fi
            stage_file "$pr_meta" "$pr_z2_dst/$pr_meta_name" "$pr_meta_mode"
        done
        prune_stale_dir_files "$pr_z2_src" "$pr_z2_dst"
    else
        rm -rf "$pr_z2_dst"
    fi
}

service_pid() {
    [ -r "$pidfile" ] || return 1
    IFS= read -r sp_pid < "$pidfile" || return 1
    case "$sp_pid" in ''|*[!0-9]*|0|1) return 1 ;; esac
    kill -0 "$sp_pid" 2>/dev/null || return 1
    if [ -L "/proc/$sp_pid/exe" ]; then
        sp_exe=$(readlink "/proc/$sp_pid/exe" 2>/dev/null || true)
        case "$sp_exe" in
            "$runtime/routehub"|"$runtime/routehub (deleted)") ;;
            *)
                if [ ! -r "/proc/$sp_pid/cmdline" ] ||
                    ! tr '\0' '\n' < "/proc/$sp_pid/cmdline" 2>/dev/null | grep -Fx -- "$runtime/routehub" >/dev/null 2>&1; then
                    return 1
                fi
                ;;
        esac
    fi
    printf '%s\n' "$sp_pid"
}

resolve_panel_host() {
    if [ -n "$panel_host" ]; then
        printf '%s\n' "$panel_host"
        return 0
    fi
    if [ -r "$config" ]; then
        rph_val=$(awk '
            BEGIN { buf = "" }
            { gsub(/\r/, ""); buf = buf " " $0 }
            END {
                if (match(buf, /"panelHost"[ \t]*:[ \t]*"[^"]*"/)) {
                    h = substr(buf, RSTART, RLENGTH)
                    sub(/^[^:]*:[ \t]*"/, "", h)
                    sub(/"$/, "", h)
                    print h
                }
            }
        ' "$config" 2>/dev/null || true)
        if [ -n "$rph_val" ]; then
            printf '%s\n' "$rph_val"
            return 0
        fi
    fi
    printf '%s\n' "127.0.0.1"
}

resolve_panel_port() {
    if [ -n "$panel_port" ]; then
        printf '%s\n' "$panel_port"
        return 0
    fi
    if [ -r "$config" ]; then
        rpp_val=$(awk '
            BEGIN { buf = "" }
            { gsub(/\r/, ""); buf = buf " " $0 }
            END {
                if (match(buf, /"panelPort"[ \t]*:[ \t]*[0-9]+/)) {
                    p = substr(buf, RSTART, RLENGTH)
                    sub(/^[^:]*:[ \t]*/, "", p)
                    print p
                }
            }
        ' "$config" 2>/dev/null || true)
        if [ -n "$rpp_val" ]; then
            printf '%s\n' "$rpp_val"
            return 0
        fi
    fi
    printf '%s\n' "18952"
}

probe_panel_status() {
    pps_host=$(resolve_panel_host)
    pps_port=$(resolve_panel_port)
    (
        unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy no_proxy NO_PROXY
        if command -v wget >/dev/null 2>&1; then
            if wget --help 2>&1 | grep -q -- '-Y'; then
                wget -T 2 -Y off -qO- "http://${pps_host}:${pps_port}/api/status" >/dev/null 2>&1
                exit $?
            fi
            if wget --help 2>&1 | grep -q -- '--no-proxy'; then
                wget -q --no-proxy -T 2 -t 1 -O - "http://${pps_host}:${pps_port}/api/status" >/dev/null 2>&1
                exit $?
            fi
            wget -q -T 2 -O - "http://${pps_host}:${pps_port}/api/status" >/dev/null 2>&1
            exit $?
        fi
        if command -v curl >/dev/null 2>&1; then
            curl -fsS --noproxy '*' --max-time 2 "http://${pps_host}:${pps_port}/api/status" >/dev/null 2>&1
            exit $?
        fi
        exit 0
    )
}

wait_ready() {
    wr_remaining="${ROUTEHUB_READY_TIMEOUT:-25}"
    while [ "$wr_remaining" -gt 0 ]; do
        if ! service_pid >/dev/null 2>&1; then
            return 1
        fi
        if probe_panel_status; then
            return 0
        fi
        sleep 1
        wr_remaining=$((wr_remaining - 1))
    done
    return 1
}

supports_usr2_handoff() {
    su_pid="${1:-}"
    [ -n "$su_pid" ] || return 1
    [ -r "/proc/$su_pid/status" ] || return 1
    su_sig=$(kill -l USR2 2>/dev/null || printf '12')
    case "$su_sig" in ''|*[!0-9]*) su_sig=12 ;; esac
    awk -v sig="$su_sig" '
        $1 == "SigCgt:" {
            hex = tolower($2)
            n = length(hex)
            if (n < 8) exit 1
            word = substr(hex, n - 7, 8)
            val = 0
            for (i = 1; i <= 8; i++) {
                c = substr(word, i, 1)
                d = index("0123456789abcdef", c) - 1
                if (d < 0) exit 1
                val = val * 16 + d
            }
            bit = 1
            for (i = 1; i < sig; i++) bit *= 2
            if (int(val / bit) % 2 == 1) ok = 1
        }
        END { exit !ok }
    ' "/proc/$su_pid/status" 2>/dev/null
}

resolve_xray_binary() {
    if [ -x "$runtime/xray" ]; then
        printf '%s\n' "$runtime/xray"
    elif [ -x /opt/sbin/xray ]; then
        printf '%s\n' "/opt/sbin/xray"
    elif [ -x "$root/opt/sbin/xray" ]; then
        printf '%s\n' "$root/opt/sbin/xray"
    else
        printf '%s\n' "/opt/sbin/xray"
    fi
}

start_service() {
    if service_pid >/dev/null 2>&1; then
        return 0
    fi
    if [ ! -f "$root/opt/sbin/routehub" ] || [ ! -r "$config" ]; then
        echo "RouteHub executable or configuration is missing" >&2
        return 1
    fi

    if [ -r "$root/native-routing.sh" ]; then
        sh "$root/native-routing.sh"
    fi

    prepare_runtime
    mkdir -p "$(dirname "$log")"

    xray_bin=$(resolve_xray_binary)
    set -- serve -config "$config" -helper-dir "$runtime/helpers" -xray "$xray_bin" -log-file "$log"
    if [ -f "$root/allow-lan" ] || [ -f "$root/opt/etc/routehub/allow-lan" ]; then
        set -- "$@" -allow-lan
    fi
    if [ -r "$root/panel.key" ]; then
        set -- "$@" -panel-key-file "$root/panel.key"
    elif [ -r "$root/opt/etc/routehub/panel.key" ]; then
        set -- "$@" -panel-key-file "$root/opt/etc/routehub/panel.key"
    fi
    if [ -n "$dns_listen" ]; then
        set -- "$@" -dns-listen "$dns_listen"
    fi

    if command -v start-stop-daemon >/dev/null 2>&1; then
        if start-stop-daemon --help 2>&1 | grep -q -- '-O'; then
            ROUTEHUB_INSTALL_ROOT="${ROUTEHUB_INSTALL_ROOT:-$root/opt}" \
            ROUTEHUB_INSTALL_MODE="${ROUTEHUB_INSTALL_MODE:-offline-storage}" \
            ROUTEHUB_SERVICE_SCRIPT="${ROUTEHUB_SERVICE_SCRIPT:-$root/service.sh}" \
            ROUTEHUB_LIVE_DIR="${ROUTEHUB_LIVE_DIR:-$runtime}" \
            ROUTEHUB_LIVE_EXE="${ROUTEHUB_LIVE_EXE:-$runtime/routehub}" \
            start-stop-daemon -S -b -m -p "$pidfile" -O /dev/null -x "$runtime/routehub" -- "$@"
        else
            ROUTEHUB_INSTALL_ROOT="${ROUTEHUB_INSTALL_ROOT:-$root/opt}" \
            ROUTEHUB_INSTALL_MODE="${ROUTEHUB_INSTALL_MODE:-offline-storage}" \
            ROUTEHUB_SERVICE_SCRIPT="${ROUTEHUB_SERVICE_SCRIPT:-$root/service.sh}" \
            ROUTEHUB_LIVE_DIR="${ROUTEHUB_LIVE_DIR:-$runtime}" \
            ROUTEHUB_LIVE_EXE="${ROUTEHUB_LIVE_EXE:-$runtime/routehub}" \
            start-stop-daemon -S -b -m -p "$pidfile" -x "$runtime/routehub" -- "$@" </dev/null >/dev/null 2>&1
        fi
    elif command -v nohup >/dev/null 2>&1; then
        ROUTEHUB_INSTALL_ROOT="${ROUTEHUB_INSTALL_ROOT:-$root/opt}" \
        ROUTEHUB_INSTALL_MODE="${ROUTEHUB_INSTALL_MODE:-offline-storage}" \
        ROUTEHUB_SERVICE_SCRIPT="${ROUTEHUB_SERVICE_SCRIPT:-$root/service.sh}" \
        ROUTEHUB_LIVE_DIR="${ROUTEHUB_LIVE_DIR:-$runtime}" \
        ROUTEHUB_LIVE_EXE="${ROUTEHUB_LIVE_EXE:-$runtime/routehub}" \
        nohup "$runtime/routehub" "$@" </dev/null >/dev/null 2>&1 &
        started_pid=$!
        if ! printf '%s\n' "$started_pid" > "$pidfile"; then
            kill -TERM "$started_pid" 2>/dev/null || true
            return 1
        fi
    else
        (
            trap '' HUP
            ROUTEHUB_INSTALL_ROOT="${ROUTEHUB_INSTALL_ROOT:-$root/opt}" \
            ROUTEHUB_INSTALL_MODE="${ROUTEHUB_INSTALL_MODE:-offline-storage}" \
            ROUTEHUB_SERVICE_SCRIPT="${ROUTEHUB_SERVICE_SCRIPT:-$root/service.sh}" \
            ROUTEHUB_LIVE_DIR="${ROUTEHUB_LIVE_DIR:-$runtime}" \
            ROUTEHUB_LIVE_EXE="${ROUTEHUB_LIVE_EXE:-$runtime/routehub}" \
            exec "$runtime/routehub" "$@" </dev/null >/dev/null 2>&1
        ) &
        started_pid=$!
        if ! printf '%s\n' "$started_pid" > "$pidfile"; then
            kill -TERM "$started_pid" 2>/dev/null || true
            return 1
        fi
    fi

    if ! wait_ready; then
        if ! service_pid >/dev/null 2>&1; then
            rm -f "$pidfile"
        fi
        echo "RouteHub did not become ready. See $log." >&2
        return 1
    fi
}

stop_service() {
    if pid=$(service_pid 2>/dev/null); then
        kill -TERM "$pid" 2>/dev/null || true
        remaining=12
        while service_pid >/dev/null 2>&1; do
            if [ "$remaining" -eq 0 ]; then
                echo "RouteHub did not stop. See $log." >&2
                return 1
            fi
            sleep 1
            remaining=$((remaining - 1))
        done
    fi
    if [ -f /opt/var/run/routehub-transparent.active ] &&
        [ -x "$runtime/helpers/routehub-transparent" ]; then
        "$runtime/helpers/routehub-transparent" stop || return 1
    fi
    if [ -f /opt/var/run/routehub-redirect-tcp.active ] &&
        [ -x "$runtime/helpers/routehub-redirect-tcp" ]; then
        "$runtime/helpers/routehub-redirect-tcp" stop || return 1
    fi
    if [ -s /var/run/routehub-zapret/child ] &&
        [ -x "$runtime/helpers/routehub-zapret" ]; then
        ROUTEHUB_ZAPRET_ETC="$root/opt/etc/routehub" "$runtime/helpers/routehub-zapret" stop || return 1
    fi
    if [ -s /opt/var/run/routehub-dns/active ] &&
        [ -x "$runtime/helpers/routehub-dns" ]; then
        "$runtime/helpers/routehub-dns" stop || return 1
    fi
    rm -f "$pidfile"
}

upgrade_service() {
    if pid=$(service_pid 2>/dev/null); then
        prepare_runtime
        if supports_usr2_handoff "$pid"; then
            kill -USR2 "$pid" 2>/dev/null || true
            up_rem=25
            while [ "$up_rem" -gt 0 ]; do
                if ! kill -0 "$pid" 2>/dev/null; then
                    break
                fi
                up_exe=$(readlink "/proc/$pid/exe" 2>/dev/null || true)
                if [ "$up_exe" = "$runtime/routehub" ]; then
                    if wait_ready; then
                        return 0
                    fi
                    break
                fi
                sleep 1
                up_rem=$((up_rem - 1))
            done
        fi
        stop_service
        start_service
    else
        start_service
    fi
}

case "${1:-}" in
    start|start-once|stop|restart|upgrade|prepare|prepare-runtime)
        if ! mkdir "$lock" 2>/dev/null; then
            echo "A RouteHub service operation is already in progress" >&2
            exit 1
        fi
        trap 'rmdir "$lock" 2>/dev/null || true' EXIT
        trap 'exit 1' HUP INT TERM
        ;;
    status)
        if pid=$(service_pid 2>/dev/null); then
            if probe_panel_status; then
                printf 'RouteHub is running (PID %s, %s:%s)\n' "$pid" "$(resolve_panel_host)" "$(resolve_panel_port)"
            else
                printf 'RouteHub is running (PID %s)\n' "$pid"
            fi
            exit 0
        fi
        printf 'RouteHub is stopped\n'
        exit 1
        ;;
    *)
        printf 'Usage: %s {start|start-once|stop|restart|upgrade|status|prepare}\n' "$0" >&2
        exit 2
        ;;
esac

case "$1" in
    prepare|prepare-runtime) prepare_runtime ;;
    start|start-once) start_service ;;
    stop) stop_service ;;
    restart)
        stop_service
        start_service
        ;;
    upgrade) upgrade_service ;;
esac

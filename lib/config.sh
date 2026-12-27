#!/bin/bash
# Базовые секции конфигурации Hysteria 2: атомарная запись, сертификат с SAN,
# auth, QUIC 120s, DoT resolver, sniffing (с портами 5228-5230) и outbounds (mode: 4).

hysteria_group() {
    if getent group hysteria >/dev/null 2>&1; then echo "hysteria"; else echo "root"; fi
}

# Атомарная замена файла через rename(2) на той же ФС (исключает окно пустого файла O_TRUNC).
atomic_replace_file() {
    local file="$1" src_tmp="$2" dir staged
    [[ -L "$file" ]] && { rm -f "$src_tmp"; return 1; }
    dir=$(dirname "$file")
    staged=$(umask 077 && mktemp "${dir}/.cfg_atomic.XXXXXX") || return 1
    cat "$src_tmp" > "$staged" || { rm -f "$staged"; return 1; }
    rm -f "$src_tmp"
    if [[ -e "$file" ]]; then
        chmod --reference="$file" "$staged" 2>/dev/null || chmod 640 "$staged" 2>/dev/null || true
        chown --reference="$file" "$staged" 2>/dev/null || true
    else
        chmod 640 "$staged" 2>/dev/null || true
        chown "root:$(hysteria_group)" "$staged" 2>/dev/null || true
    fi
    sync "$staged" 2>/dev/null || true
    mv -f "$staged" "$file"
}

install_lib_bundle() {
    local src_lib_dir="$1" dst_lib_dir="${2:-$VPN_LIB_INSTALL_DIR}" f mode
    install -d -m 755 -o root -g root "$dst_lib_dir" || return 1
    for f in "${VPN_LIB_FILES[@]}"; do
        mode=644
        [[ "$f" == *.py ]] && mode=755
        install -m "$mode" -o root -g root "${src_lib_dir}/${f}" "${dst_lib_dir}/${f}" || return 1
    done
}

replace_file_content() {
    atomic_replace_file "$1" "$2"
}

cert_has_san() {
    local cert="${1:-$CERT_FILE}"
    openssl x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null | grep -Fq "DNS:${CERT_CN}"
}

# Создаёт самоподписанный сертификат с обязательным X509v3 SAN (DNS:bing.com).
ensure_certificate() {
    if [[ -s "$HYSTERIA_CERT" && -s "$HYSTERIA_KEY" ]] && openssl x509 -noout -in "$HYSTERIA_CERT" 2>/dev/null; then
        return 0
    fi
    openssl ecparam -genkey -name prime256v1 -out "$HYSTERIA_KEY" 2>/dev/null || return 1
    MSYS_NO_PATHCONV=1 openssl req -new -x509 -days "$CERT_DAYS" -key "$HYSTERIA_KEY" \
        -out "$HYSTERIA_CERT" -subj "/CN=${CERT_CN}" \
        -addext "subjectAltName=DNS:${CERT_CN}" 2>/dev/null || return 1
    return 0
}

get_auth_password() {
    local file="$1"
    awk '
        /^[^[:space:]#]/ { in_auth = ($0 ~ /^auth:[[:space:]]*$/); next }
        in_auth && /^[[:space:]]+password:/ {
            sub(/^[[:space:]]+password:[[:space:]]*/, "")
            sub(/[[:space:]]+$/, "")
            gsub(/^["\047]|["\047]$/, "")
            print
            exit
        }
    ' "$file"
}

set_auth_password() {
    local file="$1" new_password="$2" tmp
    validate_password "$new_password" || return 2
    tmp=$(mktemp)
    if ! awk -v pw="$new_password" '
        /^[^[:space:]#]/ { in_auth = ($0 ~ /^auth:[[:space:]]*$/) }
        in_auth && !done && /^[[:space:]]+password:/ {
            match($0, /^[[:space:]]+/)
            print substr($0, 1, RLENGTH) "password: " pw
            done = 1
            next
        }
        { print }
        END { if (!done) exit 3 }
    ' "$file" > "$tmp"; then
        rm -f "$tmp"
        return 3
    fi
    replace_file_content "$file" "$tmp"
}

quic_block() {
    cat <<EOF
ignoreClientBandwidth: true
udpIdleTimeout: ${UDP_IDLE_TIMEOUT}

quic:
  initStreamReceiveWindow: 8388608
  maxStreamReceiveWindow: 8388608
  initConnReceiveWindow: 20971520
  maxConnReceiveWindow: 20971520
  maxIdleTimeout: ${QUIC_IDLE_TIMEOUT}
  maxIncomingStreams: 1024
  disablePathMTUDiscovery: true
EOF
}

config_has_quic_tuning() {
    local file="$1"
    grep -Eq '^ignoreClientBandwidth:[[:space:]]*true' "$file" \
        && grep -Eq "^udpIdleTimeout:[[:space:]]*${UDP_IDLE_TIMEOUT}" "$file" \
        && awk -v idle="$QUIC_IDLE_TIMEOUT" '
            /^[^[:space:]#]/ { in_quic = ($0 ~ /^quic:/) }
            in_quic && /^[[:space:]]+disablePathMTUDiscovery:[[:space:]]*true/ { pmtu = 1 }
            in_quic && $1 == "maxIdleTimeout:" && $2 == idle { ok_idle = 1 }
            END { exit !(pmtu && ok_idle) }
        ' "$file"
}

ensure_quic_tuning() {
    local file="$1" tmp
    config_has_quic_tuning "$file" && return 0
    tmp=$(mktemp)
    awk '
        /^ignoreClientBandwidth:/ { next }
        /^udpIdleTimeout:/ { next }
        /^[^[:space:]#]/ { in_quic = ($0 ~ /^quic:/) }
        in_quic { next }
        { print }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
    tmp=$(mktemp)
    awk -v block="$(quic_block)" '
        !inserted && (/^resolver:/ || /^masquerade:/) {
            print block; print ""; inserted = 1
        }
        { print }
        END { if (!inserted) { print ""; print block } }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

resolver_block() {
    cat <<EOF
resolver:
  type: tls
  tls:
    addr: ${RESOLVER_TLS_ADDR}
    timeout: ${RESOLVER_TIMEOUT}
    sni: ${RESOLVER_TLS_SNI}
    insecure: false
EOF
}

config_has_resolver() { grep -Eq '^resolver:' "$1"; }

ensure_resolver_block() {
    local file="$1" tmp
    config_has_resolver "$file" && return 0
    tmp=$(mktemp)
    awk -v block="$(resolver_block)" '
        !inserted && /^masquerade:/ { print block; print ""; inserted = 1 }
        { print }
        END { if (!inserted) { print ""; print block } }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

sniff_block() {
    cat <<EOF
sniff:
  enable: true
  timeout: ${SNIFF_TIMEOUT}
  rewriteDomain: true
  tcpPorts: ${SNIFF_TCP_PORTS}
  udpPorts: ${SNIFF_UDP_PORTS}
EOF
}

config_has_sniff() { grep -Eq '^sniff:' "$1"; }

sniff_is_enabled() {
    awk '/^[^[:space:]#]/ { s = ($0 ~ /^sniff:/) } s && /^[[:space:]]+enable:[[:space:]]*true/ { f = 1 } END { exit !f }' "$1"
}

sniff_rewrite_is_enabled() {
    awk '/^[^[:space:]#]/ { s = ($0 ~ /^sniff:/) } s && /^[[:space:]]+rewriteDomain:[[:space:]]*true/ { f = 1 } END { exit !f }' "$1"
}

sniff_ports_are_complete() {
    awk '/^[^[:space:]#]/ { s = ($0 ~ /^sniff:/) } s && /^[[:space:]]+tcpPorts:.*5228-5230/ { f = 1 } END { exit !f }' "$1"
}

add_sniff_block() {
    local file="$1" tmp
    config_has_sniff "$file" && return 0
    tmp=$(mktemp)
    cat "$file" > "$tmp"
    [[ -s "$tmp" && -n "$(tail -c 1 "$tmp")" ]] && echo "" >> "$tmp"
    { echo ""; sniff_block; } >> "$tmp"
    replace_file_content "$file" "$tmp"
}

enable_sniff() {
    local file="$1" tmp
    sniff_is_enabled "$file" && return 0
    tmp=$(mktemp)
    awk '/^[^[:space:]#]/ { s = ($0 ~ /^sniff:/) } s && /^[[:space:]]+enable:/ { sub(/enable:.*/, "enable: true") } { print }' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
    sniff_is_enabled "$file" && return 0
    tmp=$(mktemp)
    awk '/^sniff:[[:space:]]*$/ { print; print "  enable: true"; next } { print }' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

enable_sniff_rewrite() {
    local file="$1" tmp
    sniff_rewrite_is_enabled "$file" && return 0
    tmp=$(mktemp)
    awk '/^[^[:space:]#]/ { s = ($0 ~ /^sniff:/) } s && /^[[:space:]]+rewriteDomain:/ { sub(/rewriteDomain:.*/, "rewriteDomain: true") } { print }' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
    sniff_rewrite_is_enabled "$file" && return 0
    tmp=$(mktemp)
    awk '/^sniff:[[:space:]]*$/ { print; print "  rewriteDomain: true"; next } { print }' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

ensure_sniff_ports() {
    local file="$1" tmp
    sniff_ports_are_complete "$file" && return 0
    tmp=$(mktemp)
    awk -v ports="$SNIFF_TCP_PORTS" '/^[^[:space:]#]/ { s = ($0 ~ /^sniff:/) } s && /^[[:space:]]+tcpPorts:/ { sub(/tcpPorts:.*/, "tcpPorts: " ports) } { print }' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
    sniff_ports_are_complete "$file" && return 0
    tmp=$(mktemp)
    awk -v ports="$SNIFF_TCP_PORTS" '/^sniff:[[:space:]]*$/ { print; print "  tcpPorts: " ports; next } { print }' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

resolve_warp_backend() {
    local requested="${WARP_BACKEND:-auto}"
    case "$requested" in
        wg-ipv4) echo "wg-ipv4" ;;
        socks5|socks5-ipv4) echo "socks5" ;;
        *)
            if [[ "${VPN_ADMIN_OFFLINE_TEST:-0}" != "1" && -d "/sys/class/net/${WARP_WG_IFACE}" ]]; then
                echo "wg-ipv4"
            else
                echo "socks5"
            fi
            ;;
    esac
}

config_has_ipv4_direct_outbound() {
    awk '
        /^[^[:space:]#]/ { in_out = ($0 ~ /^outbounds:/) }
        in_out && /^[[:space:]]+-[[:space:]]*name:[[:space:]]*direct[[:space:]]*$/ { d = 1; next }
        in_out && /^[[:space:]]+-[[:space:]]*name:/ { d = 0 }
        in_out && d && /^[[:space:]]+mode:[[:space:]]*4[[:space:]]*$/ { f = 1 }
        END { exit !f }
    ' "$1"
}

ensure_ipv4_direct_outbound() {
    local file="$1" tmp block
    grep -Eq '^outbounds:' "$file" || return 0
    config_has_ipv4_direct_outbound "$file" && return 0
    block=$'  - name: direct\n    type: direct\n    direct:\n      mode: 4'
    tmp=$(mktemp)
    awk -v block="$block" '
        /^[^[:space:]#]/ {
            if (in_out && !done) { print block; done = 1 }
            in_out = ($0 ~ /^outbounds:/)
            skip = 0
        }
        in_out && /^[[:space:]]+-[[:space:]]*name:[[:space:]]*direct[[:space:]]*$/ {
            print block; skip = 1; done = 1; next
        }
        in_out && skip && /^[[:space:]]+-[[:space:]]*name:/ { skip = 0 }
        skip { next }
        { print }
        END {
            if (in_out && !done) { print block }
        }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

set_warp_outbound_in_file() {
    local file="$1" backend="$2" tmp block
    grep -Eq '^outbounds:' "$file" || return 3
    if [[ "$backend" == "wg-ipv4" ]]; then
        block=$'  - name: warp_proxy\n    type: direct\n    direct:\n      mode: 4\n      bindDevice: '"${WARP_WG_IFACE}"$'\n      fastOpen: false'
    else
        block=$'  - name: warp_proxy\n    type: socks5\n    socks5:\n      addr: 127.0.0.1:'"${WARP_SOCKS_PORT}"
    fi
    tmp=$(mktemp)
    awk -v block="$block" '
        /^[^[:space:]#]/ { in_out = ($0 ~ /^outbounds:/) }
        in_out && /^[[:space:]]+-[[:space:]]*name:[[:space:]]*warp_proxy[[:space:]]*$/ {
            print block; skip = 1; replaced = 1; next
        }
        in_out && skip && (/^[[:space:]]+-[[:space:]]*name:/ || /^[^[:space:]#]/) { skip = 0 }
        skip && /^[^[:space:]#]/ { skip = 0 }
        skip { next }
        { print }
        END { if (!replaced) exit 3 }
    ' "$file" > "$tmp" || { rm -f "$tmp"; return 3; }
    replace_file_content "$file" "$tmp"
}

resolve_password() {
    local file="${1:-$HYSTERIA_CONFIG}" existing=""
    if [[ -f "$file" ]]; then
        existing=$(get_auth_password "$file" || true)
    fi
    if [[ "$existing" =~ ^[A-Za-z0-9_-]{8,64}$ ]]; then
        printf '%s\n' "$existing"
    else
        generate_password
    fi
}

#!/bin/bash
# Регистрация и переключение бэкендов Cloudflare WARP IPv4-only:
# ядровой WireGuard (wg-quick@warp, Table=51820) и резервный socks5-ipv4 (warp-ipv4-guard).

detect_ssh_ports() {
    local ports=""
    [[ -n "${SSH_CONNECTION:-}" ]] && ports+=" ${SSH_CONNECTION##* }"
    if command -v sshd >/dev/null 2>&1; then
        ports+=" $(sshd -T 2>/dev/null | awk '$1 == "port" { print $2 }' | tr '\n' ' ' || true)"
    fi
    if command -v ss >/dev/null 2>&1; then
        ports+=" $(ss -Htlnp 2>/dev/null | awk '/"sshd"/ { n = split($4, a, ":"); print a[n] }' | tr '\n' ' ' || true)"
    fi
    local result="" port
    for port in $ports; do
        [[ "$port" =~ ^[0-9]+$ ]] || continue
        (( port >= 1 && port <= 65535 )) || continue
        [[ " $result " == *" $port "* ]] || result+=" $port"
    done
    [[ -z "$result" ]] && result=" 22"
    printf '%s\n' "${result# }"
}

get_public_ip() {
    local ip="" url
    for url in https://ifconfig.me https://icanhazip.com https://api.ipify.org; do
        ip=$(curl -s -4 --connect-timeout 5 --max-time 10 "$url" 2>/dev/null || true)
        ip=$(printf '%s' "$ip" | tr -d ' \r\n')
        [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && { printf '%s\n' "$ip"; return 0; }
    done
    hostname -I 2>/dev/null | awk '{ print $1 }'
}

warp_trace_direct() {
    curl -s "$@" --connect-timeout 5 --max-time 10 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null || true
}

warp_trace() {
    if [[ -d "/sys/class/net/${WARP_WG_IFACE}" ]] \
        && grep -Eq "^[[:space:]]+bindDevice:[[:space:]]*${WARP_WG_IFACE}([[:space:]]|$)" "$CONFIG" 2>/dev/null; then
        warp_trace_direct --interface "$WARP_WG_IFACE"
    else
        warp_trace_direct -x "socks5h://127.0.0.1:${WARP_PORT}"
    fi
}

warp_is_on() {
    local trace
    trace=$(warp_trace)
    [[ "$trace" == *"warp=on"* || "$trace" == *"warp=plus"* ]]
}

normalize_wg_endpoint() {
    local raw="$1" default_host="${WARP_WG_DEFAULT_ENDPOINT%:*}" default_port="${WARP_WG_DEFAULT_ENDPOINT##*:}"
    raw=$(printf '%s' "$raw" | tr -d ' \r\n"')
    if [[ -z "$raw" || "$raw" == "null" || "$raw" == \[* || "$raw" == *:*:* ]]; then
        printf '%s\n' "$WARP_WG_DEFAULT_ENDPOINT"
        return 0
    fi
    local host="$raw" port="$default_port"
    if [[ "$raw" == *:* ]]; then
        host="${raw%:*}"
        port="${raw##*:}"
    fi
    if [[ ! "$port" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
        port="$default_port"
    fi
    # Любое доменное имя (engage.cloudflareclient.com) заменяется на числовой IPv4 Anycast,
    # исключая гонку с systemd-resolved при загрузке и выбор AAAA-записи в wg setconf.
    if [[ ! "$host" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
        host="$default_host"
    fi
    printf '%s:%s\n' "$host" "$port"
}

render_warp_wg_conf() {
    local priv_key="$1" warp_ipv4="$2" peer_pub="${3:-$WARP_WG_PEER_DEFAULT_PUB}" endpoint="${4:-$WARP_WG_DEFAULT_ENDPOINT}"
    warp_ipv4="${warp_ipv4%%/*}"
    endpoint=$(normalize_wg_endpoint "$endpoint")
    cat <<EOF
[Interface]
PrivateKey = ${priv_key}
Address = ${warp_ipv4}/32
MTU = ${WARP_WG_MTU}
Table = ${WARP_WG_TABLE}
PostUp = sysctl -qw net.ipv6.conf.%i.disable_ipv6=1
PostUp = sysctl -qw net.ipv4.conf.%i.rp_filter=2
PostUp = while ip -4 rule del pref 100 from ${warp_ipv4}/32 lookup ${WARP_WG_TABLE} 2>/dev/null; do :; done
PostUp = ip -4 rule add pref 100 from ${warp_ipv4}/32 lookup ${WARP_WG_TABLE}
PostUp = while ip -4 rule del pref 101 oif %i lookup ${WARP_WG_TABLE} 2>/dev/null; do :; done
PostUp = ip -4 rule add pref 101 oif %i lookup ${WARP_WG_TABLE}
PostUp = iptables -t mangle -C POSTROUTING -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || iptables -t mangle -I POSTROUTING 1 -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
PostDown = while ip -4 rule del pref 100 from ${warp_ipv4}/32 lookup ${WARP_WG_TABLE} 2>/dev/null; do :; done
PostDown = while ip -4 rule del pref 101 oif %i lookup ${WARP_WG_TABLE} 2>/dev/null; do :; done
PostDown = iptables -t mangle -D POSTROUTING -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null || true

[Peer]
PublicKey = ${peer_pub}
AllowedIPs = 0.0.0.0/0
Endpoint = ${endpoint}
PersistentKeepalive = 25
EOF
}

# Двухступенчатая регистрация независимого WireGuard-ключа WARP:
# 1) ViRb3/wgcf v2.3.0 (Conscrypt uTLS) со строгой проверкой SHA-256.
# 2) Fallback: Android API v0a5641 (TLS 1.2 + serial_number + tunnel_type=wireguard).
register_warp_wireguard_profile() {
    if [[ -s "$WARP_WG_CONF" ]] && grep -Fq "PrivateKey =" "$WARP_WG_CONF" 2>/dev/null; then
        chmod 600 "$WARP_WG_CONF" 2>/dev/null || true
        return 0
    fi
    command -v wg >/dev/null 2>&1 || return 1

    local work arch wgcf_sha="" priv_key="" warp_ipv4="" peer_pub="" endpoint=""
    work=$(umask 077 && mktemp -d) || return 1
    arch=$(dpkg --print-architecture 2>/dev/null || echo "amd64")
    case "$arch" in
        amd64) wgcf_sha="$WGCF_SHA256_AMD64" ;;
        arm64) wgcf_sha="$WGCF_SHA256_ARM64" ;;
        *)     wgcf_sha="" ;;
    esac

    if [[ -n "$wgcf_sha" ]] \
        && curl -fsSL --connect-timeout 10 "${WGCF_BASE_URL}/wgcf_${WGCF_VERSION}_linux_${arch}" -o "${work}/wgcf" 2>/dev/null \
        && printf '%s  %s\n' "$wgcf_sha" "${work}/wgcf" | sha256sum -c - >/dev/null 2>&1; then
        chmod 700 "${work}/wgcf"
        if (cd "$work" && ./wgcf register --accept-tos >/dev/null 2>&1 && ./wgcf generate >/dev/null 2>&1); then
            priv_key=$(awk -F' = ' '$1 == "PrivateKey" { print $2; exit }' "${work}/wgcf-profile.conf")
            warp_ipv4=$(awk -F' = ' '$1 == "Address" && $2 ~ /^[0-9]+\./ { sub(/\/.*/, "", $2); print $2; exit }' "${work}/wgcf-profile.conf")
            peer_pub=$(awk -F' = ' '$1 == "PublicKey" { print $2; exit }' "${work}/wgcf-profile.conf")
            endpoint=$(awk -F' = ' '$1 == "Endpoint" { print $2; exit }' "${work}/wgcf-profile.conf")
        fi
    fi

    if [[ -z "$priv_key" || -z "$warp_ipv4" || -z "$peer_pub" ]] && command -v jq >/dev/null 2>&1; then
        local pub_key payload resp cfg
        priv_key=$(wg genkey)
        pub_key=$(printf '%s' "$priv_key" | wg pubkey)
        payload=$(jq -n --arg key "$pub_key" \
            '{key:$key, install_id:"", fcm_token:"", serial_number:"", tos:(now|todate), model:"Linux", os_version:"16.0.0", key_type:"curve25519", tunnel_type:"wireguard", locale:"en_US"}')
        resp=$(curl -fsSL --http1.1 --tlsv1.2 --tls-max 1.2 \
            --ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384 \
            -X POST "$CF_REG_API_URL" \
            -H "Accept:" -H "Connection: Keep-Alive" \
            -H "Content-Type: application/json; charset=UTF-8" \
            -H "User-Agent: ${CF_USER_AGENT}" \
            -H "CF-Client-Version: ${CF_CLIENT_VERSION}" \
            -d "$payload" 2>/dev/null || true)
        if [[ -n "$resp" ]]; then
            cfg=$(jq -e '.result.config // .config' <<< "$resp" 2>/dev/null || true)
            warp_ipv4=$(jq -r '.interface.addresses.v4 // empty' <<< "$cfg" 2>/dev/null || true)
            peer_pub=$(jq -r '.peers[0].public_key // empty' <<< "$cfg" 2>/dev/null || true)
            endpoint=$(jq -r '.peers[0].endpoint.v4 // .peers[0].endpoint.host // empty' <<< "$cfg" 2>/dev/null || true)
        fi
    fi
    rm -rf "$work"

    if [[ ! "$warp_ipv4" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || -z "$priv_key" ]]; then
        return 1
    fi

    mkdir -p /etc/wireguard
    local tmp_wg
    tmp_wg=$(umask 077 && mktemp /etc/wireguard/.warp.XXXXXX.conf) || return 1
    render_warp_wg_conf "$priv_key" "$warp_ipv4" "${peer_pub:-$WARP_WG_PEER_DEFAULT_PUB}" "$endpoint" > "$tmp_wg"
    chmod 600 "$tmp_wg"
    mv -f "$tmp_wg" "$WARP_WG_CONF"
    return 0
}

write_hysteria_warp_dropin() {
    local mode="$1" dir="/etc/systemd/system/${SERVICE}.service.d"
    mkdir -p "$dir"
    if [[ "$mode" == "wg-ipv4" ]]; then
        cat > "${dir}/warp.conf" <<EOF
[Unit]
Wants=${WARP_WG_SERVICE}.service
After=network-online.target ${WARP_WG_SERVICE}.service
EOF
    elif [[ "$mode" == "socks5-ipv4" ]]; then
        cat > "${dir}/warp.conf" <<EOF
[Unit]
Wants=${WARP_SERVICE}.service ${WARP_GUARD_SERVICE}.service
After=network-online.target ${WARP_SERVICE}.service ${WARP_GUARD_SERVICE}.service
EOF
    else
        rm -f "${dir}/warp.conf"
    fi
    systemctl daemon-reload >/dev/null 2>&1 || true
}

install_warp_guard_unit() {
    local guard_py="${VPN_LIB_INSTALL_DIR}/warp_ipv4_guard.py"
    [[ -f "$guard_py" ]] || return 1
    cat > "/etc/systemd/system/${WARP_GUARD_SERVICE}.service" <<EOF
[Unit]
Description=Admin_vpn SOCKS5 IPv4-Only Guard for Cloudflare WARP
After=network.target ${WARP_SERVICE}.service
Wants=${WARP_SERVICE}.service

[Service]
Type=simple
ExecStart=/usr/bin/python3 ${guard_py} --listen 127.0.0.1:${WARP_PORT} --upstream 127.0.0.1:${WARP_UPSTREAM_PORT}
Restart=always
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload >/dev/null 2>&1 || true
}

# Фаза 1 (Blue-Green): поднимает и проверяет новый бэкенд, НЕ отключая старый контур.
start_wg_ipv4_backend() {
    register_warp_wireguard_profile || return 1
    systemctl enable --now "$WARP_WG_SERVICE" >/dev/null 2>&1 || return 1
    local waited=0 trace ip_line
    while (( waited < WARP_CONNECT_WAIT_SEC )); do
        trace=$(warp_trace_direct --interface "$WARP_WG_IFACE")
        ip_line=$(awk -F= '$1 == "ip" { print $2 }' <<< "$trace")
        if [[ "$trace" == *"warp=on"* && "$ip_line" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            return 0
        fi
        sleep 2
        waited=$(( waited + 2 ))
    done
    systemctl disable --now "$WARP_WG_SERVICE" >/dev/null 2>&1 || true
    return 1
}

ensure_warp_cli_apt() {
    local log_target="${1:-/dev/null}" arch codename
    command -v warp-cli >/dev/null 2>&1 && return 0
    arch=$(dpkg --print-architecture 2>/dev/null || echo "unknown")
    [[ "$arch" == "amd64" ]] || return 1
    codename=$(lsb_release -cs 2>/dev/null || echo "jammy")
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL --connect-timeout 10 https://pkg.cloudflareclient.com/pubkey.gpg \
        | gpg --yes --dearmor --output /etc/apt/keyrings/cloudflare-warp.gpg 2>>"$log_target" || return 1
    echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/cloudflare-warp.gpg] https://pkg.cloudflareclient.com/ ${codename} main" \
        > /etc/apt/sources.list.d/cloudflare-client.list
    DEBIAN_FRONTEND=noninteractive apt-get update -qq >>"$log_target" 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq cloudflare-warp >>"$log_target" 2>&1
}

start_socks5_ipv4_backend() {
    command -v warp-cli >/dev/null 2>&1 || return 1
    local guard_was_active=false
    if systemctl is-active --quiet "${WARP_GUARD_SERVICE}.service" 2>/dev/null; then
        guard_was_active=true
    fi
    systemctl unmask "$WARP_SERVICE" >/dev/null 2>&1 || true
    systemctl enable --now "$WARP_SERVICE" >/dev/null 2>&1 || true
    sleep 2
    warp-cli --accept-tos registration new >/dev/null 2>&1 || warp-cli --accept-tos register >/dev/null 2>&1 || true
    warp-cli --accept-tos tunnel protocol set WireGuard >/dev/null 2>&1 || true
    warp-cli --accept-tos mode proxy >/dev/null 2>&1 || warp-cli --accept-tos set-mode proxy >/dev/null 2>&1 || true
    warp-cli --accept-tos proxy port "${WARP_UPSTREAM_PORT}" >/dev/null 2>&1 \
        || warp-cli --accept-tos set-proxy-port "${WARP_UPSTREAM_PORT}" >/dev/null 2>&1 || true
    warp-cli --accept-tos connect >/dev/null 2>&1 || true

    if ! install_warp_guard_unit || ! systemctl enable --now "${WARP_GUARD_SERVICE}.service" >/dev/null 2>&1; then
        if [[ "$guard_was_active" == false ]]; then
            warp-cli --accept-tos proxy port "${WARP_PORT}" >/dev/null 2>&1 \
                || warp-cli --accept-tos set-proxy-port "${WARP_PORT}" >/dev/null 2>&1 || true
        fi
        return 1
    fi

    local waited=0 trace ip_line
    while (( waited < WARP_CONNECT_WAIT_SEC )); do
        trace=$(warp_trace_direct -x "socks5h://127.0.0.1:${WARP_PORT}")
        ip_line=$(awk -F= '$1 == "ip" { print $2 }' <<< "$trace")
        if [[ "$trace" == *"warp=on"* && "$ip_line" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            return 0
        fi
        sleep 2
        waited=$(( waited + 2 ))
    done

    if [[ "$guard_was_active" == false ]]; then
        systemctl disable --now "${WARP_GUARD_SERVICE}.service" >/dev/null 2>&1 || true
        warp-cli --accept-tos proxy port "${WARP_PORT}" >/dev/null 2>&1 \
            || warp-cli --accept-tos set-proxy-port "${WARP_PORT}" >/dev/null 2>&1 || true
    fi
    return 1
}

# Фаза 2 (Blue-Green): вызывается ТОЛЬКО после успешного применения нового config.yaml.
finalize_warp_backend_switch() {
    local mode="$1"
    if [[ "$mode" == "wg-ipv4" ]]; then
        write_hysteria_warp_dropin "wg-ipv4"
        systemctl disable --now "${WARP_GUARD_SERVICE}.service" >/dev/null 2>&1 || true
        systemctl disable --now "$WARP_SERVICE" >/dev/null 2>&1 || true
        systemctl mask "$WARP_SERVICE" >/dev/null 2>&1 || true
    elif [[ "$mode" == "socks5-ipv4" ]]; then
        write_hysteria_warp_dropin "socks5-ipv4"
        systemctl disable --now "$WARP_WG_SERVICE" >/dev/null 2>&1 || true
    fi
    if [[ -f "$CONFIG" ]]; then
        install_healthcheck >/dev/null 2>&1 || true
    fi
}

activate_wg_ipv4_backend() {
    start_wg_ipv4_backend && finalize_warp_backend_switch "wg-ipv4"
}

activate_socks5_ipv4_backend() {
    start_socks5_ipv4_backend && finalize_warp_backend_switch "socks5-ipv4"
}

needs_warp_ipv4_migration() {
    [[ "${VPN_ADMIN_OFFLINE_TEST:-0}" != "1" && -f "$CONFIG" ]] || return 1
    config_has_acl "$CONFIG" || return 1
    if [[ -d "/sys/class/net/${WARP_WG_IFACE}" ]] \
        && grep -Eq "^[[:space:]]+bindDevice:[[:space:]]*${WARP_WG_IFACE}([[:space:]]|$)" "$CONFIG"; then
        return 1
    fi
    if systemctl is-active --quiet "${WARP_GUARD_SERVICE}.service" 2>/dev/null \
        && grep -Eq "^[[:space:]]+addr:[[:space:]]*127\\.0\\.0\\.1:${WARP_PORT}([[:space:]]|$)" "$CONFIG"; then
        return 1
    fi
    systemctl is-active --quiet "$WARP_SERVICE" 2>/dev/null || [[ -s "$WARP_WG_CONF" ]]
}

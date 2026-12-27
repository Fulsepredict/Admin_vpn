#!/bin/bash
# shellcheck disable=SC2015,SC2317,SC2329
# Секция 5 интеграционных тестов: реальный клиент Hysteria 2 в изолированном
# network namespace (проверка туннеля, Port Hopping NAT, pinSHA256 и sniffing + WARP IPv4-only).

VETH_CLIENT="veth-hycli"
HOST_IP="10.200.0.1"
CLIENT_IP="10.200.0.2"
CLIENT_SOCKS="127.0.0.1:1080"
TRACE_HOST="www.cloudflare.com"
TRACE_URL="https://${TRACE_HOST}/cdn-cgi/trace"
TEST_DOMAIN="cloudflare.com"
CLIENT_START_WAIT_SEC=15
WRONG_PIN="0000000000000000000000000000000000000000000000000000000000000000"

link_for() {
    local kind="$1" password pin obfs_pw
    password=$(get_auth_password "$CONFIG")
    pin=$(cert_pin "$CERT_FILE")
    obfs_pw=$(get_obfs_password "$CONFIG" || true)
    build_links "$HOST_IP" "$password" "$pin" "$obfs_pw" | awk -F'\t' -v k="$kind" '$1 == k { print $2 }'
}

setup_netns() {
    ip netns add "$NETNS" || return 1
    ip link add "$VETH_HOST" type veth peer name "$VETH_CLIENT" || return 1
    ip link set "$VETH_CLIENT" netns "$NETNS" || return 1
    ip addr add "${HOST_IP}/24" dev "$VETH_HOST" || return 1
    ip link set "$VETH_HOST" up || return 1
    ip netns exec "$NETNS" ip addr add "${CLIENT_IP}/24" dev "$VETH_CLIENT" || return 1
    ip netns exec "$NETNS" ip link set "$VETH_CLIENT" up || return 1
    ip netns exec "$NETNS" ip link set lo up || return 1
}

start_client() {
    local link="$1" waited=0 listening
    stop_client
    printf 'server: "%s"\nsocks5:\n  listen: %s\n' "$link" "$CLIENT_SOCKS" > "${WORK_DIR}/client.yaml"
    ip netns exec "$NETNS" hysteria client -c "${WORK_DIR}/client.yaml" > "${WORK_DIR}/client.log" 2>&1 &
    CLIENT_PID=$!
    while (( waited < CLIENT_START_WAIT_SEC )); do
        if ! kill -0 "$CLIENT_PID" 2>/dev/null; then
            CLIENT_PID=""
            return 1
        fi
        listening=$(ip netns exec "$NETNS" ss -Htln 2>/dev/null || true)
        if [[ "$listening" == *"${CLIENT_SOCKS}"* ]]; then
            return 0
        fi
        sleep 1
        waited=$(( waited + 1 ))
    done
    return 1
}

TRACE_IP=""
trace_via_client() {
    local mode="$1"
    if [[ "$mode" == "hostname" ]]; then
        ip netns exec "$NETNS" curl -s --max-time 20 --socks5-hostname "$CLIENT_SOCKS" "$TRACE_URL" 2>/dev/null || true
    else
        ip netns exec "$NETNS" curl -s --max-time 20 --socks5 "$CLIENT_SOCKS" \
            --resolve "${TRACE_HOST}:443:${TRACE_IP}" "$TRACE_URL" 2>/dev/null || true
    fi
}

warp_state() {
    local trace="$1"
    case "$trace" in
        *"warp=on"*|*"warp=plus"*) echo "on" ;;
        *"warp=off"*)              echo "off" ;;
        *)                         echo "none" ;;
    esac
}

disable_sniff_for_test() {
    local tmp
    tmp=$(mktemp)
    awk '
        /^[^[:space:]#]/ { in_sniff = ($0 ~ /^sniff:/) }
        in_sniff && /^[[:space:]]+enable:/ { sub(/true/, "false") }
        { print }
    ' "$1" > "$tmp"
    replace_file_content "$1" "$tmp"
}

# ============================================================
t_section "5. Реальный туннель: клиент в отдельном netns"
# ============================================================

if ! setup_netns; then
    t_fail "не удалось создать netns для клиента"
else
    t_ok "netns ${NETNS}: клиент ${CLIENT_IP} → сервер ${HOST_IP}"

    if start_client "$(link_for standard)"; then
        TRACE=$(trace_via_client hostname)
        [[ "$(warp_state "$TRACE")" != "none" ]] && t_ok "ссылка standard (статический порт 443 + pinSHA256): трафик идёт" \
            || t_fail "ссылка standard: нет ответа через туннель"
    else
        t_fail "ссылка standard: клиент не подключился: $(tail -n 5 "${WORK_DIR}/client.log")"
    fi

    if start_client "$(link_for official)"; then
        TRACE=$(trace_via_client hostname)
        [[ "$(warp_state "$TRACE")" != "none" ]] && t_ok "официальная ссылка (port hopping через NAT): трафик идёт" \
            || t_fail "официальная ссылка: нет ответа через туннель"
    else
        t_fail "официальная ссылка: клиент не подключился: $(tail -n 5 "${WORK_DIR}/client.log")"
    fi

    if start_client "$(link_for antitspu)"; then
        TRACE=$(trace_via_client hostname)
        [[ "$(warp_state "$TRACE")" != "none" ]] && t_ok "ссылка antitspu (статический порт 25443 без mport + Salamander): трафик идёт" \
            || t_fail "ссылка antitspu: нет ответа через туннель"
    else
        t_fail "ссылка antitspu: клиент не подключился: $(tail -n 5 "${WORK_DIR}/client.log")"
    fi

    if start_client "$(link_for hoponly)"; then
        TRACE=$(trace_via_client hostname)
        [[ "$(warp_state "$TRACE")" != "none" ]] && t_ok "ссылка hoponly (25443 + диапазон ${HOP_PORT_START}-${HOP_PORT_END} без 443): NAT --dst-type LOCAL работает" \
            || t_fail "ссылка hoponly: нет ответа"
    else
        t_fail "ссылка hoponly: клиент не подключился"
    fi

    WRONG_LINK="$(link_for standard)"
    WRONG_LINK="${WRONG_LINK/pinSHA256=${PIN}/pinSHA256=${WRONG_PIN}}"
    if start_client "$WRONG_LINK"; then
        TRACE=$(trace_via_client hostname)
        [[ "$(warp_state "$TRACE")" == "none" ]] && t_ok "неверный pinSHA256: соединение отвергнуто" \
            || t_fail "неверный pinSHA256: клиент подключился к подставному серверу!"
    else
        t_ok "неверный pinSHA256: клиент отказался подключаться"
    fi

    CURRENT_PASSWORD=$(get_auth_password "$CONFIG")
    BAD_AUTH_LINK="$(link_for standard)"
    BAD_AUTH_LINK="${BAD_AUTH_LINK/${CURRENT_PASSWORD}@/WrongPassword123@}"
    if start_client "$BAD_AUTH_LINK"; then
        TRACE=$(trace_via_client hostname)
        [[ "$(warp_state "$TRACE")" == "none" ]] && t_ok "неверный пароль: доступ запрещён" \
            || t_fail "неверный пароль: сервер пустил клиента!"
    else
        t_ok "неверный пароль: сервер отказал в подключении"
    fi
    stop_client

    if [[ "$WARP_ACTIVE" == true ]]; then
        TRACE_IP=$(getent ahostsv4 "$TRACE_HOST" | awk 'NR == 1 { print $1 }')
        if vpn-admin add-domain "$TEST_DOMAIN" >/dev/null 2>&1 && acl_has_domain "$CONFIG" "$TEST_DOMAIN"; then
            t_ok "vpn-admin add-domain ${TEST_DOMAIN}"
        else
            t_fail "vpn-admin add-domain ${TEST_DOMAIN} не сработал"
        fi
        t_check "служба активна после add-domain" wait_service_active

        if start_client "$(link_for standard)"; then
            RAW_HOST_TRACE="$(trace_via_client hostname)"
            HOST_OUT_IP="$(awk -F= '$1 == "ip" { print $2 }' <<< "$RAW_HOST_TRACE")"
            [[ "$(warp_state "$RAW_HOST_TRACE")" == "on" && "$HOST_OUT_IP" != *:* ]] \
                && t_ok "прокси-режим: трафик идёт через WARP IPv4-only (${HOST_OUT_IP})" \
                || t_fail "прокси-режим: ожидали warp=on IPv4, получили ip=${HOST_OUT_IP}"

            RAW_IP_TRACE="$(trace_via_client ip)"
            TUN_OUT_IP="$(awk -F= '$1 == "ip" { print $2 }' <<< "$RAW_IP_TRACE")"
            [[ "$(warp_state "$RAW_IP_TRACE")" == "on" && "$TUN_OUT_IP" != *:* ]] \
                && t_ok "сырой IP (TUN-режим): sniffing направил трафик через WARP IPv4-only (${TUN_OUT_IP})" \
                || t_fail "сырой IP (TUN): ожидали warp=on IPv4, получили ip=${TUN_OUT_IP}"
        else
            t_fail "клиент не подключился для теста WARP"
        fi

        if apply_config_change "integration_sniff_off" disable_sniff_for_test >/dev/null 2>&1; then
            if start_client "$(link_for standard)"; then
                STATE=$(warp_state "$(trace_via_client ip)")
                [[ "$STATE" == "off" ]] && t_ok "контроль: без sniffing сырой IP-запрос идёт мимо WARP" \
                    || t_fail "контроль без sniffing: ожидали warp=off, получили ${STATE}"
            else
                t_fail "клиент не подключился для контроля без sniffing"
            fi
        else
            t_fail "не удалось временно выключить sniffing"
        fi

        vpn-admin upgrade -y > "${WORK_DIR}/upgrade_sniff.log" 2>&1
        sniff_is_enabled "$CONFIG" && t_ok "vpn-admin upgrade снова включил sniffing" \
            || t_fail "vpn-admin upgrade не включил sniffing"
        t_check "служба активна после upgrade" wait_service_active

        vpn-admin remove-domain "$TEST_DOMAIN" >/dev/null 2>&1 \
            && ! acl_has_domain "$CONFIG" "$TEST_DOMAIN" && t_ok "vpn-admin remove-domain ${TEST_DOMAIN}" \
            || t_fail "vpn-admin remove-domain ${TEST_DOMAIN}"
        stop_client
    else
        t_skip "WARP недоступен — проверка sniffing/ACL через туннель пропущена"
    fi
fi

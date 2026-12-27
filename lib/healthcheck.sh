#!/bin/bash
# Генератор бережного cron-мониторинга vpn-healthcheck и глубокая диагностика
# контура Cloudflare WARP / IPv4-only / MTU / TCPMSS / SAN (vpn-admin check-warp).

healthcheck_script() {
    sed -e "s|__WARP_PORT__|${WARP_PORT}|g" \
        -e "s|__LOG__|${HEALTHCHECK_LOG}|g" \
        -e "s|__MAX_LINES__|${HEALTHCHECK_LOG_MAX_LINES}|g" \
        -e "s|__SERVICE__|${SERVICE}|g" \
        -e "s|__WARP_SERVICE__|${WARP_SERVICE}|g" \
        -e "s|__WARP_WG_IFACE__|${WARP_WG_IFACE}|g" \
        -e "s|__WARP_WG_SERVICE__|${WARP_WG_SERVICE}|g" \
        -e "s|__WARP_GUARD_SERVICE__|${WARP_GUARD_SERVICE}|g" \
        -e "s|__CONFIG__|${CONFIG}|g" \
        -e "s|__LOCK_FILE__|${LOCK_FILE}|g" \
        -e "s|__HC_LOCK__|${HEALTHCHECK_LOCK_FILE}|g" <<'EOF'
#!/bin/bash
# vpn-healthcheck — бережный мониторинг Hysteria 2 и WARP IPv4-only.
# Сетевые пробы выполняются без удержания /run/vpn-admin.lock; лок берётся
# неблокирующим flock -n только на <= 3 с вокруг systemctl restart.
set -uo pipefail
umask 077

exec 8>"__HC_LOCK__"
flock -n 8 || exit 0

LOG="__LOG__"
CONFIG="__CONFIG__"
MAX_LINES=__MAX_LINES__
WARP_PORT=__WARP_PORT__

if touch "$LOG" 2>/dev/null; then chmod 600 "$LOG" 2>/dev/null || true; fi
log() { printf '%s | %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$LOG"; }

locked_restart() {
    local svc="$1" msg="$2"
    (
        exec 9>"__LOCK_FILE__"
        flock -n 9 || exit 0
        systemctl restart "$svc" && log "$msg"
    )
}

if ! systemctl is-active --quiet __SERVICE__; then
    locked_restart "__SERVICE__" "Hysteria2 was down - restarted"
fi

probe_warp() {
    local require_mode="$1" attempt trace ip_line
    shift
    for attempt in 1 2 3; do
        trace=$(curl -s "$@" --connect-timeout 5 --max-time 10 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null || true)
        ip_line=$(awk -F= '$1 == "ip" { print $2 }' <<< "$trace")
        if [[ "$trace" == *"warp=on"* ]]; then
            if [[ "$require_mode" != "ipv4" || "$ip_line" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
                return 0
            fi
        fi
        (( attempt < 3 )) && sleep 2
    done
    return 1
}

if grep -Eq '^[[:space:]]+bindDevice:[[:space:]]*__WARP_WG_IFACE__([[:space:]]|$)' "$CONFIG" 2>/dev/null; then
    if ! probe_warp ipv4 --interface "__WARP_WG_IFACE__"; then
        locked_restart "__WARP_WG_SERVICE__" "__WARP_WG_SERVICE__ restarted by healthcheck"
    fi
elif grep -Eq "^[[:space:]]+addr:[[:space:]]*127\\.0\\.0\\.1:${WARP_PORT}([[:space:]]|$)" "$CONFIG" 2>/dev/null; then
    req_mode="any"
    if systemctl is-enabled --quiet "__WARP_GUARD_SERVICE__.service" 2>/dev/null; then
        req_mode="ipv4"
        if ! systemctl is-active --quiet "__WARP_GUARD_SERVICE__.service"; then
            locked_restart "__WARP_GUARD_SERVICE__.service" "__WARP_GUARD_SERVICE__ was down - restarted"
        fi
    fi
    if ! probe_warp "$req_mode" -x "socks5h://127.0.0.1:${WARP_PORT}"; then
        warp-cli --accept-tos connect >/dev/null 2>&1 || true
        sleep 4
        if ! probe_warp "$req_mode" -x "socks5h://127.0.0.1:${WARP_PORT}"; then
            locked_restart "__WARP_SERVICE__" "__WARP_SERVICE__ restarted by healthcheck"
            sleep 3
            warp-cli --accept-tos connect >/dev/null 2>&1 || true
        fi
    fi
fi

if [[ -f "$LOG" ]] && (( $(wc -l < "$LOG") > MAX_LINES )); then
    if tail -n "$MAX_LINES" "$LOG" > "${LOG}.tmp"; then
        chmod 600 "${LOG}.tmp" 2>/dev/null || true
        mv -f "${LOG}.tmp" "$LOG"
    fi
fi
exit 0
EOF
}

install_healthcheck() {
    local tmp
    tmp=$(umask 077 && mktemp)
    healthcheck_script > "$tmp"
    if ! bash -n "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    install -m 755 -o root -g root "$tmp" "$HEALTHCHECK_PATH" || { rm -f "$tmp"; return 1; }
    rm -f "$tmp"
    ensure_private_logfile "$HEALTHCHECK_LOG"
    ( crontab -l 2>/dev/null | grep -v 'vpn-healthcheck'; echo "*/5 * * * * ${HEALTHCHECK_PATH}" ) | crontab - || return 1
    log_action "HEALTHCHECK_INSTALLED"
    return 0
}

check_warp_diagnostics() {
    local d_trace d_ip d_loc d_warp w_trace w_ip w_loc w_warp w_colo backend_mode="none"
    d_trace=$(warp_trace_direct -4)
    d_ip=$(awk -F= '$1 == "ip" { print $2 }' <<< "$d_trace")
    d_loc=$(awk -F= '$1 == "loc" { print $2 }' <<< "$d_trace")
    d_warp=$(awk -F= '$1 == "warp" { print $2 }' <<< "$d_trace")

    if [[ -f "$CONFIG" ]] && grep -Eq "^[[:space:]]+bindDevice:[[:space:]]*${WARP_WG_IFACE}([[:space:]]|$)" "$CONFIG"; then
        backend_mode="wg-ipv4 (WireGuard interface ${WARP_WG_IFACE})"
        w_trace=$(warp_trace_direct --interface "$WARP_WG_IFACE")
    elif [[ -f "$CONFIG" ]] && grep -Eq "^[[:space:]]+addr:[[:space:]]*127\\.0\\.0\\.1:${WARP_PORT}" "$CONFIG"; then
        backend_mode="socks5 (127.0.0.1:${WARP_PORT})"
        w_trace=$(warp_trace_direct -x "socks5h://127.0.0.1:${WARP_PORT}")
    else
        w_trace=$(warp_trace)
    fi
    w_ip=$(awk -F= '$1 == "ip" { print $2 }' <<< "$w_trace")
    w_loc=$(awk -F= '$1 == "loc" { print $2 }' <<< "$w_trace")
    w_warp=$(awk -F= '$1 == "warp" { print $2 }' <<< "$w_trace")
    w_colo=$(awk -F= '$1 == "colo" { print $2 }' <<< "$w_trace")

    printf '  %-26s %s (loc=%s, warp=%s)\n' "Прямой выход VPS (IPv4):" "${d_ip:-нет ответа}" "${d_loc:-?}" "${d_warp:-?}"
    printf '  %-26s %s\n' "Активный бэкенд WARP:" "$backend_mode"
    if [[ -z "$w_ip" || ( "$w_warp" != "on" && "$w_warp" != "plus" ) ]]; then
        echo -e "  ${RED}❌ Канал WARP не отвечает (warp=${w_warp:-off})${NC}"
        return 1
    fi
    if [[ "$w_ip" == *:* ]]; then
        echo -e "  ${RED}❌ УТЕЧКА В ОБЩИЙ ПУЛ IPv6 WARP: ${w_ip} (loc=${w_loc}, colo=${w_colo})${NC}"
        echo -e "  ${YELLOW}⚠ Исправить в 1 команду: vpn-admin warp-mode wg-ipv4${NC}"
        return 1
    fi
    echo -e "  ${GREEN}✅ Выход WARP (IPv4-only): ${w_ip} (warp=${w_warp}, loc=${w_loc}, colo=${w_colo})${NC}"

    if [[ -d "/sys/class/net/${WARP_WG_IFACE}" ]]; then
        local mtu
        mtu=$(cat "/sys/class/net/${WARP_WG_IFACE}/mtu" 2>/dev/null || echo "?")
        printf '  %-26s %s\n' "Интерфейс ${WARP_WG_IFACE} MTU:" "$mtu"
        if [[ "$mtu" != "$WARP_WG_MTU" ]]; then
            echo -e "  ${YELLOW}⚠ Ожидался MTU=${WARP_WG_MTU} для избежания фрагментации пакетов${NC}"
        fi
        if iptables -t mangle -S POSTROUTING 2>/dev/null | grep -Fq -- "-o ${WARP_WG_IFACE} -p tcp -m tcp --tcp-flags SYN,RST SYN -j TCPMSS"; then
            echo -e "  ${GREEN}✅ Правило iptables TCPMSS (MSS=1240) активно${NC}"
        else
            echo -e "  ${YELLOW}⚠ Правило iptables TCPMSS на ${WARP_WG_IFACE} не найдено${NC}"
        fi
    fi
    if [[ -f "/etc/systemd/system/${SERVICE}.service.d/warp.conf" ]]; then
        echo -e "  ${GREEN}✅ Systemd drop-in порядок запуска (warp.conf) настроен${NC}"
    fi
    if [[ -f "$CERT_FILE" ]]; then
        if cert_has_san "$CERT_FILE"; then
            echo -e "  ${GREEN}✅ Сертификат содержит X509v3 SAN (DNS:${CERT_CN})${NC}"
        else
            echo -e "  ${YELLOW}⚠ Сертификат старого образца без X509v3 SAN (pinSHA256 работает штатно)${NC}"
        fi
    fi
    if [[ -f "$CONFIG" ]]; then
        if [[ -n "$(get_obfs_password "$CONFIG")" ]]; then
            echo -e "  ${GREEN}✅ Анти-ТСПУ обфускация Salamander активна${NC}"
        else
            echo -e "  ${YELLOW}⚠ Обфускация Salamander выключена (включить: vpn-admin obfs on)${NC}"
        fi
    fi
    if [[ -f "$CONFIG" ]] && config_has_acl "$CONFIG"; then
        local gmode gp_addr=""
        gmode=$(get_google_mode "$CONFIG")
        if [[ "$gmode" == "mixed" ]]; then
            echo -e "  ${RED}❌ Обнаружен split-brain доменов Google! Выполни: vpn-admin upgrade -y${NC}"
            return 1
        elif [[ "$gmode" == "proxy" ]]; then
            gp_addr=$(get_google_proxy_addr "$CONFIG")
            echo -e "  ${GREEN}✅ Контур Google (${#GOOGLE_DOMAINS[@]} доменов, включая YouTube/Gmail): proxy (${GOOGLE_PROXY_OUTBOUND} -> ${gp_addr})${NC}"
        else
            echo -e "  ${GREEN}✅ Контур Google (${#GOOGLE_DOMAINS[@]} доменов, включая YouTube/Gmail): ${gmode}${NC}"
        fi
    fi
    return 0
}

check_site_via_warp() {
    local name="$1" url="$2" code
    if [[ -d "/sys/class/net/${WARP_WG_IFACE}" ]] \
        && grep -Eq "^[[:space:]]+bindDevice:[[:space:]]*${WARP_WG_IFACE}([[:space:]]|$)" "$CONFIG" 2>/dev/null; then
        code=$(curl -4 -s -o /dev/null -w "%{http_code}" --interface "$WARP_WG_IFACE" \
            --connect-timeout 6 --max-time 15 "$url" 2>/dev/null || true)
    else
        code=$(curl -s -o /dev/null -w "%{http_code}" -x "socks5h://127.0.0.1:${WARP_PORT}" \
            --connect-timeout 6 --max-time 15 "$url" 2>/dev/null || true)
    fi
    case "$code" in
        2??|3??|404) printf "  %-28s ${GREEN}✅ Доступен (HTTP %s)${NC}\n" "$name" "$code" ;;
        403)         printf "  %-28s ${YELLOW}⚠ HTTP 403 (антибот-заглушка Cloudflare, в браузере работает)${NC}\n" "$name" ;;
        *)           printf "  %-28s ${RED}❌ Нет ответа (HTTP %s)${NC}\n" "$name" "${code:-000}" ;;
    esac
}

test_ai() {
    header "🧪 Тест обхода антифрода (ИИ, Antigravity, Google & Meta)"
    if ! check_warp_diagnostics; then
        pause
        return 1
    fi
    echo ""
    check_site_via_warp "ChatGPT (chatgpt.com)" "https://chatgpt.com"
    check_site_via_warp "Claude (claude.ai)" "https://claude.ai"
    check_site_via_warp "Instagram" "https://www.instagram.com"
    check_site_via_warp "YouTube (youtube.com)" "https://www.youtube.com"
    check_site_via_warp "Gemini API (googleapis)" "https://generativelanguage.googleapis.com"
    check_site_via_warp "Antigravity (cloudcode-pa)" "https://cloudcode-pa.googleapis.com"
    echo ""
    pause
    return 0
}

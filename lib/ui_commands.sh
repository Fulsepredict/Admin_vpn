#!/bin/bash
# Базовые команды панели vpn-admin: статус, логи, смена пароля, ссылки,
# управление службами, бэкапы, системная информация, миграция и ru-bypass.

# Идемпотентная миграция NAT-правила Port Hopping (удаляет старое широкое правило
# без --dst-type LOCAL и устанавливает безопасное ! -i lo -m addrtype --dst-type LOCAL).
migrate_porthop_nat_rules() {
    local rules="/etc/ufw/before.rules"
    if [[ -f "$rules" ]]; then
        if ! grep -Fq -- "! -i lo -m addrtype --dst-type LOCAL -p udp --dport ${HOP_PORT_START}:${HOP_PORT_END} -j REDIRECT" "$rules"; then
            local tmp
            tmp=$(umask 077 && mktemp)
            # Удаляем старый блок Admin_vpn *nat..COMMIT, если он был без --dst-type LOCAL
            awk -v s="$HOP_PORT_START" -v e="$HOP_PORT_END" '
                /^# Admin_vpn: Hysteria2 port hopping/ { skip = 1; next }
                skip && /^COMMIT[[:space:]]*$/ { skip = 0; skip_blank = 1; next }
                skip { next }
                skip_blank && /^[[:space:]]*$/ { skip_blank = 0; next }
                { skip_blank = 0; print }
            ' "$rules" > "${tmp}.clean"
            {
                echo "# Admin_vpn: Hysteria2 port hopping (UDP ${HOP_PORT_START}-${HOP_PORT_END} -> ${LISTEN_PORT}, local destination only)"
                echo "*nat"
                echo ":PREROUTING ACCEPT [0:0]"
                echo "-A PREROUTING ! -i lo -m addrtype --dst-type LOCAL -p udp --dport ${HOP_PORT_START}:${HOP_PORT_END} -j REDIRECT --to-ports ${LISTEN_PORT}"
                echo "COMMIT"
                echo ""
                cat "${tmp}.clean"
            } > "$tmp"
            rm -f "${tmp}.clean"
            atomic_replace_file "$rules" "$tmp"
        fi
    fi

    if command -v iptables >/dev/null 2>&1; then
        while iptables -t nat -D PREROUTING -p udp --dport "${HOP_PORT_START}:${HOP_PORT_END}" -j REDIRECT --to-ports "${LISTEN_PORT}" 2>/dev/null; do
            :
        done
        local safe_rule=(PREROUTING ! -i lo -m addrtype --dst-type LOCAL -p udp --dport "${HOP_PORT_START}:${HOP_PORT_END}" -j REDIRECT --to-ports "${LISTEN_PORT}")
        while iptables -t nat -D "${safe_rule[@]}" 2>/dev/null; do
            :
        done
        iptables -t nat -A "${safe_rule[@]}" 2>/dev/null || true
    fi
}

show_status() {
    header "📊 Статус Hysteria 2 VPN"

    if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
        local pid
        pid=$(systemctl show --property MainPID --value "$SERVICE" 2>/dev/null || echo "N/A")
        status_line "Hysteria 2:" "${GREEN}● РАБОТАЕТ${NC} (PID: ${pid}, v$(hysteria_version))"
    else
        status_line "Hysteria 2:" "${RED}● ОСТАНОВЛЕН${NC}"
    fi

    if [[ -d "/sys/class/net/${WARP_WG_IFACE}" ]] && grep -Eq "^[[:space:]]+bindDevice:[[:space:]]*${WARP_WG_IFACE}([[:space:]]|$)" "$CONFIG" 2>/dev/null; then
        if warp_is_on; then
            status_line "Cloudflare WARP:" "${GREEN}● АКТИВЕН (WireGuard IPv4-only, ${WARP_WG_IFACE}, MTU ${WARP_WG_MTU})${NC}"
        else
            status_line "Cloudflare WARP:" "${RED}● ИНТЕРФЕЙС ${WARP_WG_IFACE} НЕ ОТВЕЧАЕТ${NC}"
        fi
    elif systemctl is-active --quiet "$WARP_SERVICE" 2>/dev/null; then
        if warp_is_on; then
            status_line "Cloudflare WARP:" "${GREEN}● АКТИВЕН${NC} (SOCKS5 127.0.0.1:${WARP_PORT}, warp=on)"
        else
            status_line "Cloudflare WARP:" "${RED}● ТУННЕЛЬ НЕ РАБОТАЕТ${NC} (warp=off)"
        fi
    else
        status_line "Cloudflare WARP:" "${YELLOW}○ НЕ ИСПОЛЬЗУЕТСЯ${NC} (прямое подключение)"
    fi

    if [[ -f "$CONFIG" ]]; then
        if config_has_acl "$CONFIG"; then
            status_line "Smart ACL:" "${GREEN}● $(acl_list_domains "$CONFIG" | wc -l) доменов через WARP${NC}"
            if sniff_is_enabled "$CONFIG" && sniff_rewrite_is_enabled "$CONFIG" && sniff_ports_are_complete "$CONFIG"; then
                status_line "Sniffing:" "${GREEN}● ВКЛЮЧЁН (rewriteDomain + порты 5228-5230)${NC}"
            elif sniff_is_enabled "$CONFIG"; then
                status_line "Sniffing:" "${YELLOW}● ЧАСТИЧНО ВКЛЮЧЁН${NC} — выполни: vpn-admin upgrade"
            else
                status_line "Sniffing:" "${YELLOW}● ВЫКЛЮЧЕН${NC} — выполни: vpn-admin upgrade"
            fi
            local gmode gp_addr=""
            gmode=$(get_google_mode "$CONFIG")
            if [[ "$gmode" == "direct" ]]; then
                status_line "Google / Antigravity:" "${GREEN}● НАПРЯМУЮ${NC} (IPv4 сервера, mode: 4)"
            elif [[ "$gmode" == "proxy" ]]; then
                gp_addr=$(get_google_proxy_addr "$CONFIG")
                status_line "Google / Antigravity:" "${GREEN}● РЕЗИДЕНТСКИЙ SOCKS5${NC} (${GOOGLE_PROXY_OUTBOUND} -> ${gp_addr}, ${#GOOGLE_DOMAINS[@]} доменов)"
            elif [[ "$gmode" == "mixed" ]]; then
                status_line "Google / Antigravity:" "${RED}● РАССИНХРОН (mixed)${NC} — выполни: vpn-admin upgrade"
            else
                status_line "Google / Antigravity:" "${CYAN}● ЧЕРЕЗ WARP${NC} (${#GOOGLE_DOMAINS[@]} доменов)"
            fi
        else
            status_line "Smart ACL:" "${YELLOW}○ НЕ НАСТРОЕН (только SSRF-защита)${NC}"
        fi
        if [[ -n "$(get_obfs_password "$CONFIG")" ]]; then
            status_line "Salamander (Obfs):" "${GREEN}● ВКЛЮЧЁН${NC} (шифрование заголовков QUIC от ТСПУ)"
        else
            status_line "Salamander (Obfs):" "${YELLOW}○ ВЫКЛЮЧЕН${NC} (включить: vpn-admin obfs on)"
        fi
        if config_has_quic_tuning "$CONFIG"; then
            status_line "QUIC / Streaming:" "${GREEN}● АКТИВЕН${NC} (BBR-only + 120s idle + анти-MTU blackhole)"
        else
            status_line "QUIC / Streaming:" "${YELLOW}● ТРЕБУЕТ ОБНОВЛЕНИЯ${NC} — выполни: vpn-admin upgrade"
        fi
    fi

    local bbr_status
    bbr_status=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "unknown")
    if [[ "$bbr_status" == "bbr" ]]; then
        status_line "Google BBR (TCP):" "${GREEN}● ВКЛЮЧЕН${NC}"
    else
        status_line "Google BBR (TCP):" "${YELLOW}● ${bbr_status}${NC}"
    fi

    local nat_rules
    nat_rules=$(iptables -t nat -S PREROUTING 2>/dev/null || true)
    if [[ "$nat_rules" == *"${HOP_PORT_START}:${HOP_PORT_END}"* ]]; then
        status_line "Port Hopping NAT:" "${GREEN}● АКТИВЕН${NC} (${HOP_PORT_START}-${HOP_PORT_END} UDP -> ${LISTEN_PORT})"
    else
        status_line "Port Hopping NAT:" "${YELLOW}● НЕ НАСТРОЕН${NC}"
    fi

    echo ""
    local cpu_usage mem_line disk_line
    cpu_usage=$(top -bn1 2>/dev/null | awk '/Cpu\(s\)/ { print $2 + $4; exit }')
    mem_line=$(free -h 2>/dev/null | awk '/^Mem:/ { print $3 " / " $2 }')
    disk_line=$(df -h / 2>/dev/null | awk 'NR == 2 { print $3 " / " $2 " (" $5 ")" }')
    status_line "Загрузка CPU:" "${cpu_usage:-0}%"
    status_line "Оперативная память:" "${mem_line:-N/A}"
    status_line "Диск (/):" "${disk_line:-N/A}"
    pause
}

show_logs() {
    header "📋 Логи Hysteria 2"
    echo -e "  ${DIM}(последние 40 строк)${NC}\n"
    journalctl -u "$SERVICE" -n 40 --no-pager 2>/dev/null || echo "Логи недоступны"
    pause
}

change_password() {
    header "🔑 Смена пароля VPN"
    local new_pass="${1:-}"
    if [[ -z "$new_pass" ]]; then
        if confirm "Сгенерировать случайный надёжный пароль?"; then
            new_pass=$(generate_password)
        else
            prompt_read "  Новый пароль (${PASSWORD_MIN_LEN}-${PASSWORD_MAX_LEN} символов: A-Z, a-z, 0-9, _ и -): " new_pass || return 1
        fi
    fi

    if ! validate_password "$new_pass"; then
        fail "Недопустимый пароль: нужно ${PASSWORD_MIN_LEN}-${PASSWORD_MAX_LEN} символов из A-Z, a-z, 0-9, _ и -"
        pause
        return 2
    fi

    if apply_config_change "password" set_auth_password "$new_pass"; then
        echo ""
        ok "Пароль изменён: ${BOLD}${new_pass}${NC}"
        warn "Старые ссылки больше не работают — обнови их в клиентах (vpn-admin link)"
        log_action "PASSWORD_CHANGED"
        pause
        return 0
    fi
    pause
    return 1
}

show_link() {
    header "🔗 Ссылки для подключения"
    if [[ ! -f "$CONFIG" ]]; then
        fail "Конфиг не найден: ${CONFIG}"
        pause
        return 1
    fi

    local ip pass pin obfs_pw label link
    ip=$(get_ip)
    pass=$(get_auth_password "$CONFIG")
    pin=$(cert_pin "$CERT_FILE" || true)
    obfs_pw=$(get_obfs_password "$CONFIG" || true)

    while IFS=$'\t' read -r label link; do
        case "$label" in
            antitspu) echo -e "  ${BOLD}1. Статическая Анти-ТСПУ (порт ${HOP_INITIAL_PORT} БЕЗ mport${obfs_pw:+ + Salamander} — ГЛАВНАЯ РЕКОМЕНДАЦИЯ В РФ):${NC}" ;;
            hoponly)  echo -e "  ${BOLD}2. Анти-ТСПУ Hop-Only (порт ${HOP_INITIAL_PORT}, mport=${HOP_PORT_START}-${HOP_PORT_END} без 443):${NC}" ;;
            standard) echo -e "  ${BOLD}3. Статическая 443 (только порт ${LISTEN_PORT} — для сетей без блока UDP 443):${NC}" ;;
            porthop)  echo -e "  ${BOLD}4. С Port Hopping + 443 (mport=${LISTEN_PORT},${HOP_PORT_START}-${HOP_PORT_END}):${NC}" ;;
            nopin)    echo -e "  ${BOLD}5. Анти-ТСПУ ${HOP_INITIAL_PORT} без pinSHA256 (для старых клиентов):${NC}" ;;
            official) echo -e "  ${BOLD}6. Официальный формат Hysteria (диапазон портов в адресе):${NC}" ;;
            *)        echo -e "  ${BOLD}${label}:${NC}" ;;
        esac
        echo -e "  ${CYAN}${link}${NC}\n"
    done < <(build_links "$ip" "$pass" "$pin" "$obfs_pw")

    [[ -n "$obfs_pw" ]] && echo -e "  ${BOLD}Пароль обфускации Salamander:${NC} ${GREEN}${obfs_pw}${NC}"
    [[ -n "$pin" ]] && echo -e "  ${DIM}pinSHA256 + sni=${CERT_CN} — защита от MITM.${NC}"
    echo -e "  ${DIM}NekoBox Win11: Stack=Mixed, MTU=1280, порт ${HOP_INITIAL_PORT} без Hop Port, пустая Стратегия доменов*, udp://1.1.1.1 (ipv4_only).${NC}"
    pause
}

restart_server() {
    header "🔄 Перезапуск VPN и WARP"
    if [[ -d "/sys/class/net/${WARP_WG_IFACE}" ]] || systemctl is-enabled --quiet "$WARP_WG_SERVICE" 2>/dev/null; then
        systemctl restart "$WARP_WG_SERVICE" 2>/dev/null || true
    elif systemctl is-active --quiet "$WARP_SERVICE" 2>/dev/null; then
        systemctl restart "$WARP_SERVICE" 2>/dev/null || true
        sleep 2
        warp-cli --accept-tos connect >/dev/null 2>&1 || true
        if systemctl is-enabled --quiet "${WARP_GUARD_SERVICE}.service" 2>/dev/null; then
            systemctl restart "${WARP_GUARD_SERVICE}.service" 2>/dev/null || true
        fi
    fi
    if restart_and_verify; then
        ok "Hysteria 2 и контур WARP перезапущены"
    else
        fail "Hysteria 2 не запустилась. Журнал: journalctl -u ${SERVICE} -n 30"
    fi
    log_action "SERVICES_RESTARTED"
    pause
}

toggle_server() {
    header "⏯️ Стоп / Старт Hysteria 2"
    if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
        if confirm "Остановить VPN?"; then
            systemctl stop "$SERVICE" 2>/dev/null || true
            echo -e "\n  ${RED}⏹ Сервер остановлен.${NC}"
            log_action "SERVER_STOPPED"
        fi
    else
        systemctl start "$SERVICE" 2>/dev/null || true
        echo -e "\n  ${GREEN}▶ Сервер запущен!${NC}"
        log_action "SERVER_STARTED"
    fi
    pause
}

update_hysteria() {
    header "⬆️ Обновление Hysteria 2"
    echo -e "  ${DIM}Текущая версия:${NC} $(hysteria_version)\n"
    if ! confirm "Начать обновление до последней версии?"; then
        echo -e "  ${DIM}Отменено.${NC}"; pause; return 0
    fi
    local installer
    installer=$(umask 077 && mktemp)
    if ! curl -fsSL --connect-timeout 15 "$HYSTERIA_INSTALLER_URL" -o "$installer"; then
        rm -f "$installer"; fail "Не удалось скачать установщик"; pause; return 1
    fi
    bash "$installer"
    rm -f "$installer"
    if restart_and_verify; then
        ok "Hysteria 2 обновлена до $(hysteria_version) и перезапущена"
    else
        fail "После обновления Hysteria не запустилась. Журнал: journalctl -u ${SERVICE} -n 30"
    fi
    log_action "HYSTERIA_UPDATED"
    pause
}

backup_config() {
    header "💾 Бэкап конфигурации"
    local backup_file
    if ! backup_file=$(backup_config_file "manual"); then
        fail "Не удалось создать бэкап"; pause; return 1
    fi
    ok "Бэкап сохранён: ${backup_file}\n"
    echo -e "  ${BOLD}Последние бэкапы:${NC}"
    find "$BACKUP_DIR" -maxdepth 1 -name 'config_*.yaml' -type f -printf '%T@ %f\n' 2>/dev/null \
        | sort -rn | head -n 10 | cut -d' ' -f2- | sed 's/^/    /'
    log_action "BACKUP_CREATED: ${backup_file}"
    pause
}

system_info() {
    header "🖥️ Информация о системе"
    status_line "ОС:" "$(lsb_release -ds 2>/dev/null || awk -F'"' '/^PRETTY_NAME/ { print $2 }' /etc/os-release)"
    status_line "Ядро Linux:" "$(uname -r)"
    status_line "TCP Congestion:" "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo 'N/A')"
    status_line "TCP KeepAlive:" "$(sysctl -n net.ipv4.tcp_keepalive_time 2>/dev/null || echo 'N/A')s"
    status_line "IPv4:" "$(get_ip)"
    local ipv6
    ipv6=$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/ { print $2; exit }')
    status_line "IPv6:" "${ipv6:-нет}"
    echo -e "\n  ${BOLD}Файрвол (UFW):${NC}"
    ufw status 2>/dev/null | grep -v '^$' | head -n 15 | sed 's/^/    /'
    echo -e "\n  ${BOLD}Fail2ban:${NC}"
    fail2ban-client status sshd 2>/dev/null | sed 's/^/    /' || true
    pause
}

migration() {
    header "🚚 Миграция / Смена IP"
    echo -e "  ${BOLD}Текущий IP:${NC} ${CYAN}$(get_ip)${NC}\n"
    echo -e "  ${DIM}1.${NC} Арендуй VPS (Ubuntu 22.04 / 24.04 или Debian 12)"
    echo -e "  ${DIM}2.${NC} Подключись по SSH и выполни:"
    echo -e "  ${CYAN}bash <(curl -fsSL ${VPN_REPO_RAW_BASE}/setup.sh)${NC}\n"
    pause
}

show_ru_bypass() {
    header "🇷🇺 Обход VPN для Сбербанка, Яндекса, Госуслуг и сайтов РФ"
    cat <<EOF
  ${BOLD}1. Hiddify:${NC} Настройки (⚙️) → Регион (Region) → ${CYAN}Россия (ru)${NC}
  ${BOLD}2. v2rayN (v7+):${NC} Настройки → Региональные пресеты → ${CYAN}Россия (Russia)${NC}
  ${BOLD}3. NekoBox / Throne / Streisand / Shadowrocket:${NC}
     • Direct для процессов: ${CYAN}ssh.exe, scp.exe, sftp.exe${NC} (НЕ добавлять svchost.exe!)
     • Direct для локальной сети: ${CYAN}ip_is_private: true${NC} + route_exclude_address RFC1918
     • Direct для РФ: ${CYAN}geosite:ru, geoip:ru, .ru, .su, .xn--p1ai, sberbank.ru, sber.ru,
       tbank.ru, tinkoff.ru, vtb.ru, alfabank.ru, gosuslugi.ru, nalog.ru, mos.ru,
       yandex.ru, ya.ru, yandex.net, yastatic.net, kinopoisk.ru, vk.com, ozon.ru, wb.ru${NC}
EOF
    pause
}

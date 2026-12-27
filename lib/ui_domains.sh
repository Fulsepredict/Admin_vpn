#!/bin/bash
# Команды управления доменами WARP (пакетный ввод CLI/TUI), google-mode,
# google-proxy (резидентский SOCKS5 SX.ORG), warp-mode (IPv4-only) и check-warp.

check_warp_cmd() {
    header "🩺 Диагностика канала Cloudflare WARP (Direct vs WARP IPv4-only)"
    local rc=0
    check_warp_diagnostics || rc=$?
    pause
    return "$rc"
}

list_domains() {
    header "🌐 Домены, которые идут через WARP"
    if [[ ! -f "$CONFIG" ]] || ! config_has_acl "$CONFIG"; then
        warn "Smart ACL не настроен (WARP не установлен)"
        pause
        return 1
    fi
    acl_list_domains "$CONFIG" | sed 's/^/    • /'
    echo ""
    echo -e "  ${DIM}Всего через WARP: $(acl_list_domains "$CONFIG" | wc -l). Режим Google/Antigravity: $(get_google_mode "$CONFIG").${NC}"
    pause
}

# shellcheck disable=SC2120
add_domain() {
    header "➕ Добавить домены в WARP (пакетный режим)"
    local raw_args=("$@")
    if (( ${#raw_args[@]} == 0 )); then
        local input_line=""
        if ! prompt_read "  Домены через пробел или запятую (пример: youtube.com, gmail.com): " input_line; then
            return 1
        fi
        raw_args=("$input_line")
    fi

    local parsed=() bad_token=""
    if ! bad_token=$(parse_domain_batch "${raw_args[@]}" 2>&1 >/dev/null); then
        fail "Некорректный домен: '${bad_token}'. Пример: example.com"
        pause
        return 2
    fi
    mapfile -t parsed < <(parse_domain_batch "${raw_args[@]}")

    if [[ ! -f "$CONFIG" ]] || ! config_has_acl "$CONFIG"; then
        fail "Smart ACL не настроен — добавить домены некуда"
        pause
        return 1
    fi

    local to_add=() skipped=() dom
    for dom in "${parsed[@]}"; do
        if acl_has_domain_configured "$CONFIG" "$dom"; then
            skipped+=("$dom")
        else
            to_add+=("$dom")
        fi
    done

    (( ${#skipped[@]} > 0 )) && echo -e "  ${DIM}Пропущены (уже в ACL): ${skipped[*]}${NC}"
    if (( ${#to_add[@]} == 0 )); then
        ok "Все указанные домены уже настроены в ACL"
        pause
        return 0
    fi

    if apply_config_change "add_domains" acl_add_domains_batch "${to_add[@]}"; then
        ok "Добавлено за 1 транзакцию (${#to_add[@]}): ${to_add[*]}"
        log_action "DOMAINS_ADDED: ${to_add[*]}"
        pause
        return 0
    fi
    pause
    return 1
}

# shellcheck disable=SC2120
remove_domain() {
    header "➖ Убрать домены из WARP (пакетный режим)"
    local raw_args=("$@")
    if (( ${#raw_args[@]} == 0 )); then
        local input_line=""
        if ! prompt_read "  Домены через пробел или запятую: " input_line; then
            return 1
        fi
        raw_args=("$input_line")
    fi

    local parsed=() bad_token=""
    if ! bad_token=$(parse_domain_batch "${raw_args[@]}" 2>&1 >/dev/null); then
        fail "Некорректный домен: '${bad_token}'"
        pause
        return 2
    fi
    mapfile -t parsed < <(parse_domain_batch "${raw_args[@]}")

    if [[ ! -f "$CONFIG" ]] || ! config_has_acl "$CONFIG"; then
        warn "Smart ACL не настроен"
        pause
        return 3
    fi

    local present=() dom
    for dom in "${parsed[@]}"; do
        acl_has_domain "$CONFIG" "$dom" && present+=("$dom")
    done
    if (( ${#present[@]} == 0 )); then
        warn "Указанных доменов нет в списке WARP: ${parsed[*]}"
        pause
        return 3
    fi

    if apply_config_change "remove_domains" acl_remove_domains_batch "${present[@]}"; then
        ok "Удалено за 1 транзакцию (${#present[@]}): ${present[*]}"
        log_action "DOMAINS_REMOVED: ${present[*]}"
        pause
        return 0
    fi
    pause
    return 1
}

# shellcheck disable=SC2120
google_mode_cmd() {
    header "🇺🇸 Режим маршрутизации экосистемы Google / YouTube / Gmail / Antigravity"
    if [[ ! -f "$CONFIG" ]] || ! config_has_acl "$CONFIG"; then
        fail "Smart ACL не настроен"
        pause
        return 1
    fi

    local current mode="${1:-}"
    current=$(get_google_mode "$CONFIG")
    echo -e "  ${BOLD}Текущий режим:${NC} ${CYAN}${current}${NC}"
    echo -e "  ${DIM}• direct — напрямую через IPv4 сервера (mode: 4, если родной IP США чист в Google)${NC}"
    echo -e "  ${DIM}• warp   — все ${#GOOGLE_DOMAINS[@]} доменов Google/YouTube/Gmail единым контуром через WARP IPv4-only${NC}"
    echo -e "  ${DIM}• proxy  — через настроенный резидентский SOCKS5 (${GOOGLE_PROXY_OUTBOUND} / SX.ORG)${NC}\n"

    if [[ -z "$mode" ]]; then
        prompt_read "  Выбери режим (direct / warp / proxy): " mode || return 1
    fi
    mode="${mode,,}"
    if [[ "$mode" != "direct" && "$mode" != "warp" && "$mode" != "proxy" ]]; then
        fail "Укажи режим: vpn-admin google-mode [direct|warp|proxy]"
        pause
        return 2
    fi
    if [[ "$mode" == "proxy" ]] && ! config_has_google_proxy_outbound "$CONFIG"; then
        fail "Контур ${GOOGLE_PROXY_OUTBOUND} ещё не настроен. Сначала выполни: vpn-admin google-proxy set"
        pause
        return 3
    fi

    if apply_config_change "google_mode_${mode}" set_google_mode_in_file "$mode"; then
        ok "Все ${#GOOGLE_DOMAINS[@]} доменов Google/YouTube/Gmail/Antigravity переключены в режим: ${mode}"
        log_action "GOOGLE_MODE_CHANGED: ${mode}"
        pause
        return 0
    fi
    pause
    return 1
}

# shellcheck disable=SC2120
google_proxy_cmd() {
    header "🇺🇸 Резидентский SOCKS5-контур Google / Antigravity / YouTube (SX.ORG)"
    if [[ ! -f "$CONFIG" ]] || ! config_has_acl "$CONFIG"; then
        fail "Smart ACL не настроен"; pause; return 1
    fi
    local sub="${1:-}" opt="${2:-}"
    if [[ -z "$sub" ]]; then
        echo -e "   ${BOLD}1${NC} │ Настроить / обновить SOCKS5 прокси (set)"
        echo -e "   ${BOLD}2${NC} │ Показать статус и проверить выход в Google ESF (status --check)"
        echo -e "   ${BOLD}3${NC} │ Отключить прокси и вернуть Google в WARP (off)"
        echo -e "   ${BOLD}0${NC} │ Назад\n"
        local ch=""
        prompt_read "  Выбери действие [0-3]: " ch || return 0
        case "$ch" in
            1) sub="set" ;;
            2) sub="status"; opt="--check" ;;
            3) sub="off" ;;
            0) return 0 ;;
            *) fail "Неверный выбор"; pause; return 2 ;;
        esac
    fi
    case "${sub,,}" in
        status)
            local addr masked gmode creds probe=""
            gmode=$(get_google_mode "$CONFIG")
            if config_has_google_proxy_outbound "$CONFIG"; then
                addr=$(get_google_proxy_addr "$CONFIG")
                masked=$(get_google_proxy_masked_user "$CONFIG")
                status_line "Outbound ${GOOGLE_PROXY_OUTBOUND}:" "${GREEN}● НАСТРОЕН${NC} (${addr}, login: ${masked:-***})"
            else
                status_line "Outbound ${GOOGLE_PROXY_OUTBOUND}:" "${YELLOW}○ НЕ НАСТРОЕН${NC}"
            fi
            status_line "Контур Google (${#GOOGLE_DOMAINS[@]}):" "${CYAN}${gmode}${NC}"
            if [[ "$opt" == "--check" ]] && config_has_google_proxy_outbound "$CONFIG"; then
                creds=$(_extract_google_proxy_creds "$CONFIG") || { fail "Не удалось прочитать google_us"; pause; return 1; }
                if ! probe=$(verify_google_proxy_live <<< "$creds"); then
                    unset creds; fail "Проверка SOCKS5 / Google ESF не прошла"; pause; return 1
                fi
                unset creds
                ok "Живая проверка ОК: выходной IP=${probe%|*} (loc=${probe#*|}), Google ESF принял регион"
            fi
            pause; return 0 ;;
        set)
            if [[ -n "$opt" && "$opt" != "--stdin" ]] || (( $# > 2 )); then
                fail "Не передавай логин/пароль в аргументах CLI (утечка в ps aux)! Используй интерактивный ввод или --stdin."
                return 2
            fi
            local parsed addr="" user="" pw="" _end="" port_in="" raw_in="" err_msg="" probe_res=""
            if [[ "$opt" == "--stdin" ]]; then
                parsed=$(parse_socks5_spec) || { fail "Ошибка разбора SOCKS5 строки из stdin"; return 2; }
                { IFS= read -r addr; IFS= read -r user; IFS= read -r pw; IFS= read -r _end; } <<< "$parsed"
                unset parsed
            else
                prompt_read "  1) Адрес прокси (Host:Port или строка SX.ORG): " raw_in || return 1
                parsed=$(parse_socks5_spec <<< "$raw_in") || { fail "Некорректная строка прокси"; pause; return 2; }
                { IFS= read -r addr; IFS= read -r user; IFS= read -r pw; IFS= read -r _end; } <<< "$parsed"
                unset parsed raw_in
                if [[ -n "$addr" && "$addr" != *:* ]]; then
                    prompt_read "  1б) Порт SOCKS5 (например 9999 или 443): " port_in || return 1
                    addr="${addr}:${port_in//[[:space:]]/}"
                fi
                [[ -z "$user" ]] && { prompt_read "  2) Логин (Username): " user || return 1; }
                [[ -z "$pw" ]] && { prompt_secret "  3) Пароль (Password, ввод скрыт): " pw || return 1; }
            fi
            local creds_blob="${addr}"$'\n'"${user}"$'\n'"${pw}"
            unset user pw
            if ! validate_socks5_tuple <<< "$creds_blob"; then
                unset creds_blob; fail "Неверный формат Host:Port (1..65535), логина или пароля (RFC 1929 <= 255 байт)"; pause; return 2
            fi
            if [[ "${VPN_ADMIN_SKIP_PROXY_LIVE_CHECK:-0}" != "1" ]]; then
                if ! probe_res=$(verify_google_proxy_live <<< "$creds_blob" 2>&1); then
                    err_msg="$probe_res"; unset creds_blob
                    fail "Pre-check прокси отклонён (${err_msg}) — конфиг VPN не затронут"; pause; return 1
                fi
                ok "Pre-check ОК: IP=${probe_res%|*} (loc=${probe_res#*|}), Google ESF = en-US"
            fi
            mkdir -p "$RUN_STATE_DIR" 2>/dev/null || true
            chmod 700 "$RUN_STATE_DIR" 2>/dev/null || true
            local secret_file
            secret_file=$(umask 077 && mktemp "${RUN_STATE_DIR}/gproxy.XXXXXX") || { unset creds_blob; return 1; }
            printf '%s\n' "$creds_blob" > "$secret_file"
            unset creds_blob
            if apply_config_change "google_proxy_set" _apply_google_proxy_from_secret_file "$secret_file"; then
                rm -f "$secret_file"
                ok "Все ${#GOOGLE_DOMAINS[@]} доменов Google переведены на ${GOOGLE_PROXY_OUTBOUND} (${addr})"
                log_action "GOOGLE_PROXY_ENABLED: ${addr}"
                pause; return 0
            fi
            rm -f "$secret_file"; pause; return 1 ;;
        off)
            if apply_config_change "google_proxy_off" remove_google_proxy_in_file; then
                ok "Контур ${GOOGLE_PROXY_OUTBOUND} отключён и удалён, домены Google возвращены в WARP"
                log_action "GOOGLE_PROXY_DISABLED"
                pause; return 0
            fi
            pause; return 1 ;;
        *)
            fail "Использование: vpn-admin google-proxy [set [--stdin] | status [--check] | off]"
            pause; return 2 ;;
    esac
}

# shellcheck disable=SC2120
warp_mode_cmd() {
    header "🛡️ Переключение бэкенда WARP IPv4-only (без утечки в 2a09:bac5:...)"
    if [[ ! -f "$CONFIG" ]] || ! config_has_acl "$CONFIG"; then
        fail "Smart ACL не настроен"; pause; return 1
    fi
    local target="${1:-}" was_wg=false was_guard=false
    if grep -Eq "^[[:space:]]+bindDevice:[[:space:]]*${WARP_WG_IFACE}([[:space:]]|$)" "$CONFIG"; then
        was_wg=true
    fi
    if systemctl is-active --quiet "${WARP_GUARD_SERVICE}.service" 2>/dev/null; then
        was_guard=true
    fi
    if [[ -z "$target" ]]; then
        echo -e "  ${DIM}• wg-ipv4     — ядровой WireGuard (${WARP_WG_IFACE}, Table ${WARP_WG_TABLE}, MTU ${WARP_WG_MTU}, BBR + TCPMSS 1240)${NC}"
        echo -e "  ${DIM}• socks5-ipv4 — резервный шлюз warp-ipv4-guard поверх warp-svc (для LXC/OpenVZ)${NC}\n"
        prompt_read "  Выбери бэкенд (wg-ipv4 / socks5-ipv4): " target || return 1
    fi
    target="${target,,}"
    case "$target" in
        wg-ipv4)
            if ! start_wg_ipv4_backend; then
                fail "Не удалось поднять ядровой WireGuard WARP — проверь модуль wireguard и сеть"
                pause; return 1
            fi
            if ! apply_config_change "warp_mode_wg" set_warp_outbound_in_file "wg-ipv4"; then
                if [[ "$was_wg" == false ]]; then systemctl disable --now "$WARP_WG_SERVICE" >/dev/null 2>&1 || true; fi
                pause; return 1
            fi
            finalize_warp_backend_switch "wg-ipv4"
            ok "Активирован ядровой WireGuard WARP IPv4-only (bindDevice: ${WARP_WG_IFACE})" ;;
        socks5-ipv4)
            if ! start_socks5_ipv4_backend; then
                fail "Не удалось запустить socks5-ipv4 контур (warp-svc + warp-ipv4-guard)"
                pause; return 1
            fi
            if ! apply_config_change "warp_mode_socks5" set_warp_outbound_in_file "socks5"; then
                if [[ "$was_guard" == false ]]; then
                    systemctl disable --now "${WARP_GUARD_SERVICE}.service" >/dev/null 2>&1 || true
                    warp-cli --accept-tos proxy port "${WARP_PORT}" >/dev/null 2>&1 || true
                fi
                pause; return 1
            fi
            finalize_warp_backend_switch "socks5-ipv4"
            ok "Активирован резервный контур socks5-ipv4 (127.0.0.1:${WARP_PORT} -> ${WARP_UPSTREAM_PORT})" ;;
        *)
            fail "Используй: vpn-admin warp-mode wg-ipv4  или  vpn-admin warp-mode socks5-ipv4"
            pause; return 2 ;;
    esac
    log_action "WARP_BACKEND_CHANGED: ${target}"
    pause
    return 0
}

# shellcheck disable=SC2119
domains_menu() {
    while true; do
        header "🌐 Домены WARP, Google Proxy (SX.ORG), Salamander и IPv4-only"
        echo -e "   ${BOLD}1${NC} │ Показать список доменов WARP"
        echo -e "   ${BOLD}2${NC} │ Добавить домены в WARP (списком через пробел/запятую)"
        echo -e "   ${BOLD}3${NC} │ Убрать домены из WARP (списком через пробел/запятую)"
        echo -e "   ${BOLD}4${NC} │ Режим Google / YouTube / Antigravity (direct ↔ warp ↔ proxy)"
        echo -e "   ${BOLD}5${NC} │ Резидентский SOCKS5 прокси Google (google-proxy: SX.ORG)"
        echo -e "   ${BOLD}6${NC} │ Обфускация Salamander против ТСПУ (obfs)"
        echo -e "   ${BOLD}7${NC} │ Бэкенд WARP IPv4-only (wg-ipv4 ↔ socks5-ipv4)"
        echo -e "   ${BOLD}8${NC} │ Диагностика канала WARP (check-warp)"
        echo -e "   ${BOLD}0${NC} │ Назад\n"
        local choice=""
        prompt_read "  ${BOLD}Выбери пункт: ${NC}" choice || return 0
        case "$choice" in
            1) list_domains ;;
            2) add_domain ;;
            3) remove_domain ;;
            4) google_mode_cmd ;;
            5) google_proxy_cmd ;;
            6) obfs_cmd ;;
            7) warp_mode_cmd ;;
            8) check_warp_cmd ;;
            0) return 0 ;;
            *) echo -e "\n  ${RED}Неверный выбор${NC}"; sleep 1 ;;
        esac
    done
}

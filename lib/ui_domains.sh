#!/bin/bash
# Команды управления доменами WARP (пакетный ввод CLI/TUI), google-mode,
# warp-mode (IPv4-only), диагностика check-warp / test-ai, upgrade и self-update.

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

check_warp_cmd() {
    header "🩺 Диагностика канала Cloudflare WARP (Direct vs WARP IPv4-only)"
    local rc=0
    check_warp_diagnostics || rc=$?
    pause
    return "$rc"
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
    echo -e "  ${DIM}• warp   — все ${#GOOGLE_DOMAINS[@]} доменов Google/YouTube/Gmail единым контуром через WARP IPv4-only${NC}\n"

    if [[ -z "$mode" ]]; then
        prompt_read "  Выбери режим (direct / warp): " mode || return 1
    fi
    mode="${mode,,}"
    if [[ "$mode" != "direct" && "$mode" != "warp" ]]; then
        fail "Укажи режим: vpn-admin google-mode direct  или  vpn-admin google-mode warp"
        pause
        return 2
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
        header "🌐 Домены WARP, Google и режим IPv4-only"
        echo -e "   ${BOLD}1${NC} │ Показать список доменов WARP"
        echo -e "   ${BOLD}2${NC} │ Добавить домены в WARP (списком через пробел/запятую)"
        echo -e "   ${BOLD}3${NC} │ Убрать домены из WARP (списком через пробел/запятую)"
        echo -e "   ${BOLD}4${NC} │ Переключить режим Google / YouTube / Antigravity (direct ↔ warp)"
        echo -e "   ${BOLD}5${NC} │ Переключить бэкенд WARP IPv4-only (wg-ipv4 ↔ socks5-ipv4)"
        echo -e "   ${BOLD}6${NC} │ Диагностика канала WARP (check-warp)"
        echo -e "   ${BOLD}0${NC} │ Назад\n"
        local choice=""
        prompt_read "  ${BOLD}Выбери пункт: ${NC}" choice || return 0
        case "$choice" in
            1) list_domains ;;
            2) add_domain ;;
            3) remove_domain ;;
            4) google_mode_cmd ;;
            5) warp_mode_cmd ;;
            6) check_warp_cmd ;;
            0) return 0 ;;
            *) echo -e "\n  ${RED}Неверный выбор${NC}"; sleep 1 ;;
        esac
    done
}

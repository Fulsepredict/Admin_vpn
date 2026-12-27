#!/bin/bash
# ============================================================
# 🛡️ VPN Admin Panel (Enterprise Edition)
# Консольная панель управления Hysteria 2 + WARP IPv4-only
# GitHub: https://github.com/Fulsepredict/Admin_vpn
# Raw URL: https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main/vpn-admin.sh
# ============================================================

# shellcheck source-path=SCRIPTDIR
set -uo pipefail
umask 077

# Трёхступенчатый поиск модульной библиотеки lib/:
# 1) каталог из VPN_ADMIN_SOURCE_FILE (CI / PR-ветки до слияния в main);
# 2) соседняя папка ./lib рядом со скриптом (локальные юнит-тесты и git clone);
# 3) системный каталог /usr/local/lib/vpn-admin (установленная панель).
_resolve_vpn_lib_dir() {
    local self_dir=""
    if [[ -n "${VPN_ADMIN_SOURCE_FILE:-}" && -d "$(dirname "$VPN_ADMIN_SOURCE_FILE")/lib" ]]; then
        printf '%s\n' "$(cd "$(dirname "$VPN_ADMIN_SOURCE_FILE")/lib" && pwd)"
        return 0
    fi
    if [[ -n "${BASH_SOURCE[0]:-}" ]]; then
        self_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd) || self_dir=""
        if [[ -n "$self_dir" && -f "${self_dir}/lib/constants.sh" ]]; then
            printf '%s\n' "${self_dir}/lib"
            return 0
        fi
    fi
    if [[ -f "/usr/local/lib/vpn-admin/constants.sh" ]]; then
        printf '%s\n' "/usr/local/lib/vpn-admin"
        return 0
    fi
    echo "Ошибка: не найдена библиотека модулей lib/constants.sh" >&2
    return 1
}

VPN_LIB_DIR="$(_resolve_vpn_lib_dir)" || exit 1

# shellcheck source=lib/constants.sh
source "${VPN_LIB_DIR}/constants.sh"
# shellcheck source=lib/validation.sh
source "${VPN_LIB_DIR}/validation.sh"
# shellcheck source=lib/config.sh
source "${VPN_LIB_DIR}/config.sh"
# shellcheck source=lib/acl.sh
source "${VPN_LIB_DIR}/acl.sh"
# shellcheck source=lib/transaction.sh
source "${VPN_LIB_DIR}/transaction.sh"
# shellcheck source=lib/obfs.sh
source "${VPN_LIB_DIR}/obfs.sh"
# shellcheck source=lib/google_proxy.sh
source "${VPN_LIB_DIR}/google_proxy.sh"
# shellcheck source=lib/warp.sh
source "${VPN_LIB_DIR}/warp.sh"
# shellcheck source=lib/healthcheck.sh
source "${VPN_LIB_DIR}/healthcheck.sh"
# shellcheck source=lib/ui_commands.sh
source "${VPN_LIB_DIR}/ui_commands.sh"
# shellcheck source=lib/ui_domains.sh
source "${VPN_LIB_DIR}/ui_domains.sh"
# shellcheck source=lib/lifecycle.sh
source "${VPN_LIB_DIR}/lifecycle.sh"

# ============================================================
# Базовые UI-утилиты
# ============================================================

header() {
    [[ -t 1 ]] && clear
    echo ""
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}  $1${NC}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
}

pause() {
    [[ -t 0 ]] || return 0
    echo ""
    echo -ne "  ${DIM}Нажми Enter чтобы продолжить...${NC}"
    local _dummy=""
    IFS= read -r _dummy || return 0
}

status_line() { printf "  %-24s %b\n" "$1" "$2"; }
ok()   { echo -e "  ${GREEN}✅ $*${NC}"; }
warn() { echo -e "  ${YELLOW}⚠ $*${NC}"; }
fail() { echo -e "  ${RED}❌ $*${NC}"; }

ASSUME_YES=false
confirm() {
    [[ "$ASSUME_YES" == true ]] && return 0
    local answer=""
    prompt_read "  $1 ${BOLD}(y/n)${NC}: " answer || return 1
    [[ "$answer" == "y" || "$answer" == "Y" ]]
}

get_ip() {
    get_public_ip
}

hysteria_version() {
    hysteria version 2>/dev/null | awk '/^Version:/ { print $2 }' | sed 's/^v//'
}

usage() {
    cat <<'EOF'
Использование: vpn-admin [команда]

  (без команды)                      интерактивное меню
  status                             статус Hysteria, WARP IPv4-only, sniffing, BBR
  logs                               последние строки журнала Hysteria
  link                               ссылки для клиентов (с sni=bing.com и pinSHA256)
  password [НОВЫЙ]                   сменить пароль (8–64 символа: A-Z a-z 0-9 _ -)
  check-warp                         диагностика Direct vs WARP (стек IPv4/IPv6, MTU, TCPMSS)
  test-ai                            проверить ChatGPT / Claude / YouTube / Antigravity
  google-mode [direct|warp|proxy]    маршрут Google/YouTube/Gmail/Antigravity (direct ↔ warp ↔ proxy)
  google-proxy [set|status|off]      резидентский SOCKS5 прокси (SX.ORG) для всех доменов Google
  obfs [on|rotate|off|status]        анти-ТСПУ обфускация Salamander (шифрование QUIC)
  warp-mode [wg-ipv4|socks5-ipv4]    переключить бэкенд WARP IPv4-only
  ru-bypass                          обход VPN для Сбербанка, Яндекса, LAN и ssh.exe
  domains                            список доменов через WARP
  add-domain ДОМЕН [ДОМЕН2...]       пакетно отправить домены через WARP (1 рестарт)
  remove-domain ДОМЕН [ДОМЕН2...]    пакетно убрать домены из WARP (1 рестарт)
  upgrade [-y]                       обновить конфиг (QUIC 120s, порты 5228, SSRF, домены)
  restart                            перезапустить Hysteria и WARP
  toggle                             остановить / запустить Hysteria
  update                             обновить Hysteria 2 до последней версии
  backup                             создать резервную копию конфига
  info                               информация об ОС, ядре, KeepAlive, UFW и Fail2ban
  migrate                            инструкция переезда на новый сервер
  self-update                        обновить панель vpn-admin и модули lib/ с GitHub
  install-healthcheck                установить бережный healthcheck в cron
EOF
}

run_cli() {
    local command="$1"
    shift
    case "$command" in
        status)                 show_status ;;
        logs)                   show_logs ;;
        password)               change_password "${1:-}" ;;
        link)                   show_link ;;
        check-warp)             check_warp_cmd ;;
        test-ai)                test_ai ;;
        google-mode)            google_mode_cmd "${1:-}" ;;
        google-proxy)           google_proxy_cmd "$@" ;;
        obfs)                   obfs_cmd "${1:-}" "${2:-}" ;;
        warp-mode)              warp_mode_cmd "${1:-}" ;;
        ru-bypass)              show_ru_bypass ;;
        restart)                restart_server ;;
        toggle)                 toggle_server ;;
        update)                 update_hysteria ;;
        backup)                 backup_config ;;
        info)                   system_info ;;
        migrate)                migration ;;
        domains)                list_domains ;;
        add-domain)             add_domain "$@" ;;
        remove-domain)          remove_domain "$@" ;;
        upgrade)
            [[ "${1:-}" == "-y" || "${1:-}" == "--yes" ]] && ASSUME_YES=true
            upgrade_config ;;
        self-update)            self_update ;;
        install-healthcheck)
            if install_healthcheck; then
                ok "Healthcheck установлен: ${HEALTHCHECK_PATH} (cron */5, раздельные flock)"
            else
                fail "Не удалось установить healthcheck"
                return 1
            fi ;;
        _internal-apply-worker) _internal_apply_worker "$@" ;;
        _has-function)          declare -F "${1:-}" >/dev/null 2>&1 ;;
        help|-h|--help)         usage ;;
        *)                      usage; return 2 ;;
    esac
}

interactive_menu() {
    local choice="" local_status
    while true; do
        [[ -t 1 ]] && clear
        if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
            local_status="${GREEN}● РАБОТАЕТ${NC}"
        else
            local_status="${RED}● ОСТАНОВЛЕН${NC}"
        fi

        echo ""
        echo -e "${CYAN}  ══════════════════════════════════════════════════${NC}"
        echo -e "   ${BOLD}🛡️  VPN Admin Panel (Enterprise)${NC}   ${local_status}"
        echo -e "   ${DIM}Hysteria2 + BBR + WARP IPv4-Only + Smart Sniffing${NC}"
        echo -e "${CYAN}  ══════════════════════════════════════════════════${NC}"
        echo ""
        echo -e "    ${BOLD}1${NC} │ 📊  Статус сервера, QUIC и WARP"
        echo -e "    ${BOLD}2${NC} │ 📋  Логи Hysteria 2"
        echo -e "    ${BOLD}3${NC} │ 🔑  Сменить пароль"
        echo -e "    ${BOLD}4${NC} │ 🔗  Показать ссылки"
        echo -e "    ${BOLD}5${NC} │ 🧪  Тест обхода антифрода (ИИ, Antigravity, YouTube)"
        echo -e "    ${BOLD}6${NC} │ 🔄  Перезапуск сервисов"
        echo -e "    ${BOLD}7${NC} │ ⏯️   Стоп / Старт"
        echo -e "    ${BOLD}8${NC} │ ⬆️   Обновить Hysteria 2"
        echo -e "    ${BOLD}9${NC} │ 💾  Бэкап конфига"
        echo -e "   ${BOLD}10${NC} │ 🖥️   Инфо о системе и BBR"
        echo -e "   ${BOLD}11${NC} │ 🚚  Миграция / Справка"
        echo -e "   ${BOLD}12${NC} │ 🌐  Домены WARP, режим Google и WARP IPv4-only"
        echo -e "   ${BOLD}13${NC} │ 🛠️   Обновить конфиг (QUIC 120s + порты 5228 + домены)"
        echo -e "   ${BOLD}14${NC} │ ⬆️   Обновить vpn-admin"
        echo -e "   ${BOLD}15${NC} │ 🇷🇺  Обход VPN для банков РФ, LAN и ssh.exe"
        echo -e "   ${BOLD}16${NC} │ 🩺  Диагностика канала WARP (check-warp)"
        echo -e "   ${BOLD}17${NC} │ 🇺🇸  Резидентский SOCKS5 прокси Google (google-proxy)"
        echo -e "   ${BOLD}18${NC} │ 🦎  Анти-ТСПУ обфускация Salamander (obfs)"
        echo ""
        echo -e "    ${RED}0${NC} │ 🚪  Выход"
        echo ""
        prompt_read "  ${BOLD}Выбери пункт [0-18]: ${NC}" choice || exit 0

        case "$choice" in
            1)  show_status ;;
            2)  show_logs ;;
            3)  change_password ;;
            4)  show_link ;;
            5)  test_ai ;;
            6)  restart_server ;;
            7)  toggle_server ;;
            8)  update_hysteria ;;
            9)  backup_config ;;
            10) system_info ;;
            11) migration ;;
            12) domains_menu ;;
            13) upgrade_config ;;
            14) self_update ;;
            15) show_ru_bypass ;;
            16) check_warp_cmd ;;
            17) google_proxy_cmd ;;
            18) obfs_cmd ;;
            0)  echo -e "\n  ${DIM}👋 До встречи!${NC}\n"; exit 0 ;;
            *)  echo -e "\n  ${RED}Неверный выбор. Попробуй ещё раз.${NC}"; sleep 1 ;;
        esac
    done
}

main() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}Ошибка: запусти от root (sudo vpn-admin)${NC}"
        exit 1
    fi
    ensure_private_logfile "$LOG_FILE"
    if [[ $# -gt 0 ]]; then
        local cli_rc=0
        run_cli "$@" || cli_rc=$?
        exit "$cli_rc"
    fi
    interactive_menu
}

if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
    main "$@"
fi

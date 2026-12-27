#!/bin/bash
# ============================================================
# 🚀 VPN Server Quick Setup (Enterprise Edition)
# Автоматическая установка Hysteria 2 + BBR + WARP IPv4-Only + Smart ACL + Sniffing
# GitHub: https://github.com/Fulsepredict/Admin_vpn
# Admin URL: https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main/vpn-admin.sh
# ============================================================

# shellcheck source-path=SCRIPTDIR
set -euo pipefail
umask 077

VPN_REPO_RAW_BASE="${VPN_REPO_RAW_BASE:-https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main}"
VPN_ADMIN_SOURCE_FILE="${VPN_ADMIN_SOURCE_FILE:-}"
SETUP_LIB_DIR=""
_SETUP_STAGE_DIR=""

_cleanup_setup_stage() {
    if [[ -n "$_SETUP_STAGE_DIR" && -d "$_SETUP_STAGE_DIR" ]]; then
        rm -rf "$_SETUP_STAGE_DIR"
    fi
}

# Трёхступенчатая загрузка модулей lib/ в текущем шелле (без subshell, чтобы
# trap EXIT не удалил staging-каталог до выполнения source).
_bootstrap_setup_libs() {
    local self_dir="" f
    if [[ -n "$VPN_ADMIN_SOURCE_FILE" && -f "$(dirname "$VPN_ADMIN_SOURCE_FILE")/lib/constants.sh" ]]; then
        SETUP_LIB_DIR="$(cd "$(dirname "$VPN_ADMIN_SOURCE_FILE")/lib" && pwd)"
    elif [[ -n "${BASH_SOURCE[0]:-}" ]]; then
        self_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd) || self_dir=""
        if [[ -n "$self_dir" && -f "${self_dir}/lib/constants.sh" ]]; then
            SETUP_LIB_DIR="${self_dir}/lib"
        fi
    fi

    if [[ -z "$SETUP_LIB_DIR" ]]; then
        _SETUP_STAGE_DIR=$(mktemp -d)
        trap _cleanup_setup_stage EXIT
        mkdir -p "${_SETUP_STAGE_DIR}/lib"
        local bootstrap_files=(
            constants.sh validation.sh config.sh acl.sh transaction.sh obfs.sh google_proxy.sh
            warp.sh healthcheck.sh ui_commands.sh ui_domains.sh lifecycle.sh warp_ipv4_guard.py
        )
        for f in "${bootstrap_files[@]}"; do
            curl -fsSL --connect-timeout 15 "${VPN_REPO_RAW_BASE}/lib/${f}" -o "${_SETUP_STAGE_DIR}/lib/${f}"
            sed -i 's/\r$//' "${_SETUP_STAGE_DIR}/lib/${f}"
            if [[ "$f" == *.sh ]]; then
                bash -n "${_SETUP_STAGE_DIR}/lib/${f}"
            fi
        done
        SETUP_LIB_DIR="${_SETUP_STAGE_DIR}/lib"
    fi
}

_bootstrap_setup_libs

# shellcheck source=lib/constants.sh
source "${SETUP_LIB_DIR}/constants.sh"
# shellcheck source=lib/validation.sh
source "${SETUP_LIB_DIR}/validation.sh"
# shellcheck source=lib/config.sh
source "${SETUP_LIB_DIR}/config.sh"
# shellcheck source=lib/acl.sh
source "${SETUP_LIB_DIR}/acl.sh"
# shellcheck source=lib/transaction.sh
source "${SETUP_LIB_DIR}/transaction.sh"
# shellcheck source=lib/obfs.sh
source "${SETUP_LIB_DIR}/obfs.sh"
# shellcheck source=lib/google_proxy.sh
source "${SETUP_LIB_DIR}/google_proxy.sh"
# shellcheck source=lib/warp.sh
source "${SETUP_LIB_DIR}/warp.sh"
# shellcheck source=lib/healthcheck.sh
source "${SETUP_LIB_DIR}/healthcheck.sh"
# shellcheck source=lib/ui_commands.sh
source "${SETUP_LIB_DIR}/ui_commands.sh"
# shellcheck source=lib/lifecycle.sh
source "${SETUP_LIB_DIR}/lifecycle.sh"

TOTAL_STEPS=8
WARP_ENABLED=false
WARP_BACKEND="auto"

log() { printf '%s | %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$SETUP_LOG" 2>/dev/null || true; }
step() { echo -e "${YELLOW}[$1/${TOTAL_STEPS}]${NC} $2"; log "STEP $1: $2"; }
ok() { echo -e "  ${GREEN}✅ $*${NC}"; log "OK: $*"; }
warn() { echo -e "  ${YELLOW}⚠ $*${NC}"; log "WARN: $*"; }
die() { echo -e "  ${RED}❌ $*${NC}" >&2; echo -e "  ${DIM}Лог: ${SETUP_LOG}${NC}" >&2; log "FATAL: $*"; exit 1; }
run_logged() { log "RUN: $*"; "$@" >> "$SETUP_LOG" 2>&1; }

preflight_checks() {
    [[ $EUID -eq 0 ]] || die "Запусти от root: sudo bash setup.sh"
    command -v apt-get >/dev/null 2>&1 || die "Поддерживаются только Ubuntu/Debian (нужен apt-get)"
    mkdir -p "$(dirname "$SETUP_LOG")"
    touch "$SETUP_LOG" && chmod 600 "$SETUP_LOG"
    log "===== setup.sh started ====="
}

wait_for_apt() {
    local waited=0
    while pgrep -x apt >/dev/null 2>&1 || pgrep -x apt-get >/dev/null 2>&1 \
        || pgrep -x dpkg >/dev/null 2>&1 || pgrep -f '/usr/bin/unattended-upgrade' >/dev/null 2>&1; do
        (( waited == 0 )) && echo -e "  ${DIM}apt занят (автообновление), жду до ${APT_LOCK_TIMEOUT_SEC} сек...${NC}"
        (( waited >= APT_LOCK_TIMEOUT_SEC )) && die "apt занят дольше ${APT_LOCK_TIMEOUT_SEC} сек."
        sleep 5
        waited=$(( waited + 5 ))
    done
    run_logged dpkg --configure -a || warn "dpkg --configure -a вернул предупреждение"
}

apt_get() {
    DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a run_logged apt-get \
        -o DPkg::Lock::Timeout="${APT_LOCK_TIMEOUT_SEC}" \
        -o Acquire::http::Timeout=10 -o Acquire::https::Timeout=10 -o Acquire::Retries=3 "$@"
}

install_packages() {
    step 1 "Обновление списков пакетов..."
    wait_for_apt
    apt_get update -qq || warn "apt-get update завершился с предупреждением"
    ok "Списки пакетов обновлены"

    step 2 "Установка системных утилит и WireGuard..."
    apt_get install -y -qq curl ufw fail2ban openssl unattended-upgrades iptables \
        lsb-release gnupg cron wireguard-tools iproute2 python3 util-linux jq \
        || warn "Часть пакетов не установилась — проверяю обязательные"

    local req
    for req in curl openssl ufw iptables crontab ip flock python3; do
        command -v "$req" >/dev/null 2>&1 || die "Отсутствует обязательная утилита: ${req}"
    done
    run_logged dpkg-reconfigure -f noninteractive unattended-upgrades || true
    ok "curl, ufw, fail2ban, iptables, wireguard-tools, iproute2, python3, flock, jq"
}

tune_kernel() {
    step 3 "Настройка BBR, буферов 16MB, TCP KeepAlive 25s и nf_conntrack..."
    modprobe nf_conntrack 2>/dev/null || true
    mkdir -p /etc/sysctl.d
    cat > /etc/sysctl.d/99-hysteria.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.core.rmem_default = 2097152
net.core.wmem_default = 2097152
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_keepalive_time = 25
net.ipv4.tcp_keepalive_intvl = 10
net.ipv4.tcp_keepalive_probes = 5
-net.netfilter.nf_conntrack_max = 262144
-net.netfilter.nf_conntrack_udp_timeout = 60
-net.netfilter.nf_conntrack_udp_timeout_stream = 180
net.ipv4.tcp_fin_timeout = 20
net.ipv4.tcp_tw_reuse = 1
EOF
    run_logged sysctl --system || warn "sysctl --system вернул предупреждение"
    ok "Ядро оптимизировано (BBR + KeepAlive 25s + PMTUD + буферы 16MB)"
}

install_warp() {
    step 4 "Настройка Cloudflare WARP IPv4-only (без утечки в 2a09:bac5:...)..."
    install_admin_panel_from_dir "$SETUP_LIB_DIR" "$SETUP_LOG" || warn "Не удалось установить панель vpn-admin"
    if start_wg_ipv4_backend; then
        WARP_ENABLED=true
        WARP_BACKEND="wg-ipv4"
        ok "Ядровой WireGuard WARP IPv4-only активен (${WARP_WG_IFACE}, Table ${WARP_WG_TABLE}, MTU ${WARP_WG_MTU})"
        return 0
    fi
    ensure_warp_cli_apt "$SETUP_LOG" || warn "Пакет cloudflare-warp недоступен для текущей архитектуры"
    if start_socks5_ipv4_backend; then
        WARP_ENABLED=true
        WARP_BACKEND="socks5"
        ok "Резервный контур WARP socks5-ipv4 активен (127.0.0.1:${WARP_SOCKS_PORT})"
        return 0
    fi
    warn "WARP недоступен — Hysteria 2 запустится в прямом режиме с SSRF-защитой"
}

install_hysteria() {
    step 5 "Установка Hysteria 2..."
    local installer version
    installer=$(mktemp)
    curl -fsSL --connect-timeout 15 "$HYSTERIA_INSTALLER_URL" -o "$installer" \
        || { rm -f "$installer"; die "Не удалось скачать установщик Hysteria 2"; }
    run_logged bash "$installer" || { rm -f "$installer"; die "Ошибка установки Hysteria 2"; }
    rm -f "$installer"

    version=$(hysteria version 2>/dev/null | awk '/^Version:/ { print $2 }' | sed 's/^v//' || true)
    if [[ -n "$version" ]] && ! version_ge "$version" "$MIN_HYSTERIA_VERSION"; then
        die "Hysteria 2 ${version} старее ${MIN_HYSTERIA_VERSION}"
    fi
    ok "Hysteria 2 ${version:-?} установлен"
}

secure_permissions() {
    local group
    group=$(hysteria_group)
    chown root:"$group" "$HYSTERIA_DIR" "$HYSTERIA_CERT" "$HYSTERIA_KEY" "$HYSTERIA_CONFIG"
    chmod 750 "$HYSTERIA_DIR"
    chmod 640 "$HYSTERIA_KEY" "$HYSTERIA_CONFIG"
    chmod 644 "$HYSTERIA_CERT"
    if [[ -d "$BACKUP_DIR" ]]; then
        chown -R root:root "$BACKUP_DIR"
        chmod 700 "$BACKUP_DIR"
        find "$BACKUP_DIR" -type f -exec chmod 600 {} +
    fi
}

write_config() {
    step 6 "Генерация конфигурации Hysteria 2 (Salamander + QUIC 120s + DoT)..."
    mkdir -p "$HYSTERIA_DIR" && chmod 750 "$HYSTERIA_DIR"
    ensure_certificate || die "Не удалось создать TLS сертификат"
    VPN_PASSWORD=$(resolve_password)
    OBFS_PASSWORD=$(resolve_obfs_password "$HYSTERIA_CONFIG")

    local custom_domains=() old_gmode="warp" preserved_gmode="warp" had_gproxy=false old_backup="" tmp
    if [[ -f "$HYSTERIA_CONFIG" ]]; then
        mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR"
        old_backup="${BACKUP_DIR}/config_before_setup_$(date +%Y%m%d_%H%M%S).yaml"
        cp -p "$HYSTERIA_CONFIG" "$old_backup" && chmod 600 "$old_backup"
        mapfile -t custom_domains < <(custom_domains_from_config "$HYSTERIA_CONFIG")
        old_gmode=$(get_google_mode "$HYSTERIA_CONFIG")
        [[ "$old_gmode" == "direct" ]] && preserved_gmode="direct"
        config_has_google_proxy_outbound "$HYSTERIA_CONFIG" && had_gproxy=true
    fi

    tmp=$(umask 077 && mktemp "${HYSTERIA_DIR}/.render.XXXXXX.yaml")
    OBFS_PASSWORD="$OBFS_PASSWORD" PRESERVE_GOOGLE_MODE="$preserved_gmode" WARP_BACKEND="$WARP_BACKEND" \
        render_config "$VPN_PASSWORD" "$WARP_ENABLED" "${custom_domains[@]}" > "$tmp"
    if [[ "$had_gproxy" == true && -n "$old_backup" ]]; then
        preserve_google_proxy_across_render "$old_backup" "$tmp" "$old_gmode" || warn "Не перенесён google_us"
    fi
    atomic_replace_file "$HYSTERIA_CONFIG" "$tmp"
    secure_permissions
    ok "Конфиг сохранён (Salamander + QUIC 120s + DoT + SSRF + WARP=${WARP_ENABLED})"
}

configure_firewall() {
    step 7 "Настройка UFW и безопасного Port Hopping NAT..."
    local ufw_status ufw_was_active=false ssh_ports port
    ufw_status=$(ufw status 2>/dev/null || true)
    [[ "$ufw_status" == *"Status: active"* ]] && ufw_was_active=true
    if [[ "$ufw_was_active" == false ]]; then
        run_logged ufw default deny incoming || true
        run_logged ufw default allow outgoing || true
    fi
    ssh_ports=$(detect_ssh_ports)
    for port in $ssh_ports; do
        run_logged ufw allow "${port}/tcp" comment 'SSH' || warn "Не открыт SSH ${port}"
    done
    run_logged ufw allow "${LISTEN_PORT}/udp" comment 'Hysteria2' || true
    run_logged ufw allow "${HOP_PORT_START}:${HOP_PORT_END}/udp" comment 'Hysteria2 port hopping' || true

    migrate_porthop_nat_rules
    run_logged ufw --force enable || warn "ufw не включился"
    # ufw enable подгружает before.rules через iptables-restore -n без очистки *nat —
    # схлопываем возможный дубликат до строго единственного живого правила.
    local live_rule=(PREROUTING ! -i lo -m addrtype --dst-type LOCAL -p udp --dport "${HOP_PORT_START}:${HOP_PORT_END}" -j REDIRECT --to-ports "${LISTEN_PORT}")
    while iptables -t nat -D "${live_rule[@]}" 2>/dev/null; do :; done
    if ! iptables -t nat -C "${live_rule[@]}" 2>/dev/null; then
        iptables -t nat -A "${live_rule[@]}" 2>>"$SETUP_LOG" || warn "Ошибка добавления NAT-правила"
    fi
    ok "Файрвол активен: SSH (${ssh_ports// /, }/tcp) + UDP ${LISTEN_PORT}, ${HOP_PORT_START}-${HOP_PORT_END}"
}

setup_services() {
    step 8 "Запуск служб и установка healthcheck..."
    if [[ "$WARP_ENABLED" == true ]]; then
        if [[ "$WARP_BACKEND" == "wg-ipv4" ]]; then
            finalize_warp_backend_switch "wg-ipv4"
        else
            finalize_warp_backend_switch "socks5-ipv4"
        fi
    fi
    mkdir -p "/etc/systemd/system/${SERVICE}.service.d/"
    cat > "/etc/systemd/system/${SERVICE}.service.d/restart.conf" <<'EOF'
[Service]
Restart=always
RestartSec=5
EOF
    run_logged systemctl daemon-reload || true
    if [[ -x "$VPN_ADMIN_PATH" ]]; then
        run_logged "$VPN_ADMIN_PATH" install-healthcheck || warn "Не удалось установить healthcheck"
    fi
    run_logged systemctl enable "$SERVICE" || true
    run_logged systemctl restart "$SERVICE" || true

    local waited=0
    while (( waited < SETUP_SERVICE_WAIT_SEC )); do
        sleep 2
        waited=$(( waited + 2 ))
        if systemctl is-active --quiet "$SERVICE"; then
            ok "Hysteria 2 запущен и добавлен в автозагрузку"
            return 0
        fi
    done
    journalctl -u "$SERVICE" -n 20 --no-pager >> "$SETUP_LOG" 2>&1 || true
    die "Hysteria 2 не запустился. Проверь ${SETUP_LOG}"
}

print_summary() {
    local server_ip pin label link antitspu="" standard=""
    server_ip=$(get_public_ip)
    pin=$(cert_pin "$HYSTERIA_CERT" || true)
    while IFS=$'\t' read -r label link; do
        case "$label" in
            antitspu) antitspu="$link" ;;
            standard) standard="$link" ;;
            *)        ;;
        esac
    done < <(build_links "$server_ip" "$VPN_PASSWORD" "$pin" "${OBFS_PASSWORD:-}")

    echo -e "\n${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${GREEN}${BOLD}  ✅ УСТАНОВКА ENTERPRISE VPN ЗАВЕРШЕНА!${NC}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}\n"
    echo -e "  ${BOLD}IP сервера:${NC}        ${server_ip}"
    echo -e "  ${BOLD}Пароль VPN:${NC}        ${VPN_PASSWORD}"
    echo -e "  ${BOLD}Пароль Salamander:${NC} ${OBFS_PASSWORD:-выкл}"
    echo -e "  ${BOLD}1. Анти-ТСПУ ссылка (порт ${HOP_INITIAL_PORT} БЕЗ mport + Salamander — рекомендуется в РФ):${NC}\n  ${CYAN}${antitspu}${NC}\n"
    echo -e "  ${BOLD}2. Статическая ссылка (порт ${LISTEN_PORT}):${NC}\n  ${DIM}${standard}${NC}\n"
    echo -e "  ${DIM}Панель: vpn-admin | Прокси Google (SX.ORG): vpn-admin google-proxy set${NC}\n"
}

main() {
    preflight_checks
    install_packages
    tune_kernel
    install_warp
    install_hysteria
    write_config
    configure_firewall
    setup_services
    print_summary
    log "===== setup.sh finished ====="
}

if [[ -z "${BASH_SOURCE[0]:-}" || "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi

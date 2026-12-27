#!/bin/bash
# shellcheck source-path=SCRIPTDIR/..
# shellcheck disable=SC2015,SC2317,SC2329
# Интеграционный тест Admin_vpn (Ubuntu 22.04/24.04 в GitHub Actions).
# Секция 5 (реальный туннель в netns) вынесена в tests/integration_tunnel.sh.

set -uo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=vpn-admin.sh
source "${REPO_DIR}/vpn-admin.sh"

NETNS="hytest"
VETH_HOST="veth-hyhost"
CUSTOM_DOMAIN="example.org"
SERVICE_WAIT_SEC=20

WORK_DIR=$(mktemp -d)
CLIENT_PID=""
FAILURES=0
PASSED=0
WARP_ACTIVE=false

t_ok()      { echo "  ✅ $*"; PASSED=$(( PASSED + 1 )); }
t_fail()    { echo "  ❌ $*"; echo "::error::$*"; FAILURES=$(( FAILURES + 1 )); }
t_skip()    { echo "  ⏭  $*"; echo "::warning::$*"; }
t_section() { echo ""; echo "=== $* ==="; }

t_check() {
    local description="$1"
    shift
    if "$@"; then t_ok "$description"; else t_fail "$description"; fi
}

stop_client() {
    if [[ -n "$CLIENT_PID" ]]; then
        kill "$CLIENT_PID" 2>/dev/null || true
        wait "$CLIENT_PID" 2>/dev/null || true
        CLIENT_PID=""
    fi
}

cleanup() {
    stop_client
    ip netns del "$NETNS" 2>/dev/null || true
    ip link del "$VETH_HOST" 2>/dev/null || true
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

config_hash() { sha256sum "$CONFIG" | awk '{ print $1 }'; }

wait_service_active() {
    local waited=0
    while (( waited < SERVICE_WAIT_SEC )); do
        systemctl is-active --quiet "$SERVICE" && return 0
        sleep 1
        waited=$(( waited + 1 ))
    done
    return 1
}

file_mode_owner() { stat -c '%a %U:%G' "$1"; }

yaml_is_valid_without_duplicates() {
    python3 - "$CONFIG" <<'PY'
import sys
import yaml

config = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
rules = (config.get("acl") or {}).get("inline") or []
assert len(rules) == len(set(rules)), "duplicate ACL rules"
assert not rules or rules[-1] == "direct(all)", "direct(all) must be last"
PY
}

break_config_for_test() { printf '\nthis: is: not: valid: yaml: [\n' >> "$1"; }

legacy_config() {
    local password="$1"
    cat <<EOF
listen: :443

tls:
  cert: /etc/hysteria/server.crt
  key: /etc/hysteria/server.key

auth:
  type: password
  password: ${password}

masquerade:
  type: proxy
  proxy:
    url: https://www.bing.com
    rewriteHost: true

outbounds:
  - name: warp_proxy
    type: socks5
    socks5:
      addr: 127.0.0.1:40000

acl:
  inline:
    # --- Instagram & Meta Ecosystem ---
    - warp_proxy(suffix:instagram.com)
    - warp_proxy(suffix:cdninstagram.com)
    # --- Instagram & Meta Ecosystem ---
    - warp_proxy(suffix:instagram.com)
    - warp_proxy(suffix:cdninstagram.com)
    - warp_proxy(suffix:openai.com)
    - warp_proxy(suffix:googleapis.com)
    - direct(all)
EOF
}

# ============================================================
t_section "1. Служба, модули, сертификат SAN и права"
# ============================================================

t_check "hysteria-server активен" systemctl is-active --quiet "$SERVICE"
t_check "hysteria-server в автозагрузке" systemctl is-enabled --quiet "$SERVICE"
[[ "$(file_mode_owner "$CONFIG")" == "640 root:hysteria" ]] \
    && t_ok "config.yaml: 640 root:hysteria" || t_fail "config.yaml: $(file_mode_owner "$CONFIG")"
[[ "$(file_mode_owner /etc/hysteria/server.key)" == "640 root:hysteria" ]] \
    && t_ok "server.key: 640 root:hysteria" || t_fail "server.key: $(file_mode_owner /etc/hysteria/server.key)"
t_check "сертификат содержит X509v3 SAN (DNS:${CERT_CN})" cert_has_san "$CERT_FILE"
t_check "config.yaml — валидный YAML без дублей в ACL" yaml_is_valid_without_duplicates
t_check "QUIC 120s тюнинг включён в config.yaml" config_has_quic_tuning "$CONFIG"
t_check "DoT resolver включён в config.yaml" config_has_resolver "$CONFIG"
[[ -n "$(get_obfs_password "$CONFIG")" ]] && t_ok "обфускация Salamander включена из коробки" || t_fail "Salamander выключен"
t_check "vpn-admin установлен" test -x /usr/local/bin/vpn-admin
t_check "модули lib установлены" test -f /usr/local/lib/vpn-admin/constants.sh
t_check "vpn-healthcheck установлен" test -x /usr/local/bin/vpn-healthcheck
CRON_LINES=$(crontab -l 2>/dev/null | grep -c 'vpn-healthcheck' || true)
[[ "$CRON_LINES" == "1" ]] && t_ok "healthcheck в cron (1 строка)" || t_fail "строк healthcheck в cron: ${CRON_LINES}"
NAT_RULES=$(iptables -t nat -S PREROUTING | grep -c -- "--dport ${HOP_PORT_START}:${HOP_PORT_END}" || true)
[[ "$NAT_RULES" == "1" ]] && t_ok "NAT-правило port hopping с --dst-type LOCAL (1 шт.)" || t_fail "NAT-правил: ${NAT_RULES}"
UFW_STATUS=$(ufw status 2>/dev/null || true)
[[ "$UFW_STATUS" == *"Status: active"* ]] && t_ok "UFW включён" || t_fail "UFW выключен"
SYSCTL_CC=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)
[[ "$SYSCTL_CC" == "bbr" ]] && t_ok "BBR включён" || t_skip "BBR не включён (${SYSCTL_CC})"

# ============================================================
t_section "2. WARP IPv4-only и Smart ACL"
# ============================================================

if config_has_acl "$CONFIG"; then
    t_check "sniffing включён" sniff_is_enabled "$CONFIG"
    t_check "rewriteDomain включён" sniff_rewrite_is_enabled "$CONFIG"
    t_check "порты 5228-5230 включены в sniffing" sniff_ports_are_complete "$CONFIG"
    t_check "блокировка внешнего UDP 443 в ACL" config_has_udp443_reject "$CONFIG"
    t_check "SSRF-защита приватных сетей в ACL" config_has_ssrf_rules "$CONFIG"
    t_check "прямые правила .ru / .su / .рф в ACL" config_has_ru_direct_rules "$CONFIG"
    MISSING=""
    for domain in "${RECOMMENDED_WARP_DOMAINS[@]}"; do
        acl_has_domain_configured "$CONFIG" "$domain" || MISSING+=" ${domain}"
    done
    [[ -z "$MISSING" ]] && t_ok "все ${#RECOMMENDED_WARP_DOMAINS[@]} доменов в ACL" || t_fail "нет доменов:${MISSING}"
    W_TRACE=$(warp_trace)
    W_IP=$(awk -F= '$1 == "ip" { print $2 }' <<< "$W_TRACE")
    if [[ "$W_TRACE" == *"warp=on"* && "$W_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        WARP_ACTIVE=true
        t_ok "WARP работает строго по IPv4 (${W_IP})"
    else
        t_fail "WARP не отвечает или ушёл в IPv6 (${W_IP:-none})"
    fi
else
    t_skip "WARP не включился на раннере — проверяем прямой SSRF-защищённый режим"
    t_check "базовый SSRF ACL активен без WARP" config_has_base_acl "$CONFIG"
    if grep -q '^sniff:' "$CONFIG"; then t_fail "sniff без WARP не нужен"; else t_ok "прямой конфиг без sniff"; fi
fi

# ============================================================
t_section "3. Команды vpn-admin и пакетная работа с доменами"
# ============================================================

PIN=$(cert_pin "$CERT_FILE")
OBFS_NOW=$(get_obfs_password "$CONFIG")
LINK_OUT=$(vpn-admin link 2>&1)
[[ "$LINK_OUT" == *"pinSHA256=${PIN}"* && "$LINK_OUT" == *"sni=${CERT_CN}"* && "$LINK_OUT" == *"obfs=salamander&obfs-password=${OBFS_NOW}"* && "$LINK_OUT" == *":${HOP_INITIAL_PORT}?"* ]] \
    && t_ok "vpn-admin link: 25443, Salamander, pinSHA256 и sni" || t_fail "vpn-admin link"
STATUS_OUT=$(vpn-admin status 2>&1)
[[ "$STATUS_OUT" == *"РАБОТАЕТ"* && "$STATUS_OUT" == *"Salamander"* ]] && t_ok "vpn-admin status" || t_fail "vpn-admin status"
HELP_OUT=$(vpn-admin help 2>&1)
[[ "$HELP_OUT" == *"check-warp"* && "$HELP_OUT" == *"warp-mode"* && "$HELP_OUT" == *"google-proxy"* && "$HELP_OUT" == *"obfs"* ]] && t_ok "vpn-admin help" || t_fail "vpn-admin help"

rc_cmd=0
vpn-admin no-such-command >/dev/null 2>&1 || rc_cmd=$?
[[ "$rc_cmd" -eq 2 ]] && t_ok "неизвестная команда → код 2" || t_fail "код неизвестной команды"

HASH_BEFORE=$(config_hash)
rc_bad_dom=0
vpn-admin add-domain 'bad domain)' >/dev/null 2>&1 || rc_bad_dom=$?
[[ "$rc_bad_dom" -eq 2 && "$(config_hash)" == "$HASH_BEFORE" ]] && t_ok "add-domain: невалидный домен отклонён" || t_fail "add-domain bad"

ORIGINAL_PASSWORD=$(get_auth_password "$CONFIG")
if vpn-admin password 'Integration_Test_42' >/dev/null 2>&1; then
    [[ "$(get_auth_password "$CONFIG")" == "Integration_Test_42" ]] && t_ok "password: пароль сменён" || t_fail "password"
else
    t_fail "password: сбой смены пароля"
fi
t_check "после смены пароля служба активна" wait_service_active
[[ "$(file_mode_owner "$CONFIG")" == "640 root:hysteria" ]] && t_ok "права 640 сохранены" || t_fail "права изменились"
vpn-admin password "$ORIGINAL_PASSWORD" >/dev/null 2>&1 && t_ok "исходный пароль возвращён" || t_fail "возврат пароля"

if [[ "$WARP_ACTIVE" == true ]]; then
    vpn-admin check-warp > "${WORK_DIR}/check-warp.log" 2>&1 && t_ok "vpn-admin check-warp (IPv4-only)" \
        || t_fail "vpn-admin check-warp: $(cat "${WORK_DIR}/check-warp.log")"
    if vpn-admin add-domain example.org example.net >/dev/null 2>&1 \
        && acl_has_domain "$CONFIG" "example.org" && acl_has_domain "$CONFIG" "example.net"; then
        t_ok "пакетное добавление vpn-admin add-domain example.org example.net"
    else
        t_fail "пакетное добавление доменов не сработало"
    fi
    if vpn-admin remove-domain example.org example.net >/dev/null 2>&1 \
        && ! acl_has_domain "$CONFIG" "example.org" && ! acl_has_domain "$CONFIG" "example.net"; then
        t_ok "пакетное удаление vpn-admin remove-domain example.org example.net"
    else
        t_fail "пакетное удаление доменов не сработало"
    fi
    vpn-admin google-mode direct >/dev/null 2>&1 && [[ "$(get_google_mode "$CONFIG")" == "direct" ]] \
        && t_ok "vpn-admin google-mode direct" || t_fail "google-mode direct"
    vpn-admin google-mode warp >/dev/null 2>&1 && [[ "$(get_google_mode "$CONFIG")" == "warp" ]] \
        && t_ok "vpn-admin google-mode warp" || t_fail "google-mode warp"
fi

# ============================================================
t_section "4. Pre-flight отсечка и боевой автооткат воркера"
# ============================================================

HASH_BEFORE=$(config_hash)
if ! apply_config_change "integration_preflight" break_config_for_test >/dev/null 2>&1 && [[ "$(config_hash)" == "$HASH_BEFORE" ]]; then
    t_ok "pre-flight отклонил битый YAML до рестарта"
else
    t_fail "pre-flight"
fi

if ! VPN_ADMIN_FORCE_SKIP_PREFLIGHT=1 apply_config_change "integration_rollback" break_config_for_test >/dev/null 2>&1 \
    && [[ "$(config_hash)" == "$HASH_BEFORE" ]]; then
    t_ok "воркер восстановил конфиг из бэкапа после сбоя старта"
else
    t_fail "автооткат воркера не восстановил конфиг"
fi
t_check "служба активна после автоотката" wait_service_active

# shellcheck source=tests/integration_tunnel.sh
source "${REPO_DIR}/tests/integration_tunnel.sh"

# ============================================================
t_section "6. Healthcheck"
# ============================================================

/usr/local/bin/vpn-healthcheck && t_ok "vpn-healthcheck завершился с кодом 0" || t_fail "vpn-healthcheck"
systemctl stop "$SERVICE"
/usr/local/bin/vpn-healthcheck
t_check "vpn-healthcheck поднял остановленный Hysteria 2" wait_service_active

# ============================================================
t_section "7. vpn-admin upgrade старого конфига"
# ============================================================

SAVED_CONFIG="${WORK_DIR}/config.saved.yaml"
cp -p "$CONFIG" "$SAVED_CONFIG"
legacy_config "$(get_auth_password "$CONFIG")" > "${WORK_DIR}/legacy.yaml"
atomic_replace_file "$CONFIG" "${WORK_DIR}/legacy.yaml"
systemctl restart "$SERVICE"
t_check "служба стартует со старым конфигом" wait_service_active

if vpn-admin upgrade -y > "${WORK_DIR}/upgrade.log" 2>&1; then
    t_ok "vpn-admin upgrade -y выполнен"
else
    t_fail "upgrade: $(cat "${WORK_DIR}/upgrade.log")"
fi
t_check "после upgrade: QUIC 120s" config_has_quic_tuning "$CONFIG"
t_check "после upgrade: sniffing порты 5228-5230" sniff_ports_are_complete "$CONFIG"
t_check "после upgrade: SSRF-защита включена" config_has_ssrf_rules "$CONFIG"
t_check "после upgrade: YAML валиден без дублей" yaml_is_valid_without_duplicates
AGAIN=$(vpn-admin upgrade -y 2>&1)
[[ "$AGAIN" == *"уже актуален"* ]] && t_ok "повторный upgrade идемпотентен" || t_fail "повторный upgrade"

cp -p "$SAVED_CONFIG" "${WORK_DIR}/restore.yaml"
atomic_replace_file "$CONFIG" "${WORK_DIR}/restore.yaml"
systemctl restart "$SERVICE"
t_check "исходный конфиг возвращён" wait_service_active

# ============================================================
t_section "8. Повторный запуск setup.sh (идемпотентность)"
# ============================================================

config_has_acl "$CONFIG" && vpn-admin add-domain "$CUSTOM_DOMAIN" >/dev/null 2>&1 || true
PASSWORD_BEFORE=$(get_auth_password "$CONFIG")
OBFS_BEFORE=$(get_obfs_password "$CONFIG")
PIN_BEFORE=$(cert_pin "$CERT_FILE")

if VPN_ADMIN_SOURCE_FILE="${REPO_DIR}/vpn-admin.sh" bash "${REPO_DIR}/setup.sh" > "${WORK_DIR}/setup-rerun.log" 2>&1; then
    t_ok "повторный setup.sh завершился успешно"
else
    t_fail "повторный setup.sh упал: $(tail -n 20 "${WORK_DIR}/setup-rerun.log")"
fi
[[ "$(get_auth_password "$CONFIG")" == "$PASSWORD_BEFORE" ]] && t_ok "пароль сохранён" || t_fail "пароль изменён"
[[ "$(get_obfs_password "$CONFIG")" == "$OBFS_BEFORE" ]] && t_ok "ключ Salamander сохранён" || t_fail "ключ Salamander изменён"
[[ "$(cert_pin "$CERT_FILE")" == "$PIN_BEFORE" ]] && t_ok "сертификат сохранён" || t_fail "сертификат пересоздан"
if config_has_acl "$CONFIG"; then
    acl_has_domain "$CONFIG" "$CUSTOM_DOMAIN" && t_ok "пользовательский домен сохранён" || t_fail "домен потерян"
fi
BEFORE_RULES=$(grep -c -- "--dport ${HOP_PORT_START}:${HOP_PORT_END} -j REDIRECT" /etc/ufw/before.rules || true)
[[ "$BEFORE_RULES" == "1" ]] && t_ok "before.rules: 1 правило" || t_fail "before.rules: ${BEFORE_RULES}"
NAT_RULES=$(iptables -t nat -S PREROUTING | grep -c -- "--dport ${HOP_PORT_START}:${HOP_PORT_END}" || true)
[[ "$NAT_RULES" == "1" ]] && t_ok "iptables NAT: 1 правило" || t_fail "iptables NAT: ${NAT_RULES}"

echo ""
echo "=== ИТОГ: пройдено ${PASSED}, провалено ${FAILURES} ==="
(( FAILURES > 0 )) && exit 1
exit 0

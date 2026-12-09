#!/bin/bash
# ============================================================
# 🛡️ VPN Admin Panel (Enterprise Edition)
# Интерактивная консольная панель управления Hysteria2 VPN
# Поддержка: BBR, 5G QUIC Tune, Cloudflare WARP SOCKS5, Smart ACL,
#            sniffing (rewriteDomain), Port Hopping, google-mode,
#            ru-bypass, бережный healthcheck, автооткат конфига
# GitHub: https://github.com/Fulsepredict/Admin_vpn
# ============================================================

# Без "set -e": это интерактивная панель — одна неудачная команда
# не должна выкидывать пользователя из меню. Ошибки проверяем явно.
set -uo pipefail

# === Цвета ===
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

# === Пути и константы ===
# Переменные VPN_ADMIN_* позволяют тестам работать с временными файлами.
CONFIG="${VPN_ADMIN_CONFIG:-/etc/hysteria/config.yaml}"
CERT_FILE="${VPN_ADMIN_CERT:-/etc/hysteria/server.crt}"
BACKUP_DIR="${VPN_ADMIN_BACKUP_DIR:-/etc/hysteria/backups}"
LOG_FILE="${VPN_ADMIN_LOG:-/var/log/vpn-admin.log}"

SERVICE="hysteria-server"
WARP_SERVICE="warp-svc"
WARP_PORT=40000
LISTEN_PORT=443
HOP_PORT_START=20000
HOP_PORT_END=50000
CERT_CN="bing.com"
SNIFF_TIMEOUT="2s"
QUIC_IDLE_TIMEOUT="60s"
MIN_HYSTERIA_VERSION="2.5.2"
SERVICE_START_WAIT_SEC=3
SERVICE_START_CHECKS=2
MAX_BACKUPS=30
PASSWORD_MIN_LEN=8
PASSWORD_MAX_LEN=64

VPN_ADMIN_URL="https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main/vpn-admin.sh"
VPN_ADMIN_PATH="/usr/local/bin/vpn-admin"
HEALTHCHECK_PATH="/usr/local/bin/vpn-healthcheck"
HEALTHCHECK_LOG="${VPN_ADMIN_HEALTHCHECK_LOG:-/var/log/vpn-healthcheck.log}"
HEALTHCHECK_LOCK="${VPN_ADMIN_HEALTHCHECK_LOCK:-/run/lock/vpn-healthcheck.lock}"
HEALTHCHECK_LOG_MAX_LINES=1000
WARP_TRACE_URL="https://www.cloudflare.com/cdn-cgi/trace"
WARP_EGRESS_URL_1="https://connectivitycheck.gstatic.com/generate_204"
WARP_EGRESS_URL_2="https://detectportal.firefox.com/success.txt"
WARP_CONNECT_TIMEOUT_SEC=4
WARP_MAX_TIME_SEC=6
WARP_CLI_TIMEOUT_SEC=15

# Домены экосистемы Google / Gemini / Antigravity.
# ВАЖНО: должен совпадать с GOOGLE_DOMAINS в setup.sh.
GOOGLE_DOMAINS=(
    google.com googleapis.com googleusercontent.com gstatic.com recaptcha.net
    antigravity.google deepmind.google labs.google ai.google notebooklm.google blog.google
    pki.goog dns.google withgoogle.com ggpht.com 1e100.net gvt1.com gvt2.com gvt3.com
    ai.google.dev idx.dev appspot.com run.app cloudfunctions.net firebaseapp.com web.app
)

# Рекомендуемые домены для WARP. ВАЖНО: должен совпадать с WARP_DOMAINS
# в setup.sh — это проверяет tests/test_audit.py.
RECOMMENDED_WARP_DOMAINS=(
    # Instagram & Meta
    instagram.com cdninstagram.com ig.me
    facebook.com facebook.net fbcdn.net fbsbx.com meta.com
    threads.net threads.com
    # OpenAI / ChatGPT
    openai.com chatgpt.com oaistatic.com oaiusercontent.com
    # Anthropic / Claude
    anthropic.com claude.ai claude.com
    # Google, Gemini, Antigravity, ReCaptcha
    "${GOOGLE_DOMAINS[@]}"
    # Стриминги
    netflix.com netflix.net nflxvideo.net spotify.com
)

# ============================================================
# Вспомогательные функции
# ============================================================

log_action() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') | $1" >> "$LOG_FILE" 2>/dev/null || true
}

header() {
    [[ -t 1 ]] && clear
    echo ""
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}  $1${NC}"
    echo -e "${CYAN}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
}

# Пауза нужна только человеку у терминала; в скриптах и CI её пропускаем.
pause() {
    [[ -t 0 ]] || return 0
    echo ""
    echo -ne "  ${DIM}Нажми Enter чтобы продолжить...${NC}"
    read -r _
}

status_line() {
    printf "  %-24s %b\n" "$1" "$2"
}

ok()   { echo -e "  ${GREEN}✅ $*${NC}"; }
warn() { echo -e "  ${YELLOW}⚠ $*${NC}"; }
fail() { echo -e "  ${RED}❌ $*${NC}"; }

# confirm "Вопрос" — да/нет. Флаг ASSUME_YES=true (опция -y) отвечает «да» сам.
ASSUME_YES=false
confirm() {
    [[ "$ASSUME_YES" == true ]] && return 0
    [[ -t 0 ]] || return 1
    local answer
    echo -ne "  $1 ${BOLD}(y/n)${NC}: "
    read -r answer
    [[ "$answer" == "y" || "$answer" == "Y" ]]
}

get_ip() {
    local ip="" url
    for url in https://ifconfig.me https://icanhazip.com https://api.ipify.org; do
        ip=$(curl -s -4 --connect-timeout 5 --max-time 10 "$url" 2>/dev/null || true)
        ip=$(printf '%s' "$ip" | tr -d ' \r\n')
        [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] && { printf '%s\n' "$ip"; return 0; }
    done
    hostname -I 2>/dev/null | awk '{ print $1 }'
}

# version_ge A B — истина, если версия A >= B.
version_ge() {
    [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n 1)" == "$2" ]]
}

hysteria_version() {
    hysteria version 2>/dev/null | awk '/^Version:/ { print $2 }' | sed 's/^v//'
}

# Вывод curl сохраняем в переменную, а не передаём в grep -q: при pipefail
# grep -q может оборвать curl (SIGPIPE), и проверка ложно скажет «WARP выключен».
trace_has_warp() {
    [[ "$1" == *"warp=on"* || "$1" == *"warp=plus"* ]]
}

config_uses_warp() {
    local file="$1"
    [[ -f "$file" ]] || return 1
    grep -Eq '^([[:space:]]*-[[:space:]]+|[[:space:]]+)name:[[:space:]]*(warp_proxy|"warp_proxy"|'\''warp_proxy'\'')([[:space:]]+#.*|[[:space:]]*)$' "$file" \
        || grep -Eq "^[[:space:]]+addr:[[:space:]]*(127\.0\.0\.1:${WARP_PORT}|\"127\.0\.0\.1:${WARP_PORT}\"|'127\.0\.0\.1:${WARP_PORT}')([[:space:]]+#.*|[[:space:]]*)$" "$file"
}

warp_trace() {
    curl -s -x "socks5h://127.0.0.1:${WARP_PORT}" \
        --connect-timeout "$WARP_CONNECT_TIMEOUT_SEC" --max-time "$WARP_MAX_TIME_SEC" \
        "$WARP_TRACE_URL" 2>/dev/null || true
}

warp_is_on() {
    local trace
    trace=$(warp_trace)
    trace_has_warp "$trace"
}

classify_warp_probe() {
    local trace_rc="$1" trace_body="$2" egress_rc="$3"
    case "$trace_rc" in
        0)
            if ! trace_has_warp "$trace_body"; then
                echo "warp_off"
            elif (( egress_rc != 0 )); then
                echo "degraded"
            else
                echo "ok"
            fi
            ;;
        7)  echo "refused" ;;
        28) echo "timeout" ;;
        97) echo "proxy_error" ;;
        *)  echo "error" ;;
    esac
}

warp_egress_ok() {
    local url code="" rc=0
    for url in "$WARP_EGRESS_URL_1" "$WARP_EGRESS_URL_2"; do
        code=""
        rc=0
        code=$(curl -s -o /dev/null -w "%{http_code}" -x "socks5h://127.0.0.1:${WARP_PORT}" \
            --connect-timeout "$WARP_CONNECT_TIMEOUT_SEC" --max-time "$WARP_MAX_TIME_SEC" \
            "$url" 2>/dev/null) || rc=$?
        if (( rc == 0 )) && [[ "$code" =~ ^[23][0-9][0-9]$ ]]; then
            return 0
        fi
    done
    return 1
}

warp_probe_details() {
    local trace="" trace_rc=0 egress_rc=1 status=""
    trace=$(curl -s -x "socks5h://127.0.0.1:${WARP_PORT}" \
        --connect-timeout "$WARP_CONNECT_TIMEOUT_SEC" --max-time "$WARP_MAX_TIME_SEC" \
        "$WARP_TRACE_URL" 2>/dev/null) || trace_rc=$?
    if (( trace_rc == 0 )) && trace_has_warp "$trace"; then
        if warp_egress_ok; then
            egress_rc=0
        fi
    fi
    status=$(classify_warp_probe "$trace_rc" "$trace" "$egress_rc")
    printf '%s %s\n' "$status" "$trace_rc"
}

# ============================================================
# Проверка ввода (никогда не доверяем тому, что ввёл пользователь)
# ============================================================

# Только [A-Za-z0-9_-]: такой пароль не ломает YAML, sed/awk и ссылку hy2://
validate_password() {
    local value="$1"
    (( ${#value} >= PASSWORD_MIN_LEN && ${#value} <= PASSWORD_MAX_LEN )) || return 1
    LC_ALL=C grep -Eqx '[A-Za-z0-9_-]+' <<< "$value"
}

# Домен вида example.com / sub.example.co.uk (только латиница, цифры, дефис)
validate_domain() {
    local value="$1"
    (( ${#value} >= 4 && ${#value} <= 253 )) || return 1
    LC_ALL=C grep -Eqx '([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}' <<< "$value"
}

# ============================================================
# Работа с конфигом. Все функции получают путь к файлу первым
# аргументом и меняют его на месте — так их легко тестировать и
# безопасно применять через apply_config_change (бэкап + автооткат).
# ============================================================

# Перезаписать файл содержимым временного, сохранив владельца и права.
replace_file_content() {
    local file="$1" tmp="$2"
    cat "$tmp" > "$file"
    rm -f "$tmp"
}

# Пароль из секции auth: (а не первая попавшаяся строка "password:").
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

# Меняет пароль ТОЛЬКО в секции auth:, сохраняя отступ.
# Раньше sed менял все строки "password:" (включая будущие obfs/socks5).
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

# Блок оптимизации QUIC для мобильных сетей 4G/5G и высокого пинга (США <-> РФ).
# ВАЖНО: идентичен quic_block в setup.sh — тест сверяет.
quic_block() {
    cat <<EOF
ignoreClientBandwidth: true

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
        && grep -Eq '^quic:' "$file" \
        && awk '
            /^[^[:space:]#]/ { in_quic = ($0 ~ /^quic:/) }
            in_quic && /^[[:space:]]+disablePathMTUDiscovery:[[:space:]]*true/ { found = 1 }
            END { exit !found }
        ' "$file"
}

ensure_quic_tuning() {
    local file="$1" tmp
    config_has_quic_tuning "$file" && return 0
    # Если старых блоков нет совсем — аккуратно вставляем перед masquerade: (или в конец)
    if ! grep -Eq '^ignoreClientBandwidth:' "$file" && ! grep -Eq '^quic:' "$file"; then
        tmp=$(mktemp)
        awk -v block="$(quic_block)" '
            !inserted && /^masquerade:/ {
                print block
                print ""
                inserted = 1
            }
            { print }
            END {
                if (!inserted) {
                    print ""
                    print block
                }
            }
        ' "$file" > "$tmp"
        replace_file_content "$file" "$tmp"
        return 0
    fi
    # Если какие-то части уже были, пересоберём без старых ignoreClientBandwidth/quic и вставим актуальный блок
    tmp=$(mktemp)
    awk '
        /^ignoreClientBandwidth:/ { next }
        /^[^[:space:]#]/ { in_quic = ($0 ~ /^quic:/) }
        in_quic { next }
        { print }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
    ensure_quic_tuning "$file"
}

# Блок sniffing. ВАЖНО: идентичен sniff_block в setup.sh — тест сверяет.
sniff_block() {
    cat <<EOF
# Sniffing: сервер достаёт имя сайта из TLS SNI / HTTP Host / QUIC.
# Без него клиенты в TUN-режиме присылают только IP, и правила
# warp_proxy(suffix:...) в ACL не срабатывают.
sniff:
  enable: true
  timeout: ${SNIFF_TIMEOUT}
  rewriteDomain: true
  tcpPorts: 80,443
  udpPorts: 443
EOF
}

config_has_sniff() {
    grep -Eq '^sniff:' "$1"
}

sniff_is_enabled() {
    awk '
        /^[^[:space:]#]/ { in_sniff = ($0 ~ /^sniff:/) }
        in_sniff && /^[[:space:]]+enable:[[:space:]]*true/ { found = 1 }
        END { exit !found }
    ' "$1"
}

sniff_rewrite_is_enabled() {
    awk '
        /^[^[:space:]#]/ { in_sniff = ($0 ~ /^sniff:/) }
        in_sniff && /^[[:space:]]+rewriteDomain:[[:space:]]*true/ { found = 1 }
        END { exit !found }
    ' "$1"
}

add_sniff_block() {
    local file="$1"
    config_has_sniff "$file" && return 0
    # Если файл не заканчивается переводом строки — добавим его
    if [[ -s "$file" && -n "$(tail -c 1 "$file")" ]]; then
        echo "" >> "$file"
    fi
    { echo ""; sniff_block; } >> "$file"
}

# Блок sniff: есть, но выключен (enable: false) — включаем, остальное не трогаем.
enable_sniff() {
    local file="$1" tmp
    tmp=$(mktemp)
    awk '
        /^[^[:space:]#]/ { in_sniff = ($0 ~ /^sniff:/) }
        in_sniff && /^[[:space:]]+enable:/ {
            match($0, /^[[:space:]]+/)
            print substr($0, 1, RLENGTH) "enable: true"
            next
        }
        { print }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
    sniff_is_enabled "$file" && return 0
    # Строки enable не было вовсе (по умолчанию sniffing выключен) — добавим её
    tmp=$(mktemp)
    awk '
        /^sniff:[[:space:]]*$/ { print; print "  enable: true"; next }
        { print }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

enable_sniff_rewrite() {
    local file="$1" tmp
    sniff_rewrite_is_enabled "$file" && return 0
    tmp=$(mktemp)
    awk '
        /^[^[:space:]#]/ { in_sniff = ($0 ~ /^sniff:/) }
        in_sniff && /^[[:space:]]+rewriteDomain:/ {
            match($0, /^[[:space:]]+/)
            print substr($0, 1, RLENGTH) "rewriteDomain: true"
            replaced = 1
            next
        }
        { print }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
    sniff_rewrite_is_enabled "$file" && return 0
    tmp=$(mktemp)
    awk '
        /^sniff:[[:space:]]*$/ { print; print "  rewriteDomain: true"; next }
        { print }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

config_has_direct_outbound() {
    awk '
        function lead_ws_len(line) {
            if (match(line, /^[ \t]+/)) return RLENGTH
            return 0
        }
        function check_item(   i, item_key_col, is_direct) {
            if (item_n == 0) return
            item_key_col = 0
            if (match(buf[1], /^[ \t]*-[ \t]+/)) item_key_col = RLENGTH
            is_direct = 0
            for (i = 1; i <= item_n; i++) {
                if ((i == 1 || lead_ws_len(buf[i]) == item_key_col) \
                    && buf[i] ~ /^([ \t]*-[ \t]+|[ \t]+)name:[ \t]*(direct|"direct"|'\''direct'\'')([ \t]+#.*|[ \t]*)$/) {
                    is_direct = 1
                    break
                }
            }
            if (is_direct) found = 1
            item_n = 0
        }
        /^outbounds:([ \t]+#.*|[ \t]*)$/ {
            if (in_out) check_item()
            in_out = 1
            list_indent = -1
            item_n = 0
            next
        }
        /^[^ \t#]/ && !/^-[ \t]/ {
            if (in_out) check_item()
            in_out = 0
            next
        }
        in_out {
            if ($0 ~ /^[ \t]*-[ \t]/) {
                ws = lead_ws_len($0)
                if (list_indent == -1) {
                    list_indent = ws
                }
                if (ws == list_indent) {
                    check_item()
                    item_n = 1
                    buf[1] = $0
                    next
                }
            }
            if (item_n > 0) {
                item_n++
                buf[item_n] = $0
            }
        }
        END {
            if (in_out) check_item()
            exit !found
        }
    ' "$1"
}

config_has_ipv4_direct_outbound() {
    awk '
        function lead_ws_len(line) {
            if (match(line, /^[ \t]+/)) return RLENGTH
            return 0
        }
        function is_blank_or_comment(line) {
            return (line ~ /^[ \t]*(#.*)?$/)
        }
        function check_item(   i, item_key_col, is_direct, in_direct_block, direct_col, ws) {
            if (item_n == 0) return
            item_key_col = 0
            if (match(buf[1], /^[ \t]*-[ \t]+/)) item_key_col = RLENGTH
            is_direct = 0
            for (i = 1; i <= item_n; i++) {
                if ((i == 1 || lead_ws_len(buf[i]) == item_key_col) \
                    && buf[i] ~ /^([ \t]*-[ \t]+|[ \t]+)name:[ \t]*(direct|"direct"|'\''direct'\'')([ \t]+#.*|[ \t]*)$/) {
                    is_direct = 1
                    break
                }
            }
            if (is_direct) {
                in_direct_block = 0
                direct_col = 0
                for (i = 1; i <= item_n; i++) {
                    if (is_blank_or_comment(buf[i])) continue
                    ws = lead_ws_len(buf[i])
                    if (in_direct_block && ws <= direct_col) {
                        in_direct_block = 0
                    }
                    if ((i == 1 || ws == item_key_col) \
                        && buf[i] ~ /^([ \t]*-[ \t]+|[ \t]+)direct:([ \t]+#.*|[ \t]*)$/) {
                        in_direct_block = 1
                        direct_col = item_key_col
                        continue
                    }
                    if (in_direct_block && ws > direct_col \
                        && buf[i] ~ /^[ \t]+mode:[ \t]*(4|"4"|'\''4'\'')([ \t]+#.*|[ \t]*)$/) {
                        found = 1
                        break
                    }
                }
            }
            item_n = 0
        }
        /^outbounds:([ \t]+#.*|[ \t]*)$/ {
            if (in_out) check_item()
            in_out = 1
            list_indent = -1
            item_n = 0
            next
        }
        /^[^ \t#]/ && !/^-[ \t]/ {
            if (in_out) check_item()
            in_out = 0
            next
        }
        in_out {
            if ($0 ~ /^[ \t]*-[ \t]/) {
                ws = lead_ws_len($0)
                if (list_indent == -1) {
                    list_indent = ws
                }
                if (ws == list_indent) {
                    check_item()
                    item_n = 1
                    buf[1] = $0
                    next
                }
            }
            if (item_n > 0) {
                item_n++
                buf[item_n] = $0
            }
        }
        END {
            if (in_out) check_item()
            exit !found
        }
    ' "$1"
}

ensure_ipv4_direct_outbound() {
    local file="$1" tmp has_outbounds=0
    config_has_ipv4_direct_outbound "$file" && return 0
    if grep -Eq '^outbounds:([[:space:]]+#.*|[[:space:]]*|[[:space:]]*\[[[:space:]]*\]([[:space:]]+#.*|[[:space:]]*))$' "$file"; then
        has_outbounds=1
    elif ! grep -Eq '^acl:([[:space:]]+#.*|[[:space:]]*)$' "$file"; then
        return 0
    fi
    tmp=$(mktemp) || return 1
    if ! awk -v has_outbounds="$has_outbounds" '
        function spaces(n,   s, k) {
            s = ""
            for (k = 0; k < n; k++) s = s " "
            return s
        }
        function lead_ws_len(line) {
            if (match(line, /^[ \t]+/)) return RLENGTH
            return 0
        }
        function is_blank_or_comment(line) {
            return (line ~ /^[ \t]*(#.*)?$/)
        }
        function print_out_trail(   k) {
            for (k = 1; k <= out_trail_n; k++) print out_trail[k]
            out_trail_n = 0
        }
        function emit_new_direct(indent) {
            print indent "- name: direct"
            print indent "  type: direct"
            print indent "  direct:"
            print indent "    mode: 4"
        }
        function flush_item(keep_trailing_outside,   i, j, last_code, item_key_col, item_key_indent, is_direct, direct_idx, direct_is_flow, direct_line_prefix, direct_key_indent, direct_col, in_direct_block, mode_idx, child_indent, ws) {
            if (item_n == 0) return
            last_code = 0
            for (i = 1; i <= item_n; i++) {
                if (!is_blank_or_comment(buf[i])) last_code = i
            }
            if (last_code == 0) {
                for (i = 1; i <= item_n; i++) {
                    if (keep_trailing_outside) {
                        out_trail[++out_trail_n] = buf[i]
                    } else {
                        print buf[i]
                    }
                }
                item_n = 0
                return
            }

            item_key_col = 0
            if (match(buf[1], /^[ \t]*-[ \t]+/)) item_key_col = RLENGTH
            item_key_indent = ""
            for (i = 2; i <= last_code; i++) {
                if (!is_blank_or_comment(buf[i]) && lead_ws_len(buf[i]) == item_key_col) {
                    item_key_indent = substr(buf[i], 1, item_key_col)
                    break
                }
            }
            if (item_key_indent == "") item_key_indent = spaces(item_key_col)

            is_direct = 0
            for (i = 1; i <= last_code; i++) {
                if ((i == 1 || lead_ws_len(buf[i]) == item_key_col) \
                    && buf[i] ~ /^([ \t]*-[ \t]+|[ \t]+)name:[ \t]*(direct|"direct"|'\''direct'\'')([ \t]+#.*|[ \t]*)$/) {
                    is_direct = 1
                    break
                }
            }

            if (!is_direct) {
                for (i = 1; i <= last_code; i++) print buf[i]
            } else {
                found_direct = 1
                direct_idx = 0
                direct_is_flow = 0
                direct_line_prefix = ""
                direct_key_indent = ""
                direct_col = item_key_col
                mode_idx = 0
                child_indent = ""
                in_direct_block = 0

                for (i = 1; i <= last_code; i++) {
                    if (is_blank_or_comment(buf[i])) continue
                    ws = lead_ws_len(buf[i])
                    if (in_direct_block && ws <= direct_col) {
                        in_direct_block = 0
                    }
                    if (direct_idx == 0 && (i == 1 || ws == item_key_col)) {
                        if (buf[i] ~ /^([ \t]*-[ \t]+|[ \t]+)direct:[ \t]*([{][ \t]*[}]|null|~)([ \t]+#.*|[ \t]*)$/) {
                            direct_idx = i
                            direct_is_flow = 1
                            if (i == 1) {
                                match(buf[i], /^[ \t]*-[ \t]+/)
                                direct_line_prefix = substr(buf[i], 1, RLENGTH)
                                direct_col = RLENGTH
                            } else {
                                direct_line_prefix = substr(buf[i], 1, ws)
                                direct_col = ws
                            }
                            direct_key_indent = spaces(direct_col)
                            continue
                        }
                        if (buf[i] ~ /^([ \t]*-[ \t]+|[ \t]+)direct:([ \t]+#.*|[ \t]*)$/) {
                            direct_idx = i
                            direct_is_flow = 0
                            in_direct_block = 1
                            if (i == 1) {
                                match(buf[i], /^[ \t]*-[ \t]+/)
                                direct_line_prefix = substr(buf[i], 1, RLENGTH)
                                direct_col = RLENGTH
                            } else {
                                direct_line_prefix = substr(buf[i], 1, ws)
                                direct_col = ws
                            }
                            direct_key_indent = spaces(direct_col)
                            continue
                        }
                        # Непустой inline-синтаксис вроде direct: {mode: 46} — отказываем fail-closed,
                        # чтобы не дописать второй ключ direct: и не испортить YAML.
                        if (buf[i] ~ /^([ \t]*-[ \t]+|[ \t]+)direct:[ \t]*[^ \t#]/) {
                            abort_code = 2
                            exit 2
                        }
                    }
                    if (in_direct_block && ws > direct_col) {
                        if (child_indent == "") {
                            child_indent = substr(buf[i], 1, ws)
                        }
                        if (mode_idx == 0 && buf[i] ~ /^[ \t]+mode:[ \t]*/) {
                            mode_idx = i
                        }
                    }
                }

                if (direct_idx > 0 && direct_is_flow) {
                    # Кейс 2: direct: {} (в т.ч. - direct: {} на первой строке)
                    for (i = 1; i <= last_code; i++) {
                        if (i == direct_idx) {
                            print direct_line_prefix "direct:"
                            print direct_key_indent "  mode: 4"
                        } else {
                            print buf[i]
                        }
                    }
                } else if (direct_idx > 0 && mode_idx > 0) {
                    # Кейс 1: mode: уже есть внутри direct: — замена на месте
                    for (i = 1; i <= last_code; i++) {
                        if (i == mode_idx) {
                            print substr(buf[i], 1, lead_ws_len(buf[i])) "mode: 4"
                        } else {
                            print buf[i]
                        }
                    }
                } else if (direct_idx > 0) {
                    # Кейс 3: блок direct: есть (например, bindIPv4/fastOpen), но mode: нет
                    if (child_indent == "") child_indent = direct_key_indent "  "
                    for (i = 1; i <= last_code; i++) {
                        print buf[i]
                        if (i == direct_idx) {
                            print child_indent "mode: 4"
                        }
                    }
                } else {
                    # Кейс 4: элемента direct: нет — добавляем после последней значимой строки
                    for (i = 1; i <= last_code; i++) print buf[i]
                    print item_key_indent "direct:"
                    print item_key_indent "  mode: 4"
                }
            }

            for (j = last_code + 1; j <= item_n; j++) {
                if (keep_trailing_outside) {
                    out_trail[++out_trail_n] = buf[j]
                } else {
                    print buf[j]
                }
            }
            item_n = 0
        }
        function close_outbounds() {
            flush_item(1)
            if (!found_direct) {
                emit_new_direct(list_indent_str)
            }
            print_out_trail()
            in_out = 0
        }
        /^outbounds:([ \t]+#.*|[ \t]*)$/ {
            if (in_out) close_outbounds()
            in_out = 1
            list_indent = -1
            list_indent_str = "  "
            item_n = 0
            out_trail_n = 0
            found_direct = 0
            print
            next
        }
        /^outbounds:[ \t]*[[][ \t]*[]]([ \t]+#.*|[ \t]*)$/ {
            if (in_out) close_outbounds()
            in_out = 1
            list_indent = -1
            list_indent_str = "  "
            item_n = 0
            out_trail_n = 0
            found_direct = 0
            print "outbounds:"
            next
        }
        /^[^ \t#]/ && !/^-[ \t]/ {
            if (in_out) close_outbounds()
            if (has_outbounds == 0 && !inserted_section && $0 ~ /^acl:([ \t]+#.*|[ \t]*)$/) {
                print "outbounds:"
                emit_new_direct("  ")
                print ""
                inserted_section = 1
            }
            print
            next
        }
        in_out {
            if ($0 ~ /^[ \t]*-[ \t]/) {
                ws = lead_ws_len($0)
                if (list_indent == -1) {
                    list_indent = ws
                    list_indent_str = substr($0, 1, ws)
                    print_out_trail()
                }
                if (ws == list_indent) {
                    flush_item(0)
                    item_n = 1
                    buf[1] = $0
                    next
                }
            }
            if (item_n > 0) {
                item_n++
                buf[item_n] = $0
            } else {
                out_trail[++out_trail_n] = $0
            }
            next
        }
        { print }
        END {
            if (abort_code) exit abort_code
            if (in_out) close_outbounds()
        }
    ' "$file" > "$tmp" || [[ ! -s "$tmp" ]] || ! config_has_ipv4_direct_outbound "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    replace_file_content "$file" "$tmp"
}

config_has_acl() {
    grep -Eq '^acl:' "$1" && grep -Eq '^[[:space:]]+- direct\(all\)[[:space:]]*$' "$1"
}

config_has_udp443_reject() {
    grep -Eq '^[[:space:]]+- reject\(all,[[:space:]]*udp/443\)[[:space:]]*$' "$1"
}

config_has_ru_direct_rules() {
    grep -Fq "direct(suffix:ru)" "$1" \
        && grep -Fq "direct(suffix:su)" "$1" \
        && grep -Fq "direct(suffix:xn--p1ai)" "$1"
}

ensure_acl_base_rules() {
    local file="$1" tmp
    config_has_acl "$file" || return 0
    if ! config_has_udp443_reject "$file"; then
        tmp=$(mktemp)
        awk '
            /^[[:space:]]+inline:[[:space:]]*$/ && !done {
                print
                print "    - reject(all, udp/443)"
                done = 1
                next
            }
            { print }
        ' "$file" > "$tmp"
        replace_file_content "$file" "$tmp"
    fi
    if ! config_has_ru_direct_rules "$file"; then
        tmp=$(mktemp)
        awk '
            /^[[:space:]]+- reject\(all,[[:space:]]*udp\/443\)[[:space:]]*$/ && !done {
                print
                print "    - direct(suffix:ru)"
                print "    - direct(suffix:su)"
                print "    - direct(suffix:xn--p1ai)"
                done = 1
                next
            }
            { print }
        ' "$file" > "$tmp"
        replace_file_content "$file" "$tmp"
    fi
}

acl_list_domains() {
    grep -oE 'warp_proxy\(suffix:[^)]+\)' "$1" | sed -E 's/^warp_proxy\(suffix:(.*)\)$/\1/'
}

acl_has_domain() {
    grep -Fq "warp_proxy(suffix:${2})" "$1"
}

# Проверяет, есть ли домен в ACL (через warp_proxy или через явный direct).
acl_has_domain_configured() {
    grep -Fq "warp_proxy(suffix:${2})" "$1" || grep -Fq "direct(suffix:${2})" "$1"
}

# Добавляет домен перед "- direct(all)" (порядок правил в ACL важен:
# первое совпавшее правило выигрывает, direct(all) должен быть последним).
acl_add_domain() {
    local file="$1" domain="$2" tmp
    validate_domain "$domain" || return 2
    acl_has_domain "$file" "$domain" && return 0
    tmp=$(mktemp)
    if ! awk -v rule="warp_proxy(suffix:${domain})" '
        !done && /^[[:space:]]+- direct\(all\)[[:space:]]*$/ {
            match($0, /^[[:space:]]+/)
            print substr($0, 1, RLENGTH) "- " rule
            done = 1
        }
        { print }
        END { if (!done) exit 3 }
    ' "$file" > "$tmp"; then
        rm -f "$tmp"
        return 3
    fi
    replace_file_content "$file" "$tmp"
}

acl_remove_domain() {
    local file="$1" domain="$2" tmp
    validate_domain "$domain" || return 2
    acl_has_domain "$file" "$domain" || return 3
    tmp=$(mktemp)
    awk -v rule="- warp_proxy(suffix:${domain})" '
        { line = $0; sub(/^[[:space:]]+/, "", line); sub(/[[:space:]]+$/, "", line) }
        line == rule { next }
        { print }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

# Определяет текущий режим маршрутизации Google / Antigravity: "direct" или "warp".
get_google_mode() {
    local file="$1"
    if grep -Fq "direct(suffix:google.com)" "$file"; then
        echo "direct"
    else
        echo "warp"
    fi
}

# Переключает все домены GOOGLE_DOMAINS между warp_proxy(suffix:...) и direct(suffix:...).
# Почему это важно для серверов в США: личный американский IPv4 сервера для Google и Antigravity
# гораздо чище общего пула бесплатного Cloudflare WARP, который Google часто считает российским.
set_google_mode_in_file() {
    local file="$1" mode="$2" target_outbound domain tmp
    case "$mode" in
        direct) target_outbound="direct" ;;
        warp)   target_outbound="warp_proxy" ;;
        *)      return 2 ;;
    esac
    config_has_acl "$file" || return 3

    for domain in "${GOOGLE_DOMAINS[@]}"; do
        if acl_has_domain_configured "$file" "$domain"; then
            tmp=$(mktemp)
            awk -v dom="$domain" -v out="$target_outbound" '
                {
                    line = $0
                    sub(/^[[:space:]]+/, "", line)
                    sub(/[[:space:]]+$/, "", line)
                    if (line == "- warp_proxy(suffix:" dom ")" || line == "- direct(suffix:" dom ")") {
                        match($0, /^[[:space:]]+/)
                        print substr($0, 1, RLENGTH) "- " out "(suffix:" dom ")"
                        next
                    }
                    print
                }
            ' "$file" > "$tmp"
            replace_file_content "$file" "$tmp"
        else
            tmp=$(mktemp)
            awk -v rule="${target_outbound}(suffix:${domain})" '
                !done && /^[[:space:]]+- direct\(all\)[[:space:]]*$/ {
                    match($0, /^[[:space:]]+/)
                    print substr($0, 1, RLENGTH) "- " rule
                    done = 1
                }
                { print }
            ' "$file" > "$tmp"
            replace_file_content "$file" "$tmp"
        fi
    done
    ensure_ipv4_direct_outbound "$file" || return 1
    acl_dedupe "$file"
}

# Убирает повторы правил и комментариев внутри секции acl:
acl_dedupe() {
    local file="$1" tmp
    tmp=$(mktemp)
    awk '
        /^[^[:space:]#]/ { in_acl = ($0 ~ /^acl:/) }
        in_acl {
            line = $0
            sub(/^[[:space:]]+/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line ~ /^(- |#)/ && seen[line]++) next
        }
        { print }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

# Приводит конфиг к актуальному виду: QUIC тюнинг 5G + sniffing (rewriteDomain) +
# анти-QUIC udp/443 + рекомендуемые домены + без дублей.
# Печатает, что именно изменилось.
upgrade_config_file() {
    local file="$1" domain
    if ! config_has_acl "$file"; then
        echo "no-acl"
        return 4
    fi
    if ! config_has_quic_tuning "$file"; then
        ensure_quic_tuning "$file"
        echo "quic-tuned"
    fi
    if ! config_has_sniff "$file"; then
        add_sniff_block "$file"
        echo "sniff-added"
    else
        if ! sniff_is_enabled "$file"; then
            enable_sniff "$file"
            echo "sniff-enabled"
        fi
        if ! sniff_rewrite_is_enabled "$file"; then
            enable_sniff_rewrite "$file"
            echo "sniff-rewrite-enabled"
        fi
    fi
    if ! config_has_ipv4_direct_outbound "$file"; then
        local had_direct=false
        config_has_direct_outbound "$file" && had_direct=true
        ensure_ipv4_direct_outbound "$file" || return 1
        if [[ "$had_direct" == true ]]; then
            echo "direct-ipv4-strict"
        else
            echo "direct-ipv4-added"
        fi
    fi
    if ! config_has_udp443_reject "$file"; then
        ensure_acl_base_rules "$file"
        echo "udp443-reject-added"
    elif ! config_has_ru_direct_rules "$file"; then
        ensure_acl_base_rules "$file"
        echo "ru-direct-added"
    fi

    local current_google_mode
    current_google_mode=$(get_google_mode "$file")

    for domain in "${RECOMMENDED_WARP_DOMAINS[@]}"; do
        if ! acl_has_domain_configured "$file" "$domain"; then
            acl_add_domain "$file" "$domain" || return 1
            echo "domain-added ${domain}"
        fi
    done

    # Если пользователь ранее выбрал прямой режим для Google, применим его и к новым доменам Google
    if [[ "$current_google_mode" == "direct" ]]; then
        set_google_mode_in_file "$file" "direct" || return 1
    fi

    local before after
    before=$(wc -l < "$file")
    acl_dedupe "$file"
    after=$(wc -l < "$file")
    if (( before != after )); then
        echo "duplicates-removed $(( before - after ))"
    fi
    return 0
}

# SHA-256 отпечаток сертификата (hex, без двоеточий) для параметра pinSHA256.
cert_pin() {
    local cert="${1:-$CERT_FILE}" fingerprint
    fingerprint=$(openssl x509 -noout -fingerprint -sha256 -in "$cert" 2>/dev/null) || return 1
    fingerprint="${fingerprint#*=}"
    fingerprint="${fingerprint//:/}"
    printf '%s\n' "${fingerprint,,}"
}

# Ссылки для клиентов: "метка<TAB>ссылка". ВАЖНО: идентична build_links в setup.sh.
build_links() {
    local ip="$1" password="$2" pin="$3"
    local base="insecure=1&sni=${CERT_CN}&alpn=h3"
    local pinned="$base"
    [[ -n "$pin" ]] && pinned="${base}&pinSHA256=${pin}"
    local ports="${LISTEN_PORT},${HOP_PORT_START}-${HOP_PORT_END}"

    printf 'porthop\thy2://%s@%s:%s?%s&mport=%s#Hysteria2-PortHop\n' "$password" "$ip" "$LISTEN_PORT" "$pinned" "$ports"
    printf 'standard\thy2://%s@%s:%s?%s#Hysteria2\n' "$password" "$ip" "$LISTEN_PORT" "$pinned"
    printf 'nopin\thy2://%s@%s:%s?%s&mport=%s#Hysteria2-PortHop-UNSAFE-NoPin\n' "$password" "$ip" "$LISTEN_PORT" "$base" "$ports"
    printf 'official\thysteria2://%s@%s:%s/?%s#Hysteria2-Official\n' "$password" "$ip" "$ports" "$pinned"
}

# ============================================================
# Бэкапы и безопасное применение изменений
# ============================================================

backup_config_file() {
    local label="$1" target
    mkdir -p "$BACKUP_DIR" || return 1
    chmod 700 "$BACKUP_DIR" 2>/dev/null || true
    target="${BACKUP_DIR}/config_${label}_$(date +%Y%m%d_%H%M%S)_$$.yaml"
    cp -p "$CONFIG" "$target" || return 1
    chmod 600 "$target" 2>/dev/null || true
    # Храним только последние MAX_BACKUPS бэкапов
    local old
    while IFS= read -r old; do
        rm -f "$old"
    done < <(find "$BACKUP_DIR" -maxdepth 1 -name 'config_*.yaml' -type f -printf '%T@ %p\n' 2>/dev/null \
        | sort -rn | tail -n +$(( MAX_BACKUPS + 1 )) | cut -d' ' -f2-)
    printf '%s\n' "$target"
}

restart_and_verify() {
    systemctl restart "$SERVICE" >/dev/null 2>&1 || return 1
    local i
    for (( i = 0; i < SERVICE_START_CHECKS; i++ )); do
        sleep "$SERVICE_START_WAIT_SEC"
        systemctl is-active --quiet "$SERVICE" || return 1
    done
    return 0
}

# apply_config_change ОПИСАНИЕ ФУНКЦИЯ [АРГУМЕНТЫ...]
# Правит копию конфига, подменяет оригинал, перезапускает Hysteria.
# Если служба не поднялась — автоматически возвращает бэкап.
apply_config_change() {
    local description="$1" edit_function="$2"
    shift 2
    if [[ ! -f "$CONFIG" ]]; then
        fail "Конфиг не найден: ${CONFIG}"
        return 1
    fi

    local tmp
    tmp=$(mktemp)
    cp "$CONFIG" "$tmp"
    local status=0
    # Вывод функции-правки (например, список изменений) здесь не нужен
    "$edit_function" "$tmp" "$@" >/dev/null || status=$?
    if (( status != 0 )); then
        rm -f "$tmp"
        return "$status"
    fi
    if cmp -s "$tmp" "$CONFIG"; then
        rm -f "$tmp"
        echo -e "  ${DIM}Изменений нет — конфиг уже в нужном состоянии.${NC}"
        return 0
    fi

    local backup
    if ! backup=$(backup_config_file "before_${description}"); then
        rm -f "$tmp"
        fail "Не удалось создать бэкап — изменения не применены"
        return 1
    fi
    replace_file_content "$CONFIG" "$tmp"

    if restart_and_verify; then
        log_action "CONFIG_CHANGED: ${description} (backup: ${backup})"
        return 0
    fi

    cat "$backup" > "$CONFIG"
    systemctl restart "$SERVICE" >/dev/null 2>&1 || true
    fail "Hysteria не запустилась с новым конфигом — выполнен автооткат"
    echo -e "  ${DIM}Бэкап: ${backup}. Журнал: journalctl -u ${SERVICE} -n 30${NC}"
    log_action "CONFIG_ROLLBACK: ${description}"
    return 1
}

# ============================================================
# Healthcheck (cron каждые 5 минут)
# ============================================================

healthcheck_script() {
    sed -e "s|__WARP_PORT__|${WARP_PORT}|g" \
        -e "s|__LOG__|${HEALTHCHECK_LOG}|g" \
        -e "s|__LOCK_FILE__|${HEALTHCHECK_LOCK}|g" \
        -e "s|__CONFIG__|${CONFIG}|g" \
        -e "s|__MAX_LINES__|${HEALTHCHECK_LOG_MAX_LINES}|g" \
        -e "s|__SERVICE__|${SERVICE}|g" \
        -e "s|__WARP_SERVICE__|${WARP_SERVICE}|g" \
        -e "s|__WARP_TRACE_URL__|${WARP_TRACE_URL}|g" \
        -e "s|__WARP_EGRESS_URL_1__|${WARP_EGRESS_URL_1}|g" \
        -e "s|__WARP_EGRESS_URL_2__|${WARP_EGRESS_URL_2}|g" \
        -e "s|__CONNECT_TIMEOUT__|${WARP_CONNECT_TIMEOUT_SEC}|g" \
        -e "s|__MAX_TIME__|${WARP_MAX_TIME_SEC}|g" \
        -e "s|__WARP_CLI_TIMEOUT__|${WARP_CLI_TIMEOUT_SEC}|g" <<'EOF'
#!/bin/bash
# vpn-healthcheck — ставится командой "vpn-admin install-healthcheck".
# Двухступенчатая проверка Hysteria 2 и WARP SOCKS5 (trace + внешний HTTPS)
# с защитой от наложения cron через flock.
set -uo pipefail

LOG="__LOG__"
LOCK_FILE="__LOCK_FILE__"
CONFIG="__CONFIG__"
MAX_LINES=__MAX_LINES__
WARP_PORT=__WARP_PORT__
WARP_TRACE_URL="__WARP_TRACE_URL__"
WARP_EGRESS_URL_1="__WARP_EGRESS_URL_1__"
WARP_EGRESS_URL_2="__WARP_EGRESS_URL_2__"
CONNECT_TIMEOUT=__CONNECT_TIMEOUT__
MAX_TIME=__MAX_TIME__
WARP_CLI_TIMEOUT=__WARP_CLI_TIMEOUT__

if command -v flock >/dev/null 2>&1; then
    mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || true
    # Групповой редирект глушит только ошибку открытия FD 9, не отключая stderr всего скрипта.
    if { exec 9>"$LOCK_FILE"; } 2>/dev/null; then
        flock -n 9 || exit 0
    fi
fi

log() {
    mkdir -p "$(dirname "$LOG")" 2>/dev/null || true
    echo "$(date '+%Y-%m-%d %H:%M:%S') | $*" >> "$LOG"
}

format_reason() {
    local reason="$1" rc="$2"
    if (( rc != 0 )); then
        printf 'reason=%s, curl_rc=%s' "$reason" "$rc"
    else
        printf 'reason=%s' "$reason"
    fi
}

config_uses_warp() {
    [[ -f "$CONFIG" ]] || return 1
    grep -Eq '^([[:space:]]*-[[:space:]]+|[[:space:]]+)name:[[:space:]]*(warp_proxy|"warp_proxy"|'\''warp_proxy'\'')([[:space:]]+#.*|[[:space:]]*)$' "$CONFIG" \
        || grep -Eq "^[[:space:]]+addr:[[:space:]]*(127\.0\.0\.1:${WARP_PORT}|\"127\.0\.0\.1:${WARP_PORT}\"|'127\.0\.0\.1:${WARP_PORT}')([[:space:]]+#.*|[[:space:]]*)$" "$CONFIG"
}

warp_egress_ok() {
    local url code="" rc=0
    for url in "$WARP_EGRESS_URL_1" "$WARP_EGRESS_URL_2"; do
        code=""
        rc=0
        code=$(curl -s -o /dev/null -w "%{http_code}" -x "socks5h://127.0.0.1:${WARP_PORT}" \
            --connect-timeout "$CONNECT_TIMEOUT" --max-time "$MAX_TIME" \
            "$url" 2>/dev/null) || rc=$?
        if (( rc == 0 )) && [[ "$code" =~ ^[23][0-9][0-9]$ ]]; then
            return 0
        fi
    done
    return 1
}

LAST_REASON="ok"
LAST_CURL_RC=0

warp_ok() {
    local attempts="${1:-3}" attempt trace="" trace_rc=0
    for (( attempt = 1; attempt <= attempts; attempt++ )); do
        LAST_REASON="ok"
        LAST_CURL_RC=0
        trace=""
        trace_rc=0
        trace=$(curl -s -x "socks5h://127.0.0.1:${WARP_PORT}" \
            --connect-timeout "$CONNECT_TIMEOUT" --max-time "$MAX_TIME" \
            "$WARP_TRACE_URL" 2>/dev/null) || trace_rc=$?
        if (( trace_rc == 0 )); then
            if [[ "$trace" == *"warp=on"* || "$trace" == *"warp=plus"* ]]; then
                if warp_egress_ok; then
                    return 0
                fi
                LAST_REASON="degraded"
            else
                LAST_REASON="warp_off"
            fi
        else
            LAST_CURL_RC=$trace_rc
            case "$trace_rc" in
                7)  LAST_REASON="refused" ;;
                28) LAST_REASON="timeout" ;;
                97) LAST_REASON="proxy_error" ;;
                *)  LAST_REASON="error" ;;
            esac
        fi
        if (( attempt < attempts )); then
            sleep 2
        fi
    done
    return 1
}

run_warp_connect() {
    if command -v timeout >/dev/null 2>&1; then
        timeout "$WARP_CLI_TIMEOUT" warp-cli --accept-tos connect >/dev/null 2>&1 || true
    else
        warp-cli --accept-tos connect >/dev/null 2>&1 || true
    fi
}

if ! systemctl is-active --quiet "__SERVICE__"; then
    systemctl restart "__SERVICE__"
    log "Hysteria2 was down - restarted"
fi

if command -v warp-cli >/dev/null 2>&1 && config_uses_warp && ! warp_ok 3; then
    init_reason="$LAST_REASON"
    init_curl_rc="$LAST_CURL_RC"
    run_warp_connect
    sleep 5
    if warp_ok 2; then
        log "WARP reconnected softly ($(format_reason "$init_reason" "$init_curl_rc"))"
    else
        systemctl restart "__WARP_SERVICE__"
        sleep 5
        run_warp_connect
        sleep 5
        if warp_ok 2; then
            log "WARP recovered after warp-svc restart ($(format_reason "$init_reason" "$init_curl_rc"))"
        else
            log "WARP is DOWN ($(format_reason "$LAST_REASON" "$LAST_CURL_RC")): sites from ACL are unavailable"
        fi
    fi
fi

# Атомарная ротация лога, чтобы он не рос бесконечно
if [[ -f "$LOG" ]] && (( $(wc -l < "$LOG") > MAX_LINES )); then
    if tmp_log=$(mktemp "$(dirname "$LOG")/.vpn-healthcheck.XXXXXX" 2>/dev/null); then
        if ! tail -n "$MAX_LINES" "$LOG" > "$tmp_log" || ! mv "$tmp_log" "$LOG"; then
            rm -f "$tmp_log"
        fi
    fi
fi
exit 0
EOF
}

install_healthcheck() {
    local tmp
    tmp=$(mktemp)
    healthcheck_script > "$tmp"
    if ! bash -n "$tmp"; then
        rm -f "$tmp"
        fail "Скрипт healthcheck не прошёл проверку синтаксиса"
        return 1
    fi
    install -m 755 -o root -g root "$tmp" "$HEALTHCHECK_PATH" || { rm -f "$tmp"; return 1; }
    rm -f "$tmp"
    # Идемпотентно: удаляем старую строку и добавляем одну актуальную
    ( crontab -l 2>/dev/null | grep -v 'vpn-healthcheck'; echo "*/5 * * * * ${HEALTHCHECK_PATH}" ) | crontab - || return 1
    log_action "HEALTHCHECK_INSTALLED"
    ok "Healthcheck установлен: ${HEALTHCHECK_PATH} (cron каждые 5 минут, 3 попытки проверки)"
}

# ============================================================
# Команды меню
# ============================================================

# 1. Статус сервера
show_status() {
    header "📊 Статус Hysteria 2 VPN"

    if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
        local pid
        pid=$(systemctl show --property MainPID --value "$SERVICE" 2>/dev/null || echo "N/A")
        status_line "Hysteria 2:" "${GREEN}● РАБОТАЕТ${NC} (PID: ${pid}, v$(hysteria_version))"
    else
        status_line "Hysteria 2:" "${RED}● ОСТАНОВЛЕН${NC}"
    fi

    if [[ -f "$CONFIG" ]] && config_uses_warp "$CONFIG"; then
        local warp_status="error" warp_rc="0"
        read -r warp_status warp_rc < <(warp_probe_details) || true
        case "$warp_status" in
            ok)          status_line "Cloudflare WARP:" "${GREEN}● АКТИВЕН${NC} (SOCKS5 127.0.0.1:${WARP_PORT}, warp=on/plus, внешний выход OK)" ;;
            degraded)    status_line "Cloudflare WARP:" "${RED}● ЗАВИС / НЕТ ВНЕШНЕГО ВЫХОДА${NC} (warp=on/plus, но HTTPS через SOCKS5 не отвечает — ACL зависает!)" ;;
            warp_off)    status_line "Cloudflare WARP:" "${RED}● ТУННЕЛЬ НЕ РАБОТАЕТ${NC} (warp=off — сайты из ACL недоступны)" ;;
            timeout)     status_line "Cloudflare WARP:" "${RED}● ЗАВИС ПО ТАЙМАУТУ${NC} (SOCKS5 127.0.0.1:${WARP_PORT}, curl rc=28)" ;;
            proxy_error) status_line "Cloudflare WARP:" "${RED}● ОШИБКА SOCKS5-ПРОКСИ${NC} (порт ${WARP_PORT} открыт, но WARP вернул ошибку, curl rc=97)" ;;
            refused)     status_line "Cloudflare WARP:" "${RED}● ПОРТ ЗАКРЫТ${NC} (127.0.0.1:${WARP_PORT} не слушает, curl rc=7 — проверь ${WARP_SERVICE})" ;;
            *)           status_line "Cloudflare WARP:" "${RED}● СБОЙ СОЕДИНЕНИЯ${NC} (SOCKS5 127.0.0.1:${WARP_PORT}, curl rc=${warp_rc})" ;;
        esac
    elif [[ -f "$CONFIG" ]]; then
        status_line "Cloudflare WARP:" "${YELLOW}○ НЕ ИСПОЛЬЗУЕТСЯ${NC} (не настроен в конфиге Hysteria)"
    elif systemctl is-active --quiet "$WARP_SERVICE" 2>/dev/null; then
        if warp_is_on; then
            status_line "Cloudflare WARP:" "${GREEN}● АКТИВЕН${NC} (SOCKS5 127.0.0.1:${WARP_PORT}, warp=on/plus)"
        else
            status_line "Cloudflare WARP:" "${RED}● ТУННЕЛЬ НЕ РАБОТАЕТ${NC} (warp=off — конфиг Hysteria не найден)"
        fi
    else
        status_line "Cloudflare WARP:" "${YELLOW}○ НЕ ИСПОЛЬЗУЕТСЯ${NC} (прямое подключение)"
    fi

    if [[ -f "$CONFIG" ]]; then
        if config_has_ipv4_direct_outbound "$CONFIG"; then
            status_line "Прямой выход:" "${GREEN}● ТОЛЬКО IPv4 (mode: 4)${NC}"
        elif config_has_acl "$CONFIG"; then
            status_line "Прямой выход:" "${YELLOW}⚠ возможен откат на IPv6${NC} — выполни: vpn-admin upgrade"
        else
            status_line "Прямой выход:" "${YELLOW}⚠ возможен откат на IPv6 (нет mode: 4)${NC} — переустанови через setup.sh"
        fi
        if config_has_acl "$CONFIG"; then
            status_line "Smart ACL:" "${GREEN}● $(acl_list_domains "$CONFIG" | wc -l) доменов через WARP${NC}"
            if sniff_is_enabled "$CONFIG" && sniff_rewrite_is_enabled "$CONFIG"; then
                status_line "Sniffing:" "${GREEN}● ВКЛЮЧЁН (rewriteDomain: true)${NC}"
            elif sniff_is_enabled "$CONFIG"; then
                status_line "Sniffing:" "${YELLOW}● ВКЛЮЧЁН (без rewriteDomain)${NC} — выполни: vpn-admin upgrade"
            else
                status_line "Sniffing:" "${YELLOW}● ВЫКЛЮЧЕН${NC} — выполни: vpn-admin upgrade"
            fi
            if [[ "$(get_google_mode "$CONFIG")" == "direct" ]]; then
                if config_has_ipv4_direct_outbound "$CONFIG"; then
                    status_line "Google / Antigravity:" "${GREEN}● НАПРЯМУЮ${NC} (строгий IPv4 сервера)"
                else
                    status_line "Google / Antigravity:" "${YELLOW}● НАПРЯМУЮ${NC} (через сервер — обнови до mode: 4)"
                fi
            else
                status_line "Google / Antigravity:" "${CYAN}● ЧЕРЕЗ WARP${NC} (сменить: vpn-admin google-mode direct)"
            fi
        else
            status_line "Smart ACL:" "${YELLOW}○ НЕ НАСТРОЕН${NC}"
        fi
        if config_has_quic_tuning "$CONFIG"; then
            status_line "5G / Мобильный тюнинг:" "${GREEN}● АКТИВЕН${NC} (BBR-only + анти-MTU blackhole)"
        else
            status_line "5G / Мобильный тюнинг:" "${YELLOW}● ВЫКЛЮЧЕН${NC} — выполни: vpn-admin upgrade"
        fi
    fi

    local cron_text=""
    cron_text=$(crontab -l 2>/dev/null || true)
    if [[ "$cron_text" == *"vpn-healthcheck"* ]]; then
        status_line "Healthcheck (cron):" "${GREEN}● АКТИВЕН${NC} (каждые 5 минут + flock)"
    else
        status_line "Healthcheck (cron):" "${YELLOW}○ НЕ НАСТРОЕН${NC} — выполни: vpn-admin install-healthcheck"
    fi
    if [[ -s "$HEALTHCHECK_LOG" ]]; then
        local last_hc_line=""
        last_hc_line=$(tail -n 1 "$HEALTHCHECK_LOG" 2>/dev/null || true)
        [[ -n "$last_hc_line" ]] && status_line "Последний лог HC:" "${DIM}${last_hc_line}${NC}"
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
        status_line "Port Hopping:" "${GREEN}● АКТИВЕН${NC} (${HOP_PORT_START}-${HOP_PORT_END} UDP -> ${LISTEN_PORT})"
    else
        status_line "Port Hopping:" "${YELLOW}● НЕ НАСТРОЕН${NC}"
    fi

    echo ""
    local cpu_usage
    cpu_usage=$(top -bn1 2>/dev/null | awk '/Cpu\(s\)/ { print $2 + $4; exit }')
    status_line "Загрузка CPU:" "${cpu_usage:-0}%"

    local mem_line
    mem_line=$(free -h 2>/dev/null | awk '/^Mem:/ { print $3 " / " $2 }')
    status_line "Оперативная память:" "${mem_line:-N/A}"

    local disk_line
    disk_line=$(df -h / 2>/dev/null | awk 'NR == 2 { print $3 " / " $2 " (" $5 ")" }')
    status_line "Диск (/):" "${disk_line:-N/A}"

    pause
}

# 2. Логи
show_logs() {
    header "📋 Логи Hysteria 2"
    echo -e "  ${DIM}(последние 40 строк)${NC}\n"
    journalctl -u "$SERVICE" -n 40 --no-pager 2>/dev/null || echo "Логи недоступны"
    pause
}

# 3. Смена пароля. Аргумент — новый пароль (для неинтерактивного режима).
change_password() {
    header "🔑 Смена пароля VPN"

    local new_pass="${1:-}"
    if [[ -z "$new_pass" ]]; then
        if confirm "Сгенерировать случайный надёжный пароль?"; then
            local raw
            raw=$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9')
            new_pass="${raw:0:24}"
        elif [[ -t 0 ]]; then
            echo -ne "  Новый пароль (${PASSWORD_MIN_LEN}-${PASSWORD_MAX_LEN} символов: латиница, цифры, _ и -): "
            read -r new_pass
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

# 4. Ссылки
show_link() {
    header "🔗 Ссылки для подключения"

    if [[ ! -f "$CONFIG" ]]; then
        fail "Конфиг не найден: ${CONFIG}"
        pause
        return 1
    fi

    local ip pass pin
    ip=$(get_ip)
    pass=$(get_auth_password "$CONFIG")
    pin=$(cert_pin "$CERT_FILE" || true)

    if [[ -z "$pin" ]]; then
        warn "Не удалось получить pinSHA256 сертификата — защита от подмены сервера (MITM) отключена во всех ссылках!"
        echo ""
    fi

    local label link
    while IFS=$'\t' read -r label link; do
        case "$label" in
            porthop)
                if [[ -n "$pin" ]]; then
                    echo -e "  ${BOLD}1. Рекомендуемая для Wi-Fi и ПК (port hopping + sni + сертификат):${NC}"
                else
                    echo -e "  ${YELLOW}${BOLD}1. Рекомендуемая для Wi-Fi и ПК (port hopping + sni, ⚠ БЕЗ pinSHA256 — риск MITM!):${NC}"
                fi
                ;;
            standard)
                if [[ -n "$pin" ]]; then
                    echo -e "  ${BOLD}2. Стандартная (только порт ${LISTEN_PORT} — лучше для мобильных сетей 4G/5G РФ):${NC}"
                else
                    echo -e "  ${YELLOW}${BOLD}2. Стандартная (только порт ${LISTEN_PORT}, ⚠ БЕЗ pinSHA256 — риск MITM!):${NC}"
                fi
                ;;
            nopin)
                echo -e "  ${YELLOW}${BOLD}3. ⚠ НЕБЕЗОПАСНО (без pinSHA256 — риск MITM / подмены сервера!):${NC}"
                echo -e "  ${DIM}   Только для временной диагностики, если клиент не поддерживает pinSHA256 (сертификат не проверяется).${NC}"
                ;;
            official)
                if [[ -n "$pin" ]]; then
                    echo -e "  ${BOLD}4. Официальный формат Hysteria (порты в адресе):${NC}"
                else
                    echo -e "  ${YELLOW}${BOLD}4. Официальный формат Hysteria (⚠ БЕЗ pinSHA256 — риск MITM!):${NC}"
                fi
                ;;
            *)        echo -e "  ${BOLD}${label}:${NC}" ;;
        esac
        echo -e "  ${CYAN}${link}${NC}\n"
    done < <(build_links "$ip" "$pass" "$pin")

    if [[ -n "$pin" ]]; then
        echo -e "  ${DIM}pinSHA256 + sni=${CERT_CN} — защита от подмены и маскировка под HTTP/3 для ТСПУ.${NC}"
    fi
    echo -e "  ${DIM}Настройка обхода для Сбербанка, Яндекса и Госуслуг: vpn-admin ru-bypass${NC}"
    echo -e "  ${DIM}Клиенты: Hiddify, v2rayN, NekoBox, Streisand, Shadowrocket${NC}"
    pause
}

# 5. Тест обхода антифрода
check_site_via_warp() {
    local name="$1" url="$2" code
    code=$(curl -s -o /dev/null -w "%{http_code}" -x "socks5h://127.0.0.1:${WARP_PORT}" \
        --connect-timeout 6 --max-time 15 "$url" 2>/dev/null || true)
    case "$code" in
        2??|3??|404) printf "  %-28s ${GREEN}✅ Доступен (HTTP %s)${NC}\n" "$name" "$code" ;;
        403)         printf "  %-28s ${YELLOW}⚠ HTTP 403 (антибот-заглушка, в браузере обычно открывается)${NC}\n" "$name" ;;
        *)           printf "  %-28s ${RED}❌ Нет ответа (HTTP %s)${NC}\n" "$name" "${code:-000}" ;;
    esac
}

test_ai() {
    header "🧪 Тест обхода антифрода (ИИ, Antigravity & Meta)"

    local direct_ip
    direct_ip=$(get_ip)
    echo -e "  ${BOLD}Прямой IPv4 сервера:${NC} ${CYAN}${direct_ip}${NC}"

    local trace
    trace=$(warp_trace)
    if ! trace_has_warp "$trace"; then
        if [[ -f "$CONFIG" ]] && config_uses_warp "$CONFIG"; then
            warn "Cloudflare WARP не активен на 127.0.0.1:${WARP_PORT} — домены из Smart ACL зависают/недоступны!"
        else
            warn "Cloudflare WARP не активен на 127.0.0.1:${WARP_PORT} (WARP не настроен в конфиге)"
        fi
        pause
        return 1
    fi

    local warp_ip warp_loc
    warp_ip=$(awk -F= '$1 == "ip" { print $2 }' <<< "$trace")
    warp_loc=$(awk -F= '$1 == "loc" { print $2 }' <<< "$trace")
    ok "Cloudflare WARP работает. Выходной IP: ${warp_ip} (страна: ${warp_loc})"
    echo ""

    check_site_via_warp "ChatGPT (chatgpt.com)" "https://chatgpt.com"
    check_site_via_warp "Claude (claude.ai)" "https://claude.ai"
    check_site_via_warp "Instagram" "https://www.instagram.com"
    check_site_via_warp "Gemini API (googleapis)" "https://generativelanguage.googleapis.com"
    check_site_via_warp "Antigravity (cloudcode-pa)" "https://cloudcode-pa.googleapis.com"
    echo ""

    if [[ -f "$CONFIG" ]]; then
        echo -e "  ${BOLD}Текущий режим Google / Antigravity:${NC} $(get_google_mode "$CONFIG")"
        echo -e "  ${DIM}Если сервер в США, для стабильного входа в Antigravity рекомендуется:${NC}"
        echo -e "  ${CYAN}vpn-admin google-mode direct${NC}\n"

        if sniff_is_enabled "$CONFIG" && sniff_rewrite_is_enabled "$CONFIG"; then
            ok "Sniffing + rewriteDomain включены — ACL работает и для клиентов в TUN-режиме"
        else
            warn "Sniffing или rewriteDomain выключены — выполни: vpn-admin upgrade"
        fi
        if config_has_quic_tuning "$CONFIG"; then
            ok "5G QUIC тюнинг (ignoreClientBandwidth + анти-MTU blackhole) включён"
        else
            warn "5G QUIC тюнинг не включён — выполни: vpn-admin upgrade"
        fi
        local domain missing=""
        for domain in "${RECOMMENDED_WARP_DOMAINS[@]}"; do
            acl_has_domain_configured "$CONFIG" "$domain" || missing+=" ${domain}"
        done
        if [[ -n "$missing" ]]; then
            warn "В ACL нет рекомендуемых доменов:${missing}. Исправить: vpn-admin upgrade"
        else
            ok "Все рекомендуемые домены настроены в ACL"
        fi
    fi
    pause
}

# 6. Перезапуск
restart_server() {
    header "🔄 Перезапуск VPN и WARP"
    systemctl restart "$WARP_SERVICE" 2>/dev/null || true
    sleep 2
    warp-cli --accept-tos connect >/dev/null 2>&1 || true
    if restart_and_verify; then
        ok "Hysteria 2 и WARP перезапущены"
    else
        fail "Hysteria 2 не запустилась. Журнал: journalctl -u ${SERVICE} -n 30"
    fi
    log_action "SERVICES_RESTARTED"
    pause
}

# 7. Стоп / Старт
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

# 8. Обновить Hysteria2
update_hysteria() {
    header "⬆️ Обновление Hysteria 2"
    echo -e "  ${DIM}Текущая версия:${NC} $(hysteria_version)"
    echo ""
    if ! confirm "Начать обновление до последней версии?"; then
        echo -e "  ${DIM}Отменено.${NC}"
        pause
        return 0
    fi

    local installer
    installer=$(mktemp)
    if ! curl -fsSL --connect-timeout 15 https://get.hy2.sh/ -o "$installer"; then
        rm -f "$installer"
        fail "Не удалось скачать установщик"
        pause
        return 1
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

# 9. Бэкап
backup_config() {
    header "💾 Бэкап конфигурации"
    local backup_file
    if ! backup_file=$(backup_config_file "manual"); then
        fail "Не удалось создать бэкап"
        pause
        return 1
    fi
    ok "Бэкап сохранён: ${backup_file}"
    echo ""
    echo -e "  ${BOLD}Последние бэкапы:${NC}"
    find "$BACKUP_DIR" -maxdepth 1 -name 'config_*.yaml' -type f -printf '%T@ %f\n' 2>/dev/null \
        | sort -rn | head -n 10 | cut -d' ' -f2- | sed 's/^/    /'
    log_action "BACKUP_CREATED: ${backup_file}"
    pause
}

# 10. Системная информация
system_info() {
    header "🖥️ Информация о системе"
    status_line "ОС:" "$(lsb_release -ds 2>/dev/null || awk -F'"' '/^PRETTY_NAME/ { print $2 }' /etc/os-release)"
    status_line "Ядро Linux:" "$(uname -r)"
    status_line "TCP Congestion:" "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo 'N/A')"
    status_line "IPv4:" "$(get_ip)"
    local ipv6
    ipv6=$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/ { print $2; exit }')
    status_line "IPv6:" "${ipv6:-нет}"
    echo ""
    echo -e "  ${BOLD}Файрвол (UFW):${NC}"
    ufw status 2>/dev/null | grep -v '^$' | head -n 15 | sed 's/^/    /'
    echo ""
    echo -e "  ${BOLD}Fail2ban:${NC}"
    fail2ban-client status sshd 2>/dev/null | sed 's/^/    /'
    pause
}

# 11. Миграция
migration() {
    header "🚚 Миграция / Смена IP"
    echo -e "  ${BOLD}Текущий IP:${NC} ${CYAN}$(get_ip)${NC}\n"
    echo -e "  ${BOLD}Как развернуть VPN на новом сервере:${NC}\n"
    echo -e "  ${DIM}1.${NC} Купи новый VPS (Ubuntu 22.04 / 24.04 или Debian 12)"
    echo -e "  ${DIM}2.${NC} Подключись по SSH"
    echo -e "  ${DIM}3.${NC} Вставь одну команду:\n"
    echo -e "  ${CYAN}bash <(curl -fsSL https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main/setup.sh)${NC}\n"
    echo -e "  ${DIM}4.${NC} Скопируй полученную ссылку в клиент"
    pause
}

# 12. Домены WARP и режим Google / Antigravity
list_domains() {
    header "🌐 Домены, которые идут через WARP"
    if [[ ! -f "$CONFIG" ]] || ! config_has_acl "$CONFIG"; then
        warn "Smart ACL не настроен (WARP не был установлен)"
        pause
        return 1
    fi
    acl_list_domains "$CONFIG" | sed 's/^/    • /'
    echo ""
    echo -e "  ${DIM}Всего через WARP: $(acl_list_domains "$CONFIG" | wc -l). Режим Google/Antigravity: $(get_google_mode "$CONFIG").${NC}"
    pause
}

add_domain() {
    header "➕ Добавить домен в WARP"
    local domain="${1:-}"
    if [[ -z "$domain" && -t 0 ]]; then
        echo -ne "  Домен (например, tiktok.com): "
        read -r domain
    fi
    domain="${domain,,}"
    if ! validate_domain "$domain"; then
        fail "Некорректный домен: '${domain}'. Пример: example.com"
        pause
        return 2
    fi
    if [[ ! -f "$CONFIG" ]] || ! config_has_acl "$CONFIG"; then
        fail "Smart ACL не настроен — добавить домен некуда"
        pause
        return 1
    fi
    if acl_has_domain "$CONFIG" "$domain"; then
        ok "${domain} уже идёт через WARP"
        pause
        return 0
    fi
    if apply_config_change "add_domain" acl_add_domain "$domain"; then
        ok "${domain} (и все его поддомены) теперь идёт через WARP"
        log_action "DOMAIN_ADDED: ${domain}"
        pause
        return 0
    fi
    pause
    return 1
}

remove_domain() {
    header "➖ Убрать домен из WARP"
    local domain="${1:-}"
    if [[ -z "$domain" && -t 0 ]]; then
        echo -ne "  Домен: "
        read -r domain
    fi
    domain="${domain,,}"
    if ! validate_domain "$domain"; then
        fail "Некорректный домен: '${domain}'"
        pause
        return 2
    fi
    if [[ ! -f "$CONFIG" ]] || ! acl_has_domain "$CONFIG" "$domain"; then
        warn "${domain} нет в списке WARP"
        pause
        return 3
    fi
    if apply_config_change "remove_domain" acl_remove_domain "$domain"; then
        ok "${domain} теперь идёт напрямую"
        log_action "DOMAIN_REMOVED: ${domain}"
        pause
        return 0
    fi
    pause
    return 1
}

# Переключение маршрута Google / Antigravity: direct (IP сервера) или warp (Cloudflare WARP).
google_mode_cmd() {
    header "🇺🇸 Режим маршрутизации Google / Antigravity / Gemini"
    if [[ ! -f "$CONFIG" ]] || ! config_has_acl "$CONFIG"; then
        fail "Smart ACL не настроен"
        pause
        return 1
    fi

    local current mode="${1:-}"
    current=$(get_google_mode "$CONFIG")
    echo -e "  ${BOLD}Текущий режим:${NC} ${CYAN}${current}${NC}"
    echo -e "  ${DIM}• direct — напрямую через чистый IPv4 твоего сервера (лучше для VPS в США/Европе)${NC}"
    echo -e "  ${DIM}• warp   — через бесплатный Cloudflare WARP (если родной IP сервера помечен как РФ)${NC}\n"

    if [[ -z "$mode" && -t 0 ]]; then
        echo -ne "  Выбери режим (${BOLD}direct${NC} / ${BOLD}warp${NC}): "
        read -r mode
    fi
    mode="${mode,,}"
    if [[ "$mode" != "direct" && "$mode" != "warp" ]]; then
        fail "Укажи режим: vpn-admin google-mode direct  или  vpn-admin google-mode warp"
        pause
        return 2
    fi

    if apply_config_change "google_mode_${mode}" set_google_mode_in_file "$mode"; then
        if [[ "$mode" == "direct" ]]; then
            ok "Все домены Google, Antigravity и Gemini переключены НАПРЯМУЮ (через IPv4 сервера)"
        else
            ok "Все домены Google, Antigravity и Gemini переключены ЧЕРЕЗ WARP"
        fi
        log_action "GOOGLE_MODE_CHANGED: ${mode}"
        pause
        return 0
    fi
    pause
    return 1
}

domains_menu() {
    while true; do
        header "🌐 Домены WARP и режим Google"
        echo -e "   ${BOLD}1${NC} │ Показать список доменов WARP"
        echo -e "   ${BOLD}2${NC} │ Добавить домен в WARP"
        echo -e "   ${BOLD}3${NC} │ Убрать домен из WARP"
        echo -e "   ${BOLD}4${NC} │ Переключить режим Google / Antigravity (direct ↔ warp)"
        echo -e "   ${BOLD}0${NC} │ Назад"
        echo ""
        echo -ne "  ${BOLD}Выбери пункт: ${NC}"
        local choice
        read -r choice || return 0
        case "$choice" in
            1) list_domains ;;
            2) add_domain ;;
            3) remove_domain ;;
            4) google_mode_cmd ;;
            0) return 0 ;;
            *) echo -e "\n  ${RED}Неверный выбор${NC}"; sleep 1 ;;
        esac
    done
}

# 13. Обновление конфига до актуальной версии
upgrade_config() {
    header "🛠️ Обновление конфига (5G QUIC + sniffing + домены Antigravity + чистка дублей)"

    if [[ ! -f "$CONFIG" ]]; then
        fail "Конфиг не найден: ${CONFIG}"
        pause
        return 1
    fi

    local version
    version=$(hysteria_version)
    if [[ -n "$version" ]] && ! version_ge "$version" "$MIN_HYSTERIA_VERSION"; then
        fail "Hysteria ${version} не поддерживает sniffing (нужна ${MIN_HYSTERIA_VERSION}+). Сначала: vpn-admin update"
        pause
        return 1
    fi

    # Пробный прогон на копии — показываем, что изменится
    local preview changes status=0
    preview=$(mktemp)
    cp "$CONFIG" "$preview"
    changes=$(upgrade_config_file "$preview") || status=$?
    rm -f "$preview"

    if (( status == 4 )); then
        warn "Smart ACL не настроен (WARP не установлен) — обновлять нечего. Переустанови через setup.sh"
        pause
        return 1
    elif (( status != 0 )); then
        fail "Не удалось подготовить изменения"
        pause
        return 1
    fi

    if [[ -z "$changes" ]]; then
        ok "Конфиг уже актуален: 5G QUIC тюнинг, sniffing, анти-QUIC и все домены на месте"
        pause
        return 0
    fi

    echo -e "  ${BOLD}Будут внесены изменения:${NC}"
    local kind value
    while read -r kind value; do
        case "$kind" in
            quic-tuned)             echo "    • включить 5G QUIC тюнинг (ignoreClientBandwidth + анти-MTU blackhole)" ;;
            sniff-added)            echo "    • включить sniffing с rewriteDomain: true (для TUN-клиентов)" ;;
            sniff-enabled)          echo "    • включить выключенный sniffing (enable: false → true)" ;;
            sniff-rewrite-enabled)  echo "    • включить rewriteDomain: true в sniffing" ;;
            direct-ipv4-added)      echo "    • добавить строгий IPv4-only (mode: 4) для прямого выхода (без утечки IPv6)" ;;
            direct-ipv4-strict)     echo "    • перевести прямой выход в строгий IPv4-only (mode: 4 вместо mode: 46 / auto)" ;;
            udp443-reject-added)    echo "    • добавить блокировку внешнего UDP 443 (принудительный TCP 443 для WARP)" ;;
            ru-direct-added)        echo "    • добавить прямое правило для доменов .ru / .su / .рф" ;;
            domain-added)           echo "    • добавить домен: ${value}" ;;
            duplicates-removed)     echo "    • удалить дубли в ACL: ${value} строк" ;;
            *)                      echo "    • ${kind} ${value}" ;;
        esac
    done <<< "$changes"
    echo ""

    if ! confirm "Применить? Перед изменением будет создан бэкап, при сбое — автооткат."; then
        echo -e "  ${DIM}Отменено.${NC}"
        pause
        return 0
    fi

    if apply_config_change "upgrade" upgrade_config_file; then
        ok "Конфиг обновлён, Hysteria перезапущена"
        log_action "CONFIG_UPGRADED"
    else
        pause
        return 1
    fi

    install_healthcheck || warn "Не удалось обновить healthcheck"
    pause
}

# 14. Самообновление панели
self_update() {
    header "⬆️ Обновление vpn-admin"
    local tmp
    tmp=$(mktemp)
    if ! curl -fsSL --connect-timeout 15 "$VPN_ADMIN_URL" -o "$tmp"; then
        rm -f "$tmp"
        fail "Не удалось скачать ${VPN_ADMIN_URL}"
        pause
        return 1
    fi
    sed -i 's/\r$//' "$tmp"
    if [[ "$(head -n 1 "$tmp")" != "#!/bin/bash" ]] || ! bash -n "$tmp"; then
        rm -f "$tmp"
        fail "Скачанный файл повреждён — обновление отменено"
        pause
        return 1
    fi
    install -m 755 -o root -g root "$tmp" "$VPN_ADMIN_PATH"
    rm -f "$tmp"
    "$VPN_ADMIN_PATH" install-healthcheck || warn "Не удалось обновить healthcheck"
    ok "vpn-admin обновлён. Запусти его заново."
    log_action "SELF_UPDATED"
    exit 0
}

# 15. Инструкция и правила обхода для сервисов РФ (Сбербанк, Яндекс, Госуслуги)
show_ru_bypass() {
    header "🇷🇺 Обход VPN для Сбербанка, Яндекса, Госуслуг и сайтов РФ"
    cat <<EOF
  Чтобы российские банки и сервисы видели твой настоящий российский IP
  и открывались мгновенно (не летая через сервер в США), включи
  раздельное туннелирование (Split Tunneling) в своём клиенте:

  ${BOLD}1. Hiddify (Windows / Android / iOS / macOS):${NC}
     • Настройки (⚙️) → Регион (Region) → выбери ${CYAN}Россия (ru)${NC}
     • Все сайты .ru, Сбербанк, Яндекс и Госуслуги пойдут напрямую мимо VPN!

  ${BOLD}2. v2rayN (Windows v7+):${NC}
     • Настройки → Региональные пресеты (Regional presets) → ${CYAN}Россия (Russia)${NC}
     • Перезапусти режим TUN / Системный прокси.

  ${BOLD}3. NekoBox / Streisand / Shadowrocket (правила вручную):${NC}
     Добавь в маршрутизацию правило ${GREEN}Direct (Напрямую)${NC} для:
     • GeoSite / Домены: ${CYAN}geosite:ru, geosite:category-ru${NC}
     • GeoIP / IP-адреса: ${CYAN}geoip:ru${NC}
     • Суффиксы доменов (если нет гео-баз):
       ${CYAN}.ru, .su, .xn--p1ai, sberbank.ru, sber.ru, online.sberbank.ru,
       tbank.ru, tinkoff.ru, vtb.ru, alfabank.ru, gosuslugi.ru, nalog.ru,
       mos.ru, yandex.ru, ya.ru, yandex.net, yastatic.net, kinopoisk.ru,
       vk.com, userapi.com, ozon.ru, wildberries.ru, wb.ru, avito.ru, 2gis.ru${NC}
EOF
    pause
}

usage() {
    cat <<'EOF'
Использование: vpn-admin [команда]

  (без команды)              интерактивное меню
  status                     статус Hysteria, WARP, 5G QUIC, sniffing, Google-режима
  logs                       последние строки журнала
  link                       ссылки для клиентов (с sni=bing.com)
  password [НОВЫЙ]           сменить пароль (без аргумента — интерактивно)
  test-ai                    проверить ChatGPT / Claude / Instagram / Antigravity
  google-mode [direct|warp]  переключить Google/Antigravity (напрямую с IP сервера или через WARP)
  ru-bypass                  как настроить обход VPN для Сбербанка, Яндекса и Госуслуг
  restart                    перезапустить Hysteria и WARP
  toggle                     остановить / запустить Hysteria
  update                     обновить Hysteria до последней версии
  backup                     бэкап конфига
  info                       информация о системе
  migrate                    как переехать на новый сервер
  domains                    список доменов через WARP
  add-domain ДОМЕН           отправить домен через WARP
  remove-domain ДОМЕН        убрать домен из WARP
  upgrade [-y]               включить 5G QUIC тюнинг, sniffing, домены Antigravity и анти-QUIC
  self-update                обновить vpn-admin с GitHub
  install-healthcheck        (пере)установить healthcheck в cron
EOF
}

run_cli() {
    local command="$1"
    shift
    case "$command" in
        status)              show_status ;;
        logs)                show_logs ;;
        password)            change_password "${1:-}" ;;
        link)                show_link ;;
        test-ai)             test_ai ;;
        google-mode)         google_mode_cmd "${1:-}" ;;
        ru-bypass)           show_ru_bypass ;;
        restart)             restart_server ;;
        toggle)              toggle_server ;;
        update)              update_hysteria ;;
        backup)              backup_config ;;
        info)                system_info ;;
        migrate)             migration ;;
        domains)             list_domains ;;
        add-domain)          add_domain "${1:-}" ;;
        remove-domain)       remove_domain "${1:-}" ;;
        upgrade)
            [[ "${1:-}" == "-y" || "${1:-}" == "--yes" ]] && ASSUME_YES=true
            upgrade_config ;;
        self-update)         self_update ;;
        install-healthcheck) install_healthcheck ;;
        help|-h|--help)      usage ;;
        *)                   usage; return 2 ;;
    esac
}

interactive_menu() {
    local choice local_status
    while true; do
        [[ -t 1 ]] && clear
        if systemctl is-active --quiet "$SERVICE" 2>/dev/null; then
            local_status="${GREEN}● РАБОТАЕТ${NC}"
        else
            local_status="${RED}● ОСТАНОВЛЕН${NC}"
        fi

        echo ""
        echo -e "${CYAN}  ═══════════════════════════════════════════════${NC}"
        echo -e "   ${BOLD}🛡️  VPN Admin Panel (Enterprise)${NC}   ${local_status}"
        echo -e "   ${DIM}Hysteria2 + 5G Tune + WARP + BBR + Sniffing${NC}"
        echo -e "${CYAN}  ═══════════════════════════════════════════════${NC}"
        echo ""
        echo -e "    ${BOLD}1${NC} │ 📊  Статус сервера, 5G и WARP"
        echo -e "    ${BOLD}2${NC} │ 📋  Логи Hysteria 2"
        echo -e "    ${BOLD}3${NC} │ 🔑  Сменить пароль"
        echo -e "    ${BOLD}4${NC} │ 🔗  Показать ссылки"
        echo -e "    ${BOLD}5${NC} │ 🧪  Тест обхода антифрода (ИИ, Antigravity & Meta)"
        echo -e "    ${BOLD}6${NC} │ 🔄  Перезапуск сервисов"
        echo -e "    ${BOLD}7${NC} │ ⏯️   Стоп / Старт"
        echo -e "    ${BOLD}8${NC} │ ⬆️   Обновить Hysteria 2"
        echo -e "    ${BOLD}9${NC} │ 💾  Бэкап конфига"
        echo -e "   ${BOLD}10${NC} │ 🖥️   Инфо о системе и BBR"
        echo -e "   ${BOLD}11${NC} │ 🚚  Миграция / Справка"
        echo -e "   ${BOLD}12${NC} │ 🌐  Домены WARP и режим Google (direct ↔ warp)"
        echo -e "   ${BOLD}13${NC} │ 🛠️   Обновить конфиг (5G QUIC + sniffing + домены)"
        echo -e "   ${BOLD}14${NC} │ ⬆️   Обновить vpn-admin"
        echo -e "   ${BOLD}15${NC} │ 🇷🇺  Обход VPN для Сбербанка, Яндекса и сайтов РФ"
        echo ""
        echo -e "    ${RED}0${NC} │ 🚪  Выход"
        echo ""
        echo -ne "  ${BOLD}Выбери пункт [0-15]: ${NC}"
        read -r choice || exit 0

        case "$choice" in
            1) show_status ;;
            2) show_logs ;;
            3) change_password ;;
            4) show_link ;;
            5) test_ai ;;
            6) restart_server ;;
            7) toggle_server ;;
            8) update_hysteria ;;
            9) backup_config ;;
            10) system_info ;;
            11) migration ;;
            12) domains_menu ;;
            13) upgrade_config ;;
            14) self_update ;;
            15) show_ru_bypass ;;
            0) echo -e "\n  ${DIM}👋 До встречи!${NC}\n"; exit 0 ;;
            *) echo -e "\n  ${RED}Неверный выбор. Попробуй ещё раз.${NC}"; sleep 1 ;;
        esac
    done
}

main() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}Ошибка: запусти от root (sudo vpn-admin)${NC}"
        exit 1
    fi
    if [[ $# -gt 0 ]]; then
        run_cli "$@"
        exit $?
    fi
    interactive_menu
}

# main запускается только при прямом вызове, но не при source (для тестов)
if [[ "${BASH_SOURCE[0]:-$0}" == "$0" ]]; then
    main "$@"
fi

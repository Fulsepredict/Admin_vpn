#!/bin/bash
# ============================================================
# 🛡️ VPN Admin — установщик / обновлятор панели и модулей lib/
# Скачивает vpn-admin.sh и модули lib/* во временный staging-каталог,
# проверяет их синтаксис (bash -n / py_compile) и атомарно устанавливает.
# Raw URL: https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main/vpn-admin.sh
# ============================================================

set -euo pipefail
umask 077

REPO_BASE="https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main"
REPO_URL="https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main/vpn-admin.sh"
INSTALL_PATH="/usr/local/bin/vpn-admin"
LIB_INSTALL_DIR="/usr/local/lib/vpn-admin"

LIB_FILES=(
    constants.sh
    validation.sh
    config.sh
    acl.sh
    transaction.sh
    obfs.sh
    google_proxy.sh
    warp.sh
    healthcheck.sh
    ui_commands.sh
    ui_domains.sh
    lifecycle.sh
    warp_ipv4_guard.py
)

if [[ $EUID -ne 0 ]]; then
    echo "❌ Запусти от root: sudo bash install.sh" >&2
    exit 1
fi

echo "🛡️ Установка VPN Admin Panel (Enterprise Edition)..."
echo ""

# Доустановка базовых системных зависимостей на минимальных образах Ubuntu/Debian
missing_pkgs=()
command -v python3 >/dev/null 2>&1 || missing_pkgs+=(python3-minimal)
command -v wg >/dev/null 2>&1 || missing_pkgs+=(wireguard-tools)
command -v ip >/dev/null 2>&1 || missing_pkgs+=(iproute2)
command -v flock >/dev/null 2>&1 || missing_pkgs+=(util-linux)
command -v jq >/dev/null 2>&1 || missing_pkgs+=(jq)

if (( ${#missing_pkgs[@]} > 0 )) && command -v apt-get >/dev/null 2>&1; then
    echo "📦 Доустановка системных пакетов: ${missing_pkgs[*]}..."
    DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${missing_pkgs[@]}" || echo "⚠ Не все пакеты установились"
fi

STAGE_DIR=$(mktemp -d)
trap 'rm -rf "$STAGE_DIR"' EXIT
mkdir -p "${STAGE_DIR}/lib"

fetch_or_copy() {
    local rel="$1" dst="$2"
    if [[ -n "${VPN_ADMIN_SOURCE_FILE:-}" && -f "$(dirname "$VPN_ADMIN_SOURCE_FILE")/${rel}" ]]; then
        cp "$(dirname "$VPN_ADMIN_SOURCE_FILE")/${rel}" "$dst"
    else
        curl -fsSL --connect-timeout 15 "${REPO_BASE}/${rel}" -o "$dst"
    fi
}

if ! fetch_or_copy "vpn-admin.sh" "${STAGE_DIR}/vpn-admin.sh"; then
    echo "❌ Не удалось загрузить ${REPO_URL}" >&2
    exit 1
fi

sed -i 's/\r$//' "${STAGE_DIR}/vpn-admin.sh"
if [[ "$(head -n 1 "${STAGE_DIR}/vpn-admin.sh")" != "#!/bin/bash" ]] || ! bash -n "${STAGE_DIR}/vpn-admin.sh"; then
    echo "❌ Файл vpn-admin.sh повреждён — установка отменена" >&2
    exit 1
fi

for f in "${LIB_FILES[@]}"; do
    if ! fetch_or_copy "lib/${f}" "${STAGE_DIR}/lib/${f}"; then
        echo "❌ Не удалось загрузить модуль lib/${f}" >&2
        exit 1
    fi
    sed -i 's/\r$//' "${STAGE_DIR}/lib/${f}"
    if [[ "$f" == *.sh ]]; then
        if ! bash -n "${STAGE_DIR}/lib/${f}"; then
            echo "❌ Модуль lib/${f} не прошёл bash -n — установка отменена" >&2
            exit 1
        fi
    elif [[ "$f" == *.py ]] && command -v python3 >/dev/null 2>&1; then
        if ! python3 -m py_compile "${STAGE_DIR}/lib/${f}"; then
            echo "❌ Модуль lib/${f} не прошёл py_compile — установка отменена" >&2
            exit 1
        fi
    fi
done

install -d -m 755 -o root -g root "$LIB_INSTALL_DIR"
for f in "${LIB_FILES[@]}"; do
    if [[ "$f" == *.py ]]; then
        install -m 755 -o root -g root "${STAGE_DIR}/lib/${f}" "${LIB_INSTALL_DIR}/${f}"
    else
        install -m 644 -o root -g root "${STAGE_DIR}/lib/${f}" "${LIB_INSTALL_DIR}/${f}"
    fi
done
install -m 755 -o root -g root "${STAGE_DIR}/vpn-admin.sh" "$INSTALL_PATH"

chmod 600 /var/log/vpn-admin.log /var/log/vpn-healthcheck.log 2>/dev/null || true
"$INSTALL_PATH" install-healthcheck || echo "⚠ Не удалось обновить healthcheck"

echo ""
echo "✅ Успешно установлено: $INSTALL_PATH (+ модули в $LIB_INSTALL_DIR)"
echo ""
echo "Использование:"
echo "  vpn-admin                     — интерактивное меню"
echo "  vpn-admin status              — статус сервера, WARP IPv4-only и sniffing"
echo "  vpn-admin check-warp          — сверка Direct vs WARP (стек IPv4/IPv6, MTU)"
echo "  vpn-admin warp-mode wg-ipv4   — переключить WARP на ядровой WireGuard IPv4-only"
echo "  vpn-admin google-proxy set    — привязать резидентский SOCKS5 (SX.ORG) для Google"
echo "  vpn-admin obfs on             — включить анти-ТСПУ шифрование Salamander"
echo "  vpn-admin upgrade -y          — обновить конфиг (сохраняя Salamander и google_us)"
echo ""

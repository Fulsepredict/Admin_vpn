#!/bin/bash
# shellcheck disable=SC2034
# Модуль экспортирует единые константы, пути и списки доменов для setup.sh,
# vpn-admin.sh и остальных библиотек lib/*.sh (исключает риск рассинхрона G-02).

# === Цвета терминала ===
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

# === Пути (переменные VPN_ADMIN_* позволяют тестам изолировать файловую систему) ===
CONFIG="${VPN_ADMIN_CONFIG:-/etc/hysteria/config.yaml}"
HYSTERIA_CONFIG="$CONFIG"
HYSTERIA_DIR="${VPN_ADMIN_DIR:-/etc/hysteria}"
CERT_FILE="${VPN_ADMIN_CERT:-${HYSTERIA_DIR}/server.crt}"
HYSTERIA_CERT="$CERT_FILE"
HYSTERIA_KEY="${VPN_ADMIN_KEY:-${HYSTERIA_DIR}/server.key}"
BACKUP_DIR="${VPN_ADMIN_BACKUP_DIR:-${HYSTERIA_DIR}/backups}"
LOG_FILE="${VPN_ADMIN_LOG:-/var/log/vpn-admin.log}"
SETUP_LOG="${VPN_SETUP_LOG:-/var/log/vpn-setup.log}"
LOCK_FILE="${VPN_ADMIN_LOCK:-/run/vpn-admin.lock}"
HEALTHCHECK_LOCK_FILE="${VPN_ADMIN_HC_LOCK:-/run/vpn-healthcheck.lock}"
RUN_STATE_DIR="${VPN_ADMIN_RUN_DIR:-/run/vpn-admin}"

VPN_REPO_RAW_BASE="https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main"
VPN_ADMIN_URL="${VPN_REPO_RAW_BASE}/vpn-admin.sh"
VPN_ADMIN_PATH="/usr/local/bin/vpn-admin"
VPN_LIB_INSTALL_DIR="/usr/local/lib/vpn-admin"
HEALTHCHECK_PATH="/usr/local/bin/vpn-healthcheck"
HEALTHCHECK_LOG="/var/log/vpn-healthcheck.log"
HEALTHCHECK_LOG_MAX_LINES=1000
HYSTERIA_INSTALLER_URL="https://get.hy2.sh/"

# Манифест файлов библиотеки для install.sh / setup.sh / self_update
VPN_LIB_FILES=(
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

# === Сетевые параметры и тайминги ===
SERVICE="hysteria-server"
WARP_SERVICE="warp-svc"
WARP_WG_IFACE="warp"
WARP_WG_SERVICE="wg-quick@${WARP_WG_IFACE}"
WARP_WG_CONF="/etc/wireguard/${WARP_WG_IFACE}.conf"
WARP_WG_TABLE=51820
WARP_WG_MTU=1280
WARP_WG_PEER_DEFAULT_PUB="bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
WARP_WG_DEFAULT_ENDPOINT="162.159.192.1:2408"

WARP_GUARD_SERVICE="warp-ipv4-guard"
WARP_PORT=40000
WARP_SOCKS_PORT=40000
WARP_UPSTREAM_PORT=40001

LISTEN_PORT=443
HOP_INITIAL_PORT=25443
HOP_PORT_START=20000
HOP_PORT_END=50000
CERT_CN="bing.com"
CERT_DAYS=3650
MASQUERADE_URL="https://www.bing.com"
RESOLVER_TLS_ADDR="1.1.1.1:853"
RESOLVER_TLS_SNI="cloudflare-dns.com"
RESOLVER_TIMEOUT="4s"
SNIFF_TIMEOUT="2s"
SNIFF_TCP_PORTS="80,443,5228-5230,8080,8443"
SNIFF_UDP_PORTS="443"
QUIC_IDLE_TIMEOUT="120s"
UDP_IDLE_TIMEOUT="120s"
MIN_HYSTERIA_VERSION="2.5.2"

# Выделенный резидентский SOCKS5-контур для экосистемы Google (SX.ORG US Sticky)
GOOGLE_PROXY_OUTBOUND="google_us"
GOOGLE_PROXY_TRACE_URL="${VPN_ADMIN_PROXY_TRACE_URL:-https://www.cloudflare.com/cdn-cgi/trace}"
GOOGLE_PROXY_API_CHECK_URL="${VPN_ADMIN_PROXY_API_URL:-https://generativelanguage.googleapis.com/v1beta/models?key=TEST}"
GOOGLE_PROXY_EXPECTED_LOC="${VPN_ADMIN_PROXY_EXPECTED_LOC:-US}"

WARP_CONNECT_WAIT_SEC=20
SERVICE_START_WAIT_SEC=2
SERVICE_START_CHECKS=2
SETUP_SERVICE_WAIT_SEC=10
APT_LOCK_TIMEOUT_SEC=300
LOCK_WAIT_SEC=15
WORKER_CLIENT_WAIT_SEC=35
PREFLIGHT_TIMEOUT_SEC=3
MAX_BACKUPS=30
PASSWORD_LENGTH=24
PASSWORD_MIN_LEN=8
PASSWORD_MAX_LEN=64

# Официальный релиз ViRb3/wgcf v2.3.0 (Conscrypt uTLS против HTTP 429)
WGCF_VERSION="2.3.0"
WGCF_BASE_URL="https://github.com/ViRb3/wgcf/releases/download/v${WGCF_VERSION}"
WGCF_SHA256_AMD64="01614e38c0eb5f3405232e71cfaf02d64d4809e4988ad8f5a8071af16d193405"
WGCF_SHA256_ARM64="dcadadc42bcc410a4032a6d1c0490ea510e199f0aaaee397dc1aa0fbd27038e8"
CF_REG_API_URL="https://api.cloudflareclient.com/v0a5641/reg"
CF_CLIENT_VERSION="a-6.38.9-5641"
CF_USER_AGENT="1.1.1.1/6.38.9-5641 (Android 16.0.0)"

# Подсети SSRF / RFC1918 / CGNAT / Link-Local / Loopback для блокировки на сервере
SSRF_REJECT_CIDRS=(
    0.0.0.0/8 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16
    100.64.0.0/10 169.254.0.0/16 224.0.0.0/4 240.0.0.0/4
    ::/128 ::1/128 fc00::/7 fe80::/10
)

# Полный контур экосистемы Google (Account, Payments, Play, YouTube, Gmail, Antigravity, AI)
GOOGLE_DOMAINS=(
    # Core, Auth, PKI, Play & Push
    google.com googleapis.com googleusercontent.com gstatic.com
    g.co goo.gl 1e100.net pki.goog dns.google withgoogle.com ggpht.com
    gvt0.com gvt1.com gvt2.com gvt3.com xn--ngstr-lra8j.com
    recaptcha.net widevine.com android.com chromium.org chrome.com
    # YouTube & Video CDN
    youtube.com youtu.be googlevideo.com ytimg.com
    youtube-nocookie.com youtubekids.com youtubeeducation.com
    # Gmail
    gmail.com googlemail.com
    # Google AI, Gemini, Antigravity IDE & Cloud Run / Firebase
    antigravity.google deepmind.google labs.google ai.google
    notebooklm.google blog.google developers.google registry.google
    ai.google.dev idx.dev appspot.com run.app cloudfunctions.net
    firebaseapp.com firebaseio.com web.app
    # Billing / Play / Risk-Scoring & Ads Telemetry
    doubleclick.net googlesyndication.com googleadservices.com
    googletagmanager.com googletagservices.com 2mdn.net
    admob.com app-measurement.com crashlytics.com
)

# Единый рекомендуемый пресет доменов для Cloudflare WARP
RECOMMENDED_WARP_DOMAINS=(
    # Instagram & Meta
    instagram.com cdninstagram.com ig.me
    facebook.com facebook.net fbcdn.net fbsbx.com meta.com
    threads.net threads.com
    # Discord (API, Updater, CDN, Gateway & Voice)
    discord.com discordapp.com discordapp.net
    discord.gg discord.media discordcdn.com
    # OpenAI / ChatGPT
    openai.com chatgpt.com oaistatic.com oaiusercontent.com sora.com
    # Anthropic / Claude
    anthropic.com claude.ai claude.com claudeusercontent.com
    # Google Ecosystem
    "${GOOGLE_DOMAINS[@]}"
    # Стриминги
    netflix.com netflix.net nflxvideo.net spotify.com
)

WARP_DOMAINS=("${RECOMMENDED_WARP_DOMAINS[@]}")

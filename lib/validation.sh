#!/bin/bash
# Валидация паролей, нормализация/батчинг доменов и безопасное чтение TTY.

# Вызов интерпретатора Python 3 (обходит заглушку Microsoft Store python3.exe на Windows).
run_python3() {
    if [[ -n "${VPN_ADMIN_PYTHON:-}" ]]; then
        "$VPN_ADMIN_PYTHON" "$@"
    elif python3 -c "" >/dev/null 2>&1; then
        python3 "$@"
    else
        python "$@"
    fi
}

# version_ge A B — истина, если версия A >= B (например, 2.6.1 >= 2.5.2).
version_ge() {
    local first
    first=$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n 1)
    [[ "$first" == "$2" ]]
}

# Случайный пароль только из [A-Za-z0-9]: безопасен в YAML и в ссылке hy2://
generate_password() {
    local raw
    raw=$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9')
    printf '%s\n' "${raw:0:${PASSWORD_LENGTH}}"
}

# Только [A-Za-z0-9_-]: такой пароль не ломает YAML, awk и ссылку hy2://
validate_password() {
    local value="$1"
    (( ${#value} >= PASSWORD_MIN_LEN && ${#value} <= PASSWORD_MAX_LEN )) || return 1
    LC_ALL=C grep -Eqx '[A-Za-z0-9_-]+' <<< "$value"
}

# Домен вида example.com / sub.example.co.uk (минимум 2-го уровня, ASCII lowercase).
validate_domain() {
    local value="$1"
    (( ${#value} >= 4 && ${#value} <= 253 )) || return 1
    LC_ALL=C grep -Eqx '([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}' <<< "$value"
}

# Очищает одиночный токен ввода: убирает схему http(s)://, ведущий wildcard *.,
# путь/порт после домена, конечную точку и приводит к нижнему регистру ASCII.
normalize_domain_token() {
    local token="$1"
    token="${token,,}"
    token="${token#https://}"
    token="${token#http://}"
    # Если передан URL вида https://www.youtube.com/watch?v=1, срезаем путь и порт
    if [[ "$token" == */* ]]; then
        token="${token%%/*}"
    fi
    if [[ "$token" == *:* ]]; then
        token="${token%%:*}"
    fi
    while [[ "$token" == \*.* ]]; do
        token="${token#\*.}"
    done
    token="${token#.}"
    token="${token%.}"
    printf '%s\n' "$token"
}

# Разбирает произвольный набор аргументов CLI или строку TUI (через пробел,
# запятую, точку с запятой или перевод строки).
# Если хотя бы один токен не проходит validate_domain, печатает его в stderr
# и возвращает код 2 без частичного вывода (транзакционность батча).
parse_domain_batch() {
    local raw_all="$*"
    local token norm
    local tokens=()
    local valid_list=()
    declare -A seen=()

    # Разбор через read -r -a делит строку строго по пробелам без glob-раскрытия *.domain
    IFS=' ' read -r -a tokens <<< "$(printf '%s' "$raw_all" | tr ',;\t\r\n' '     ')"
    for token in "${tokens[@]}"; do
        [[ -z "$token" ]] && continue
        norm=$(normalize_domain_token "$token")
        if ! validate_domain "$norm"; then
            printf '%s\n' "$token" >&2
            return 2
        fi
        if [[ -z "${seen[$norm]:-}" ]]; then
            seen["$norm"]=1
            valid_list+=("$norm")
        fi
    done

    if (( ${#valid_list[@]} == 0 )); then
        return 2
    fi

    printf '%s\n' "${valid_list[@]}"
    return 0
}

# Безопасное чтение строки из интерактивного терминала с защитой от закрытого PTY (EOF).
# Возвращает 1, если stdin не терминал или сессия SSH оборвалась.
prompt_read() {
    local prompt_text="$1"
    local __out_var="$2"
    [[ -t 0 ]] || return 1
    echo -ne "$prompt_text"
    local line=""
    if ! IFS= read -r line; then
        return 1
    fi
    printf -v "$__out_var" '%s' "$line"
    return 0
}

# Безопасное чтение секрета из интерактивного TTY без эха символов на экран.
prompt_secret() {
    local prompt_text="$1"
    local __out_var="$2"
    [[ -t 0 ]] || return 1
    echo -ne "$prompt_text"
    local line=""
    if ! IFS= read -r -s line; then
        echo ""
        return 1
    fi
    echo ""
    line="${line//$'\r'/}"
    printf -v "$__out_var" '%s' "$line"
    return 0
}

# RFC 3986 percent-encoding для параметров URI (пароли Salamander и др.).
uri_encode_param() {
    local raw="$1" i ch ord out=""
    local LC_ALL=C
    for (( i = 0; i < ${#raw}; i++ )); do
        ch="${raw:i:1}"
        case "$ch" in
            [A-Za-z0-9._~-]) out+="$ch" ;;
            *)
                printf -v ord '%d' "'$ch"
                printf -v ch '%%%02X' "$ord"
                out+="$ch"
                ;;
        esac
    done
    printf '%s\n' "$out"
}

# SHA-256 отпечаток сертификата (hex, без двоеточий) для параметра pinSHA256.
cert_pin() {
    local cert="${1:-$CERT_FILE}" fingerprint
    fingerprint=$(openssl x509 -noout -fingerprint -sha256 -in "$cert" 2>/dev/null) || return 1
    fingerprint="${fingerprint#*=}"
    fingerprint="${fingerprint//:/}"
    printf '%s\n' "${fingerprint,,}"
}

# Ссылки для клиентов: "метка<TAB>ссылка".
# antitspu — статический порт 25443 БЕЗ mport (+ obfs=salamander, главная рекомендация в РФ).
# hoponly  — порт 25443 + mport=20000-50000 без порта 443.
# standard — статический порт 443 (для сетей без блокировки одиночного UDP 443).
# porthop  — port hopping (mport=443,20000-50000).
build_links() {
    local ip="$1" password="$2" pin="$3" obfs_password="${4:-}"
    local base="insecure=1&sni=${CERT_CN}&alpn=h3"
    if [[ -n "$obfs_password" ]]; then
        local enc_obfs
        enc_obfs=$(uri_encode_param "$obfs_password")
        base="${base}&obfs=salamander&obfs-password=${enc_obfs}"
    fi
    local pinned="$base"
    [[ -n "$pin" ]] && pinned="${base}&pinSHA256=${pin}"
    local hop_range="${HOP_PORT_START}-${HOP_PORT_END}"
    local ports="${LISTEN_PORT},${hop_range}"

    printf 'antitspu\thy2://%s@%s:%s?%s#Hysteria2-Static-25443\n' "$password" "$ip" "$HOP_INITIAL_PORT" "$pinned"
    printf 'hoponly\thy2://%s@%s:%s?%s&mport=%s#Hysteria2-AntiTSPU-Hop\n' "$password" "$ip" "$HOP_INITIAL_PORT" "$pinned" "$hop_range"
    printf 'standard\thy2://%s@%s:%s?%s#Hysteria2\n' "$password" "$ip" "$LISTEN_PORT" "$pinned"
    printf 'porthop\thy2://%s@%s:%s?%s&mport=%s#Hysteria2-PortHop\n' "$password" "$ip" "$LISTEN_PORT" "$pinned" "$ports"
    printf 'nopin\thy2://%s@%s:%s?%s#Hysteria2-Static-25443-NoPin\n' "$password" "$ip" "$HOP_INITIAL_PORT" "$base"
    printf 'official\thysteria2://%s@%s:%s/?%s#Hysteria2-Official\n' "$password" "$ip" "$ports" "$pinned"
}

#!/bin/bash
# Управление анти-ТСПУ обфускацией Salamander (obfs: salamander) в Hysteria 2:
# генерация, чтение, атомарное включение/ротация/отключение и CLI vpn-admin obfs.

obfs_block() {
    local pw="$1"
    printf 'obfs:\n  type: salamander\n  salamander:\n    password: %s\n' "$pw"
}

get_obfs_password() {
    local file="$1"
    [[ -f "$file" ]] || return 0
    awk '
        /^[^[:space:]#]/ { in_obfs = ($0 ~ /^obfs:[[:space:]]*$/); in_sal = 0; next }
        in_obfs && /^[[:space:]]+salamander:[[:space:]]*$/ { in_sal = 1; next }
        in_obfs && in_sal && /^[[:space:]]+password:/ {
            sub(/^[[:space:]]+password:[[:space:]]*/, "")
            sub(/[[:space:]]+$/, "")
            gsub(/^["\047]|["\047]$/, "")
            print
            exit
        }
    ' "$file"
}

resolve_obfs_password() {
    local file="${1:-$HYSTERIA_CONFIG}" existing=""
    if [[ -f "$file" ]]; then
        existing=$(get_obfs_password "$file" || true)
    fi
    if [[ -n "$existing" ]] && validate_password "$existing"; then
        printf '%s\n' "$existing"
    else
        generate_password
    fi
}

set_obfs_password_in_file() {
    local file="$1" new_pw="$2" tmp
    validate_password "$new_pw" || return 2
    remove_obfs_in_file "$file" || return 1
    tmp=$(umask 077 && mktemp "$(dirname "$file")/.obfs.XXXXXX") || return 1
    if ! awk -v pw="$new_pw" '
        /^[^[:space:]#]/ {
            if (in_auth && !ins) {
                print "obfs:\n  type: salamander\n  salamander:\n    password: \"" pw "\"\n"
                ins = 1
            }
            in_auth = ($0 ~ /^auth:[[:space:]]*$/)
        }
        { print }
        END {
            if (!ins) {
                print "\nobfs:\n  type: salamander\n  salamander:\n    password: \"" pw "\""
            }
        }
    ' "$file" > "$tmp"; then
        rm -f "$tmp"
        return 3
    fi
    replace_file_content "$file" "$tmp"
}

remove_obfs_in_file() {
    local file="$1" tmp
    tmp=$(umask 077 && mktemp "$(dirname "$file")/.obfs_rm.XXXXXX") || return 1
    awk '
        /^[^[:space:]#]/ {
            was_obfs = skip_obfs
            skip_obfs = ($0 ~ /^obfs:[[:space:]]*$/)
            if (was_obfs && !skip_obfs) skip_blank = 1
        }
        skip_obfs { next }
        skip_blank && /^[[:space:]]*$/ { skip_blank = 0; next }
        { skip_blank = 0; print }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

# shellcheck disable=SC2120
obfs_cmd() {
    header "🦎 Анти-ТСПУ обфускация Salamander (шифрование заголовков QUIC)"
    if [[ ! -f "$CONFIG" ]]; then
        fail "Конфиг не найден: ${CONFIG}"
        pause
        return 1
    fi

    local action="${1:-}" custom_pw="${2:-}" current_pw new_pw=""
    current_pw=$(get_obfs_password "$CONFIG")
    if [[ -n "$current_pw" ]]; then
        echo -e "  ${BOLD}Статус Salamander:${NC} ${GREEN}● ВКЛЮЧЁН${NC} (ключ задан, длина ${#current_pw})"
    else
        echo -e "  ${BOLD}Статус Salamander:${NC} ${YELLOW}○ ВЫКЛЮЧЕН${NC}"
    fi

    if [[ -z "$action" ]]; then
        echo -e "  ${DIM}• on     — включить Salamander (сохранит текущий ключ или создаст новый)${NC}"
        echo -e "  ${DIM}• rotate — сгенерировать новый ключ Salamander${NC}"
        echo -e "  ${DIM}• off    — отключить обфускацию Salamander${NC}"
        echo -e "  ${DIM}• status — показать текущий статус${NC}\n"
        prompt_read "  Выбери действие (on / rotate / off / status): " action || return 1
    fi
    action="${action,,}"

    case "$action" in
        status)
            pause
            return 0 ;;
        on|rotate)
            if [[ -n "$custom_pw" ]]; then
                new_pw="$custom_pw"
            elif [[ "$action" == "on" && -n "$current_pw" ]] && validate_password "$current_pw"; then
                new_pw="$current_pw"
            else
                new_pw=$(generate_password)
            fi
            if ! validate_password "$new_pw"; then
                fail "Недопустимый ключ Salamander: нужно ${PASSWORD_MIN_LEN}-${PASSWORD_MAX_LEN} символов из A-Z, a-z, 0-9, _ и -"
                pause
                return 2
            fi
            if apply_config_change "obfs_salamander" set_obfs_password_in_file "$new_pw"; then
                ok "Salamander активен. Обнови ссылку в клиенте: vpn-admin link"
                log_action "OBFS_SALAMANDER_ENABLED"
                pause
                return 0
            fi
            pause
            return 1 ;;
        off)
            if apply_config_change "obfs_off" remove_obfs_in_file; then
                ok "Обфускация Salamander отключена. Обнови ссылку в клиенте: vpn-admin link"
                log_action "OBFS_SALAMANDER_DISABLED"
                pause
                return 0
            fi
            pause
            return 1 ;;
        *)
            fail "Использование: vpn-admin obfs [on [ПАРОЛЬ] | rotate | off | status]"
            pause
            return 2 ;;
    esac
}

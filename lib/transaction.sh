#!/bin/bash
# Транзакционное применение конфига: flock, pre-flight валидация на 127.0.0.1:0,
# отвязка рестарта от SSH PTY (systemd-run --collect / setsid) и автооткат.

ensure_private_logfile() {
    local target="$1" dir
    dir=$(dirname "$target")
    mkdir -p "$dir" 2>/dev/null || true
    if touch "$target" 2>/dev/null; then
        chmod 600 "$target" 2>/dev/null || true
    fi
}

log_action() {
    ensure_private_logfile "$LOG_FILE"
    printf '%s | %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOG_FILE" 2>/dev/null || true
}

backup_config_file() {
    local label="$1" target
    mkdir -p "$BACKUP_DIR" || return 1
    chmod 700 "$BACKUP_DIR" 2>/dev/null || true
    target="${BACKUP_DIR}/config_${label}_$(date +%Y%m%d_%H%M%S)_$$.yaml"
    cp -p "$CONFIG" "$target" || return 1
    chmod 600 "$target" 2>/dev/null || true
    local old
    while IFS= read -r old; do
        rm -f "$old"
    done < <(find "$BACKUP_DIR" -maxdepth 1 -name 'config_*.yaml' -type f -printf '%T@ %p\n' 2>/dev/null \
        | sort -rn | tail -n +$(( MAX_BACKUPS + 1 )) | cut -d' ' -f2-)
    printf '%s\n' "$target"
}

# Структурная проверка YAML/ACL без запуска бинарника (работает и в оффлайн-тестах).
validate_config_structure() {
    local file="$1"
    [[ -s "$file" ]] || return 1
    grep -Eq '^auth:' "$file" || return 1
    grep -Eq '^tls:' "$file" || return 1
    # Отсекаем синтаксический мусор вида незакрытых скобок на верхнем уровне
    if grep -Eq '^[^#]*\[[[:space:]]*$' "$file"; then
        return 1
    fi
    if grep -Eq '^acl:' "$file"; then
        awk '
            /^[^[:space:]#]/ { in_acl = ($0 ~ /^acl:/) }
            in_acl && /^[[:space:]]+- / {
                line = $0; sub(/^[[:space:]]+/, "", line); sub(/[[:space:]]+$/, "", line)
                if (seen[line]++) { bad = 1 }
                last = line
            }
            END { if (bad || last != "- direct(all)") exit 1 }
        ' "$file" || return 1
    fi
    return 0
}

# Pre-flight проверка конфига реальным движком Hysteria 2 внутри /etc/hysteria (без /tmp).
# Подменяет/добавляет listen: 127.0.0.1:0 и ожидает маркер "server up and running".
validate_hysteria_config() {
    local candidate="$1"
    if [[ "${VPN_ADMIN_FORCE_SKIP_PREFLIGHT:-0}" == "1" ]]; then
        return 0
    fi
    validate_config_structure "$candidate" || return 1
    if [[ "${VPN_ADMIN_SKIP_BIN_VALIDATE:-0}" == "1" ]] || ! command -v hysteria >/dev/null 2>&1; then
        return 0
    fi

    local dir check_cfg check_log pid ticks max_ticks
    dir=$(dirname "$CONFIG")
    mkdir -p "$dir" || return 1
    check_cfg=$(umask 0137 && mktemp "${dir}/.preflight.XXXXXX.yaml") || return 1
    check_log=$(umask 077 && mktemp "${dir}/.preflight_log.XXXXXX") || { rm -f "$check_cfg"; return 1; }
    chown "root:$(hysteria_group)" "$check_cfg" 2>/dev/null || true

    awk '
        BEGIN { found = 0 }
        /^listen:/ { print "listen: 127.0.0.1:0"; found = 1; next }
        { print }
        END { if (!found) print "listen: 127.0.0.1:0" }
    ' "$candidate" > "$check_cfg"

    hysteria server -c "$check_cfg" > "$check_log" 2>&1 &
    pid=$!
    max_ticks=$(( PREFLIGHT_TIMEOUT_SEC * 10 ))
    ticks=0
    local valid=false
    while (( ticks < max_ticks )); do
        if grep -Fq "server up and running" "$check_log" 2>/dev/null; then
            valid=true
            break
        fi
        if ! kill -0 "$pid" 2>/dev/null; then
            break
        fi
        sleep 0.1
        ticks=$(( ticks + 1 ))
    done

    if kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    if [[ "$valid" == false ]] && grep -Fq "server up and running" "$check_log" 2>/dev/null; then
        valid=true
    fi
    rm -f "$check_cfg" "$check_log"
    [[ "$valid" == true ]]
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

write_status_atomic() {
    local status_file="$1" payload="$2" tmp
    [[ -n "$status_file" ]] || return 0
    tmp="${status_file}.tmp.$$"
    (umask 077 && printf '%s\n' "$payload" > "$tmp") && mv -f "$tmp" "$status_file"
}

# Критическая секция транзакции: Read -> Modify -> Pre-flight -> Backup -> Atomic Rename -> Restart/Rollback.
# Весь цикл выполняется под единым эксклюзивным локом /run/vpn-admin.lock (исключает Lost Update).
_execute_locked_transaction() {
    local status_file="$1" description="$2" edit_function="$3"
    shift 3

    local lock_dir
    lock_dir=$(dirname "$LOCK_FILE")
    mkdir -p "$lock_dir" 2>/dev/null || true

    (
        if command -v flock >/dev/null 2>&1; then
            exec 9>"$LOCK_FILE"
            if ! flock -w "$LOCK_WAIT_SEC" 9; then
                write_status_atomic "$status_file" "1|LOCK_TIMEOUT"
                exit 1
            fi
        fi

        if [[ ! -f "$CONFIG" ]]; then
            write_status_atomic "$status_file" "1|NO_CONFIG"
            exit 1
        fi

        local tmp rc=0
        tmp=$(umask 077 && mktemp "$(dirname "$CONFIG")/.candidate.XXXXXX.yaml") || {
            write_status_atomic "$status_file" "1|MKTEMP_FAILED"
            exit 1
        }
        cp "$CONFIG" "$tmp"
        "$edit_function" "$tmp" "$@" >/dev/null 2>&1 || rc=$?
        if (( rc != 0 )); then
            rm -f "$tmp"
            write_status_atomic "$status_file" "${rc}|EDIT_FAILED"
            exit "$rc"
        fi

        if cmp -s "$tmp" "$CONFIG"; then
            rm -f "$tmp"
            write_status_atomic "$status_file" "0|NO_CHANGE"
            exit 0
        fi

        if ! validate_hysteria_config "$tmp"; then
            rm -f "$tmp"
            log_action "CONFIG_PREFLIGHT_REJECTED: ${description}"
            write_status_atomic "$status_file" "1|PREFLIGHT_FAILED"
            exit 1
        fi

        local backup
        if ! backup=$(backup_config_file "before_${description}"); then
            rm -f "$tmp"
            write_status_atomic "$status_file" "1|BACKUP_FAILED"
            exit 1
        fi

        atomic_replace_file "$CONFIG" "$tmp"
        chmod 640 "$CONFIG" 2>/dev/null || true
        chown "root:$(hysteria_group)" "$CONFIG" 2>/dev/null || true

        if restart_and_verify; then
            log_action "CONFIG_CHANGED: ${description} (backup: ${backup})"
            write_status_atomic "$status_file" "0|APPLIED|${backup}"
            exit 0
        fi

        local rollback_tmp
        rollback_tmp=$(umask 077 && mktemp "$(dirname "$CONFIG")/.rollback.XXXXXX.yaml") || exit 1
        cp "$backup" "$rollback_tmp"
        atomic_replace_file "$CONFIG" "$rollback_tmp"
        chmod 640 "$CONFIG" 2>/dev/null || true
        chown "root:$(hysteria_group)" "$CONFIG" 2>/dev/null || true
        systemctl restart "$SERVICE" >/dev/null 2>&1 || true
        log_action "CONFIG_ROLLBACK: ${description} (restored: ${backup})"
        write_status_atomic "$status_file" "1|ROLLED_BACK|${backup}"
        exit 1
    )
}

# Точка входа для systemd-run transient воркера.
_internal_apply_worker() {
    local req_file="$1" status_file="$2" item=""
    trap '' HUP PIPE
    local args=()
    if [[ ! -f "$req_file" ]]; then
        write_status_atomic "$status_file" "1|MISSING_REQ"
        return 1
    fi
    while IFS= read -r -d '' item; do
        args+=("$item")
    done < "$req_file"
    rm -f "$req_file"
    _execute_locked_transaction "$status_file" "${args[@]}"
}

# Применяет правку конфига в отвязанном от SSH PTY воркере, ожидая результат до 35 с.
apply_config_change() {
    local description="$1" edit_function="$2"
    shift 2
    if [[ ! -f "$CONFIG" ]]; then
        echo -e "  ${RED}❌ Конфиг не найден: ${CONFIG}${NC}"
        return 1
    fi

    mkdir -p "$RUN_STATE_DIR" 2>/dev/null || true
    chmod 700 "$RUN_STATE_DIR" 2>/dev/null || true
    local nonce status_file req_file
    nonce="$(date +%s%N 2>/dev/null || echo "${RANDOM}_$$")"
    status_file="${RUN_STATE_DIR}/status_$$_${nonce}"
    req_file="${RUN_STATE_DIR}/req_$$_${nonce}"
    rm -f "$status_file" "$req_file"

    local worker_mode="subshell"
    if [[ "${VPN_ADMIN_OFFLINE_TEST:-0}" != "1" && "${VPN_ADMIN_SYNC_APPLY:-0}" != "1" && -x "$VPN_ADMIN_PATH" ]] \
        && "$VPN_ADMIN_PATH" _has-function "$edit_function" >/dev/null 2>&1; then
        if [[ -d /run/systemd/system ]] && command -v systemd-run >/dev/null 2>&1; then
            worker_mode="systemd"
        elif command -v setsid >/dev/null 2>&1; then
            worker_mode="setsid"
        fi
    fi

    (
        trap '' HUP PIPE
        if [[ "$worker_mode" == "systemd" ]]; then
            (umask 077 && printf '%s\0' "$description" "$edit_function" "$@" > "$req_file")
            if ! systemd-run --quiet --no-block --collect \
                --unit="vpn-admin-apply-$$-${nonce}" \
                --setenv="VPN_ADMIN_CONFIG=${CONFIG}" \
                --setenv="VPN_ADMIN_DIR=${HYSTERIA_DIR}" \
                --setenv="VPN_ADMIN_CERT=${CERT_FILE}" \
                --setenv="VPN_ADMIN_KEY=${HYSTERIA_KEY}" \
                --setenv="VPN_ADMIN_BACKUP_DIR=${BACKUP_DIR}" \
                --setenv="VPN_ADMIN_LOG=${LOG_FILE}" \
                --setenv="VPN_ADMIN_LOCK=${LOCK_FILE}" \
                --setenv="VPN_ADMIN_HC_LOCK=${HEALTHCHECK_LOCK_FILE}" \
                --setenv="VPN_ADMIN_RUN_DIR=${RUN_STATE_DIR}" \
                --setenv="VPN_ADMIN_FORCE_SKIP_PREFLIGHT=${VPN_ADMIN_FORCE_SKIP_PREFLIGHT:-0}" \
                --setenv="VPN_ADMIN_SKIP_BIN_VALIDATE=${VPN_ADMIN_SKIP_BIN_VALIDATE:-0}" \
                "$VPN_ADMIN_PATH" _internal-apply-worker "$req_file" "$status_file" >/dev/null 2>&1; then
                rm -f "$req_file"
                if command -v setsid >/dev/null 2>&1; then worker_mode="setsid"; else worker_mode="subshell"; fi
            fi
        fi

        if [[ "$worker_mode" == "setsid" ]]; then
            (umask 077 && printf '%s\0' "$description" "$edit_function" "$@" > "$req_file")
            ensure_private_logfile "$LOG_FILE"
            setsid "$VPN_ADMIN_PATH" _internal-apply-worker "$req_file" "$status_file" </dev/null >>"$LOG_FILE" 2>&1 &
        elif [[ "$worker_mode" == "subshell" ]]; then
            (
                trap '' HUP PIPE
                ensure_private_logfile "$LOG_FILE"
                if [[ -w "$LOG_FILE" ]]; then
                    exec </dev/null >>"$LOG_FILE" 2>&1
                else
                    exec </dev/null >/dev/null 2>&1
                fi
                _execute_locked_transaction "$status_file" "$description" "$edit_function" "$@"
            ) &
        fi

        local ticks=0 max_ticks=$(( WORKER_CLIENT_WAIT_SEC * 5 ))
        while (( ticks < max_ticks )); do
            [[ -f "$status_file" ]] && break
            sleep 0.2
            ticks=$(( ticks + 1 ))
        done
    )

    if [[ ! -f "$status_file" ]]; then
        rm -f "$req_file"
        echo -e "  ${YELLOW}⚠ Перезапуск выполняется в фоне (проверь: vpn-admin status)${NC}"
        return 1
    fi

    local code state extra
    IFS='|' read -r code state extra < "$status_file"
    rm -f "$status_file" "$req_file"

    case "$state" in
        NO_CHANGE)
            echo -e "  ${DIM}Изменений нет — конфиг уже в нужном состоянии.${NC}"
            return 0 ;;
        APPLIED)
            return 0 ;;
        PREFLIGHT_FAILED)
            echo -e "  ${RED}❌ Pre-flight проверка Hysteria 2 отклонила конфиг — служба не затронута${NC}"
            return 1 ;;
        ROLLED_BACK)
            echo -e "  ${RED}❌ Hysteria не запустилась с новым конфигом — выполнен автооткат${NC}"
            echo -e "  ${DIM}Бэкап: ${extra}. Журнал: journalctl -u ${SERVICE} -n 30${NC}"
            return 1 ;;
        *)
            return "${code:-1}" ;;
    esac
}

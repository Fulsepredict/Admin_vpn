#!/bin/bash
# Жизненный цикл панели и конфигурации: установка бандла панели,
# живой атомарный upgrade (с автоподъёмом WARP IPv4-only) и self-update.

install_admin_panel_from_dir() {
    local src_lib_dir="$1" log_target="${2:-/dev/null}" tmp
    install_lib_bundle "$src_lib_dir" "$VPN_LIB_INSTALL_DIR" || return 1
    tmp=$(umask 077 && mktemp) || return 1
    if [[ -n "${VPN_ADMIN_SOURCE_FILE:-}" && -f "$VPN_ADMIN_SOURCE_FILE" ]]; then
        cp "$VPN_ADMIN_SOURCE_FILE" "$tmp"
    elif [[ -f "$(dirname "$src_lib_dir")/vpn-admin.sh" ]]; then
        cp "$(dirname "$src_lib_dir")/vpn-admin.sh" "$tmp"
    elif ! curl -fsSL --connect-timeout 15 "$VPN_ADMIN_URL" -o "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    sed -i 's/\r$//' "$tmp"
    if ! bash -n "$tmp" 2>>"$log_target"; then
        rm -f "$tmp"
        return 1
    fi
    install -m 755 -o root -g root "$tmp" "$VPN_ADMIN_PATH"
    rm -f "$tmp"
}

upgrade_config() {
    header "🛠️ Обновление конфига (QUIC 120s + DoT + порты 5228 + Google/YouTube + SSRF)"
    if [[ ! -f "$CONFIG" ]]; then fail "Конфиг не найден: ${CONFIG}"; pause; return 1; fi
    local version
    version=$(hysteria_version)
    if [[ -n "$version" ]] && ! version_ge "$version" "$MIN_HYSTERIA_VERSION"; then
        fail "Hysteria ${version} старее ${MIN_HYSTERIA_VERSION}. Сначала: vpn-admin update"; pause; return 1
    fi

    local preview changes status=0 migrate_warp=false
    preview=$(umask 077 && mktemp)
    cp "$CONFIG" "$preview"
    changes=$(upgrade_config_file "$preview" "auto") || status=$?
    rm -f "$preview"

    if (( status == 4 )); then
        warn "Smart ACL не настроен (WARP не установлен) — обновлять нечего."; pause; return 1
    elif (( status != 0 )); then
        fail "Не удалось подготовить изменения"; pause; return 1
    fi
    if needs_warp_ipv4_migration; then
        migrate_warp=true
        changes="${changes}"$'\n'"warp-ipv4-migration wg-ipv4/socks5-ipv4"
    fi

    migrate_porthop_nat_rules
    if [[ -z "${changes//[[:space:]]/}" ]]; then
        install_healthcheck >/dev/null 2>&1 || true
        ok "Конфиг уже актуален: QUIC 120s, DoT, sniffing 5228, SSRF и все домены на месте"
        pause; return 0
    fi

    echo -e "  ${BOLD}Будут внесены изменения:${NC}"
    local kind value
    while read -r kind value; do
        [[ -z "$kind" ]] && continue
        echo "    • ${kind} ${value}"
    done <<< "$changes"
    echo ""
    if ! confirm "Применить атомарно (с pre-flight проверкой и автооткатом)?"; then
        echo -e "  ${DIM}Отменено.${NC}"; pause; return 0
    fi

    local target_backend="auto" switched_backend=""
    if [[ "$migrate_warp" == true ]]; then
        if start_wg_ipv4_backend; then
            target_backend="wg-ipv4"
            switched_backend="wg-ipv4"
        elif start_socks5_ipv4_backend; then
            target_backend="preserve"
            switched_backend="socks5-ipv4"
        else
            warn "Автоподъём WARP IPv4-only не удался — применяю обновления конфига без смены бэкенда"
        fi
    fi

    if apply_config_change "upgrade" upgrade_config_file "$target_backend"; then
        if [[ -n "$switched_backend" ]]; then
            finalize_warp_backend_switch "$switched_backend"
        fi
        install_healthcheck || warn "Не удалось обновить healthcheck"
        ok "Конфиг обновлён, Hysteria 2 перезапущена"
        log_action "CONFIG_UPGRADED"
        pause; return 0
    fi
    if [[ "$switched_backend" == "wg-ipv4" ]]; then
        systemctl disable --now "$WARP_WG_SERVICE" >/dev/null 2>&1 || true
    elif [[ "$switched_backend" == "socks5-ipv4" ]]; then
        systemctl disable --now "${WARP_GUARD_SERVICE}.service" >/dev/null 2>&1 || true
        warp-cli --accept-tos proxy port "${WARP_PORT}" >/dev/null 2>&1 || true
    fi
    pause; return 1
}

self_update() {
    header "⬆️ Обновление vpn-admin и модулей lib/"
    local stage f target_files=()
    stage=$(umask 077 && mktemp -d)
    if ! curl -fsSL --connect-timeout 15 "$VPN_ADMIN_URL" -o "${stage}/vpn-admin.sh"; then
        rm -rf "$stage"; fail "Не удалось скачать ${VPN_ADMIN_URL}"; pause; return 1
    fi
    sed -i 's/\r$//' "${stage}/vpn-admin.sh"
    if [[ "$(head -n 1 "${stage}/vpn-admin.sh")" != "#!/bin/bash" ]] || ! bash -n "${stage}/vpn-admin.sh"; then
        rm -rf "$stage"; fail "Скачанный vpn-admin.sh повреждён"; pause; return 1
    fi
    mkdir -p "${stage}/lib"
    if ! curl -fsSL --connect-timeout 15 "${VPN_REPO_RAW_BASE}/lib/constants.sh" -o "${stage}/lib/constants.sh"; then
        rm -rf "$stage"; fail "Не удалось скачать модуль lib/constants.sh"; pause; return 1
    fi
    sed -i 's/\r$//' "${stage}/lib/constants.sh"
    if ! bash -n "${stage}/lib/constants.sh"; then
        rm -rf "$stage"; fail "Модуль lib/constants.sh повреждён"; pause; return 1
    fi
    # Читаем актуальный манифест модулей из свежего constants.sh
    # shellcheck disable=SC1091
    mapfile -t target_files < <(source "${stage}/lib/constants.sh" && printf '%s\n' "${VPN_LIB_FILES[@]}")
    (( ${#target_files[@]} > 0 )) || target_files=("${VPN_LIB_FILES[@]}")
    for f in "${target_files[@]}"; do
        if [[ ! "$f" =~ ^[a-z0-9_]+\.(sh|py)$ ]]; then
            rm -rf "$stage"; fail "Некорректное имя модуля в манифесте: ${f}"; pause; return 1
        fi
        if [[ "$f" != "constants.sh" ]]; then
            if ! curl -fsSL --connect-timeout 15 "${VPN_REPO_RAW_BASE}/lib/${f}" -o "${stage}/lib/${f}"; then
                rm -rf "$stage"; fail "Не удалось скачать модуль lib/${f}"; pause; return 1
            fi
            sed -i 's/\r$//' "${stage}/lib/${f}"
        fi
        if [[ "$f" == *.sh ]] && ! bash -n "${stage}/lib/${f}"; then
            rm -rf "$stage"; fail "Модуль lib/${f} повреждён"; pause; return 1
        elif [[ "$f" == *.py ]] && command -v python3 >/dev/null 2>&1 && ! python3 -m py_compile "${stage}/lib/${f}"; then
            rm -rf "$stage"; fail "Модуль lib/${f} не прошёл py_compile"; pause; return 1
        fi
    done

    install -d -m 755 -o root -g root "$VPN_LIB_INSTALL_DIR"
    for f in "${target_files[@]}"; do
        if [[ "$f" == *.py ]]; then
            install -m 755 -o root -g root "${stage}/lib/${f}" "${VPN_LIB_INSTALL_DIR}/${f}"
        else
            install -m 644 -o root -g root "${stage}/lib/${f}" "${VPN_LIB_INSTALL_DIR}/${f}"
        fi
    done
    install -m 755 -o root -g root "${stage}/vpn-admin.sh" "$VPN_ADMIN_PATH"
    rm -rf "$stage"
    "$VPN_ADMIN_PATH" install-healthcheck || warn "Не удалось обновить healthcheck"
    ok "vpn-admin и модули обновлены. Запусти панель заново."
    log_action "SELF_UPDATED"
    exit 0
}

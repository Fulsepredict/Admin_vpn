#!/bin/bash
# Управление Smart ACL Hysteria 2: SSRF-защита, пакетное добавление/удаление
# доменов, режим маршрутизации Google (direct/warp), рендер и апгрейд конфига.

config_has_base_acl() {
    grep -Eq '^acl:' "$1" \
        && grep -Fq "reject(127.0.0.0/8)" "$1" \
        && grep -Eq '^[[:space:]]+- direct\(all\)[[:space:]]*$' "$1"
}

# Smart WARP ACL активен только при наличии объявленного outbound warp_proxy и секции acl.
config_has_acl() {
    grep -Eq '^[[:space:]]+-[[:space:]]*name:[[:space:]]*warp_proxy[[:space:]]*$' "$1" \
        && grep -Eq '^acl:' "$1" \
        && grep -Eq '^[[:space:]]+- direct\(all\)[[:space:]]*$' "$1"
}

config_has_udp443_reject() { grep -Eq '^[[:space:]]+- reject\(all,[[:space:]]*udp/443\)[[:space:]]*$' "$1"; }
config_has_ru_direct_rules() { grep -Fq "direct(suffix:ru)" "$1" && grep -Fq "direct(suffix:su)" "$1" && grep -Fq "direct(suffix:xn--p1ai)" "$1"; }

config_has_ssrf_rules() {
    local file="$1" cidr
    for cidr in "${SSRF_REJECT_CIDRS[@]}"; do
        grep -Fq "reject(${cidr})" "$file" || return 1
    done
    return 0
}

ssrf_acl_lines() {
    local cidr
    for cidr in "${SSRF_REJECT_CIDRS[@]}"; do
        printf '    - reject(%s)\n' "$cidr"
    done
}

acl_dedupe() {
    local file="$1" tmp
    tmp=$(mktemp)
    awk '
        /^[^[:space:]#]/ { in_acl = ($0 ~ /^acl:/) }
        in_acl {
            line = $0; sub(/^[[:space:]]+/, "", line); sub(/[[:space:]]+$/, "", line)
            if (line ~ /^(- |#)/ && seen[line]++) next
        }
        { print }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

ensure_acl_base_rules() {
    local file="$1" tmp
    config_has_acl "$file" || return 0
    if ! config_has_udp443_reject "$file"; then
        tmp=$(mktemp)
        awk '/^[[:space:]]+inline:[[:space:]]*$/ && !d { print; print "    - reject(all, udp/443)"; d=1; next } { print }' "$file" > "$tmp"
        replace_file_content "$file" "$tmp"
    fi
    if ! config_has_ssrf_rules "$file"; then
        tmp=$(mktemp)
        awk -v rules="$(ssrf_acl_lines)" '/^[[:space:]]+- reject\(all,[[:space:]]*udp\/443\)[[:space:]]*$/ && !d { print; print rules; d=1; next } { print }' "$file" > "$tmp"
        replace_file_content "$file" "$tmp"
    fi
    if ! config_has_ru_direct_rules "$file"; then
        local last_ssrf="${SSRF_REJECT_CIDRS[${#SSRF_REJECT_CIDRS[@]}-1]}"
        tmp=$(mktemp)
        awk -v anchor="- reject(${last_ssrf})" '
            { line = $0; sub(/^[[:space:]]+/, "", line); sub(/[[:space:]]+$/, "", line) }
            !d && line == anchor {
                print; print "    - direct(suffix:ru)\n    - direct(suffix:su)\n    - direct(suffix:xn--p1ai)"
                d = 1; next
            }
            !d && /^[[:space:]]+- (warp_proxy|direct)\(/ {
                print "    - direct(suffix:ru)\n    - direct(suffix:su)\n    - direct(suffix:xn--p1ai)"
                d = 1
            }
            { print }
        ' "$file" > "$tmp"
        replace_file_content "$file" "$tmp"
    fi
}

acl_list_domains() {
    grep -oE 'warp_proxy\(suffix:[^)]+\)' "$1" | sed -E 's/^warp_proxy\(suffix:(.*)\)$/\1/'
}

acl_has_domain() { grep -Fq "warp_proxy(suffix:${2})" "$1"; }
acl_has_domain_configured() {
    grep -Fq "warp_proxy(suffix:${2})" "$1" \
        || grep -Fq "direct(suffix:${2})" "$1" \
        || grep -Fq "${GOOGLE_PROXY_OUTBOUND}(suffix:${2})" "$1"
}

is_google_domain() {
    local target="$1" g
    for g in "${GOOGLE_DOMAINS[@]}"; do
        [[ "$target" == "$g" ]] && return 0
    done
    return 1
}

get_google_mode() {
    local file="$1" dom direct_cnt=0 warp_cnt=0 proxy_cnt=0
    for dom in "${GOOGLE_DOMAINS[@]}"; do
        grep -Fq "direct(suffix:${dom})" "$file" && direct_cnt=$(( direct_cnt + 1 ))
        grep -Fq "warp_proxy(suffix:${dom})" "$file" && warp_cnt=$(( warp_cnt + 1 ))
        grep -Fq "${GOOGLE_PROXY_OUTBOUND}(suffix:${dom})" "$file" && proxy_cnt=$(( proxy_cnt + 1 ))
    done
    if (( proxy_cnt > 0 && direct_cnt == 0 && warp_cnt == 0 )); then
        if config_has_google_proxy_outbound "$file"; then echo "proxy"; else echo "mixed"; fi
    elif (( direct_cnt > 0 && warp_cnt == 0 && proxy_cnt == 0 )); then
        echo "direct"
    elif (( direct_cnt == 0 && proxy_cnt == 0 )); then
        echo "warp"
    else
        echo "mixed"
    fi
}

acl_add_domains_batch() {
    local file="$1"
    shift
    local domains=()
    mapfile -t domains < <(parse_domain_batch "$@") || return 2
    (( ${#domains[@]} > 0 )) || return 2
    config_has_acl "$file" || return 3

    local gmode rules_to_insert="" dom out
    gmode=$(get_google_mode "$file")
    for dom in "${domains[@]}"; do
        out="warp_proxy"
        if is_google_domain "$dom"; then
            if [[ "$gmode" == "direct" ]]; then out="direct"
            elif [[ "$gmode" == "proxy" ]]; then out="$GOOGLE_PROXY_OUTBOUND"
            fi
        fi
        grep -Fq "${out}(suffix:${dom})" "$file" && continue
        rules_to_insert+=$'\n'"    - ${out}(suffix:${dom})"
    done
    rules_to_insert="${rules_to_insert#$'\n'}"
    [[ -z "$rules_to_insert" ]] && return 0

    local tmp
    tmp=$(mktemp)
    awk -v block="$rules_to_insert" '
        !done && /^[[:space:]]+- direct\(all\)[[:space:]]*$/ { print block; done = 1 }
        { print }
        END { if (!done) exit 3 }
    ' "$file" > "$tmp" || { rm -f "$tmp"; return 3; }
    replace_file_content "$file" "$tmp"
}

acl_add_domain() {
    validate_domain "${2:-}" || return 2
    acl_add_domains_batch "$1" "$2"
}

acl_remove_domains_batch() {
    local file="$1"
    shift
    local domains=()
    mapfile -t domains < <(parse_domain_batch "$@") || return 2
    (( ${#domains[@]} > 0 )) || return 2
    config_has_acl "$file" || return 3

    local dom any_present=false targets="|"
    for dom in "${domains[@]}"; do
        if acl_has_domain "$file" "$dom"; then any_present=true; fi
        targets+="- warp_proxy(suffix:${dom})|"
    done
    [[ "$any_present" == true ]] || return 3

    local tmp
    tmp=$(mktemp)
    awk -v targets="$targets" '
        { line = $0; sub(/^[[:space:]]+/, "", line); sub(/[[:space:]]+$/, "", line) }
        index(targets, "|" line "|") > 0 { next }
        { print }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
}

acl_remove_domain() {
    validate_domain "${2:-}" || return 2
    acl_remove_domains_batch "$1" "$2"
}

set_google_mode_in_file() {
    local file="$1" mode="$2" target_outbound tmp gset="|" dom missing=""
    case "$mode" in
        direct) target_outbound="direct" ;;
        warp)   target_outbound="warp_proxy" ;;
        proxy)
            config_has_google_proxy_outbound "$file" || return 3
            target_outbound="$GOOGLE_PROXY_OUTBOUND" ;;
        *)      return 2 ;;
    esac
    config_has_acl "$file" || return 3
    for dom in "${GOOGLE_DOMAINS[@]}"; do
        gset+="${dom}|"
        acl_has_domain_configured "$file" "$dom" || missing+=$'\n'"    - ${target_outbound}(suffix:${dom})"
    done
    missing="${missing#$'\n'}"
    tmp=$(mktemp)
    awk -v gset="$gset" -v out="$target_outbound" -v extra="$missing" -v gp="$GOOGLE_PROXY_OUTBOUND" '
        {
            line = $0; sub(/^[[:space:]]+/, "", line); sub(/[[:space:]]+$/, "", line)
            pat = "^- (warp_proxy|direct|" gp ")\\(suffix:[^)]+\\)$"
            if (match(line, pat)) {
                dom = line; sub("^- (warp_proxy|direct|" gp ")\\(suffix:", "", dom); sub(/\)$/, "", dom)
                if (index(gset, "|" dom "|") > 0) {
                    match($0, /^[[:space:]]+/)
                    print substr($0, 1, RLENGTH) "- " out "(suffix:" dom ")"
                    next
                }
            }
            if (!ins && extra != "" && /^[[:space:]]+- direct\(all\)[[:space:]]*$/) { print extra; ins = 1 }
            print
        }
    ' "$file" > "$tmp"
    replace_file_content "$file" "$tmp"
    ensure_ipv4_direct_outbound "$file"
    acl_dedupe "$file"
}

custom_domains_from_config() {
    local file="$1" domain standard
    [[ -f "$file" ]] || return 0
    while IFS= read -r domain; do
        validate_domain "$domain" || continue
        for standard in "${RECOMMENDED_WARP_DOMAINS[@]}"; do
            [[ "$domain" == "$standard" ]] && continue 2
        done
        printf '%s\n' "$domain"
    done < <(acl_list_domains "$file" | awk '!seen[$0]++')
}

render_config() {
    local password="$1" warp_enabled="$2"
    shift 2
    local extra_domains=("$@")
    local backend google_mode="${PRESERVE_GOOGLE_MODE:-warp}"
    backend=$(resolve_warp_backend)

    printf 'listen: :%s\n\ntls:\n  cert: %s\n  key: %s\n\nauth:\n  type: password\n  password: %s\n\n' \
        "$LISTEN_PORT" "$HYSTERIA_CERT" "$HYSTERIA_KEY" "$password"
    if [[ -n "${OBFS_PASSWORD:-}" ]]; then
        obfs_block "$OBFS_PASSWORD"
        printf '\n'
    fi
    quic_block
    printf '\n'
    resolver_block
    printf '\nmasquerade:\n  type: proxy\n  proxy:\n    url: %s\n    rewriteHost: true\n' "$MASQUERADE_URL"

    if [[ "$warp_enabled" == true ]]; then
        printf '\n'
        sniff_block
        printf '\noutbounds:\n'
        if [[ "$backend" == "wg-ipv4" ]]; then
            printf '  - name: warp_proxy\n    type: direct\n    direct:\n      mode: 4\n      bindDevice: %s\n      fastOpen: false\n' "$WARP_WG_IFACE"
        else
            printf '  - name: warp_proxy\n    type: socks5\n    socks5:\n      addr: 127.0.0.1:%s\n' "$WARP_SOCKS_PORT"
        fi
        printf '  - name: direct\n    type: direct\n    direct:\n      mode: 4\n\nacl:\n  inline:\n    - reject(all, udp/443)\n'
        ssrf_acl_lines
        printf '    - direct(suffix:ru)\n    - direct(suffix:su)\n    - direct(suffix:xn--p1ai)\n'
        local domain out
        for domain in "${RECOMMENDED_WARP_DOMAINS[@]}"; do
            out="warp_proxy"
            if [[ "$google_mode" == "direct" ]] && is_google_domain "$domain"; then out="direct"; fi
            printf '    - %s(suffix:%s)\n' "$out" "$domain"
        done
        for domain in "${extra_domains[@]}"; do
            validate_domain "$domain" || continue
            printf '    - warp_proxy(suffix:%s)\n' "$domain"
        done
        printf '    - direct(all)\n'
    else
        printf '\noutbounds:\n  - name: direct\n    type: direct\n    direct:\n      mode: 4\n\nacl:\n  inline:\n'
        ssrf_acl_lines
        printf '    - direct(all)\n'
    fi
}

upgrade_config_file() {
    local file="$1" target_backend="${2:-preserve}" domain
    if ! config_has_acl "$file"; then echo "no-acl"; return 4; fi
    local current_google_mode
    current_google_mode=$(get_google_mode "$file")

    if ! config_has_quic_tuning "$file"; then ensure_quic_tuning "$file"; echo "quic-tuned"; fi
    if ! config_has_resolver "$file"; then ensure_resolver_block "$file"; echo "resolver-added"; fi
    if ! config_has_sniff "$file"; then
        add_sniff_block "$file"; echo "sniff-added"
    else
        if ! sniff_is_enabled "$file"; then enable_sniff "$file"; echo "sniff-enabled"; fi
        if ! sniff_rewrite_is_enabled "$file"; then enable_sniff_rewrite "$file"; echo "sniff-rewrite-enabled"; fi
        if ! sniff_ports_are_complete "$file"; then ensure_sniff_ports "$file"; echo "sniff-ports-updated"; fi
    fi
    if ! config_has_ipv4_direct_outbound "$file"; then ensure_ipv4_direct_outbound "$file"; echo "direct-ipv4-added"; fi
    if [[ "$target_backend" == "wg-ipv4" ]] || [[ "$target_backend" == "auto" && "$(resolve_warp_backend)" == "wg-ipv4" ]]; then
        if ! grep -Eq "^[[:space:]]+bindDevice:[[:space:]]*${WARP_WG_IFACE}([[:space:]]|$)" "$file"; then
            set_warp_outbound_in_file "$file" "wg-ipv4" && echo "warp-backend-wg-ipv4"
        fi
    fi
    local need_udp443=false need_ssrf=false need_ru=false
    config_has_udp443_reject "$file" || need_udp443=true
    config_has_ssrf_rules "$file" || need_ssrf=true
    config_has_ru_direct_rules "$file" || need_ru=true
    if [[ "$need_udp443" == true || "$need_ssrf" == true || "$need_ru" == true ]]; then
        ensure_acl_base_rules "$file"
        [[ "$need_udp443" == true ]] && echo "udp443-reject-added"
        [[ "$need_ssrf" == true ]] && echo "ssrf-reject-added"
        [[ "$need_ru" == true ]] && echo "ru-direct-added"
    fi

    local missing_batch=()
    for domain in "${RECOMMENDED_WARP_DOMAINS[@]}"; do
        if ! acl_has_domain_configured "$file" "$domain"; then
            missing_batch+=("$domain")
            echo "domain-added ${domain}"
        fi
    done
    if (( ${#missing_batch[@]} > 0 )); then
        acl_add_domains_batch "$file" "${missing_batch[@]}" || return 1
    fi

    local before after
    before=$(wc -l < "$file")
    acl_dedupe "$file"
    after=$(wc -l < "$file")
    (( before != after )) && echo "duplicates-removed $(( before - after ))"

    if [[ "$current_google_mode" == "direct" ]]; then
        set_google_mode_in_file "$file" "direct"
    elif [[ "$current_google_mode" == "proxy" ]]; then
        set_google_mode_in_file "$file" "proxy"
    elif [[ "$current_google_mode" == "mixed" ]]; then
        if config_has_google_proxy_outbound "$file" && grep -Fq "${GOOGLE_PROXY_OUTBOUND}(suffix:" "$file"; then
            set_google_mode_in_file "$file" "proxy"
        else
            set_google_mode_in_file "$file" "warp"
        fi
        echo "google-split-brain-fixed"
    fi
    return 0
}

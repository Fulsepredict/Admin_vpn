#!/bin/bash
# Выделенный резидентский SOCKS5-контур google_us (SX.ORG US Sticky) для всех
# доменов GOOGLE_DOMAINS: парсинг без утечки в ps aux, live pre-check через curl -K -
# и атомарная запись внутри защищённого каталога конфига с правами 0640 (без /tmp).

config_has_google_proxy_outbound() {
    local file="$1"
    [[ -f "$file" ]] || return 1
    awk -v target="$GOOGLE_PROXY_OUTBOUND" '
        /^[^[:space:]#]/ { in_out = ($0 ~ /^outbounds:/) }
        in_out && /^[[:space:]]+-[[:space:]]*name:/ {
            line = $0; sub(/^[[:space:]]+-[[:space:]]*name:[[:space:]]*/, "", line)
            sub(/[[:space:]]+$/, "", line); gsub(/^["\047]|["\047]$/, "", line)
            g = (line == target); next
        }
        in_out && g && /^[[:space:]]+type:[[:space:]]*socks5([[:space:]]|$)/ { t = 1 }
        in_out && g && /^[[:space:]]+addr:[[:space:]]*[^[:space:]]+/ { a = 1 }
        END { exit !(t && a) }
    ' "$file"
}

# Возвращает публичный Host:Port из google_us (без логина и пароля — безопасно для UI/логов).
get_google_proxy_addr() {
    local file="$1"
    [[ -f "$file" ]] || return 0
    awk -v target="$GOOGLE_PROXY_OUTBOUND" '
        /^[^[:space:]#]/ { in_out = ($0 ~ /^outbounds:/) }
        in_out && /^[[:space:]]+-[[:space:]]*name:/ {
            line = $0; sub(/^[[:space:]]+-[[:space:]]*name:[[:space:]]*/, "", line)
            sub(/[[:space:]]+$/, "", line); gsub(/^["\047]|["\047]$/, "", line)
            g = (line == target); next
        }
        in_out && g && /^[[:space:]]+addr:/ {
            sub(/^[[:space:]]+addr:[[:space:]]*/, "")
            sub(/[[:space:]]+$/, "")
            gsub(/^["\047]|["\047]$/, "")
            print; exit
        }
    ' "$file"
}

# Извлекает 3 строки (addr, username, password) из outbound google_us в stdout.
_extract_google_proxy_creds() {
    local file="$1"
    [[ -f "$file" ]] || return 1
    CFG_IN="$file" OUT_NAME="$GOOGLE_PROXY_OUTBOUND" run_python3 -c '
import json, os, re, sys
out_name = os.environ["OUT_NAME"]
in_out = g = False
vals = {}
for line in open(os.environ["CFG_IN"], "r", encoding="utf-8").read().splitlines():
    if re.match(r"^[^\s#]", line):
        in_out = bool(re.match(r"^outbounds:\s*$", line)); g = False
    elif in_out and re.match(r"^\s*-\s*name:\s*", line):
        m = re.match(r"^\s*-\s*name:\s*(\S+)\s*$", line)
        g = (m is not None and m.group(1).strip("\"\x27") == out_name)
    elif in_out and g:
        for k in ("addr", "username", "password"):
            m = re.match(rf"^\s+{k}:\s*(.+?)\s*$", line)
            if m:
                raw = m.group(1)
                vals[k] = json.loads(raw) if (raw.startswith("\"") and raw.endswith("\"")) else raw.strip("\x27")
if not all(vals.get(k) for k in ("addr", "username", "password")):
    sys.exit(1)
print(vals["addr"]); print(vals["username"]); print(vals["password"])
'
}

get_google_proxy_masked_user() {
    local file="$1" creds user=""
    creds=$(_extract_google_proxy_creds "$file" 2>/dev/null) || return 0
    user=$(sed -n '2p' <<< "$creds")
    unset creds
    if (( ${#user} > 6 )); then printf '%s***\n' "${user:0:6}"
    elif [[ -n "$user" ]]; then printf '***\n'; fi
}

# Разбирает строку или 3 строки из stdin (IP:Port:Login:Pass, socks5://Login:Pass@IP:Port,
# либо 3 строки Host:Port / Login / Pass). Выводит 4 строки: addr, user, pass, __END__.
parse_socks5_spec() {
    run_python3 -c '
import re, sys, urllib.parse

lines = [ln.rstrip("\r") for ln in sys.stdin.read().splitlines()]
while lines and not lines[-1].strip():
    lines.pop()
if not lines:
    sys.exit(2)
if len(lines) >= 3:
    addr, user, pw = lines[0].strip(), lines[1].strip(), lines[2]
else:
    raw = lines[0].strip()
    is_url = False
    for prefix in ("socks5h://", "socks5://"):
        if raw.lower().startswith(prefix):
            raw = raw[len(prefix):]; is_url = True; break
    addr = user = pw = ""
    if "@" in raw:
        creds, _, addr = raw.rpartition("@")
        user, sep, pw = creds.partition(":")
        if not sep:
            sys.exit(2)
        if is_url:
            user = urllib.parse.unquote(user); pw = urllib.parse.unquote(pw)
    else:
        m = re.match(r"^([A-Za-z0-9._-]+:[0-9]{1,5}):([^:\s]+):(.+)$", raw)
        if m:
            addr, user, pw = m.group(1), m.group(2), m.group(3)
        else:
            addr = raw
if any(ord(c) < 32 or ord(c) == 127 for c in addr + user + pw):
    sys.exit(2)
print(addr.strip()); print(user.strip()); print(pw); print("__END__")
'
}

validate_socks5_tuple() {
    run_python3 -c '
import re, sys
lines = sys.stdin.read().splitlines()
if len(lines) < 3:
    sys.exit(2)
addr, user, pw = lines[0], lines[1], lines[2]
if any(ord(c) < 32 or ord(c) == 127 for c in addr + user + pw):
    sys.exit(2)
m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*):([0-9]{1,5})$", addr)
if not m or not (1 <= int(m.group(2)) <= 65535):
    sys.exit(2)
if not user or ":" in user or len(user.encode("utf-8")) > 255:
    sys.exit(2)
if not pw or len(pw.encode("utf-8")) > 255:
    sys.exit(2)
'
}

# Проверяет живой SOCKS5 прокси через curl -K - (секреты только в stdin, никогда в ps aux).
verify_google_proxy_live() {
    local creds trace_out exit_ip loc api_out
    creds=$(cat)
    validate_socks5_tuple <<< "$creds" || return 2

    _curl_socks5_stdin() {
        TARGET_URL="$1" run_python3 -c '
import os, sys
addr, user, pw = sys.stdin.read().splitlines()[:3]
esc = lambda s: s.replace("\\", "\\\\").replace("\"", "\\\"")
e_addr = esc(addr)
e_auth = esc(user + ":" + pw)
e_url = esc(os.environ["TARGET_URL"])
print(f"proxy = \"socks5h://{e_addr}\"")
print(f"proxy-user = \"{e_auth}\"")
print(f"url = \"{e_url}\"")
' <<< "$creds" | curl -4 -sS --connect-timeout 10 --max-time 15 -K - 2>/dev/null
    }

    trace_out=$(_curl_socks5_stdin "$GOOGLE_PROXY_TRACE_URL") || { echo "Прокси не ответил по SOCKS5" >&2; return 3; }
    exit_ip=$(awk -F= '$1 == "ip" { print $2 }' <<< "$trace_out")
    loc=$(awk -F= '$1 == "loc" { print $2 }' <<< "$trace_out")
    if [[ ! "$exit_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "Некорректный IPv4 прокси: ${exit_ip:-нет ответа}" >&2; return 4
    fi
    if [[ -n "$GOOGLE_PROXY_EXPECTED_LOC" && "$loc" != "$GOOGLE_PROXY_EXPECTED_LOC" ]]; then
        echo "Геолокация прокси loc=${loc:-?} (нужен ${GOOGLE_PROXY_EXPECTED_LOC})" >&2; return 4
    fi
    api_out=$(_curl_socks5_stdin "$GOOGLE_PROXY_API_CHECK_URL") || { echo "Нет доступа к Google API через прокси" >&2; return 5; }
    if grep -Fq "User location is not supported" <<< "$api_out"; then
        echo "Google ESF отклонил IP ${exit_ip} (User location is not supported)" >&2; return 6
    fi
    if ! grep -Fq "API key not valid" <<< "$api_out"; then
        echo "Неожиданный ответ Google API через прокси" >&2; return 6
    fi
    printf '%s|%s\n' "$exit_ip" "$loc"
}

# Атомарно прописывает outbound google_us из secret_file (0600) и переводит GOOGLE_DOMAINS на него.
_apply_google_proxy_from_secret_file() {
    local file="$1" secret_file="$2" creds tmp
    [[ -f "$secret_file" ]] || return 2
    creds=$(cat "$secret_file")
    rm -f "$secret_file"
    validate_socks5_tuple <<< "$creds" || return 2
    config_has_acl "$file" || return 3

    tmp=$(umask 077 && mktemp "$(dirname "$file")/.gproxy_cfg.XXXXXX") || return 1
    if ! CFG_IN="$file" CFG_OUT="$tmp" OUT_NAME="$GOOGLE_PROXY_OUTBOUND" \
        GOOGLE_DOMAINS_STR="${GOOGLE_DOMAINS[*]}" run_python3 -c '
import json, os, re, sys
addr, user, pw = sys.stdin.read().splitlines()[:3]
out_name = os.environ["OUT_NAME"]
g_list = [d for d in os.environ["GOOGLE_DOMAINS_STR"].split() if d]
g_set = set(g_list)
lines = open(os.environ["CFG_IN"], "r", encoding="utf-8").read().splitlines()
block = [f"  - name: {out_name}", "    type: socks5", "    socks5:",
         f"      addr: {json.dumps(addr)}", f"      username: {json.dumps(user)}", f"      password: {json.dumps(pw)}"]

cleaned, in_out, skip = [], False, False
for ln in lines:
    if re.match(r"^[^\s#]", ln):
        in_out, skip = bool(re.match(r"^outbounds:\s*$", ln)), False
    elif in_out and re.match(r"^\s*-\s*name:\s*", ln):
        m = re.match(r"^\s*-\s*name:\s*(\S+)\s*$", ln)
        skip = (m is not None and m.group(1).strip("\"\x27") == out_name)
    if not skip:
        cleaned.append(ln)

with_out, in_out, ins = [], False, False
for ln in cleaned:
    if re.match(r"^[^\s#]", ln):
        if in_out and not ins:
            with_out.extend(block); ins = True
        in_out = bool(re.match(r"^outbounds:\s*$", ln))
    if in_out and not ins and re.match(r"^\s*-\s*name:\s*direct\s*$", ln):
        with_out.extend(block); ins = True
    with_out.append(ln)
if in_out and not ins:
    with_out.extend(block); ins = True
if not ins:
    sys.exit(3)

seen_g, seen_rules, final, in_acl = set(), set(), [], False
rule_re = re.compile(r"^(\s*)-\s*([A-Za-z0-9_-]+)\(suffix:([^)\s]+)\)\s*$")
for ln in with_out:
    if re.match(r"^[^\s#]", ln):
        in_acl = bool(re.match(r"^acl:\s*$", ln))
    if in_acl:
        m = rule_re.match(ln)
        if m and m.group(3) in g_set:
            seen_g.add(m.group(3)); ln = f"{m.group(1)}- {out_name}(suffix:{m.group(3)})"
        st = ln.strip()
        if st.startswith("- ") and st != "- direct(all)":
            if st in seen_rules: continue
            seen_rules.add(st)
        if st == "- direct(all)":
            for dom in g_list:
                if dom not in seen_g:
                    r = f"- {out_name}(suffix:{dom})"
                    if r not in seen_rules:
                        final.append(f"    {r}"); seen_rules.add(r); seen_g.add(dom)
            if st in seen_rules: continue
            seen_rules.add(st)
    final.append(ln)
if len(seen_g) != len(g_set):
    sys.exit(3)
open(os.environ["CFG_OUT"], "w", encoding="utf-8", newline="\n").write("\n".join(final) + "\n")
' <<< "$creds"; then
        rm -f "$tmp"; return 3
    fi
    replace_file_content "$file" "$tmp"
    chmod 640 "$file" 2>/dev/null || true
}

remove_google_proxy_in_file() {
    local file="$1" tmp
    config_has_acl "$file" || return 3
    set_google_mode_in_file "$file" "warp" || return $?
    tmp=$(umask 077 && mktemp "$(dirname "$file")/.gproxy_rm.XXXXXX") || return 1
    if ! CFG_IN="$file" CFG_OUT="$tmp" OUT_NAME="$GOOGLE_PROXY_OUTBOUND" run_python3 -c '
import os, re
out_name = os.environ["OUT_NAME"]
out, in_out, skip = [], False, False
for ln in open(os.environ["CFG_IN"], "r", encoding="utf-8").read().splitlines():
    if re.match(r"^[^\s#]", ln):
        in_out, skip = bool(re.match(r"^outbounds:\s*$", ln)), False
    elif in_out and re.match(r"^\s*-\s*name:\s*", ln):
        m = re.match(r"^\s*-\s*name:\s*(\S+)\s*$", ln)
        skip = (m is not None and m.group(1).strip("\"\x27") == out_name)
    if not skip:
        out.append(ln)
open(os.environ["CFG_OUT"], "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
'; then
        rm -f "$tmp"; return 3
    fi
    replace_file_content "$file" "$tmp"
}

preserve_google_proxy_across_render() {
    local old_cfg="$1" new_cfg="$2" restore_mode="$3" secret_tmp sec_dir rc=0
    [[ -f "$old_cfg" ]] && config_has_google_proxy_outbound "$old_cfg" || return 0
    sec_dir="$(dirname "$new_cfg")"
    secret_tmp=$(umask 077 && mktemp "${sec_dir}/.gproxy_pres.XXXXXX") || return 1
    if ! _extract_google_proxy_creds "$old_cfg" > "$secret_tmp"; then
        rm -f "$secret_tmp"; return 1
    fi
    _apply_google_proxy_from_secret_file "$new_cfg" "$secret_tmp" || rc=$?
    rm -f "$secret_tmp"
    if (( rc == 0 )) && [[ "$restore_mode" != "proxy" ]]; then
        set_google_mode_in_file "$new_cfg" "$restore_mode" || rc=$?
    fi
    return "$rc"
}

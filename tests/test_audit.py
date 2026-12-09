"""
Аудит и юнит-тесты Admin_vpn.

Почему именно так: скрипты нельзя «просто запустить» на компьютере разработчика,
потому что они меняют систему (ставят пакеты, трогают файрвол). Поэтому оба
скрипта устроены так, что при подключении через `source` функции загружаются,
но main() не выполняется. Тесты вызывают НАСТОЯЩИЕ функции из скриптов
на временных файлах и проверяют результат, в том числе YAML через PyYAML.

Полная проверка на реальной Ubuntu (установка, туннель, WARP, sniffing)
выполняется в tests/integration.sh в GitHub Actions.

Запуск:  python tests/test_audit.py
Нужно:   Python 3.8+, PyYAML, bash (на Windows — Git Bash), shellcheck.
Переменные окружения (необязательно): BASH_BIN, SHELLCHECK_BIN.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
SETUP = "setup.sh"
ADMIN = "vpn-admin.sh"
INSTALL = "install.sh"
SCRIPTS = [SETUP, ADMIN, INSTALL]
ADMIN_URL = "https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main/vpn-admin.sh"

# Конфиг в том виде, в каком его создавала ПРОШЛАЯ версия setup.sh, плюс
# реальные «наслоения» с живого сервера: продублированный блок Meta и
# вручную добавленный googleapis.com. Именно такой конфиг должен чинить upgrade.
LEGACY_CONFIG = """listen: :443

tls:
  cert: /etc/hysteria/server.crt
  key: /etc/hysteria/server.key

auth:
  type: password
  password: OldPassword123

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
    # --- Instagram & Meta Ecosystem (Zero-Detect для Reels/алгоритмов) ---
    - warp_proxy(suffix:instagram.com)
    - warp_proxy(suffix:cdninstagram.com)
    - warp_proxy(suffix:ig.me)
    - warp_proxy(suffix:facebook.com)
    - warp_proxy(suffix:fbcdn.net)
    - warp_proxy(suffix:fbsbx.com)
    - warp_proxy(suffix:meta.com)
    - warp_proxy(suffix:threads.net)
    # --- Instagram & Meta Ecosystem (Zero-Detect для Reels/алгоритмов) ---
    - warp_proxy(suffix:instagram.com)
    - warp_proxy(suffix:cdninstagram.com)
    - warp_proxy(suffix:ig.me)
    - warp_proxy(suffix:facebook.com)
    - warp_proxy(suffix:fbcdn.net)
    - warp_proxy(suffix:fbsbx.com)
    - warp_proxy(suffix:meta.com)
    - warp_proxy(suffix:threads.net)
    # --- OpenAI / ChatGPT ---
    - warp_proxy(suffix:openai.com)
    - warp_proxy(suffix:chatgpt.com)
    - warp_proxy(suffix:oaistatic.com)
    - warp_proxy(suffix:oaiusercontent.com)
    # --- Anthropic / Claude ---
    - warp_proxy(suffix:anthropic.com)
    - warp_proxy(suffix:claude.ai)
    # --- Google & ReCaptcha (без светофоров и гидрантов) ---
    - warp_proxy(suffix:google.com)
    - warp_proxy(suffix:gstatic.com)
    - warp_proxy(suffix:recaptcha.net)
    # --- Стриминги ---
    - warp_proxy(suffix:netflix.com)
    - warp_proxy(suffix:netflix.net)
    - warp_proxy(suffix:nflxvideo.net)
    - warp_proxy(suffix:spotify.com)
    - warp_proxy(suffix:googleapis.com)
    # --- Весь остальной трафик (YouTube и др.) напрямую ---
    - direct(all)
"""

# Конфиг, где строка "password:" встречается ещё и в outbound (socks5 с авторизацией).
# Старый sed менял бы оба пароля — новая функция должна менять только auth.
CONFIG_WITH_SECOND_PASSWORD = LEGACY_CONFIG.replace(
    "      addr: 127.0.0.1:40000\n",
    "      addr: 127.0.0.1:40000\n      username: proxyuser\n      password: SocksSecret999\n",
)


# ------------------------------------------------------------
# Инфраструктура
# ------------------------------------------------------------

def find_bash():
    env = os.environ.get("BASH_BIN")
    if env:
        return env
    if os.name == "nt":
        # Не используем C:\Windows\System32\bash.exe — это WSL, его может не быть
        for candidate in (r"C:\Program Files\Git\bin\bash.exe",
                          r"C:\Program Files (x86)\Git\bin\bash.exe"):
            if os.path.exists(candidate):
                return candidate
        raise RuntimeError("Не найден Git Bash. Укажи путь в BASH_BIN.")
    found = shutil.which("bash")
    if not found:
        raise RuntimeError("bash не найден")
    return found


def find_shellcheck():
    return os.environ.get("SHELLCHECK_BIN") or shutil.which("shellcheck")


BASH = find_bash()


def to_bash_path(path):
    """Путь, понятный и Linux bash, и Git Bash на Windows."""
    return Path(path).as_posix()


def to_bash_path_for_path_var(path):
    """Путь каталога для подстановки в PATH="$MOCK_BIN:$PATH" внутри Git Bash."""
    posix = to_bash_path(path)
    if os.name == "nt" and len(posix) >= 2 and posix[1] == ":":
        return "/" + posix[0].lower() + posix[2:]
    return posix


def bash(script, source=ADMIN, env=None, check=True):
    """Выполнить фрагмент bash после `source <скрипт>`. Возвращает CompletedProcess."""
    full_env = dict(os.environ)
    full_env.update({"LC_ALL": "C.UTF-8"} if os.name != "nt" else {})
    if env:
        full_env.update(env)
    prelude = f"source ./{source} >/dev/null 2>&1 || true\n" if source else ""
    proc = subprocess.run(
        [BASH, "-c", prelude + script],
        cwd=REPO, env=full_env, capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"bash завершился с кодом {proc.returncode}\n--- stdout ---\n{proc.stdout}"
            f"\n--- stderr ---\n{proc.stderr}"
        )
    return proc


class TempConfig:
    """Временный файл конфига, удаляется после теста."""

    def __init__(self, content):
        fd, self.path = tempfile.mkstemp(suffix=".yaml")
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        os.remove(self.path)

    @property
    def bash_path(self):
        return to_bash_path(self.path)

    def read(self):
        with open(self.path, encoding="utf-8") as handle:
            return handle.read()

    def yaml(self):
        return yaml.safe_load(self.read())


def acl_rules(parsed):
    return parsed["acl"]["inline"]


def warp_domains_from_rules(rules):
    prefix = "warp_proxy(suffix:"
    return [r[len(prefix):-1] for r in rules if r.startswith(prefix)]


def bash_array(name, source):
    out = bash(f'printf "%s\\n" "${{{name}[@]}}"', source=source).stdout
    return [line for line in out.splitlines() if line]


def read_text(name):
    return (REPO / name).read_text(encoding="utf-8")


# ------------------------------------------------------------
# Тесты
# ------------------------------------------------------------

TESTS = []


def test(func):
    TESTS.append(func)
    return func


@test
def files_use_lf_line_endings():
    files = SCRIPTS + ["README.md", "tests/test_audit.py", "tests/integration.sh",
                       ".github/workflows/ci.yml"]
    for name in files:
        data = (REPO / name).read_bytes()
        assert b"\r\n" not in data, f"{name}: Windows-переводы строк (CRLF)"


@test
def scripts_have_bash_shebang_and_valid_syntax():
    for name in SCRIPTS + ["tests/integration.sh"]:
        first_line = read_text(name).splitlines()[0]
        assert first_line == "#!/bin/bash", f"{name}: неверный шебанг {first_line!r}"
        bash(f"bash -n ./{name}", source=None)


@test
def shellcheck_reports_no_findings():
    shellcheck = find_shellcheck()
    assert shellcheck, "shellcheck не найден (укажи SHELLCHECK_BIN)"
    proc = subprocess.run([shellcheck, "-x", "-S", "style", *SCRIPTS, "tests/integration.sh"],
                          cwd=REPO, capture_output=True, text=True, encoding="utf-8", errors="replace")
    assert proc.returncode == 0, f"shellcheck нашёл проблемы:\n{proc.stdout}{proc.stderr}"


@test
def sourcing_scripts_does_not_run_main():
    # Если бы main() запускался при source, тесты начали бы ставить пакеты
    for name in (SETUP, ADMIN):
        proc = bash("echo SOURCED_OK", source=name)
        assert proc.stdout.strip().endswith("SOURCED_OK"), f"{name}: source выполнил лишний код"
        assert "Запусти от root" not in proc.stdout + proc.stderr, f"{name}: main() сработал при source"


@test
def warp_domain_lists_match_between_scripts():
    setup_domains = bash_array("WARP_DOMAINS", SETUP)
    admin_domains = bash_array("RECOMMENDED_WARP_DOMAINS", ADMIN)
    setup_google = bash_array("GOOGLE_DOMAINS", SETUP)
    admin_google = bash_array("GOOGLE_DOMAINS", ADMIN)
    assert setup_domains == admin_domains, "Списки доменов в setup.sh и vpn-admin.sh расходятся"
    assert setup_google == admin_google, "GOOGLE_DOMAINS в setup.sh и vpn-admin.sh расходятся"
    assert len(setup_domains) == len(set(setup_domains)), "В списке доменов есть повторы"
    for required in ("instagram.com", "googleapis.com", "googleusercontent.com", "claude.com",
                     "chatgpt.com", "threads.com", "antigravity.google", "deepmind.google",
                     "pki.goog", "gvt1.com", "1e100.net"):
        assert required in setup_domains, f"Нет обязательного домена {required}"


@test
def rendered_config_with_warp_is_valid_and_complete():
    out = bash('render_config "TestPass_123" true', source=SETUP).stdout
    parsed = yaml.safe_load(out)
    assert parsed["listen"] == ":443"
    assert parsed["auth"] == {"type": "password", "password": "TestPass_123"}
    assert parsed["tls"]["cert"] == "/etc/hysteria/server.crt"
    assert parsed["masquerade"]["proxy"]["url"] == "https://www.bing.com"
    # 5G / Mobile QUIC тюнинг: отключение Brutal и защита от MTU blackhole
    assert parsed["ignoreClientBandwidth"] is True
    assert parsed["quic"]["disablePathMTUDiscovery"] is True
    assert str(parsed["quic"]["maxIdleTimeout"]) == "60s"
    # Sniffing + rewriteDomain для TUN-клиентов
    assert parsed["sniff"]["enable"] is True
    assert parsed["sniff"]["rewriteDomain"] is True
    assert str(parsed["sniff"]["udpPorts"]) == "443"
    assert parsed["outbounds"][0] == {"name": "warp_proxy", "type": "socks5",
                                      "socks5": {"addr": "127.0.0.1:40000"}}
    assert parsed["outbounds"][1] == {"name": "direct", "type": "direct",
                                      "direct": {"mode": 4}}
    rules = acl_rules(parsed)
    assert rules[0] == "reject(all, udp/443)", "Первым правилом должен быть запрет внешнего QUIC udp/443"
    assert "direct(suffix:ru)" in rules and "direct(suffix:xn--p1ai)" in rules
    assert rules[-1] == "direct(all)", "direct(all) должен быть последним правилом"
    assert len(rules) == len(set(rules)), "В ACL есть дубли"
    assert warp_domains_from_rules(rules) == bash_array("WARP_DOMAINS", SETUP)


@test
def rendered_config_without_warp_has_no_acl():
    parsed = yaml.safe_load(bash('render_config "TestPass_123" false', source=SETUP).stdout)
    assert "acl" not in parsed and "sniff" not in parsed
    assert parsed["outbounds"] == [{"name": "direct", "type": "direct", "direct": {"mode": 4}}]
    assert parsed["auth"]["password"] == "TestPass_123"
    assert parsed["ignoreClientBandwidth"] is True
    assert parsed["quic"]["disablePathMTUDiscovery"] is True


@test
def sniff_and_quic_blocks_identical_in_both_scripts():
    for fn in ("sniff_block", "quic_block"):
        a = bash(fn, source=SETUP).stdout
        b = bash(fn, source=ADMIN).stdout
        assert a == b, f"{fn} отличается в setup.sh и vpn-admin.sh"


@test
def links_identical_in_both_scripts_and_well_formed():
    call = 'build_links "203.0.113.7" "Pass_word-123" "ab12cd"'
    a = bash(call, source=SETUP).stdout
    b = bash(call, source=ADMIN).stdout
    assert a == b, "build_links в setup.sh и vpn-admin.sh дают разный результат"
    links = dict(line.split("\t", 1) for line in a.strip().splitlines())
    assert set(links) == {"porthop", "standard", "nopin", "official"}
    assert links["porthop"] == ("hy2://Pass_word-123@203.0.113.7:443?insecure=1&sni=bing.com&alpn=h3"
                                "&pinSHA256=ab12cd&mport=443,20000-50000#Hysteria2-PortHop")
    assert links["standard"] == ("hy2://Pass_word-123@203.0.113.7:443?insecure=1&sni=bing.com&alpn=h3"
                                 "&pinSHA256=ab12cd#Hysteria2")
    assert "pinSHA256" not in links["nopin"] and "sni=bing.com" in links["nopin"]
    assert links["nopin"].endswith("#Hysteria2-PortHop-UNSAFE-NoPin")
    assert links["official"].startswith("hysteria2://Pass_word-123@203.0.113.7:443,20000-50000/?insecure=1&sni=bing.com")


@test
def links_without_pin_have_no_empty_parameter():
    out = bash('build_links "203.0.113.7" "Pass_word-123" ""', source=ADMIN).stdout
    assert "pinSHA256" not in out
    assert "sni=bing.com" in out


@test
def cert_pin_matches_openssl_fingerprint():
    tmp = tempfile.mkdtemp()
    try:
        key, crt = to_bash_path(Path(tmp) / "k.pem"), to_bash_path(Path(tmp) / "c.pem")
        script = (
            f'openssl ecparam -genkey -name prime256v1 -out "{key}" 2>/dev/null && '
            f'MSYS_NO_PATHCONV=1 openssl req -new -x509 -days 1 -key "{key}" -out "{crt}" -subj "/CN=bing.com" 2>/dev/null && '
            f'echo "PIN=$(cert_pin "{crt}")" && '
            f'openssl x509 -noout -fingerprint -sha256 -in "{crt}"'
        )
        out = bash(script).stdout
        pin = next(line[4:] for line in out.splitlines() if line.startswith("PIN="))
        raw = out.strip().splitlines()[-1].split("=", 1)[1]
        assert pin == raw.replace(":", "").lower()
        assert len(pin) == 64 and all(c in "0123456789abcdef" for c in pin)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def password_validation_rejects_unsafe_input():
    good = ["Abcdefgh", "Pass_word-123", "a" * 64]
    bad = ["short", "a" * 65, "with/slash1", "amp&ersand1", "back\\slash1", "space here1",
           "quote'quote1", 'dq"quote12', "пароль12345", "semi;colon1", "$(reboot)xx", ""]
    for value in good:
        assert bash('validate_password "$V"', env={"V": value}, check=False).returncode == 0, f"отклонён: {value!r}"
    for value in bad:
        assert bash('validate_password "$V"', env={"V": value}, check=False).returncode != 0, f"принят: {value!r}"


@test
def domain_validation_rejects_bad_input():
    good = ["example.com", "sub.example.co.uk", "x-y.io", "tiktok.com", "antigravity.google", "pki.goog"]
    bad = ["", "com", "-bad.com", "bad-.com", "no_underscore.com", "UPPER.COM", "spa ce.com",
           "a..b.com", "domain", "evil.com)\n- direct(all", "1.2.3.4", "пример.рф"]
    # validate_domain есть в обоих скриптах — они должны вести себя одинаково
    for source in (SETUP, ADMIN):
        for value in good:
            rc = bash('validate_domain "$V"', source=source, env={"V": value}, check=False).returncode
            assert rc == 0, f"{source}: отклонён {value!r}"
        for value in bad:
            rc = bash('validate_domain "$V"', source=source, env={"V": value}, check=False).returncode
            assert rc != 0, f"{source}: принят {value!r}"


@test
def password_change_touches_only_auth_section():
    with TempConfig(CONFIG_WITH_SECOND_PASSWORD) as cfg:
        bash('set_auth_password "$CFG" "BrandNew_Pass9"', env={"CFG": cfg.bash_path})
        parsed = cfg.yaml()
        assert parsed["auth"]["password"] == "BrandNew_Pass9"
        assert parsed["outbounds"][0]["socks5"]["password"] == "SocksSecret999", "задет чужой password:"
        assert "    password: BrandNew_Pass9" not in cfg.read(), "сломан отступ"
        assert bash('get_auth_password "$CFG"', env={"CFG": cfg.bash_path}).stdout.strip() == "BrandNew_Pass9"


@test
def password_change_refuses_invalid_password_and_keeps_file():
    with TempConfig(LEGACY_CONFIG) as cfg:
        before = cfg.read()
        proc = bash('set_auth_password "$CFG" "bad/pass&word"', env={"CFG": cfg.bash_path}, check=False)
        assert proc.returncode == 2 and cfg.read() == before


@test
def get_auth_password_reads_auth_not_other_sections():
    with TempConfig(CONFIG_WITH_SECOND_PASSWORD) as cfg:
        for source in (SETUP, ADMIN):
            out = bash('get_auth_password "$CFG"', source=source, env={"CFG": cfg.bash_path}).stdout.strip()
            assert out == "OldPassword123", f"{source}: прочитан не тот пароль ({out!r})"


@test
def acl_add_and_remove_domain():
    with TempConfig(LEGACY_CONFIG) as cfg:
        env = {"CFG": cfg.bash_path}
        bash('acl_add_domain "$CFG" "tiktok.com"', env=env)
        bash('acl_add_domain "$CFG" "tiktok.com"', env=env)  # повтор — без дубля
        rules = acl_rules(cfg.yaml())
        assert rules.count("warp_proxy(suffix:tiktok.com)") == 1
        assert rules[-1] == "direct(all)" and rules[-2] == "warp_proxy(suffix:tiktok.com)"
        assert "      - warp_proxy(suffix:tiktok.com)" not in cfg.read(), "сломан отступ"

        bash('acl_remove_domain "$CFG" "tiktok.com"', env=env)
        assert "tiktok.com" not in cfg.read()
        assert bash('acl_remove_domain "$CFG" "tiktok.com"', env=env, check=False).returncode == 3

        before = cfg.read()
        assert bash('acl_add_domain "$CFG" "bad domain"', env=env, check=False).returncode == 2
        assert cfg.read() == before


@test
def acl_add_domain_fails_cleanly_without_acl():
    no_acl = bash('render_config "TestPass_123" false', source=SETUP).stdout
    with TempConfig(no_acl) as cfg:
        proc = bash('acl_add_domain "$CFG" "tiktok.com"', env={"CFG": cfg.bash_path}, check=False)
        assert proc.returncode == 3 and cfg.read() == no_acl


@test
def acl_dedupe_removes_duplicate_block():
    with TempConfig(LEGACY_CONFIG) as cfg:
        bash('acl_dedupe "$CFG"', env={"CFG": cfg.bash_path})
        rules = acl_rules(cfg.yaml())
        assert len(rules) == len(set(rules))
        assert cfg.read().count("# --- Instagram & Meta") == 1
        assert rules[-1] == "direct(all)"


@test
def add_sniff_block_is_idempotent():
    with TempConfig(LEGACY_CONFIG) as cfg:
        env = {"CFG": cfg.bash_path}
        bash('add_sniff_block "$CFG"', env=env)
        bash('add_sniff_block "$CFG"', env=env)
        assert cfg.read().count("\nsniff:") == 1
        assert cfg.yaml()["sniff"]["enable"] is True
        assert cfg.yaml()["sniff"]["rewriteDomain"] is True
        assert bash('sniff_is_enabled "$CFG"', env=env, check=False).returncode == 0


@test
def sniff_is_enabled_detects_disabled_sniff():
    with TempConfig(LEGACY_CONFIG + "\nsniff:\n  enable: false\n") as cfg:
        assert bash('sniff_is_enabled "$CFG"', env={"CFG": cfg.bash_path}, check=False).returncode != 0
    with TempConfig(LEGACY_CONFIG) as cfg:
        assert bash('sniff_is_enabled "$CFG"', env={"CFG": cfg.bash_path}, check=False).returncode != 0


@test
def upgrade_enables_disabled_sniff_and_rewrite_domain():
    variants = {
        "enable: false": "\nsniff:\n  enable: false\n  timeout: 2s\n  rewriteDomain: false\n",
        "без строки enable": "\nsniff:\n  timeout: 2s\n",
    }
    for title, block in variants.items():
        with TempConfig(LEGACY_CONFIG + block) as cfg:
            env = {"CFG": cfg.bash_path}
            out = bash('upgrade_config_file "$CFG"', env=env).stdout
            assert "sniff-enabled" in out and "sniff-added" not in out, f"{title}: {out!r}"
            parsed = cfg.yaml()
            assert parsed["sniff"]["enable"] is True, title
            assert parsed["sniff"]["rewriteDomain"] is True, title
            assert str(parsed["sniff"]["timeout"]) == "2s", f"{title}: задеты другие настройки"
            assert cfg.read().count("\nsniff:") == 1, f"{title}: блок sniff продублирован"


@test
def rendered_config_keeps_custom_domains():
    out = bash('render_config "TestPass_123" true "tiktok.com" "bad domain" "example.org"', source=SETUP).stdout
    rules = acl_rules(yaml.safe_load(out))
    assert rules[-1] == "direct(all)"
    assert rules[-3:-1] == ["warp_proxy(suffix:tiktok.com)", "warp_proxy(suffix:example.org)"]
    assert not any("bad domain" in r for r in rules), "невалидный домен попал в конфиг"
    assert len(rules) == len(set(rules))


@test
def custom_domains_survive_setup_rerun():
    # Пользователь добавил домены через add-domain; повторный setup.sh не должен их стереть
    with TempConfig(LEGACY_CONFIG) as cfg:
        env = {"CFG": cfg.bash_path}
        bash('acl_add_domain "$CFG" "tiktok.com" && acl_add_domain "$CFG" "example.org"', env=env)
        custom = bash('custom_domains_from_config "$CFG"', source=SETUP, env=env).stdout.split()
        assert custom == ["tiktok.com", "example.org"], custom
        rendered = bash('mapfile -t extra < <(custom_domains_from_config "$CFG"); '
                        'render_config "TestPass_123" true "${extra[@]}"', source=SETUP, env=env).stdout
        domains = warp_domains_from_rules(acl_rules(yaml.safe_load(rendered)))
        assert "tiktok.com" in domains and "example.org" in domains
    missing = bash('custom_domains_from_config "/nonexistent/config.yaml"; echo "rc=$?"', source=SETUP).stdout
    assert missing.strip() == "rc=0"


@test
def upgrade_fixes_legacy_live_config():
    with TempConfig(LEGACY_CONFIG) as cfg:
        out = bash('upgrade_config_file "$CFG"', env={"CFG": cfg.bash_path}).stdout
        assert "quic-tuned" in out
        assert "sniff-added" in out
        assert "direct-ipv4-added" in out
        assert "udp443-reject-added" in out
        assert "domain-added claude.com" in out and "domain-added antigravity.google" in out
        assert "domain-added googleapis.com" not in out, "уже существующий домен добавлен повторно"
        assert "duplicates-removed" in out

        parsed = cfg.yaml()
        assert parsed["auth"]["password"] == "OldPassword123", "upgrade не должен менять пароль"
        assert parsed["ignoreClientBandwidth"] is True
        assert parsed["quic"]["disablePathMTUDiscovery"] is True
        assert parsed["sniff"]["enable"] is True
        assert parsed["sniff"]["rewriteDomain"] is True
        direct_obs = [ob for ob in parsed["outbounds"] if ob.get("name") == "direct"]
        assert len(direct_obs) == 1 and str(direct_obs[0]["direct"]["mode"]) == "4"
        rules = acl_rules(parsed)
        assert rules[0] == "reject(all, udp/443)"
        assert "direct(suffix:ru)" in rules
        assert len(rules) == len(set(rules))
        assert rules[-1] == "direct(all)"
        assert set(bash_array("RECOMMENDED_WARP_DOMAINS", ADMIN)) <= set(warp_domains_from_rules(rules))

        # Повторный запуск ничего не меняет
        snapshot = cfg.read()
        again = bash('upgrade_config_file "$CFG"', env={"CFG": cfg.bash_path}).stdout
        assert again.strip() == "" and cfg.read() == snapshot


@test
def google_mode_switches_between_direct_and_warp_and_survives_upgrade():
    fresh = bash('render_config "TestPass_123" true', source=SETUP).stdout
    with TempConfig(fresh) as cfg:
        env = {"CFG": cfg.bash_path}
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "warp"

        bash('set_google_mode_in_file "$CFG" "direct"', env=env)
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "direct"
        rules = acl_rules(cfg.yaml())
        assert "direct(suffix:google.com)" in rules
        assert "direct(suffix:antigravity.google)" in rules
        assert "warp_proxy(suffix:google.com)" not in rules
        # Другие сервисы остались в WARP
        assert "warp_proxy(suffix:instagram.com)" in rules
        assert "warp_proxy(suffix:chatgpt.com)" in rules

        # Повторный upgrade не должен сбрасывать выбранный режим direct
        bash('upgrade_config_file "$CFG"', env=env)
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "direct"
        assert "direct(suffix:antigravity.google)" in acl_rules(cfg.yaml())

        # Возврат в режим warp
        bash('set_google_mode_in_file "$CFG" "warp"', env=env)
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "warp"
        rules_back = acl_rules(cfg.yaml())
        assert "warp_proxy(suffix:google.com)" in rules_back
        assert "warp_proxy(suffix:antigravity.google)" in rules_back


@test
def upgrade_refuses_config_without_acl():
    no_acl = bash('render_config "TestPass_123" false', source=SETUP).stdout
    with TempConfig(no_acl) as cfg:
        proc = bash('upgrade_config_file "$CFG"', env={"CFG": cfg.bash_path}, check=False)
        assert proc.returncode == 4 and proc.stdout.strip() == "no-acl" and cfg.read() == no_acl


@test
def fresh_config_needs_no_upgrade():
    fresh = bash('render_config "TestPass_123" true', source=SETUP).stdout
    with TempConfig(fresh) as cfg:
        out = bash('upgrade_config_file "$CFG"', env={"CFG": cfg.bash_path}).stdout
        assert out.strip() == "" and cfg.read() == fresh


@test
def version_comparison():
    cases = [("2.6.1", "2.5.2", True), ("2.5.2", "2.5.2", True), ("2.13.0", "2.5.2", True),
             ("2.5.1", "2.5.2", False), ("2.4.5", "2.5.2", False), ("1.3.5", "2.5.2", False)]
    for source in (SETUP, ADMIN):
        for a, b, expected in cases:
            rc = bash(f'version_ge "{a}" "{b}"', source=source, check=False).returncode
            assert (rc == 0) == expected, f"{source}: version_ge {a} {b}"


@test
def generated_password_is_safe():
    for _ in range(5):
        pw = bash("generate_password", source=SETUP).stdout.strip()
        assert len(pw) == 24 and pw.isalnum() and pw.isascii(), pw
        assert bash('validate_password "$V"', env={"V": pw}, check=False).returncode == 0


@test
def healthcheck_script_is_valid_and_checks_warp_tunnel_with_retries():
    script = bash("healthcheck_script").stdout
    assert "__" not in script, "остались незаменённые плейсхолдеры"
    assert 'WARP_PORT=40000' in script and "warp=on" in script and "warp=plus" in script
    assert "warp_ok 3" in script and "warp_ok 2" in script, "healthcheck должен делать 3 первичные и 2 повторные попытки"
    assert "command -v flock" in script and '{ exec 9>"$LOCK_FILE"; } 2>/dev/null' in script
    assert "connectivitycheck.gstatic.com/generate_204" in script
    assert "detectportal.firefox.com/success.txt" in script
    assert "tail -n" in script, "нет ротации лога"
    with TempConfig(script) as tmp:
        bash(f'bash -n "{tmp.bash_path}"', source=None)
        shellcheck = find_shellcheck()
        assert shellcheck, "shellcheck не найден (укажи SHELLCHECK_BIN)"
        proc = subprocess.run([shellcheck, "-S", "style", tmp.path],
                              cwd=REPO, capture_output=True, text=True, encoding="utf-8", errors="replace")
        assert proc.returncode == 0, f"shellcheck нашёл проблемы в healthcheck:\n{proc.stdout}{proc.stderr}"


@test
def upgrade_migrates_direct_mode_46_to_4_without_duplicating_outbound():
    fresh = bash('render_config "TestPass_123" true', source=SETUP).stdout
    with_mode_46 = fresh.replace("      mode: 4\n", "      mode: 46\n", 1)
    assert "mode: 46" in with_mode_46
    with TempConfig(with_mode_46) as cfg:
        env = {"CFG": cfg.bash_path}
        out = bash('upgrade_config_file "$CFG"', env=env).stdout
        assert "direct-ipv4-strict" in out and "direct-ipv4-added" not in out, out
        parsed = cfg.yaml()
        direct_obs = [ob for ob in parsed["outbounds"] if ob.get("name") == "direct"]
        assert len(direct_obs) == 1, f"дубликат direct outbound: {parsed['outbounds']}"
        assert direct_obs[0]["direct"]["mode"] == 4
        snapshot = cfg.read()
        again = bash('upgrade_config_file "$CFG"', env=env).stdout
        assert again.strip() == "" and cfg.read() == snapshot

    # set_google_mode_in_file на конфиге с mode: 46 также переводит в mode: 4 без дубля
    with TempConfig(with_mode_46) as cfg:
        env = {"CFG": cfg.bash_path}
        bash('set_google_mode_in_file "$CFG" "direct"', env=env)
        parsed = cfg.yaml()
        direct_obs = [ob for ob in parsed["outbounds"] if ob.get("name") == "direct"]
        assert len(direct_obs) == 1 and direct_obs[0]["direct"]["mode"] == 4


@test
def ensure_ipv4_direct_outbound_edge_cases_matrix():
    base_head = "listen: :443\n\n"
    base_acl = "\n# Smart ACL\nacl:\n  inline:\n    - direct(all)\n"

    def assert_migrates_cleanly(title, content, extra_check=None):
        with TempConfig(content) as cfg:
            env = {"CFG": cfg.bash_path}
            bash('ensure_ipv4_direct_outbound "$CFG"', env=env)
            parsed = cfg.yaml()
            assert "outbounds" in parsed and isinstance(parsed["outbounds"], list), f"{title}: нет outbounds"
            direct_obs = [ob for ob in parsed["outbounds"] if ob.get("name") == "direct"]
            assert len(direct_obs) == 1, f"{title}: ожидался 1 direct outbound, получено {direct_obs}"
            assert str(direct_obs[0]["direct"]["mode"]) == "4", f"{title}: mode != 4: {direct_obs[0]}"
            assert bash('config_has_ipv4_direct_outbound "$CFG"', env=env, check=False).returncode == 0, title
            if extra_check:
                extra_check(parsed, cfg.read())
            # Повторный запуск строго идемпотентен
            snapshot = cfg.read()
            bash('ensure_ipv4_direct_outbound "$CFG"', env=env)
            assert cfg.read() == snapshot, f"{title}: повторный запуск изменил файл"

    # 1. direct: с bindIPv4 и fastOpen без mode: (2-пробельный и 4-пробельный отступы)
    for indent_label, child_ws in (("2-space", "      "), ("4-space", "        ")):
        assert_migrates_cleanly(
            f"direct with bindIPv4 ({indent_label})",
            base_head + (
                "outbounds:\n"
                "  - name: warp_proxy\n"
                "    type: socks5\n"
                "    socks5:\n"
                "      addr: 127.0.0.1:40000\n"
                "  - name: direct\n"
                "    type: direct\n"
                "    direct:\n"
                f"{child_ws}bindIPv4: 203.0.113.7\n"
                f"{child_ws}fastOpen: true\n"
            ) + base_acl,
            lambda p, _t: (
                p["outbounds"][1]["direct"]["bindIPv4"] == "203.0.113.7"
                and p["outbounds"][1]["direct"]["fastOpen"] is True
            ) or (_ for _ in ()).throw(AssertionError("потеряны bindIPv4/fastOpen")),
        )

    # 2. direct: {} / null / ~ (вложенный) и - direct: {} на первой строке indentless-списка
    for empty_direct in ("{}", "null", "~"):
        assert_migrates_cleanly(
            f"nested direct: {empty_direct}",
            base_head + f"outbounds:\n  - name: direct\n    type: direct\n    direct: {empty_direct}\n" + base_acl,
        )
    assert_migrates_cleanly(
        "first-line - direct: {}",
        base_head + "outbounds:\n- direct: {}\n  name: direct\n  type: direct\n" + base_acl,
    )

    # Непустой inline-маппинг direct: {mode: 46} — fail-closed (ошибка без порчи и без дубля ключа direct:)
    inline_flow_cfg = base_head + "outbounds:\n  - name: direct\n    type: direct\n    direct: {mode: 46}\n" + base_acl
    with TempConfig(inline_flow_cfg) as cfg:
        proc = bash('ensure_ipv4_direct_outbound "$CFG"', env={"CFG": cfg.bash_path}, check=False)
        assert proc.returncode != 0, "inline flow direct: {mode: 46} должен отклоняться fail-closed"
        assert cfg.read() == inline_flow_cfg, "при отказе fail-closed файл не должен изменяться"

    # 3. Кавычки ("46", '46', "4", '4'), inline-комментарии и невалидный mode: 4#comment
    for val in ('"46"', "'46'", '46 # old', '4#comment', 'auto'):
        assert_migrates_cleanly(
            f"mode value {val}",
            base_head + f"outbounds:\n  - name: direct\n    type: direct\n    direct:\n      mode: {val}\n" + base_acl,
        )
    for valid_val in ('"4"', "'4'", '4 # ipv4'):
        with TempConfig(
            base_head + f"outbounds:\n  - name: direct\n    type: direct\n    direct:\n      mode: {valid_val}\n"
        ) as cfg:
            assert bash('config_has_ipv4_direct_outbound "$CFG"', env={"CFG": cfg.bash_path}, check=False).returncode == 0

    # 4. Закомментированный # mode: 4 над mode: 46 + username: direct внутри socks5
    assert_migrates_cleanly(
        "commented # mode: 4 and username: direct",
        base_head + (
            "outbounds:\n"
            "  - name: warp_proxy\n"
            "    type: socks5\n"
            "    socks5:\n"
            "      addr: 127.0.0.1:40000\n"
            "      username: direct\n"
            "  - name: direct\n"
            "    type: direct\n"
            "    direct:\n"
            "      # mode: 4\n"
            "      mode: 46\n"
        ) + base_acl,
        lambda p, t: (
            p["outbounds"][0]["socks5"]["username"] == "direct" and "# mode: 4" in t
        ) or (_ for _ in ()).throw(AssertionError("сломан username или комментарий")),
    )

    # 5. Обратный порядок ключей (- type: direct перед name: direct) и type: direct после блока direct:
    assert_migrates_cleanly(
        "reversed key order + sibling after direct block",
        base_head + (
            "outbounds:\n"
            "  - type: direct\n"
            "    name: direct\n"
            "    direct:\n"
            "      mode: 46\n"
            "  - name: warp_proxy\n"
            "    type: socks5\n"
            "    socks5:\n"
            "      addr: 127.0.0.1:40000\n"
        ) + base_acl,
    )
    assert_migrates_cleanly(
        "type after direct block",
        base_head + (
            "outbounds:\n"
            "  - name: direct\n"
            "    direct:\n"
            "      bindIPv4: 203.0.113.7\n"
            "    type: direct\n"
        ) + base_acl,
    )

    # 6. Indentless block sequence (с direct и без direct) + 4-пробельный список без direct
    assert_migrates_cleanly(
        "indentless with direct",
        base_head + (
            "outbounds:\n"
            "- name: warp_proxy\n"
            "  type: socks5\n"
            "  socks5:\n"
            "    addr: 127.0.0.1:40000\n"
            "- name: direct\n"
            "  type: direct\n"
            "  direct:\n"
            "    mode: 46\n"
        ) + base_acl,
    )
    assert_migrates_cleanly(
        "indentless without direct",
        base_head + "outbounds:\n- name: warp_proxy\n  type: socks5\n  socks5:\n    addr: 127.0.0.1:40000\n" + base_acl,
    )
    assert_migrates_cleanly(
        "4-space outbounds list without direct",
        base_head + (
            "outbounds:\n"
            "    - name: warp_proxy\n"
            "      type: socks5\n"
            "      socks5:\n"
            "        addr: 127.0.0.1:40000\n"
        ) + base_acl,
    )

    # 7. Посторонний custom_direct_other не задет
    assert_migrates_cleanly(
        "custom_direct_other untouched",
        base_head + (
            "outbounds:\n"
            "  - name: custom_direct_other\n"
            "    type: direct\n"
            "    direct:\n"
            "      mode: 64\n"
        ) + base_acl,
        lambda p, _t: (
            any(ob["name"] == "custom_direct_other" and ob["direct"]["mode"] == 64 for ob in p["outbounds"])
        ) or (_ for _ in ()).throw(AssertionError("задет custom_direct_other")),
    )

    # 8. outbounds: [] + комментарий # Smart ACL остаётся перед acl:
    assert_migrates_cleanly(
        "outbounds: [] preserves trailing comment",
        base_head + "outbounds: []\n\n# Smart ACL\nacl:\n  inline:\n    - direct(all)\n",
        lambda _p, t: (
            t.index("mode: 4") < t.index("# Smart ACL") < t.index("acl:")
        ) or (_ for _ in ()).throw(AssertionError("комментарий # Smart ACL смещён")),
    )

    # 9. acl: ВЫШЕ outbounds: (как в yaml.safe_dump(..., sort_keys=True)) — без дубля outbounds:
    sorted_yaml = yaml.safe_dump({
        "listen": ":443",
        "acl": {"inline": ["direct(all)"]},
        "outbounds": [
            {"name": "warp_proxy", "type": "socks5", "socks5": {"addr": "127.0.0.1:40000"}},
            {"name": "direct", "type": "direct", "direct": {"mode": 46}},
        ],
    }, sort_keys=True)
    assert sorted_yaml.index("acl:") < sorted_yaml.index("outbounds:")
    assert_migrates_cleanly(
        "acl above outbounds (yaml.safe_dump)",
        sorted_yaml,
        lambda p, t: (
            t.count("\noutbounds:") + (1 if t.startswith("outbounds:") else 0) == 1
            and any(ob["name"] == "warp_proxy" for ob in p["outbounds"])
        ) or (_ for _ in ()).throw(AssertionError("продублирован outbounds: или потерян warp_proxy")),
    )

    # 10. Однострочный элемент с 3 пробелами после '-' без других ключей
    assert_migrates_cleanly(
        "single-line extra spaces after dash",
        base_head + "outbounds:\n  -   name: direct\n" + base_acl,
    )

    # 11. acl: без outbounds: вообще
    assert_migrates_cleanly(
        "acl without outbounds",
        base_head + "acl:\n  inline:\n    - direct(all)\n",
    )


@test
def warp_probe_classification_and_mocked_egress():
    # Прямая проверка classify_warp_probe на всех 7 исходах
    cases = [
        ("0", "warp=on", "0", "ok"),
        ("0", "warp=plus", "0", "ok"),
        ("0", "warp=on", "1", "degraded"),
        ("0", "warp=off", "0", "warp_off"),
        ("7", "", "1", "refused"),
        ("28", "", "1", "timeout"),
        ("97", "", "1", "proxy_error"),
        ("56", "", "1", "error"),
    ]
    for rc, body, egress, expected in cases:
        got = bash('classify_warp_probe "$RC" "$BODY" "$EGRESS"',
                   env={"RC": rc, "BODY": body, "EGRESS": egress}).stdout.strip()
        assert got == expected, f"classify_warp_probe({rc}, {body!r}, {egress}) -> {got!r} != {expected!r}"

    # Проверка config_uses_warp на краевых конфигах
    warp_true_configs = [
        "outbounds:\n  - name: warp_proxy   \n",
        "outbounds:\n- name: warp_proxy\n",
        "outbounds:\n  - type: socks5\n    name: 'warp_proxy' # comment\n",
        "outbounds:\n  - name: other\n    socks5:\n      addr: 127.0.0.1:40000   \n",
    ]
    warp_false_configs = [
        "outbounds:\n  # - name: warp_proxy\n  - name: direct\n",
        "outbounds:\n  -name: warp_proxy\n",
        "outbounds:\n  - name: direct\n    type: direct\n    direct:\n      mode: 4\n",
    ]
    for text in warp_true_configs:
        with TempConfig(text) as cfg:
            assert bash('config_uses_warp "$CFG"', env={"CFG": cfg.bash_path}, check=False).returncode == 0, text
    for text in warp_false_configs:
        with TempConfig(text) as cfg:
            assert bash('config_uses_warp "$CFG"', env={"CFG": cfg.bash_path}, check=False).returncode != 0, text

    # Мок curl во временном MOCK_BIN (проверка реального warp_probe_details)
    with tempfile.TemporaryDirectory() as tmp:
        mock_bin = Path(tmp) / "bin"
        mock_bin.mkdir()
        call_log = Path(tmp) / "curl.calls"
        fake_curl = mock_bin / "curl"
        fake_curl.write_text(
            "#!/bin/bash\n"
            'url="${!#}"\n'
            'echo "$url" >> "$MOCK_CALL_LOG"\n'
            'case "$url" in\n'
            '  *cdn-cgi/trace*)\n'
            '    [[ -n "${MOCK_TRACE_BODY:-}" ]] && printf "%s\\n" "$MOCK_TRACE_BODY"\n'
            '    exit "${MOCK_TRACE_RC:-0}"\n'
            '    ;;\n'
            '  *gstatic.com/generate_204*)\n'
            '    printf "%s" "${MOCK_P1_CODE:-204}"\n'
            '    exit "${MOCK_P1_RC:-0}"\n'
            '    ;;\n'
            '  *detectportal.firefox.com*)\n'
            '    printf "%s" "${MOCK_P2_CODE:-200}"\n'
            '    exit "${MOCK_P2_RC:-0}"\n'
            '    ;;\n'
            'esac\n'
            'exit 1\n',
            encoding="utf-8", newline="\n",
        )
        fake_curl.chmod(0o755)
        mock_dir = to_bash_path_for_path_var(mock_bin)

        def run_probe(extra_env):
            if call_log.exists():
                call_log.unlink()
            env = {"MOCK_BIN": mock_dir, "MOCK_CALL_LOG": to_bash_path(call_log)}
            env.update(extra_env)
            out = bash('PATH="$MOCK_BIN:$PATH"; warp_probe_details', env=env).stdout.strip()
            calls = call_log.read_text(encoding="utf-8").splitlines() if call_log.exists() else []
            return out, calls

        # 1) ok (warp=on + 1-й probe 204 без вызова 2-го)
        out, calls = run_probe({"MOCK_TRACE_BODY": "warp=on", "MOCK_P1_CODE": "204"})
        assert out == "ok 0" and len(calls) == 2 and not any("firefox" in c for c in calls), (out, calls)
        # 2) ok (warp=plus)
        out, _ = run_probe({"MOCK_TRACE_BODY": "warp=plus", "MOCK_P1_CODE": "204"})
        assert out == "ok 0", out
        # 3) ok (1-й probe 500 -> резервный 2-й probe 200)
        out, calls = run_probe({"MOCK_TRACE_BODY": "warp=on", "MOCK_P1_CODE": "500", "MOCK_P2_CODE": "200"})
        assert out == "ok 0" and len(calls) == 3 and any("firefox" in c for c in calls), (out, calls)
        # 4) degraded (warp=on, но оба probe таймаут/000)
        out, calls = run_probe({"MOCK_TRACE_BODY": "warp=on", "MOCK_P1_CODE": "000", "MOCK_P1_RC": "28",
                                "MOCK_P2_CODE": "000", "MOCK_P2_RC": "28"})
        assert out == "degraded 0" and len(calls) == 3, (out, calls)
        # 5) warp_off (внешние зонды не дёргаются)
        out, calls = run_probe({"MOCK_TRACE_BODY": "warp=off"})
        assert out == "warp_off 0" and len(calls) == 1, (out, calls)
        # 6) Коды возврата curl: 7, 28, 97, 56
        for rc, expected in (("7", "refused 7"), ("28", "timeout 28"), ("97", "proxy_error 97"), ("56", "error 56")):
            out, calls = run_probe({"MOCK_TRACE_RC": rc})
            assert out == expected and len(calls) == 1, (rc, out, calls)


@test
def healthcheck_script_runtime_behavior_with_mocks():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        mock_bin = tmp_path / "bin"
        mock_bin.mkdir()
        actions_log = tmp_path / "actions.log"
        hc_log = tmp_path / "healthcheck.log"
        hc_lock = tmp_path / "healthcheck.lock"
        hc_script_path = tmp_path / "vpn-healthcheck.sh"
        cfg_warp = tmp_path / "config_warp.yaml"
        cfg_nowarp = tmp_path / "config_nowarp.yaml"
        cfg_commented = tmp_path / "config_commented.yaml"
        state_file = tmp_path / "warp.reconnected"

        cfg_warp.write_text(
            "outbounds:\n  - name: warp_proxy\n    type: socks5\n    socks5:\n      addr: 127.0.0.1:40000\n",
            encoding="utf-8", newline="\n",
        )
        cfg_nowarp.write_text(
            "outbounds:\n  - name: direct\n    type: direct\n    direct:\n      mode: 4\n",
            encoding="utf-8", newline="\n",
        )
        cfg_commented.write_text(
            "outbounds:\n  # - name: warp_proxy\n  - name: direct\n    type: direct\n    direct:\n      mode: 4\n",
            encoding="utf-8", newline="\n",
        )

        def write_mock(name, body):
            p = mock_bin / name
            p.write_text("#!/bin/bash\n" + body, encoding="utf-8", newline="\n")
            p.chmod(0o755)
            return p

        write_mock("sleep", "exit 0\n")
        write_mock("timeout", 'echo "timeout $*" >> "$MOCK_ACTIONS"\nshift\nexec "$@"\n')
        write_mock("systemctl", 'echo "systemctl $*" >> "$MOCK_ACTIONS"\nexit 0\n')
        write_mock(
            "warp-cli",
            'echo "warp-cli $*" >> "$MOCK_ACTIONS"\n'
            'if [[ "${MOCK_RECOVER_ON_CONNECT:-0}" == "1" ]]; then : > "$MOCK_STATE_FILE"; fi\n'
            'exit 0\n',
        )
        write_mock(
            "curl",
            'url="${!#}"\n'
            'echo "curl $url" >> "$MOCK_ACTIONS"\n'
            'if [[ -f "$MOCK_STATE_FILE" ]]; then\n'
            '  case "$url" in\n'
            '    *cdn-cgi/trace*) echo "warp=on"; exit 0 ;;\n'
            '    *) printf "204"; exit 0 ;;\n'
            '  esac\n'
            'fi\n'
            'case "$url" in\n'
            '  *cdn-cgi/trace*)\n'
            '    [[ -n "${MOCK_TRACE_BODY:-}" ]] && printf "%s\\n" "$MOCK_TRACE_BODY"\n'
            '    exit "${MOCK_TRACE_RC:-0}"\n'
            '    ;;\n'
            '  *)\n'
            '    printf "%s" "${MOCK_EGRESS_CODE:-204}"\n'
            '    exit "${MOCK_EGRESS_RC:-0}"\n'
            '    ;;\n'
            'esac\n',
        )

        mock_dir = to_bash_path_for_path_var(mock_bin)

        def run_hc(cfg_file, extra_env=None, flock_busy=False):
            for f in (actions_log, hc_log, state_file):
                if f.exists():
                    f.unlink()
            flock_mock = mock_bin / "flock"
            if flock_busy:
                write_mock("flock", 'echo "flock $*" >> "$MOCK_ACTIONS"\nexit 1\n')
            elif flock_mock.exists():
                flock_mock.unlink()

            gen_env = {
                "VPN_ADMIN_CONFIG": to_bash_path(cfg_file),
                "VPN_ADMIN_HEALTHCHECK_LOG": to_bash_path(hc_log),
                "VPN_ADMIN_HEALTHCHECK_LOCK": to_bash_path(hc_lock),
            }
            generated = bash("healthcheck_script", env=gen_env).stdout
            hc_script_path.write_text(generated, encoding="utf-8", newline="\n")
            hc_script_path.chmod(0o755)

            run_env = {
                "MOCK_BIN": mock_dir,
                "MOCK_ACTIONS": to_bash_path(actions_log),
                "MOCK_STATE_FILE": to_bash_path(state_file),
            }
            if extra_env:
                run_env.update(extra_env)
            proc = bash(f'PATH="$MOCK_BIN:$PATH"; bash "{to_bash_path(hc_script_path)}"',
                        source=None, env=run_env)
            actions = actions_log.read_text(encoding="utf-8").splitlines() if actions_log.exists() else []
            log_text = hc_log.read_text(encoding="utf-8") if hc_log.exists() else ""
            return proc.returncode, actions, log_text

        # Сценарий A (ok): warp-cli и systemctl restart НЕ вызываются (только systemctl is-active)
        rc, actions, log_text = run_hc(cfg_warp, {"MOCK_TRACE_BODY": "warp=on", "MOCK_EGRESS_CODE": "204"})
        assert rc == 0 and log_text == ""
        assert any(a.startswith("systemctl is-active") for a in actions)
        assert not any(a.startswith("systemctl restart") or a.startswith("warp-cli") for a in actions), actions

        # Сценарий B (degraded -> мягкое восстановление): ровно 3 первичных попытки + reason=degraded
        rc, actions, log_text = run_hc(
            cfg_warp,
            {"MOCK_TRACE_BODY": "warp=on", "MOCK_EGRESS_CODE": "000", "MOCK_EGRESS_RC": "28",
             "MOCK_RECOVER_ON_CONNECT": "1"},
        )
        assert rc == 0
        connect_idx = next(i for i, a in enumerate(actions) if a.startswith("warp-cli "))
        primary_traces = [a for a in actions[:connect_idx] if "cdn-cgi/trace" in a]
        assert len(primary_traces) == 3, f"ожидалось 3 первичных попытки, было {len(primary_traces)}"
        assert any(a.startswith("timeout 15 warp-cli") for a in actions), actions
        assert not any(a.startswith("systemctl restart") for a in actions), actions
        assert "WARP reconnected softly (reason=degraded)" in log_text, log_text

        # Сценарий C (конфиг без WARP и конфиг с закомментированным # warp_proxy): curl и warp-cli не вызываются
        for cfg_f in (cfg_nowarp, cfg_commented):
            rc, actions, log_text = run_hc(cfg_f, {"MOCK_TRACE_RC": "7"})
            assert rc == 0 and log_text == ""
            assert not any(a.startswith("curl ") or a.startswith("warp-cli ") for a in actions), actions

        # Сценарий D (занятый flock -> мок возвращает 1): мгновенный выход без curl и systemctl
        rc, actions, log_text = run_hc(cfg_warp, {"MOCK_TRACE_RC": "7"}, flock_busy=True)
        assert rc == 0 and log_text == ""
        assert not any(a.startswith("curl ") or a.startswith("systemctl ") for a in actions), actions

        # Сценарий E (совпадение классификации warp_probe_details и healthcheck_script)
        parity_cases = [
            ({"MOCK_TRACE_RC": "7"}, "refused 7", "reason=refused, curl_rc=7"),
            ({"MOCK_TRACE_RC": "28"}, "timeout 28", "reason=timeout, curl_rc=28"),
            ({"MOCK_TRACE_RC": "97"}, "proxy_error 97", "reason=proxy_error, curl_rc=97"),
            ({"MOCK_TRACE_RC": "56"}, "error 56", "reason=error, curl_rc=56"),
            ({"MOCK_TRACE_BODY": "warp=off"}, "warp_off 0", "reason=warp_off"),
            ({"MOCK_TRACE_BODY": "warp=on", "MOCK_EGRESS_CODE": "000", "MOCK_EGRESS_RC": "28"},
             "degraded 0", "reason=degraded"),
        ]
        for case_env, expected_probe, expected_reason in parity_cases:
            probe_env = {
                "MOCK_BIN": mock_dir,
                "MOCK_ACTIONS": to_bash_path(actions_log),
                "MOCK_STATE_FILE": to_bash_path(state_file),
            }
            probe_env.update(case_env)
            if state_file.exists():
                state_file.unlink()
            got_probe = bash('PATH="$MOCK_BIN:$PATH"; warp_probe_details', env=probe_env).stdout.strip()
            assert got_probe == expected_probe, (case_env, got_probe, expected_probe)
            _, _, log_text = run_hc(cfg_warp, case_env)
            assert f"WARP is DOWN ({expected_reason})" in log_text, (expected_reason, log_text)


@test
def mitm_warnings_present_for_nopin_and_missing_pin():
    for name in (SETUP, ADMIN, "README.md"):
        content = read_text(name)
        assert "MITM" in content and "UNSAFE-NoPin" in content, f"{name}: нет предупреждения о MITM для nopin"

    # Офлайн-проверка print_summary (setup.sh) при пустом pin — пост-source присваивания под set -u
    setup_out = bash(
        'VPN_PASSWORD="TestPass_123"; HYSTERIA_CERT="/nonexistent"; SETUP_LOG="/dev/null"; '
        'get_public_ip() { echo 203.0.113.7; }; print_summary',
        source=SETUP,
    ).stdout
    assert "MITM" in setup_out and "БЕЗ pinSHA256" in setup_out, setup_out
    assert "закреплённый сертификат" not in setup_out, "print_summary соврал про закреплённый сертификат при пустом pin"

    # Офлайн-проверка show_link (vpn-admin.sh) при пустом pin — через env VPN_ADMIN_*
    fresh = bash('render_config "TestPass_123" true', source=SETUP).stdout
    with TempConfig(fresh) as cfg:
        admin_out = bash(
            'get_ip() { echo 203.0.113.7; }; show_link',
            source=ADMIN,
            env={"VPN_ADMIN_CERT": "/nonexistent", "VPN_ADMIN_CONFIG": cfg.bash_path},
        ).stdout
        assert "MITM" in admin_out and "БЕЗ pinSHA256" in admin_out, admin_out
        assert "+ сертификат" not in admin_out, "show_link соврал про «+ сертификат» при пустом pin"


@test
def detect_ssh_ports_uses_current_session_port():
    out = bash("detect_ssh_ports", source=SETUP,
               env={"SSH_CONNECTION": "198.51.100.1 50000 203.0.113.7 2222"}).stdout.split()
    assert "2222" in out
    assert all(p.isdigit() for p in out)


@test
def detect_ssh_ports_survives_failing_sshd():
    # Регрессия из CI: при set -e + pipefail сбой «sshd -T» молча обрывал установщик.
    # Подкладываем в PATH поддельный sshd, который всегда падает.
    tmp = tempfile.mkdtemp()
    try:
        fake = Path(tmp) / "sshd"
        fake.write_text("#!/bin/bash\nexit 1\n", encoding="utf-8", newline="\n")
        fake.chmod(0o755)
        fake_dir = to_bash_path_for_path_var(tmp)
        # Вызов напрямую, а не через $(...): внутри $(...) bash отключает set -e,
        # и баг бы не воспроизвёлся
        script = 'PATH="$MOCK_BIN:$PATH"; detect_ssh_ports; echo "AFTER_OK"'
        out = bash(script, source=SETUP,
                   env={"MOCK_BIN": fake_dir, "SSH_CONNECTION": "198.51.100.1 50000 203.0.113.7 2222"}).stdout
        assert "AFTER_OK" in out, "detect_ssh_ports оборвал скрипт при сбое sshd"
        assert "2222" in out.split()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def installer_has_no_dangerous_operations():
    setup = read_text(SETUP)
    for forbidden in ("ufw --force reset", "killall", "rm -f /var/lib/dpkg/lock",
                      "rm -f /var/lib/apt/lists/lock", "chmod 644 /etc/hysteria/server.key"):
        assert forbidden not in setup, f"setup.sh содержит опасную операцию: {forbidden}"
    assert "chmod 640" in setup, "ключ и конфиг должны быть закрыты (640)"
    assert "iptables -t nat -C" in setup, "NAT-правило должно проверяться перед добавлением"
    assert "DPkg::Lock::Timeout" in setup
    assert "-net.netfilter.nf_conntrack_max" in setup, "nf_conntrack должен иметь безопасный префикс -"


@test
def no_grep_q_after_curl_pipe():
    # curl | grep -q при pipefail даёт ложный «WARP выключен» (SIGPIPE у curl)
    import re
    for name in SCRIPTS:
        for number, line in enumerate(read_text(name).splitlines(), 1):
            assert not re.search(r"curl[^|]*\|\s*grep\s+-q", line), f"{name}:{number}: curl | grep -q"


@test
def repository_urls_are_consistent():
    for name in (SETUP, ADMIN, INSTALL):
        assert ADMIN_URL in read_text(name), f"{name}: нет корректной ссылки на vpn-admin.sh"


@test
def readme_documents_new_commands():
    readme = read_text("README.md")
    for snippet in ("vpn-admin upgrade", "add-domain", "pinSHA256", "sniff", "install.sh",
                    "google-mode", "ru-bypass"):
        assert snippet in readme, f"README не описывает: {snippet}"
    assert "Zero-Detect" not in readme, "README не должен обещать невыполнимое"


# ------------------------------------------------------------

def main():
    print("=== ADMIN_VPN AUDIT ===")
    print(f"bash: {BASH}")
    passed = 0
    for func in TESTS:
        name = func.__name__
        try:
            func()
        except Exception as error:  # noqa: BLE001 — печатаем любую причину провала
            print(f"[FAIL] {name}\n       {error}")
        else:
            passed += 1
            print(f"[OK]   {name}")
    total = len(TESTS)
    print(f"=== {passed}/{total} checks passed ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())

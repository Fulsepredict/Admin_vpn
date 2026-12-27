"""
Тесты безопасности, LF-окончаний, синтаксиса Bash/ShellCheck, X509v3 SAN,
конфига WireGuard WARP IPv4-only, healthcheck с flock и шлюза warp_ipv4_guard.py.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from test_helpers import (
    ADMIN,
    ADMIN_URL,
    INSTALL,
    LEGACY_CONFIG,
    REPO,
    SCRIPTS,
    SETUP,
    TempConfig,
    bash,
    find_shellcheck,
    read_text,
    test,
    to_bash_path,
)


def _iter_repo_text_files() -> list[Path]:
    exts = {".sh", ".py", ".yaml", ".yml", ".md"}
    result: list[Path] = []
    for path in sorted(REPO.rglob("*")):
        if not path.is_file() or path.suffix not in exts:
            continue
        rel_parts = path.relative_to(REPO).parts
        if any(p.startswith(".git") or p == "__pycache__" or p == ".venv" for p in rel_parts):
            continue
        result.append(path)
    return result


def _all_shell_files() -> list[str]:
    files = list(SCRIPTS)
    files.extend(p.relative_to(REPO).as_posix() for p in sorted((REPO / "lib").glob("*.sh")))
    files.extend(p.relative_to(REPO).as_posix() for p in sorted((REPO / "tests").glob("integration*.sh")))
    return files


@test
def files_use_lf_line_endings_and_respect_max_lines() -> None:
    files = _iter_repo_text_files()
    assert len(files) >= 15
    for path in files:
        rel = path.relative_to(REPO).as_posix()
        data = path.read_bytes()
        assert b"\r\n" not in data, f"{rel}: обнаружены CRLF переводы строк"
        line_count = len(data.splitlines())
        assert line_count <= 350, f"{rel}: {line_count} строк > лимита 350"


@test
def scripts_have_bash_shebang_and_valid_syntax() -> None:
    for rel in _all_shell_files():
        first_line = read_text(rel).splitlines()[0]
        assert first_line == "#!/bin/bash", f"{rel}: неверный шебанг {first_line!r}"
        bash(f'bash -n "./{rel}"', source=None)


@test
def shellcheck_and_static_bash_hygiene() -> None:
    sh_files = _all_shell_files()
    # Статическая проверка типичных дефектов SC2155 и curl | grep -q во всех режимах
    for rel in sh_files:
        for num, line in enumerate(read_text(rel).splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            assert not re.search(r"curl[^|]*\|\s*grep\s+-q", line), f"{rel}:{num}: curl | grep -q"
            assert not re.match(r"^local\s+[A-Za-z_][A-Za-z0-9_]*=\$\(", stripped), (
                f"{rel}:{num}: SC2155 local var=$(...) маскирует код возврата"
            )

    shellcheck = find_shellcheck()
    if shellcheck:
        proc = subprocess.run(
            [shellcheck, "-x", "-S", "style", *sh_files],
            cwd=REPO,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        assert proc.returncode == 0, f"shellcheck нашёл проблемы:\n{proc.stdout}{proc.stderr}"
    elif os.environ.get("CI") == "true":
        raise AssertionError("В CI shellcheck обязан быть установлен")


@test
def sourcing_scripts_does_not_run_main() -> None:
    for name in (SETUP, ADMIN):
        proc = bash("echo SOURCED_OK", source=name)
        assert proc.stdout.strip().endswith("SOURCED_OK"), f"{name}: source выполнил лишний код"
        assert "Запусти от root" not in proc.stdout + proc.stderr

    # Тест staging-загрузки setup.sh без соседней папки ./lib (имитация bash <(curl .../setup.sh)):
    # проверяем, что SETUP_LIB_DIR жив до завершения процесса и удаляется по EXIT trap.
    isolated = Path(tempfile.mkdtemp(prefix="vpn_stage_"))
    try:
        isolated_setup = isolated / "setup.sh"
        shutil.copy2(REPO / SETUP, isolated_setup)
        repo_url = f"file://{to_bash_path(REPO)}"
        out = bash(
            f'source "{to_bash_path(isolated_setup)}" && [[ -f "$SETUP_LIB_DIR/constants.sh" ]] && printf "%s\\n" "$SETUP_LIB_DIR"',
            source=None,
            env={"VPN_REPO_RAW_BASE": repo_url, "VPN_ADMIN_SOURCE_FILE": ""},
        ).stdout.strip()
        staged_lib = Path(out)
        assert staged_lib.name == "lib" and staged_lib.parent != REPO
        assert not staged_lib.parent.exists(), f"Staging-каталог не удалён при выходе: {staged_lib.parent}"
    finally:
        shutil.rmtree(isolated, ignore_errors=True)


@test
def ensure_certificate_includes_x509_san_and_valid_pin() -> None:
    tmp = tempfile.mkdtemp()
    try:
        key = to_bash_path(Path(tmp) / "server.key")
        crt = to_bash_path(Path(tmp) / "server.crt")
        out = bash(
            'ensure_certificate && cert_has_san "$VPN_ADMIN_CERT" && echo "SAN_OK" && echo "PIN=$(cert_pin "$VPN_ADMIN_CERT")"',
            source=SETUP,
            env={"VPN_ADMIN_KEY": key, "VPN_ADMIN_CERT": crt},
        ).stdout
        assert "SAN_OK" in out, f"Сертификат создан без X509v3 SAN:\n{out}"
        pin = next(line[4:] for line in out.splitlines() if line.startswith("PIN="))
        assert len(pin) == 64 and all(c in "0123456789abcdef" for c in pin)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def password_domain_and_eof_prompt_validation() -> None:
    for pw in ("Abcdefgh", "Pass_word-123", "a" * 64):
        assert bash('validate_password "$V"', env={"V": pw}, check=False).returncode == 0
    for bad_pw in ("short", "a" * 65, "with/slash1", "amp&ersand1", "semi;colon1", "$(reboot)xx", ""):
        assert bash('validate_password "$V"', env={"V": bad_pw}, check=False).returncode != 0

    for dom in ("example.com", "youtube.com", "antigravity.google", "pki.goog", "g.co"):
        for src in (SETUP, ADMIN):
            assert bash('validate_domain "$V"', source=src, env={"V": dom}, check=False).returncode == 0
    for bad_dom in ("", "com", "-bad.com", "UPPER.COM", "evil.com)\n- direct(all", "1.2.3.4"):
        for src in (SETUP, ADMIN):
            assert bash('validate_domain "$V"', source=src, env={"V": bad_dom}, check=False).returncode != 0

    # При неинтерактивном/закрытом stdin prompt_read обязан чисто вернуть 1 без зависания
    eof_rc = bash('out=""; prompt_read "Введите: " out', stdin_text="", check=False).returncode
    assert eof_rc == 1


@test
def wireguard_warp_conf_and_healthcheck_contracts() -> None:
    wg_conf = bash('render_warp_wg_conf "PrivKey123=" "172.16.0.2/32" "PeerPub=" "[2606:4700::1]:2408"').stdout
    assert "Address = 172.16.0.2/32" in wg_conf and "2606:" not in wg_conf
    assert "MTU = 1280" in wg_conf and "Table = 51820" in wg_conf
    assert "Endpoint = 162.159.192.1:2408" in wg_conf, "IPv6 endpoint должен заменяться на IPv4 anycast"
    wg_dns = bash('render_warp_wg_conf "PrivKey123=" "172.16.0.2/32" "PeerPub=" "engage.cloudflareclient.com:2408"').stdout
    assert "Endpoint = 162.159.192.1:2408" in wg_dns, "DNS endpoint wgcf должен заменяться на числовой IPv4"
    assert "from 172.16.0.2/32 lookup 51820" in wg_conf and "oif %i lookup 51820" in wg_conf
    assert "--clamp-mss-to-pmtu" in wg_conf and "AllowedIPs = 0.0.0.0/0" in wg_conf

    hc = bash("healthcheck_script").stdout
    assert "__" not in hc, "В healthcheck остались незаменённые плейсхолдеры"
    assert "vpn-healthcheck.lock" in hc and "vpn-admin.lock" in hc
    assert 'req_mode="any"' in hc and 'req_mode="ipv4"' in hc
    assert "chmod 600" in hc and "for attempt in 1 2 3" in hc
    with TempConfig(hc) as tmp:
        bash(f'bash -n "{tmp.bash_path}"', source=None)


@test
def preflight_structure_validation_and_ssh_port_detection() -> None:
    fresh = bash('WARP_BACKEND=socks5 render_config "TestPass_123" true', source=SETUP).stdout
    with TempConfig(fresh) as ok_cfg:
        assert bash('validate_config_structure "$CFG"', env={"CFG": ok_cfg.bash_path}, check=False).returncode == 0
    with TempConfig(LEGACY_CONFIG + "\nthis: is: broken: [\n") as bad_cfg:
        assert bash('validate_config_structure "$CFG"', env={"CFG": bad_cfg.bash_path}, check=False).returncode != 0

    tmp = tempfile.mkdtemp()
    try:
        fake = Path(tmp) / "sshd"
        fake.write_text("#!/bin/bash\nexit 1\n", encoding="utf-8", newline="\n")
        fake.chmod(0o755)
        fake_dir = to_bash_path(tmp)
        if os.name == "nt":
            fake_dir = "/" + fake_dir[0].lower() + fake_dir[2:]
        out = bash(
            f'PATH="{fake_dir}:$PATH"; detect_ssh_ports; echo "AFTER_OK"',
            source=SETUP,
            env={"SSH_CONNECTION": "198.51.100.1 50000 203.0.113.7 2222"},
        ).stdout
        assert "AFTER_OK" in out and "2222" in out.split()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@test
def installer_security_urls_and_readme_invariants() -> None:
    setup = read_text(SETUP)
    for forbidden in (
        "ufw --force reset",
        "killall",
        "rm -f /var/lib/dpkg/lock",
        "rm -f /var/lib/apt/lists/lock",
        "chmod 644 /etc/hysteria/server.key",
    ):
        assert forbidden not in setup, f"Опасная команда в setup.sh: {forbidden}"
    for required in ("chmod 640", "iptables -t nat -C", "--dst-type LOCAL", "DPkg::Lock::Timeout", "-net.netfilter.nf_conntrack_max"):
        assert required in setup, f"В setup.sh отсутствует: {required}"
    for name in (SETUP, ADMIN, INSTALL):
        assert ADMIN_URL in read_text(name), f"{name}: нет URL {ADMIN_URL}"
    actual_lib = sorted(p.name for p in (REPO / "lib").iterdir() if p.is_file())
    const_lib = sorted(bash('printf "%s\\n" "${VPN_LIB_FILES[@]}"').stdout.splitlines())
    assert actual_lib == const_lib, f"Манифест VPN_LIB_FILES расходится с lib/: {actual_lib} != {const_lib}"
    readme = read_text("README.md")
    for doc_item in (
        "vpn-admin upgrade",
        "add-domain",
        "check-warp",
        "warp-mode",
        "pinSHA256",
        "google-mode",
        "google-proxy",
        "Salamander",
        "25443",
        "udp://1.1.1.1",
        "ipv4_only",
        "ru-bypass",
    ):
        assert doc_item in readme, f"В README.md не описано: {doc_item}"


@test
def transaction_worker_applies_preflights_and_rolls_back_on_failure() -> None:
    fresh = bash('WARP_BACKEND=socks5 render_config "TestPass_123" true', source=SETUP).stdout
    work = Path(tempfile.mkdtemp(prefix="vpn_tx_"))
    try:
        cfg = work / "config.yaml"
        cfg.write_text(fresh, encoding="utf-8", newline="\n")
        fake_bin = work / "bin"
        fake_bin.mkdir()
        state_file = work / "svc_fail"
        fake_systemctl = fake_bin / "systemctl"
        fake_systemctl.write_text(
            f"#!/bin/bash\n[[ -f '{to_bash_path(state_file)}' ]] && exit 1\nexit 0\n",
            encoding="utf-8",
            newline="\n",
        )
        fake_systemctl.chmod(0o755)
        bin_bash = to_bash_path(fake_bin)
        if os.name == "nt":
            bin_bash = "/" + bin_bash[0].lower() + bin_bash[2:]
        tx_env = {
            "VPN_ADMIN_CONFIG": to_bash_path(cfg),
            "VPN_ADMIN_BACKUP_DIR": to_bash_path(work / "backups"),
            "VPN_ADMIN_LOG": to_bash_path(work / "admin.log"),
            "VPN_ADMIN_LOCK": to_bash_path(work / "admin.lock"),
            "VPN_ADMIN_RUN_DIR": to_bash_path(work / "run"),
            "SERVICE_START_WAIT_SEC": "0",
            "SERVICE_START_CHECKS": "1",
        }
        # 1) Успешная транзакция смены пароля
        bash(f'PATH="{bin_bash}:$PATH"; apply_config_change "pw" set_auth_password "TxNew_Pass1"', env=tx_env)
        assert "TxNew_Pass1" in cfg.read_text(encoding="utf-8")
        # 2) Pre-flight отклоняет поломку структуры без рестарта
        snap = cfg.read_text(encoding="utf-8")
        rc_pre = bash(
            f'PATH="{bin_bash}:$PATH"; break_fn() {{ echo "bad: [" >> "$1"; }}; apply_config_change "bad" break_fn',
            env=tx_env,
            check=False,
        ).returncode
        assert rc_pre != 0 and cfg.read_text(encoding="utf-8") == snap
        # 3) Автооткат из бэкапа при падении systemctl restart
        state_file.write_text("fail", encoding="utf-8")
        rc_rb = bash(
            f'PATH="{bin_bash}:$PATH"; apply_config_change "pw_fail" set_auth_password "BrokenStart_9"',
            env=tx_env,
            check=False,
        ).returncode
        assert rc_rb != 0 and cfg.read_text(encoding="utf-8") == snap
    finally:
        shutil.rmtree(work, ignore_errors=True)

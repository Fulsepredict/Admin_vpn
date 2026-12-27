"""
Юнит- и e2e-тесты анти-ТСПУ обфускации Salamander (obfs.sh) и резидентского
SOCKS5-контура google_us / SX.ORG (google_proxy.sh, acl.sh, ui_domains.sh).
"""

from __future__ import annotations

import os
import shutil
import socket
import socketserver
import struct
import tempfile
import threading
from pathlib import Path

from test_helpers import (
    ADMIN,
    SETUP,
    TempConfig,
    acl_rules,
    bash,
    bash_array,
    test,
    to_bash_path,
)
from yaml_compat import safe_load


def _make_fake_tx_env(work: Path, cfg_text: str) -> tuple[Path, str, dict[str, str]]:
    cfg = work / "config.yaml"
    cfg.write_text(cfg_text, encoding="utf-8", newline="\n")
    fake_bin = work / "bin"
    fake_bin.mkdir()
    fake_systemctl = fake_bin / "systemctl"
    fake_systemctl.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8", newline="\n")
    fake_systemctl.chmod(0o755)
    bin_bash = to_bash_path(fake_bin)
    if os.name == "nt":
        bin_bash = "/" + bin_bash[0].lower() + bin_bash[2:]
    env = {
        "VPN_ADMIN_CONFIG": to_bash_path(cfg),
        "VPN_ADMIN_DIR": to_bash_path(work),
        "VPN_ADMIN_BACKUP_DIR": to_bash_path(work / "backups"),
        "VPN_ADMIN_LOG": to_bash_path(work / "admin.log"),
        "VPN_ADMIN_LOCK": to_bash_path(work / "admin.lock"),
        "VPN_ADMIN_RUN_DIR": to_bash_path(work / "run"),
        "SERVICE_START_WAIT_SEC": "0",
        "SERVICE_START_CHECKS": "1",
    }
    return cfg, bin_bash, env


@test
def salamander_obfs_render_cli_and_upgrade_preservation() -> None:
    enc = bash('uri_encode_param "Key&Val=1+2"', source=ADMIN).stdout.strip()
    assert enc == "Key%26Val%3D1%2B2", enc

    rendered = bash(
        'OBFS_PASSWORD="Sal_Init-Password99" WARP_BACKEND=wg-ipv4 render_config "Main_Pass123" true',
        source=SETUP,
    ).stdout
    parsed = safe_load(rendered)
    assert parsed["obfs"] == {"type": "salamander", "salamander": {"password": "Sal_Init-Password99"}}

    work = Path(tempfile.mkdtemp(prefix="vpn_obfs_"))
    try:
        cfg, bin_bash, env = _make_fake_tx_env(work, rendered)
        assert bash('get_obfs_password "$VPN_ADMIN_CONFIG"', env=env).stdout.strip() == "Sal_Init-Password99"
        # Смена основного пароля не задевает Salamander
        bash('set_auth_password "$VPN_ADMIN_CONFIG" "NewMain_Pass44"', env=env)
        assert bash('get_obfs_password "$VPN_ADMIN_CONFIG"', env=env).stdout.strip() == "Sal_Init-Password99"

        # Ротация и установка явного ключа через CLI obfs_cmd
        bash(f'PATH="{bin_bash}:$PATH"; obfs_cmd on "Custom_Sal-Key88"', env=env)
        assert bash('get_obfs_password "$VPN_ADMIN_CONFIG"', env=env).stdout.strip() == "Custom_Sal-Key88"

        # upgrade_config_file сохраняет obfs: salamander и остаётся идемпотентным
        assert bash('upgrade_config_file "$VPN_ADMIN_CONFIG"', env=env).stdout.strip() == ""
        assert safe_load(cfg.read_text(encoding="utf-8"))["obfs"]["salamander"]["password"] == "Custom_Sal-Key88"

        # Невалидный ключ отклоняется с кодом 2
        rc_bad = bash(f'PATH="{bin_bash}:$PATH"; obfs_cmd on "bad/key"', env=env, check=False).returncode
        assert rc_bad == 2
        assert bash('get_obfs_password "$VPN_ADMIN_CONFIG"', env=env).stdout.strip() == "Custom_Sal-Key88"

        # Выключение Salamander
        bash(f'PATH="{bin_bash}:$PATH"; obfs_cmd off', env=env)
        assert bash('get_obfs_password "$VPN_ADMIN_CONFIG"', env=env).stdout.strip() == ""
        assert "obfs" not in safe_load(cfg.read_text(encoding="utf-8"))

        # В логе действий не должен светиться сам секретный ключ
        log_data = (work / "admin.log").read_text(encoding="utf-8")
        assert "Custom_Sal-Key88" not in log_data
    finally:
        shutil.rmtree(work, ignore_errors=True)


@test
def google_proxy_acl_modes_split_brain_upgrade_and_setup_preservation() -> None:
    fresh = bash(
        'OBFS_PASSWORD="Sal_Keep1234" WARP_BACKEND=wg-ipv4 render_config "TestPass_123" true "tiktok.com"',
        source=SETUP,
    ).stdout
    g_domains = bash_array("GOOGLE_DOMAINS", ADMIN)
    tricky_pw = 'S#c"r\\et:P@ss1!'
    sx_user = "testuser01-pool-res-country-US-state-0000000-session-abc"

    with TempConfig(fresh) as cfg:
        sec = Path(cfg.path).parent / ".sec_test"
        sec.write_text(f"198.51.100.10:9999\n{sx_user}\n{tricky_pw}\n", encoding="utf-8", newline="\n")
        env = {"CFG": cfg.bash_path, "SEC": to_bash_path(sec)}
        bash('_apply_google_proxy_from_secret_file "$CFG" "$SEC"', env=env)
        assert not sec.exists(), "Временный файл секрета должен удаляться сразу после чтения"

        parsed = cfg.yaml()
        g_out = next(o for o in parsed["outbounds"] if o["name"] == "google_us")
        assert g_out == {
            "name": "google_us",
            "type": "socks5",
            "socks5": {"addr": "198.51.100.10:9999", "username": sx_user, "password": tricky_pw},
        }
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "proxy"
        assert bash('get_google_proxy_addr "$CFG"', env=env).stdout.strip() == "198.51.100.10:9999"
        assert bash('get_google_proxy_masked_user "$CFG"', env=env).stdout.strip() == "testus***"

        rules = acl_rules(parsed)
        for gd in g_domains:
            assert f"google_us(suffix:{gd})" in rules
            assert f"warp_proxy(suffix:{gd})" not in rules
        assert "warp_proxy(suffix:chatgpt.com)" in rules and "warp_proxy(suffix:tiktok.com)" in rules

        # 1) upgrade_config_file идемпотентен в режиме proxy и не создаёт дублей warp_proxy
        snap = cfg.read()
        assert bash('upgrade_config_file "$CFG"', env=env).stdout.strip() == ""
        assert cfg.read() == snap

        # 2) Если один домен Google отсутствовал, upgrade добавляет его именно в google_us
        missing_yt = snap.replace("    - google_us(suffix:youtube.com)\n", "")
        Path(cfg.path).write_text(missing_yt, encoding="utf-8", newline="\n")
        up_out = bash('upgrade_config_file "$CFG"', env=env).stdout
        assert "domain-added youtube.com" in up_out
        assert "google_us(suffix:youtube.com)" in acl_rules(cfg.yaml())
        assert "warp_proxy(suffix:youtube.com)" not in acl_rules(cfg.yaml())

        # 3) Split-brain при живом google_us outbound лечится обратно в proxy
        split_txt = cfg.read().replace("google_us(suffix:gmail.com)", "warp_proxy(suffix:gmail.com)")
        Path(cfg.path).write_text(split_txt, encoding="utf-8", newline="\n")
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "mixed"
        assert "google-split-brain-fixed" in bash('upgrade_config_file "$CFG"', env=env).stdout
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "proxy"

        # 4) Перенос google_us через повторный рендер setup.sh
        rerendered = bash(
            'OBFS_PASSWORD="Sal_Keep1234" WARP_BACKEND=wg-ipv4 render_config "TestPass_123" true "tiktok.com"',
            source=SETUP,
        ).stdout
        with TempConfig(rerendered) as new_cfg:
            bash(
                'preserve_google_proxy_across_render "$OLD" "$NEW" "proxy"',
                env={"OLD": cfg.bash_path, "NEW": new_cfg.bash_path},
            )
            assert bash('get_google_mode "$NEW"', env={"NEW": new_cfg.bash_path}).stdout.strip() == "proxy"
            new_g = next(o for o in new_cfg.yaml()["outbounds"] if o["name"] == "google_us")
            assert new_g["socks5"]["password"] == tricky_pw

        # 5) Переключение google-mode warp <-> proxy и полное удаление через remove_google_proxy_in_file
        bash('set_google_mode_in_file "$CFG" "warp"', env=env)
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "warp"
        bash('set_google_mode_in_file "$CFG" "proxy"', env=env)
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "proxy"
        bash('remove_google_proxy_in_file "$CFG"', env=env)
        assert bash('get_google_mode "$CFG"', env=env).stdout.strip() == "warp"
        assert tricky_pw not in cfg.read() and sx_user not in cfg.read()


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("EOF")
        buf.extend(chunk)
    return bytes(buf)


def _make_socks5_handler(expected_user: str, expected_pw: str, state: dict[str, object]):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            self.request.settimeout(5)
            ver, nmethods = _recv_exact(self.request, 2)
            methods = _recv_exact(self.request, nmethods)
            if ver != 5 or 0x02 not in methods:
                self.request.sendall(b"\x05\xff")
                return
            self.request.sendall(b"\x05\x02")
            aver, ulen = _recv_exact(self.request, 2)
            user = _recv_exact(self.request, ulen).decode("utf-8", "replace")
            plen = _recv_exact(self.request, 1)[0]
            pw = _recv_exact(self.request, plen).decode("utf-8", "replace")
            if aver != 1 or user != expected_user or pw != expected_pw:
                self.request.sendall(b"\x01\x01")
                return
            self.request.sendall(b"\x01\x00")
            _, cmd, _, atyp = _recv_exact(self.request, 4)
            if cmd != 1:
                return
            if atyp == 1:
                _recv_exact(self.request, 4)
            elif atyp == 3:
                dlen = _recv_exact(self.request, 1)[0]
                _recv_exact(self.request, dlen)
            else:
                return
            _recv_exact(self.request, 2)
            self.request.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")

            req_buf = bytearray()
            while b"\r\n\r\n" not in req_buf:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                req_buf.extend(chunk)
            first_line = req_buf.decode("latin-1", "replace").splitlines()[0]
            if "/trace" in first_line:
                body = f"ip={state['ip']}\nloc={state['loc']}\nwarp=off\n".encode("utf-8")
            else:
                msg = (
                    "User location is not supported for the API use."
                    if state["google_blocked"]
                    else "API key not valid. Please pass a valid API key."
                )
                body = f'{{"error": {{"code": 400, "message": "{msg}"}}}}'.encode("utf-8")
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n"
                b"Connection: close\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )
            self.request.sendall(resp)
            try:
                self.request.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    return Handler


@test
def google_proxy_cli_live_curl_preflight_over_loopback_socks5() -> None:
    sx_user = "sxuser-country-US-nc-sticky"
    sx_pass = 'Strong"Pass\\99!'
    state: dict[str, object] = {"loc": "US", "ip": "198.51.100.77", "google_blocked": False}
    socks_srv = _ThreadedTCPServer(("127.0.0.1", 0), _make_socks5_handler(sx_user, sx_pass, state))
    thread = threading.Thread(target=socks_srv.serve_forever, daemon=True)
    thread.start()

    work = Path(tempfile.mkdtemp(prefix="vpn_gp_cli_"))
    try:
        socks_port = socks_srv.server_address[1]
        rendered = bash('WARP_BACKEND=wg-ipv4 render_config "Main_Pass123" true', source=SETUP).stdout
        cfg, bin_bash, env = _make_fake_tx_env(work, rendered)
        env["VPN_ADMIN_PROXY_TRACE_URL"] = "http://trace.mock.test/cdn-cgi/trace"
        env["VPN_ADMIN_PROXY_API_URL"] = "http://google.mock.test/v1beta/models?key=TEST"
        env["VPN_ADMIN_PROXY_EXPECTED_LOC"] = "US"

        # 1) Запрет передачи секретов в аргументах CLI (защита ps aux)
        rc_argv = bash('google_proxy_cmd set "127.0.0.1:1080" "secret"', env=env, check=False).returncode
        assert rc_argv == 2

        # 2) Неверный пароль SOCKS5 отклоняется на pre-check без изменения config.yaml
        snap = cfg.read_text(encoding="utf-8")
        bad_line = f"127.0.0.1:{socks_port}:{sx_user}:WrongPass"
        p_bad = bash(f'PATH="{bin_bash}:$PATH"; google_proxy_cmd set --stdin', env=env, stdin_text=bad_line, check=False)
        assert p_bad.returncode != 0 and "Прокси не ответил по SOCKS5" in p_bad.stdout
        assert cfg.read_text(encoding="utf-8") == snap

        # 3) Неверная страна (loc=RU) отклоняется именно фильтром геолокации
        state.update({"loc": "RU", "google_blocked": False})
        good_line = f"127.0.0.1:{socks_port}:{sx_user}:{sx_pass}"
        p_ru = bash(f'PATH="{bin_bash}:$PATH"; google_proxy_cmd set --stdin', env=env, stdin_text=good_line, check=False)
        assert p_ru.returncode != 0 and "loc=RU" in p_ru.stdout
        assert cfg.read_text(encoding="utf-8") == snap

        # 4) Блокировка Google ESF (User location is not supported) отклоняется
        state.update({"loc": "US", "google_blocked": True})
        p_esf = bash(f'PATH="{bin_bash}:$PATH"; google_proxy_cmd set --stdin', env=env, stdin_text=good_line, check=False)
        assert p_esf.returncode != 0 and "User location is not supported" in p_esf.stdout
        assert cfg.read_text(encoding="utf-8") == snap

        # 5) Чистый US Residential проходит pre-check curl -K - и атомарно переключает 55 доменов Google
        state.update({"loc": "US", "google_blocked": False})
        bash(f'PATH="{bin_bash}:$PATH"; google_proxy_cmd set --stdin', env=env, stdin_text=good_line)
        assert bash('get_google_mode "$VPN_ADMIN_CONFIG"', env=env).stdout.strip() == "proxy"

        st_out = bash('google_proxy_cmd status --check', env=env).stdout
        assert "198.51.100.77" in st_out and "sxuser***" in st_out
        assert sx_pass not in st_out and sx_user not in st_out
        log_txt = (work / "admin.log").read_text(encoding="utf-8")
        assert sx_pass not in log_txt and sx_user not in log_txt
    finally:
        socks_srv.shutdown()
        socks_srv.server_close()
        shutil.rmtree(work, ignore_errors=True)

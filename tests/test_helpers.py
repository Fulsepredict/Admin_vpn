"""
Общая тестовая инфраструктура и фикстуры для юнит-тестов Admin_vpn.

Тесты вызывают настоящие bash-функции из `setup.sh` и `vpn-admin.sh` строго
в изолированных временных файлах/каталогах (`tempfile`), не затрагивая систему.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, Dict, List, Optional

from yaml_compat import safe_load

REPO = Path(__file__).resolve().parent.parent
SETUP = "setup.sh"
ADMIN = "vpn-admin.sh"
INSTALL = "install.sh"
SCRIPTS = [SETUP, ADMIN, INSTALL]
ADMIN_URL = "https://raw.githubusercontent.com/Fulsepredict/Admin_vpn/main/vpn-admin.sh"

# Исторический конфиг прошлой версии setup.sh с реальными наслоениями
# (дубли блока Meta, старый список доменов, отсутствие QUIC 120s, DoT и SSRF).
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
    # --- Instagram & Meta Ecosystem ---
    - warp_proxy(suffix:instagram.com)
    - warp_proxy(suffix:cdninstagram.com)
    - warp_proxy(suffix:ig.me)
    - warp_proxy(suffix:facebook.com)
    - warp_proxy(suffix:fbcdn.net)
    - warp_proxy(suffix:fbsbx.com)
    - warp_proxy(suffix:meta.com)
    - warp_proxy(suffix:threads.net)
    # --- Instagram & Meta Ecosystem ---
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
    # --- Google & ReCaptcha ---
    - warp_proxy(suffix:google.com)
    - warp_proxy(suffix:gstatic.com)
    - warp_proxy(suffix:recaptcha.net)
    # --- Стриминги ---
    - warp_proxy(suffix:netflix.com)
    - warp_proxy(suffix:netflix.net)
    - warp_proxy(suffix:nflxvideo.net)
    - warp_proxy(suffix:spotify.com)
    - warp_proxy(suffix:googleapis.com)
    - direct(all)
"""

CONFIG_WITH_SECOND_PASSWORD = LEGACY_CONFIG.replace(
    "      addr: 127.0.0.1:40000\n",
    "      addr: 127.0.0.1:40000\n      username: proxyuser\n      password: SocksSecret999\n",
)


def find_bash() -> str:
    env = os.environ.get("BASH_BIN")
    if env:
        return env
    if os.name == "nt":
        for candidate in (
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files (x86)\Git\bin\bash.exe",
        ):
            if os.path.exists(candidate):
                return candidate
        raise RuntimeError("Не найден Git Bash. Укажи путь в BASH_BIN.")
    found = shutil.which("bash")
    if not found:
        raise RuntimeError("bash не найден")
    return found


def find_shellcheck() -> Optional[str]:
    return os.environ.get("SHELLCHECK_BIN") or shutil.which("shellcheck")


BASH = find_bash()
TESTS: List[Callable[[], None]] = []


def test(func: Callable[[], None]) -> Callable[[], None]:
    TESTS.append(func)
    return func


def to_bash_path(path: str | Path) -> str:
    return Path(path).as_posix()


def bash(
    script: str,
    source: Optional[str] = ADMIN,
    env: Optional[Dict[str, str]] = None,
    check: bool = True,
    stdin_text: Optional[str] = None,
) -> subprocess.CompletedProcess[str]:
    full_env = dict(os.environ)
    if os.name != "nt":
        full_env["LC_ALL"] = "C.UTF-8"
    full_env.setdefault("VPN_ADMIN_OFFLINE_TEST", "1")
    full_env.setdefault("VPN_ADMIN_SKIP_BIN_VALIDATE", "1")
    full_env.setdefault("VPN_ADMIN_SYNC_APPLY", "1")
    full_env.setdefault("VPN_ADMIN_PYTHON", to_bash_path(sys.executable))
    if env:
        full_env.update(env)
    prelude = f"source ./{source} >/dev/null 2>&1 || true\n" if source else ""
    proc = subprocess.run(
        [BASH, "-c", prelude + script],
        cwd=REPO,
        env=full_env,
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"bash завершился с кодом {proc.returncode}\n--- stdout ---\n{proc.stdout}"
            f"\n--- stderr ---\n{proc.stderr}"
        )
    return proc


class TempConfig:
    """Изолированный временный файл конфига в отдельном каталоге (для атомарного mv -f)."""

    def __init__(self, content: str) -> None:
        self._dir = tempfile.mkdtemp(prefix="vpn_audit_")
        self.path = os.path.join(self._dir, "config.yaml")
        with open(self.path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)

    def __enter__(self) -> "TempConfig":
        return self

    def __exit__(self, *exc: object) -> None:
        shutil.rmtree(self._dir, ignore_errors=True)

    @property
    def bash_path(self) -> str:
        return to_bash_path(self.path)

    def read(self) -> str:
        with open(self.path, encoding="utf-8") as handle:
            return handle.read()

    def yaml(self):
        return safe_load(self.read())


def acl_rules(parsed: dict) -> List[str]:
    return parsed["acl"]["inline"]


def warp_domains_from_rules(rules: List[str]) -> List[str]:
    prefix = "warp_proxy(suffix:"
    return [r[len(prefix) : -1] for r in rules if r.startswith(prefix)]


def bash_array(name: str, source: str) -> List[str]:
    out = bash(f'printf "%s\\n" "${{{name}[@]}}"', source=source).stdout
    return [line for line in out.splitlines() if line]


def read_text(name: str | Path) -> str:
    return (REPO / name).read_text(encoding="utf-8")

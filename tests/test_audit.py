"""
Точка входа автотестов и аудита Admin_vpn (`python tests/test_audit.py`).

Загружает все модульные тест-сьюты (`test_config_acl`, `test_ops_security`),
выполняет проверки в изолированных временных каталогах и выводит сводку.
"""

from __future__ import annotations

import sys

import test_config_acl  # noqa: F401
import test_ops_security  # noqa: F401
import test_salamander_proxy  # noqa: F401
import test_warp_guard  # noqa: F401
from test_helpers import BASH, TESTS


def main() -> int:
    print("=== ADMIN_VPN AUDIT ===")
    print(f"bash: {BASH}")
    passed = 0
    for func in TESTS:
        name = func.__name__
        try:
            func()
        except Exception as error:  # noqa: BLE001 — печатаем точную причину любого сбоя
            print(f"[FAIL] {name}\n       {error}")
        else:
            passed += 1
            print(f"[OK]   {name}")
    total = len(TESTS)
    print(f"=== {passed}/{total} checks passed ===")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())

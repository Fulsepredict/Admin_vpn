"""
Юнит- и e2e-тесты асинхронного SOCKS5 IPv4-only шлюза `lib/warp_ipv4_guard.py`.
Проверяют фильтрацию SSRF / CGNAT (CVE-2024-4032) / FakeIP / IPv6 (ATYP=0x04),
передачу разрешённого ATYP=0x01 в upstream и обработку коротких ошибок SOCKS5.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
import warp_ipv4_guard as guard  # noqa: E402

from test_helpers import test  # noqa: E402


@test
def warp_ipv4_guard_filters_ssrf_cgnat_ipv6_and_forwards_ipv4() -> None:
    for blocked in (
        "127.0.0.1",
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.2",
        "192.168.0.117",
        "169.254.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "198.18.0.1",
        "224.0.0.1",
        "2a09:bac5::1",
    ):
        assert not guard.is_allowed_public_ipv4(blocked), f"Должен блокироваться: {blocked}"
    for allowed in ("1.1.1.1", "142.250.80.46", "104.28.14.10"):
        assert guard.is_allowed_public_ipv4(allowed), f"Должен разрешаться: {allowed}"

    async def _run_proxy_e2e() -> None:
        received_atyp: list[int] = []
        received_ip: list[str] = []
        short_error_mode = False

        async def _mock_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                ver, nmethods = struct.unpack("!BB", await reader.readexactly(2))
                await reader.readexactly(nmethods)
                writer.write(struct.pack("!BB", ver, 0x00))
                await writer.drain()
                _v, _cmd, _rsv, atyp = struct.unpack("!BBBB", await reader.readexactly(4))
                received_atyp.append(atyp)
                raw_ip = await reader.readexactly(4)
                await reader.readexactly(2)
                received_ip.append(str(ipaddress.IPv4Address(raw_ip)))
                if short_error_mode:
                    # Нестандартный короткий ответ ошибки без BND.ADDR + BND.PORT
                    writer.write(struct.pack("!BBBB", 5, 5, 0, 1))
                    await writer.drain()
                    return
                writer.write(struct.pack("!BBBB4sH", 5, 0, 0, 1, b"\x7f\x00\x00\x01", 0))
                await writer.drain()
                payload = await reader.read(64)
                writer.write(b"ECHO:" + payload)
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        up_srv = await asyncio.start_server(_mock_upstream, "127.0.0.1", 0)
        up_port = up_srv.sockets[0].getsockname()[1]
        srv = guard.WarpIPv4GuardServer("127.0.0.1", 0, "127.0.0.1", up_port)
        await srv.start()
        try:
            # 1) Запрос по домену (ATYP=0x03) -> upstream обязан получить ATYP=0x01 (IPv4)
            fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("142.250.80.46", 443))]
            with patch.object(asyncio.get_running_loop(), "getaddrinfo", return_value=fake_addrinfo):
                r, w = await asyncio.open_connection("127.0.0.1", srv.bound_port)
                w.write(b"\x05\x01\x00")
                await r.readexactly(2)
                host = b"youtube.com"
                w.write(struct.pack("!BBBB", 5, 1, 0, 3) + bytes([len(host)]) + host + struct.pack("!H", 443))
                resp = await r.readexactly(10)
                assert resp[1] == guard.REP_SUCCEEDED
                w.write(b"PING")
                await w.drain()
                w.write_eof()
                assert await r.read(64) == b"ECHO:PING"
                w.close()
                await w.wait_closed()
            assert received_atyp == [guard.ATYP_IPV4] and received_ip == ["142.250.80.46"]

            # 2) IPv6 запрос (ATYP=0x04) -> отвергается кодом REP_ATYP_NOT_SUPPORTED (0x08)
            r6, w6 = await asyncio.open_connection("127.0.0.1", srv.bound_port)
            w6.write(b"\x05\x01\x00")
            await r6.readexactly(2)
            w6.write(struct.pack("!BBBB16sH", 5, 1, 0, 4, b"\x2a\x09" + b"\x00" * 14, 443))
            resp6 = await r6.readexactly(10)
            assert resp6[1] == guard.REP_ATYP_NOT_SUPPORTED
            w6.close()
            await w6.wait_closed()

            # 3) Короткий ответ ошибки от upstream обрабатывается мгновенно без 10-сек таймаута
            short_error_mode = True
            r_err, w_err = await asyncio.open_connection("127.0.0.1", srv.bound_port)
            w_err.write(b"\x05\x01\x00")
            await r_err.readexactly(2)
            w_err.write(struct.pack("!BBBB4sH", 5, 1, 0, 1, b"\x01\x01\x01\x01", 443))
            resp_err = await r_err.readexactly(10)
            assert resp_err[1] == guard.REP_GENERAL_FAILURE
            w_err.close()
            await w_err.wait_closed()
        finally:
            await srv.stop()
            up_srv.close()
            await up_srv.wait_closed()

    asyncio.run(_run_proxy_e2e())

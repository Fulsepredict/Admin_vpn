#!/usr/bin/env python3
"""
Локальный SOCKS5 -> SOCKS5 шлюз принудительного IPv4-only выхода для Cloudflare WARP.
Принимает запросы от Hysteria 2 (127.0.0.1:40000), резолвит домены строго в публичный
AF_INET, блокирует IPv6 (ATYP=0x04), приватные/CGNAT (CVE-2024-4032)/FakeIP диапазоны
и пересылает в warp-svc (127.0.0.1:40001) исключительно ATYP=0x01 (IPv4).
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import signal
import socket
import struct
from typing import Tuple

SOCKS_VERSION = 0x05
AUTH_NONE = 0x00
AUTH_NO_ACCEPTABLE = 0xFF
CMD_CONNECT = 0x01

ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

REP_SUCCEEDED = 0x00
REP_GENERAL_FAILURE = 0x01
REP_NOT_ALLOWED = 0x02
REP_HOST_UNREACHABLE = 0x04
REP_CMD_NOT_SUPPORTED = 0x07
REP_ATYP_NOT_SUPPORTED = 0x08

HANDSHAKE_TIMEOUT_SEC = 10.0
DNS_TIMEOUT_SEC = 5.0
UPSTREAM_CONNECT_TIMEOUT_SEC = 10.0
CLOSE_TIMEOUT_SEC = 2.0
PIPE_CHUNK_BYTES = 65536

TCP_KEEPIDLE_SEC = 25
TCP_KEEPINTVL_SEC = 10
TCP_KEEPCNT_NUM = 5

# Явная блокировка CGNAT (обход CVE-2024-4032 на старых Python 3.10) и FakeIP (RFC 2544)
CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
BENCHMARK_FAKEIP_NET = ipaddress.IPv4Network("198.18.0.0/15")


def is_allowed_public_ipv4(ip_text: str) -> bool:
    """Проверяет, что строка является глобально маршрутизируемым публичным IPv4."""
    try:
        addr = ipaddress.IPv4Address(ip_text)
    except ipaddress.AddressValueError:
        return False
    if (
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or addr in CGNAT_NET
        or addr in BENCHMARK_FAKEIP_NET
    ):
        return False
    return True


async def resolve_public_ipv4(host: str, port: int) -> str:
    """Резолвит имя хоста строго в публичный IPv4 (`AF_INET`), защищая от DNS-rebinding."""
    loop = asyncio.get_running_loop()
    infos = await asyncio.wait_for(
        loop.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM),
        timeout=DNS_TIMEOUT_SEC,
    )
    for info in infos:
        candidate = info[4][0]
        if is_allowed_public_ipv4(candidate):
            return candidate
    raise PermissionError(f"Host {host!r} resolved only to non-public IPv4 addresses")


def enable_tcp_keepalive(writer: asyncio.StreamWriter) -> None:
    """Включает короткие TCP KeepAlive (25 с) против сброса длинных стримов IDE."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, TCP_KEEPIDLE_SEC)
        if hasattr(socket, "TCP_KEEPINTVL"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, TCP_KEEPINTVL_SEC)
        if hasattr(socket, "TCP_KEEPCNT"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, TCP_KEEPCNT_NUM)
    except OSError:
        pass


async def safe_close_writer(writer: asyncio.StreamWriter | None) -> None:
    """Безопасно закрывает StreamWriter с ограниченным ожиданием, исключая зависание."""
    if writer is None:
        return
    try:
        if not writer.is_closing():
            writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=CLOSE_TIMEOUT_SEC)
    except (OSError, asyncio.TimeoutError, asyncio.CancelledError, RuntimeError):
        pass


def _socks5_reply(rep: int) -> bytes:
    return struct.pack("!BBBB4sH", SOCKS_VERSION, rep, 0x00, ATYP_IPV4, b"\x00\x00\x00\x00", 0)


async def _read_exact(reader: asyncio.StreamReader, length: int) -> bytes:
    return await asyncio.wait_for(reader.readexactly(length), timeout=HANDSHAKE_TIMEOUT_SEC)


async def _skip_upstream_bound_addr(reader: asyncio.StreamReader, atyp: int) -> None:
    if atyp == ATYP_IPV4:
        await _read_exact(reader, 6)
    elif atyp == ATYP_IPV6:
        await _read_exact(reader, 18)
    elif atyp == ATYP_DOMAIN:
        dlen = (await _read_exact(reader, 1))[0]
        await _read_exact(reader, dlen + 2)
    else:
        raise ValueError(f"Unexpected upstream ATYP: {atyp}")


async def _connect_upstream_ipv4(
    upstream_host: str, upstream_port: int, target_ipv4: str, target_port: int
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    up_reader, up_writer = await asyncio.wait_for(
        asyncio.open_connection(upstream_host, upstream_port),
        timeout=UPSTREAM_CONNECT_TIMEOUT_SEC,
    )
    try:
        enable_tcp_keepalive(up_writer)
        up_writer.write(struct.pack("!BBB", SOCKS_VERSION, 1, AUTH_NONE))
        await up_writer.drain()
        ver, method = struct.unpack("!BB", await _read_exact(up_reader, 2))
        if ver != SOCKS_VERSION or method != AUTH_NONE:
            raise ConnectionError("Upstream SOCKS5 rejected no-auth negotiation")

        packed_ip = ipaddress.IPv4Address(target_ipv4).packed
        req = struct.pack("!BBBB4sH", SOCKS_VERSION, CMD_CONNECT, 0x00, ATYP_IPV4, packed_ip, target_port)
        up_writer.write(req)
        await up_writer.drain()

        r_ver, rep, _rsv, r_atyp = struct.unpack("!BBBB", await _read_exact(up_reader, 4))
        if r_ver != SOCKS_VERSION or rep != REP_SUCCEEDED:
            raise ConnectionError(f"Upstream SOCKS5 connect failed with code {rep}")
        await _skip_upstream_bound_addr(up_reader, r_atyp)
        return up_reader, up_writer
    except BaseException:
        await safe_close_writer(up_writer)
        raise


async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
    try:
        while True:
            chunk = await src.read(PIPE_CHUNK_BYTES)
            if not chunk:
                break
            dst.write(chunk)
            await dst.drain()
    except (OSError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            if dst.can_write_eof() and not dst.is_closing():
                dst.write_eof()
        except OSError:
            pass


class WarpIPv4GuardServer:
    """Асинхронный локальный SOCKS5-сервер фильтрации в IPv4-only."""

    def __init__(self, listen_host: str, listen_port: int, upstream_host: str, upstream_port: int) -> None:
        if not ipaddress.ip_address(listen_host).is_loopback:
            raise ValueError(f"Listen address must be loopback, got {listen_host!r}")
        if not ipaddress.ip_address(upstream_host).is_loopback:
            raise ValueError(f"Upstream address must be loopback, got {upstream_host!r}")
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self._server: asyncio.AbstractServer | None = None
        self._active_tasks: set[asyncio.Task[None]] = set()

    @property
    def bound_port(self) -> int:
        if not self._server or not self._server.sockets:
            return self.listen_port
        return int(self._server.sockets[0].getsockname()[1])

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._on_client_connected, host=self.listen_host, port=self.listen_port
        )

    def _on_client_connected(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(self._handle_client(reader, writer))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self._active_tasks:
            tasks = tuple(self._active_tasks)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        up_writer: asyncio.StreamWriter | None = None
        try:
            enable_tcp_keepalive(writer)
            ver, nmethods = struct.unpack("!BB", await _read_exact(reader, 2))
            if ver != SOCKS_VERSION or nmethods == 0:
                return
            methods = await _read_exact(reader, nmethods)
            if AUTH_NONE not in methods:
                writer.write(struct.pack("!BB", SOCKS_VERSION, AUTH_NO_ACCEPTABLE))
                await writer.drain()
                return
            writer.write(struct.pack("!BB", SOCKS_VERSION, AUTH_NONE))
            await writer.drain()

            r_ver, cmd, _rsv, atyp = struct.unpack("!BBBB", await _read_exact(reader, 4))
            if r_ver != SOCKS_VERSION:
                return
            if cmd != CMD_CONNECT:
                writer.write(_socks5_reply(REP_CMD_NOT_SUPPORTED))
                await writer.drain()
                return

            if atyp == ATYP_IPV6:
                await _read_exact(reader, 18)
                writer.write(_socks5_reply(REP_ATYP_NOT_SUPPORTED))
                await writer.drain()
                return
            if atyp == ATYP_IPV4:
                raw_ip = await _read_exact(reader, 4)
                target_port = struct.unpack("!H", await _read_exact(reader, 2))[0]
                target_ip = str(ipaddress.IPv4Address(raw_ip))
                if target_port == 0 or not is_allowed_public_ipv4(target_ip):
                    writer.write(_socks5_reply(REP_NOT_ALLOWED))
                    await writer.drain()
                    return
            elif atyp == ATYP_DOMAIN:
                dlen = (await _read_exact(reader, 1))[0]
                domain = (await _read_exact(reader, dlen)).decode("ascii", errors="strict")
                target_port = struct.unpack("!H", await _read_exact(reader, 2))[0]
                if not domain or target_port == 0:
                    writer.write(_socks5_reply(REP_NOT_ALLOWED))
                    await writer.drain()
                    return
                try:
                    target_ip = await resolve_public_ipv4(domain, target_port)
                except PermissionError:
                    writer.write(_socks5_reply(REP_NOT_ALLOWED))
                    await writer.drain()
                    return
                except (OSError, asyncio.TimeoutError):
                    writer.write(_socks5_reply(REP_HOST_UNREACHABLE))
                    await writer.drain()
                    return
            else:
                writer.write(_socks5_reply(REP_ATYP_NOT_SUPPORTED))
                await writer.drain()
                return

            try:
                up_reader, up_writer = await _connect_upstream_ipv4(
                    self.upstream_host, self.upstream_port, target_ip, target_port
                )
            except (OSError, ConnectionError, asyncio.TimeoutError, ValueError):
                writer.write(_socks5_reply(REP_GENERAL_FAILURE))
                await writer.drain()
                return

            writer.write(_socks5_reply(REP_SUCCEEDED))
            await writer.drain()
            await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError, UnicodeDecodeError):
            pass
        finally:
            if up_writer is not None and not up_writer.is_closing():
                up_writer.close()
            if not writer.is_closing():
                writer.close()
            await safe_close_writer(up_writer)
            await safe_close_writer(writer)


def parse_host_port(spec: str) -> Tuple[str, int]:
    host, sep, port_str = spec.rpartition(":")
    if not sep or not host:
        raise argparse.ArgumentTypeError(f"Expected HOST:PORT, got {spec!r}")
    port = int(port_str)
    if not (0 <= port <= 65535):
        raise argparse.ArgumentTypeError(f"Port out of range: {port}")
    return host, port


async def _run_daemon(listen_spec: Tuple[str, int], upstream_spec: Tuple[str, int]) -> None:
    guard = WarpIPv4GuardServer(listen_spec[0], listen_spec[1], upstream_spec[0], upstream_spec[1])
    await guard.start()
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass
    try:
        await stop_event.wait()
    finally:
        await guard.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description="Admin_vpn SOCKS5 IPv4-Only Guard for Cloudflare WARP")
    parser.add_argument("--listen", type=parse_host_port, default=("127.0.0.1", 40000))
    parser.add_argument("--upstream", type=parse_host_port, default=("127.0.0.1", 40001))
    args = parser.parse_args()
    asyncio.run(_run_daemon(args.listen, args.upstream))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

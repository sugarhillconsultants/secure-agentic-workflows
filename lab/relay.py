"""Localhost relay for the in-cluster evaluation runner (M5e, incident #22).

The lab's tools address everything as localhost: the MCP servers at localhost:8701-8707 (the
URLs the allowlist pins and the servers check tokens against), Keycloak at localhost:8080 (the
issuer in every token), Postgres, OPA and the model. On the operator's machine port-forwards
provide that view. In the runner's pod this relay does, as a sidecar sharing the pod's network:
it listens on 127.0.0.1 only and copies bytes to the matching Service. So the tools run
unchanged, with no port-forward between them and the lab.

    SAW_RELAY="8080=keycloak:8080,8701=mcp-matters:8000,18000=vllm.llm:8000" python lab/relay.py
"""

from __future__ import annotations

import asyncio
import os
import sys


def parse(spec: str) -> dict[int, tuple[str, int]]:
    """'8080=keycloak:8080,8701=mcp-matters:8000' -> {8080: ('keycloak', 8080), ...}"""
    routes: dict[int, tuple[str, int]] = {}
    for item in filter(None, (s.strip() for s in spec.split(","))):
        local, _, remote = item.partition("=")
        host, _, port = remote.rpartition(":")
        if not (local.isdigit() and host and port.isdigit()):
            raise ValueError(f"bad route {item!r}: use LOCALPORT=HOST:PORT")
        if int(local) in routes:
            raise ValueError(f"port {local} listed twice")
        routes[int(local)] = (host, int(port))
    if not routes:
        raise ValueError("no routes")
    return routes


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Copy one direction. At end of input, pass the half-close on (the other direction may
    still be sending its reply) rather than closing the connection."""
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except (ConnectionError, OSError):
        pass


def _close(*writers: asyncio.StreamWriter) -> None:
    for w in writers:
        try:
            w.close()
        except Exception:  # noqa: BLE001, S110 (already closing)
            pass


def handler(host: str, port: int):
    async def handle(client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter) -> None:
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=10)
        except (OSError, TimeoutError) as e:
            print(f"relay: {host}:{port} unreachable: {e}", file=sys.stderr, flush=True)
            _close(client_w)
            return
        try:
            await asyncio.gather(_pipe(client_r, up_w), _pipe(up_r, client_w))
        finally:
            _close(up_w, client_w)

    return handle


async def serve(routes: dict[int, tuple[str, int]], bind: str = "127.0.0.1"):
    servers = [
        await asyncio.start_server(handler(h, p), bind, local) for local, (h, p) in routes.items()
    ]
    for local, (h, p) in sorted(routes.items()):
        print(f"relay: {bind}:{local} -> {h}:{p}", flush=True)
    return servers


async def main() -> None:
    servers = await serve(parse(os.environ["SAW_RELAY"]))
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())

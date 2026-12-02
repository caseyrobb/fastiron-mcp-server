"""ICX MCP server entrypoint.

Local (stdio):           python -m icx_mcp.server
Kubernetes (HTTP):       ICX_TRANSPORT=streamable-http python -m icx_mcp.server
                         -> MCP at http://<pod>:8000/mcp, probes at /health
"""

from __future__ import annotations

import asyncio
import logging
import sys

from mcp.server.fastmcp import FastMCP
from starlette.requests import Request
from starlette.responses import JSONResponse

from . import __version__
from .inventory import Settings, get_settings
from .restconf_client import RestconfClient
from .ssh_client import SSHClient
from .tools import cli, config, interfaces, lldp, logs, poe, stp, system, vlans
from .tools._common import Backends

INSTRUCTIONS = """\
Read-only access to one Ruckus ICX 7450 switch (FastIron 09.0.10k).
Nothing here can change the switch; when recommending changes, output FastIron CLI for a
human to review and apply.
Start with get_system_info. Use filters (name_filter, port_filter, vlan, section) to keep
results small. Port names are unit/module/port, e.g. 1/1/12; uplink module ports 1/2/x.
Each result's `source` says whether RESTCONF or the SSH fallback answered. If a tool reports
that no RESTCONF path worked, discover_restconf lists the YANG modules the switch exposes.
"""


class _RedactingFilter(logging.Filter):
    """Belt-and-braces: scrub the configured password from any log line."""

    def __init__(self, secrets: list[str]):
        super().__init__()
        self._secrets = [s for s in secrets if s]

    def filter(self, record: logging.LogRecord) -> bool:
        if self._secrets:
            msg = record.getMessage()
            for s in self._secrets:
                msg = msg.replace(s, "<redacted>")
            record.msg, record.args = msg, None
        return True


def setup_logging(settings: Settings) -> None:
    # Always log to stderr: stdout carries the MCP stdio protocol.
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    handler.addFilter(_RedactingFilter([
        settings.password.get_secret_value(),
        settings.ssh_password.get_secret_value(),
        settings.enable_password.get_secret_value(),
    ]))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel("DEBUG" if settings.debug else settings.log_level.upper())
    # Keep chatty libraries quiet unless debugging.
    for noisy in ("httpx", "httpcore", "paramiko", "netmiko"):
        logging.getLogger(noisy).setLevel(logging.DEBUG if settings.debug else logging.WARNING)


def build_server(settings: Settings | None = None) -> tuple[FastMCP, Backends]:
    settings = settings or get_settings()
    backends = Backends(settings=settings, restconf=RestconfClient(settings),
                        ssh=SSHClient(settings))
    mcp = FastMCP(
        "icx-mcp",
        instructions=INSTRUCTIONS,
        host=settings.http_host,
        port=settings.http_port,
        stateless_http=True,
        log_level=settings.log_level.upper(),
    )

    for module in (system, interfaces, poe, stp, vlans, lldp, logs, config, cli):
        module.register(mcp, backends)

    @mcp.custom_route("/health", methods=["GET"])
    async def health(request: Request) -> JSONResponse:
        """Liveness/readiness. Does not touch the switch unless ?deep=1."""
        body: dict = {"status": "ok", "version": __version__, "device": settings.name,
                      "configured": bool(settings.host and settings.username)}
        if request.query_params.get("deep") in ("1", "true"):
            try:
                await backends.restconf.get("/.well-known/host-meta")
                body["switch_reachable"] = True
            except Exception as exc:  # noqa: BLE001 - report, don't crash the probe
                body["switch_reachable"] = False
                body["error"] = type(exc).__name__
                return JSONResponse(body, status_code=503)
        return JSONResponse(body)

    return mcp, backends


async def _amain(settings: Settings) -> None:
    mcp, backends = build_server(settings)
    log = logging.getLogger("icx_mcp")
    log.info("icx-mcp %s starting (transport=%s, device=%s, host=%s)", __version__,
             settings.transport, settings.name, settings.host or "<unset>")
    if not settings.host:
        log.warning("ICX_HOST is not set; tools will return configuration errors.")
    try:
        if settings.transport == "streamable-http":
            await mcp.run_streamable_http_async()
        else:
            await mcp.run_stdio_async()
    finally:
        await backends.restconf.aclose()
        await backends.ssh.aclose()


def main() -> None:
    settings = get_settings()
    setup_logging(settings)
    try:
        asyncio.run(_amain(settings))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

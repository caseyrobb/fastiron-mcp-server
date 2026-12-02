"""Allowlisted raw show-command tool (SSH)."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from ..ssh_client import ALLOWED_PREFIXES, SSHCommandNotAllowed, validate_command
from ._common import FALLBACK_ERRORS, RO, Backends, describe_exc, error_result, truncate_text
from .config import redact_text


async def run_show_command(b: Backends, command: str, max_chars: int = 20000) -> dict[str, Any]:
    try:
        cmd = validate_command(command)
    except SSHCommandNotAllowed as exc:
        return error_result(b, str(exc), allowed_prefixes=list(ALLOWED_PREFIXES))
    if not b.ssh.enabled:
        return error_result(b, "SSH is disabled; run_show_command needs SSH.")
    try:
        text = await b.ssh.run_one(cmd)
    except FALLBACK_ERRORS as exc:
        return error_result(b, "SSH command failed", ssh_error=describe_exc(exc))
    text, truncated = truncate_text(redact_text(text), max(1000, min(max_chars, 200_000)))
    return b.envelope("ssh", ok=True, command=cmd, truncated=truncated, output=text)


def register(mcp: FastMCP, b: Backends) -> None:
    @mcp.tool(name="run_show_command", annotations=RO)
    async def _run_show_command(command: str, max_chars: int = 20000) -> dict[str, Any]:
        """Run ONE read-only FastIron `show` command over SSH and return its raw text.

        Use this only when no structured tool covers what you need (e.g. "show lldp
        neighbors detail", "show log", "show mac-address ethernet 1/1/5",
        "show interfaces ethernet 1/1/5", "show media", "show errdisable recovery").
        Only allowlisted `show` prefixes are accepted; pipes, semicolons and
        configuration commands are rejected. Secrets in output are redacted.

        Args:
            command: e.g. "show lldp neighbors detail ports ethernet 1/1/1".
            max_chars: Output cap (default 20000).
        """
        return await run_show_command(b, command, max_chars)

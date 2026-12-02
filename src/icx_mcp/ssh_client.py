"""SSH/CLI fallback via Netmiko (read-only, allowlisted show commands).

Used only when RESTCONF does not expose the data cleanly (e.g. CLI-formatted
running-config, ``show inline power``). Each call opens a short-lived session,
runs the command(s) and disconnects, so there is never a lingering session on the
switch. Netmiko is blocking, so calls run in a worker thread and are serialized
with a lock (FastIron has a small SSH session limit).
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

from .inventory import Settings

log = logging.getLogger(__name__)

# Exact commands or prefixes allowed. Anything not matching is rejected *before*
# a session is opened. Keep this strictly to read-only "show" commands.
ALLOWED_PREFIXES: tuple[str, ...] = (
    "show version",
    "show running-config",
    "show interfaces",
    "show interfaces brief",
    "show inline power",
    "show span",
    "show spanning-tree",
    "show 802-1w",
    "show vlan",
    "show lldp",
    "show lldp neighbors",
    "show log",
    "show logging",
    "show cpu-utilization",
    "show memory",
    "show chassis",
    "show stack",
    "show mac-address",
    "show statistics",
    "show media",
    "show optic",
    "show uptime",
    "show clock",
    "show flash",
    "show ip interface",
    "show ip route",
    "show errdisable",
)

# Characters that could chain/redirect commands or start a new one.
_FORBIDDEN = re.compile(r"[;\n\r`$|&<>]")
_ALLOWED_ARG = re.compile(r"^[A-Za-z0-9 _./:\-]*$")


class SSHError(Exception):
    pass


class SSHCommandNotAllowed(SSHError):
    pass


def validate_command(command: str) -> str:
    """Normalize and check a command against the allowlist. Returns normalized cmd."""
    cmd = " ".join(command.strip().split())
    if not cmd:
        raise SSHCommandNotAllowed("Empty command")
    if _FORBIDDEN.search(command):
        raise SSHCommandNotAllowed("Command contains forbidden characters")
    if not _ALLOWED_ARG.match(cmd):
        raise SSHCommandNotAllowed("Command contains characters outside [A-Za-z0-9 _./:-]")
    lowered = cmd.lower()
    for prefix in ALLOWED_PREFIXES:
        if lowered == prefix or lowered.startswith(prefix + " "):
            return cmd
    raise SSHCommandNotAllowed(
        f"Command {cmd!r} is not on the read-only allowlist. Allowed prefixes: "
        + ", ".join(ALLOWED_PREFIXES)
    )


class SSHClient:
    def __init__(self, settings: Settings):
        self._settings = settings
        self._lock = asyncio.Lock()

    @property
    def enabled(self) -> bool:
        s = self._settings
        return bool(s.ssh_enabled and s.host and s.effective_ssh_username)

    def _device_params(self) -> dict[str, Any]:
        s = self._settings
        params: dict[str, Any] = {
            "device_type": "ruckus_fastiron",
            "host": s.host,
            "port": s.ssh_port,
            "username": s.effective_ssh_username,
            "password": s.effective_ssh_password.get_secret_value(),
            "conn_timeout": s.ssh_timeout,
            "auth_timeout": s.ssh_timeout,
            "banner_timeout": s.ssh_timeout,
            "fast_cli": False,
        }
        secret = s.enable_password.get_secret_value()
        if secret:
            params["secret"] = secret
        return params

    def _run_blocking(self, commands: list[str]) -> dict[str, str]:
        from netmiko import ConnectHandler  # imported lazily: heavy import
        from netmiko.exceptions import (
            NetmikoAuthenticationException,
            NetmikoTimeoutException,
        )

        try:
            with ConnectHandler(**self._device_params()) as conn:
                # Paging: Netmiko's ruckus_fastiron driver sends "skip-page-display"
                # during session preparation, the FastIron equivalent of
                # "terminal length 0".
                if self._settings.enable_password.get_secret_value():
                    conn.enable()
                return {
                    c: conn.send_command(c, read_timeout=self._settings.ssh_timeout)
                    for c in commands
                }
        except NetmikoAuthenticationException as exc:
            raise SSHError("SSH authentication failed (check ICX_SSH_USERNAME/PASSWORD)") from exc
        except NetmikoTimeoutException as exc:
            raise SSHError(f"SSH timeout connecting to {self._settings.host}") from exc

    async def run(self, *commands: str) -> dict[str, str]:
        """Run one or more allowlisted show commands; returns {command: output}."""
        if not self.enabled:
            raise SSHError("SSH fallback disabled or not configured (ICX_SSH_ENABLED / ICX_HOST)")
        validated = [validate_command(c) for c in commands]
        async with self._lock:
            log.info("SSH running %d command(s): %s", len(validated), ", ".join(validated))
            return await asyncio.to_thread(self._run_blocking, validated)

    async def run_one(self, command: str) -> str:
        return (await self.run(command))[validate_command(command)]

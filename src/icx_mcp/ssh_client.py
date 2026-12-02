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
import time
from collections.abc import Callable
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
    """Allowlisted show commands over one reused SSH session.

    The session is opened on first use and kept for ``ICX_SSH_IDLE_TIMEOUT`` seconds
    after the last command (default 300; 0 = new session per call). Reuse avoids a
    ~10 s login per call and the 4 login/logout lines each login adds to the switch log.
    Calls are serialized (one channel, Netmiko is blocking). A dead session (switch
    exec-timeout, network blip) is detected and reopened once; that is safe because
    only read-only show commands are ever sent.
    """

    def __init__(self, settings: Settings,
                 connect_factory: Callable[..., Any] | None = None):
        self._settings = settings
        self._lock = asyncio.Lock()
        self._conn: Any = None
        self._connect_factory = connect_factory
        self._idle_handle: asyncio.TimerHandle | None = None
        self._idle_task: asyncio.Task | None = None
        self._last_used = 0.0
        self.connections_opened = 0
        # Wall-clock time the current session was opened (used by get_logs to
        # calibrate log timestamps against the switch clock via the login log line).
        self.connected_at: float | None = None

    @property
    def enabled(self) -> bool:
        s = self._settings
        return bool(s.ssh_enabled and s.host and s.effective_ssh_username)

    @property
    def session_open(self) -> bool:
        return self._conn is not None

    def status(self) -> dict[str, Any]:
        return {
            "session_open": self.session_open,
            "connections_opened": self.connections_opened,
            "idle_timeout_s": self._settings.ssh_idle_timeout,
        }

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

    # -- blocking helpers (run in a worker thread, always under self._lock) ----
    def _connect_blocking(self) -> Any:
        factory = self._connect_factory
        if factory is None:
            from netmiko import ConnectHandler  # imported lazily: heavy import

            factory = ConnectHandler
        # Paging: Netmiko's ruckus_fastiron driver sends "skip-page-display" during
        # session preparation, the FastIron equivalent of "terminal length 0".
        started = time.time()
        conn = factory(**self._device_params())
        self.connected_at = started
        if self._settings.enable_password.get_secret_value():
            conn.enable()
        self.connections_opened += 1
        log.info("SSH session opened to %s (total opened: %d)", self._settings.host,
                 self.connections_opened)
        return conn

    def _disconnect_blocking(self) -> None:
        conn, self._conn = self._conn, None
        self.connected_at = None
        if conn is not None:
            try:
                conn.disconnect()
            except Exception:  # noqa: BLE001 - best effort on a possibly dead session
                log.debug("SSH disconnect raised", exc_info=True)
            log.info("SSH session closed")

    def _alive(self) -> bool:
        try:
            return bool(self._conn is not None and self._conn.is_alive())
        except Exception:  # noqa: BLE001
            return False

    def _run_blocking(self, commands: list[str]) -> dict[str, str]:
        from netmiko.exceptions import (
            NetmikoAuthenticationException,
            NetmikoTimeoutException,
        )

        last_exc: Exception | None = None
        for attempt in (1, 2):
            reused = self._alive()
            try:
                if not reused:
                    self._disconnect_blocking()
                    self._conn = self._connect_blocking()
                return {c: self._conn.send_command(c, read_timeout=self._settings.ssh_timeout)
                        for c in commands}
            except NetmikoAuthenticationException as exc:
                self._disconnect_blocking()
                raise SSHError(
                    "SSH authentication failed (check ICX_SSH_USERNAME/PASSWORD)") from exc
            except NetmikoTimeoutException as exc:
                self._disconnect_blocking()
                raise SSHError(f"SSH timeout connecting to {self._settings.host}") from exc
            except Exception as exc:  # noqa: BLE001
                # Typically a reused session the switch dropped (ReadTimeout, EOFError,
                # OSError, paramiko errors). Reopen once; show commands are safe to repeat.
                last_exc = exc
                self._disconnect_blocking()
                if not reused or attempt == 2:
                    break
                log.warning("SSH session failed (%s); reconnecting", type(exc).__name__)
        raise SSHError(f"SSH command failed: {type(last_exc).__name__}: {last_exc}")

    # -- idle handling ---------------------------------------------------------
    def _schedule_idle_close(self) -> None:
        if self._idle_handle is not None:
            self._idle_handle.cancel()
        timeout = self._settings.ssh_idle_timeout
        if timeout > 0 and self._conn is not None:
            loop = asyncio.get_running_loop()
            def fire() -> None:
                self._idle_task = loop.create_task(self._close_if_idle())

            self._idle_handle = loop.call_later(timeout, fire)

    async def _close_if_idle(self) -> None:
        async with self._lock:
            idle = time.monotonic() - self._last_used
            if self._conn is not None and idle >= self._settings.ssh_idle_timeout - 0.5:
                await asyncio.to_thread(self._disconnect_blocking)

    # -- public API ------------------------------------------------------------
    async def run(self, *commands: str) -> dict[str, str]:
        """Run one or more allowlisted show commands; returns {command: output}."""
        if not self.enabled:
            raise SSHError("SSH fallback disabled or not configured (ICX_SSH_ENABLED / ICX_HOST)")
        validated = [validate_command(c) for c in commands]
        async with self._lock:
            log.info("SSH running %d command(s): %s", len(validated), ", ".join(validated))
            try:
                return await asyncio.to_thread(self._run_blocking, validated)
            finally:
                self._last_used = time.monotonic()
                if self._settings.ssh_idle_timeout <= 0:
                    await asyncio.to_thread(self._disconnect_blocking)
                else:
                    self._schedule_idle_close()

    async def run_one(self, command: str) -> str:
        return (await self.run(command))[validate_command(command)]

    async def aclose(self) -> None:
        """Close the session (server shutdown)."""
        if self._idle_handle is not None:
            self._idle_handle.cancel()
            self._idle_handle = None
        async with self._lock:
            await asyncio.to_thread(self._disconnect_blocking)

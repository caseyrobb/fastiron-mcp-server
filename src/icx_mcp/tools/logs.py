"""Switch log tool (local log buffer via `show logging`).

FastIron 09.0.10 has no RESTCONF/YANG model for the syslog buffer, so this tool is
SSH-only. Each line looks like ``Dec 02 07:30:34:I:Security: <message>`` (no year,
switch-local time, newest first). ``show clock`` is read in the same SSH session to
anchor the year and to support ``since_minutes``.
"""

from __future__ import annotations

import re
import time
from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP

from ._common import FALLBACK_ERRORS, RO, Backends, describe_exc, error_result

# FastIron level codes -> (syslog severity number, name)
LEVELS: dict[str, tuple[int, str]] = {
    "M": (0, "emergency"),
    "A": (1, "alert"),
    "C": (2, "critical"),
    "E": (3, "error"),
    "W": (4, "warning"),
    "N": (5, "notification"),
    "I": (6, "informational"),
    "D": (7, "debugging"),
}
SEVERITY_BY_NAME = {name: num for num, name in LEVELS.values()}
Severity = Literal["emergency", "alert", "critical", "error", "warning", "notification",
                   "informational", "debugging"]

_ENTRY = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2}):"
    r"(?P<lvl>[MACEWNID]):(?P<fac>[^:]+):\s?(?P<msg>.*?)\s*$"
)
_CLOCK = re.compile(
    r"(?P<time>\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+(?P<tz>\S+)\s+\w{3}\s+"
    r"(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<year>\d{4})"
)


def parse_show_clock(text: str) -> tuple[datetime | None, str | None]:
    m = _CLOCK.search(text)
    if not m:
        return None, None
    dt = datetime.strptime(f"{m['year']} {m['mon']} {m['day']} {m['time']}",
                           "%Y %b %d %H:%M:%S")
    return dt, m["tz"]


def _infer_timestamp(em: re.Match, now: datetime) -> str | None:
    """Entries have no year: use the switch clock's, or the previous year if that
    would put the entry in the future (e.g. Dec entries read in January)."""
    for year in (now.year, now.year - 1):
        try:
            ts = datetime.strptime(f"{year} {em['mon']} {em['day']} {em['time']}",
                                   "%Y %b %d %H:%M:%S")
        except ValueError:  # Feb 29 in a non-leap year
            continue
        if ts <= now + timedelta(days=1):
            return ts.isoformat()
    return None


def parse_show_logging(text: str, now: datetime | None = None) -> dict[str, Any]:
    """Parse `show logging` into header info and entries (newest first, as printed).

    Years are inferred from ``now`` (the switch clock): an entry whose month/day is
    later than ``now`` belongs to the previous year.
    """
    header: dict[str, Any] = {}
    m = re.search(r"Syslog logging:\s*(\w+)", text)
    if m:
        header["syslog_logging"] = m.group(1)
    m = re.search(r"Buffer logging:\s*level\s+(\w+),\s*(\d+)\s+messages logged", text)
    if m:
        header["buffer_levels"] = [LEVELS[c][1] for c in m.group(1) if c in LEVELS]
        header["messages_logged"] = int(m.group(2))
    m = re.search(r"\(\s*(\d+)\s+messages dropped", text)
    if m:
        header["messages_dropped"] = int(m.group(1))

    entries: list[dict[str, Any]] = []
    buffer = "dynamic"
    for line in text.splitlines():
        low = line.strip().lower()
        if low.startswith("static log buffer"):
            buffer = "static"
            continue
        if low.startswith("dynamic log buffer"):
            buffer = "dynamic"
            continue
        em = _ENTRY.match(line)
        if not em:
            if entries and line.startswith((" ", "\t")) and line.strip():
                entries[-1]["message"] += " " + line.strip()  # wrapped continuation
            continue
        sev, sev_name = LEVELS[em["lvl"]]
        entry: dict[str, Any] = {
            "time": f"{em['mon']} {int(em['day']):02d} {em['time']}",
            "severity": sev_name,
            "severity_num": sev,
            "facility": em["fac"].strip(),
            "message": em["msg"],
            "buffer": buffer,
        }
        if now is not None:
            entry["timestamp"] = _infer_timestamp(em, now)
        entries.append(entry)
    return {"header": header, "entries": entries}


_OWN_LOGIN = "ssh login by {user} from"
_CAL_STEP_MIN = 15      # time-zone / DST offsets are multiples of 15 minutes
_CAL_TOLERANCE_S = 180  # login line must be within 3 min of a 15-min step


def detect_log_offset(entries: list[dict[str, Any]], connect_switch_time: datetime,
                      username: str) -> int | None:
    """Minutes that log timestamps differ from the switch clock (log - clock).

    Uses the USER EXEC login line of this server's current SSH session, whose real
    time we know (session open time, translated to the switch clock). Returns None if
    that line isn't found or doesn't sit near a 15-minute step.
    """
    needle = _OWN_LOGIN.format(user=username)
    best: tuple[float, int] | None = None
    for e in entries:
        if not e.get("timestamp") or needle not in e["message"]:
            continue
        if "to USER EXEC" not in e["message"]:
            continue
        delta = (datetime.fromisoformat(e["timestamp"]) - connect_switch_time).total_seconds()
        if abs(delta) > 14 * 3600:
            continue
        step = round(delta / (_CAL_STEP_MIN * 60)) * _CAL_STEP_MIN
        err = abs(delta - step * 60)
        if err <= _CAL_TOLERANCE_S and (best is None or err < best[0]):
            best = (err, step)
    return best[1] if best else None


def _shift(entries: list[dict[str, Any]], minutes: float) -> None:
    for e in entries:
        if e.get("timestamp"):
            ts = datetime.fromisoformat(e["timestamp"]) - timedelta(minutes=minutes)
            e["timestamp"] = ts.isoformat()


def _is_own_session(entry: dict[str, Any], username: str) -> bool:
    """This server's own SSH logins/logouts (4 lines per tool call)."""
    if not username:
        return False
    msg = entry["message"]
    return (entry["facility"] in ("Security", "sshd")
            and bool(re.search(rf"\bssh (login|logout) by {re.escape(username)}\b", msg)))


async def get_logs(
    b: Backends,
    min_severity: Severity = "informational",
    facility: str | None = None,
    match: str | None = None,
    since_minutes: int | None = None,
    limit: int = 100,
    buffer: Literal["dynamic", "static", "all"] = "all",
    include_own_sessions: bool = False,
) -> dict[str, Any]:
    if not b.ssh.enabled:
        return error_result(b, "get_logs needs SSH (FastIron has no RESTCONF model for the "
                               "log buffer) and SSH is disabled.")
    try:
        rx = re.compile(match, re.I) if match else None
    except re.error as exc:
        return error_result(b, f"Invalid regex for match: {exc}")
    try:
        outs = await b.ssh.run("show clock", "show logging")
    except FALLBACK_ERRORS as exc:
        return error_result(b, "Could not read logs over SSH.", ssh_error=describe_exc(exc))

    local_now = time.time()
    now, tz = parse_show_clock(outs["show clock"])
    parsed = parse_show_logging(outs["show logging"], now)
    entries = parsed["entries"]

    # FastIron can stamp log lines with a different offset than `show clock`
    # (observed: exactly -60 min on 09.0.10k with `clock summer-time`). Align them so
    # timestamps and since_minutes refer to the switch clock.
    username = b.settings.effective_ssh_username
    offset: float | None = b.settings.log_time_offset_minutes
    offset_source = "configured" if offset is not None else None
    connected_at = getattr(b.ssh, "connected_at", None)
    if offset is None and now is not None and connected_at:
        connect_switch_time = now - timedelta(seconds=local_now - connected_at)
        detected = detect_log_offset(entries, connect_switch_time, username)
        if detected is not None:
            offset, offset_source = detected, "auto-detected from this server's SSH login"
    if offset:
        _shift(entries, offset)
    if buffer != "all":
        entries = [e for e in entries if e["buffer"] == buffer]

    own = [e for e in entries if _is_own_session(e, username)]
    if not include_own_sessions:
        entries = [e for e in entries if not _is_own_session(e, username)]

    # Severity/facility counts over the buffer (before filters), for a quick overview.
    by_severity = Counter(e["severity"] for e in entries)
    by_facility = Counter(e["facility"] for e in entries)

    max_sev = SEVERITY_BY_NAME[min_severity]
    cutoff = now - timedelta(minutes=since_minutes) if (since_minutes and now) else None
    fac = facility.lower() if facility else None
    selected = [
        e for e in entries
        if e["severity_num"] <= max_sev
        and (fac is None or e["facility"].lower() == fac)
        and (rx is None or rx.search(e["message"]))
        and (cutoff is None or (e.get("timestamp")
                                and datetime.fromisoformat(e["timestamp"]) >= cutoff))
    ]
    # The static buffer prints before the dynamic one; present everything newest first.
    selected.sort(key=lambda e: e.get("timestamp") or "", reverse=True)
    limit = max(1, min(limit, 2000))
    out = b.envelope(
        "ssh", ok=True,
        switch_time=now.isoformat() if now else None, switch_timezone=tz,
        logging=parsed["header"],
        summary={
            "entries_in_buffer": len(entries),
            "by_severity": dict(by_severity.most_common()),
            "by_facility": dict(by_facility.most_common()),
            "own_session_lines_hidden": 0 if include_own_sessions else len(own),
        },
        matched=len(selected), returned=min(len(selected), limit),
        truncated=len(selected) > limit,
        entries=[{k: v for k, v in e.items() if k != "severity_num"}
                 for e in selected[:limit]],
        note="`timestamp` is aligned to the switch clock (`switch_time`); `time` is the raw "
             "log text. The year is inferred from the switch clock.",
    )
    out["log_clock_offset_minutes"] = offset or 0
    out["log_clock_offset_source"] = offset_source or (
        "unknown (assumed 0; set ICX_LOG_TIME_OFFSET_MINUTES if timestamps look shifted)")
    if since_minutes and now is None:
        out["warning"] = "Could not parse `show clock`; since_minutes was not applied."
    return out


def register(mcp: FastMCP, b: Backends) -> None:
    @mcp.tool(name="get_logs", annotations=RO)
    async def _get_logs(
        min_severity: Severity = "informational",
        facility: str | None = None,
        match: str | None = None,
        since_minutes: int | None = None,
        limit: int = 100,
        buffer: Literal["dynamic", "static", "all"] = "all",
        include_own_sessions: bool = False,
    ) -> dict[str, Any]:
        """Read the switch's local log buffer, newest first, with filters.

        Each entry: time, ISO timestamp (switch-local), severity, facility (e.g. STP,
        Security, System, PORT, sshd, RESTCONF), message. The summary gives counts by
        severity and facility, a quick way to spot noisy STP topology changes,
        flapping ports, PoE errors or failed logins.

        Typical uses: "anything above informational recently?" (min_severity=
        "notification"), "has port 1/1/13 been flapping?" (facility="STP" or
        match="1/1/13"), "what happened in the last hour?" (since_minutes=60).

        Args:
            min_severity: Lowest severity to include: emergency, alert, critical, error,
                warning, notification, informational (default), debugging.
            facility: Exact facility name, case-insensitive (STP, Security, System, ...).
            match: Case-insensitive regex on the message text.
            since_minutes: Only entries newer than this, relative to the switch clock.
            limit: Max entries returned (default 100, max 2000).
            buffer: "dynamic" (rolling buffer), "static" (boot/critical messages kept
                across wraps), or "all".
            include_own_sessions: Include this server's own SSH login/logout lines
                (hidden by default; every SSH-backed tool call creates 4 of them).
        """
        return await get_logs(b, min_severity, facility, match, since_minutes, limit,
                              buffer, include_own_sessions)

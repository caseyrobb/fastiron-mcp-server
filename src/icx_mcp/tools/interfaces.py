"""Interface status tool."""

from __future__ import annotations

import re
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP

from ._common import (
    FALLBACK_ERRORS,
    RO,
    Backends,
    canonical_port,
    describe_exc,
    dig,
    error_result,
    find_list,
    first,
    name_matches,
    strip_prefixes,
    to_int,
)

_COUNTERS = (
    "in-octets", "out-octets", "in-unicast-pkts", "out-unicast-pkts",
    "in-broadcast-pkts", "out-broadcast-pkts", "in-multicast-pkts", "out-multicast-pkts",
    "in-errors", "out-errors", "in-discards", "out-discards", "in-fcs-errors",
    "carrier-transitions",
)
_SPEED_RX = re.compile(r"SPEED_(\d+)(MB|GB)", re.I)


def _speed_mbps(v: Any) -> int | None:
    """Convert openconfig 'SPEED_1GB' or ietf bits/s into Mbps."""
    if v is None:
        return None
    if isinstance(v, int | float) or str(v).isdigit():
        return int(int(v) / 1_000_000)
    m = _SPEED_RX.search(str(v))
    if m:
        n = int(m.group(1))
        return n * 1000 if m.group(2).upper() == "GB" else n
    return None


def _enum(v: Any) -> str | None:
    return str(v).split(":")[-1] if v is not None else None


def normalize_interfaces(data: Any, include_counters: bool = False) -> list[dict[str, Any]]:
    """Normalize openconfig-interfaces or ietf-interfaces JSON into flat dicts."""
    d = strip_prefixes(data)
    out = []
    for itf in find_list(d, "interface"):
        if not isinstance(itf, dict) or "name" not in itf:
            continue
        st, cfg = itf.get("state", {}), itf.get("config", {})
        eth_st = dig(itf, "ethernet", "state", default={})
        eth_cfg = dig(itf, "ethernet", "config", default={})
        counters_src = st.get("counters") or itf.get("statistics") or {}
        row: dict[str, Any] = {
            "name": canonical_port(itf["name"]),
            "description": first(st, ("description",), default=cfg.get("description")
                                 or itf.get("description")) or None,
            "admin_status": _enum(first(st, ("admin-status",), default=itf.get("admin-status"))),
            "oper_status": _enum(first(st, ("oper-status",), default=itf.get("oper-status"))),
            "enabled": first(cfg, ("enabled",), default=st.get("enabled", itf.get("enabled"))),
            "type": _enum(first(st, ("type",), default=cfg.get("type") or itf.get("type"))),
            "mtu": to_int(first(st, ("mtu",), default=cfg.get("mtu"))),
            "speed_mbps": _speed_mbps(
                eth_st.get("negotiated-port-speed") or eth_st.get("port-speed")
                or eth_cfg.get("port-speed") or itf.get("speed")),
            "duplex": _enum(eth_st.get("negotiated-duplex-mode") or eth_st.get("duplex-mode")
                            or eth_cfg.get("duplex-mode")),
            "mac_address": eth_st.get("mac-address") or itf.get("phys-address"),
            "last_change": st.get("last-change") or itf.get("last-change"),
        }
        errs = {k: to_int(counters_src.get(k)) for k in ("in-errors", "out-errors",
                                                          "in-discards", "out-discards",
                                                          "in-fcs-errors")}
        errs = {k.replace("-", "_"): v for k, v in errs.items() if v is not None}
        if errs:
            row["errors"] = errs
        if include_counters and counters_src:
            row["counters"] = {k.replace("-", "_"): to_int(counters_src.get(k))
                               for k in _COUNTERS if k in counters_src}
        out.append({k: v for k, v in row.items() if v is not None})
    return out


_BRIEF_ROW = re.compile(
    r"^\s*(?P<port>\S+)\s+(?P<link>Up|Down|Disable[d]?|Err-Dis\S*|ERR-DIS\S*)\s+"
    r"(?P<state>\S+)\s+(?P<duplex>\S+)\s+(?P<speed>\S+)\s+(?P<trunk>\S+)\s+"
    r"(?P<tag>Yes|No|N/A)\s+(?P<pvid>\S+)\s+(?P<pri>\d+|N/A)\s+(?P<mac>[0-9a-f.:]+)\s*"
    r"(?P<name>.*)$",
    re.I,
)


def parse_interfaces_brief(text: str) -> list[dict[str, Any]]:
    """Parse FastIron `show interfaces brief`."""
    rows = []
    for line in text.splitlines():
        m = _BRIEF_ROW.match(line)
        if not m:
            continue
        g = m.groupdict()
        link = g["link"].lower()
        rows.append({
            "name": g["port"],
            "description": g["name"].strip() or None,
            "oper_status": "UP" if link == "up" else "DOWN",
            "admin_status": "DOWN" if link.startswith("disable") else "UP",
            "err_disabled": link.startswith("err"),
            "stp_state": g["state"] if g["state"].upper() != "N/A" else None,
            "duplex": g["duplex"] if g["duplex"].lower() not in ("none", "n/a") else None,
            "speed": g["speed"] if g["speed"].lower() not in ("none", "n/a") else None,
            "lag": g["trunk"] if g["trunk"].lower() != "none" else None,
            "tagged": g["tag"].lower() == "yes" if g["tag"].upper() != "N/A" else None,
            "pvid": to_int(g["pvid"]),
            "mac_address": g["mac"],
        })
    return [{k: v for k, v in r.items() if v is not None} for r in rows]


def _apply_filters(rows: list[dict[str, Any]], name_filter: str | None,
                   status: str, only_with_errors: bool) -> list[dict[str, Any]]:
    out = []
    for r in rows:
        if not name_matches(str(r.get("name", "")), name_filter) and not name_matches(
                str(r.get("description", "")), name_filter):
            continue
        oper = str(r.get("oper_status", "")).upper()
        if status == "up" and oper != "UP":
            continue
        if status == "down" and oper == "UP":
            continue
        if only_with_errors and not any((r.get("errors") or {}).values()):
            continue
        out.append(r)
    return out


async def get_interfaces(
    b: Backends,
    name_filter: str | None = None,
    status: Literal["any", "up", "down"] = "any",
    only_with_errors: bool = False,
    include_counters: bool = False,
) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    try:
        res = await b.restconf.fetch("interfaces")
        rows = normalize_interfaces(res.data, include_counters=include_counters)
        if rows:
            total = len(rows)
            rows = _apply_filters(rows, name_filter, status, only_with_errors)
            return b.envelope("restconf", ok=True, restconf_path=res.path,
                              total_interfaces=total, returned=len(rows), interfaces=rows)
        errors.append({"type": "EmptyResult", "message": f"{res.path} had no interfaces"})
    except FALLBACK_ERRORS as exc:
        errors.append(describe_exc(exc))

    if not b.ssh.enabled:
        return error_result(b, "Could not read interfaces via RESTCONF and SSH is disabled.",
                            restconf_errors=errors)
    try:
        text = await b.ssh.run_one("show interfaces brief")
    except FALLBACK_ERRORS as exc:
        return error_result(b, "RESTCONF and SSH both failed.", restconf_errors=errors,
                            ssh_error=describe_exc(exc))
    rows = parse_interfaces_brief(text)
    total = len(rows)
    rows = _apply_filters(rows, name_filter, status, only_with_errors)
    out = b.envelope("ssh", ok=True, total_interfaces=total, returned=len(rows),
                     interfaces=rows, restconf_errors=errors)
    if only_with_errors:
        out["note"] = "Error counters are not in `show interfaces brief`; use run_show_command " \
                      "'show interfaces ethernet <port>' for per-port error details."
    return out


def register(mcp: FastMCP, b: Backends) -> None:
    @mcp.tool(name="get_interfaces", annotations=RO)
    async def _get_interfaces(
        name_filter: str | None = None,
        status: Literal["any", "up", "down"] = "any",
        only_with_errors: bool = False,
        include_counters: bool = False,
    ) -> dict[str, Any]:
        """List switch ports and their state: admin/oper status, speed, duplex,
        description, MTU, MAC and error counters (in/out errors, discards, FCS).

        Use filters to keep output small on the 48-port ICX 7450.

        Args:
            name_filter: Substring or glob matched against port name OR description,
                e.g. "1/1/5", "1/2/*", "ethernet1/1/1*", "uplink". Case-insensitive.
            status: "up" = only operationally up ports, "down" = only non-up ports.
            only_with_errors: Only ports with non-zero error/discard counters
                (RESTCONF only; SSH fallback lacks counters).
            include_counters: Add full traffic counters (octets, unicast/broadcast/
                multicast packets, carrier transitions).

        Returns {source, total_interfaces, returned, interfaces:[...]}.
        """
        return await get_interfaces(b, name_filter, status, only_with_errors, include_counters)

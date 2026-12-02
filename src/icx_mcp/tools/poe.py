"""PoE (Power over Ethernet) status tool."""

from __future__ import annotations

import json
import re
from typing import Any

from mcp.server.fastmcp import FastMCP

from ._common import (
    FALLBACK_ERRORS,
    RO,
    Backends,
    canonical_port,
    describe_exc,
    error_result,
    find_list,
    name_matches,
    strip_prefixes,
    to_float,
    to_int,
)


def _find_poe(obj: Any) -> dict[str, Any] | None:
    """Locate a 'poe' / 'power-over-ethernet' container anywhere inside one interface."""
    if isinstance(obj, dict):
        for k in ("poe", "power-over-ethernet", "inline-power"):
            if isinstance(obj.get(k), dict):
                return obj[k]
        for v in obj.values():
            found = _find_poe(v)
            if found is not None:
                return found
    return None


def _watts(v: Any, unit_hint: str = "W") -> float | None:
    f = to_float(v)
    if f is None:
        return None
    return round(f / 1000, 2) if unit_hint == "mW" else round(f, 2)


def normalize_poe(data: Any) -> list[dict[str, Any]]:
    """Extract per-port PoE info from openconfig-interfaces JSON.

    FastIron exposes PoE via the ICX augment ``icx-openconfig-if-poe-aug:poe`` under
    ``openconfig-if-ethernet:ethernet``, with ``power-used`` in **milliwatts**
    (e.g. "7000.0"). The standard openconfig-if-poe model uses watts.
    """
    icx_aug = "icx-openconfig-if-poe-aug" in json.dumps(data)
    unit = "mW" if icx_aug else "W"
    d = strip_prefixes(data)
    ports = []
    for itf in find_list(d, "interface"):
        if not isinstance(itf, dict):
            continue
        poe = _find_poe(itf)
        if poe is None:
            continue
        st = {**poe.get("config", {}), **poe.get("state", {}),
              **{k: v for k, v in poe.items() if not isinstance(v, dict)}}
        row = {
            "port": canonical_port(itf.get("name")),
            "admin_enabled": st.get("enabled", st.get("admin-state")),
            "oper_state": st.get("oper-status", st.get("status", st.get("oper-state"))),
            "power_used_w": _watts(st.get("power-used", st.get("power-consumed")), unit),
            "power_allocated_w": _watts(st.get("power-allocated", st.get("power-limit")), unit),
            "power_class": st.get("power-class", st.get("class")),
            "power_by_class": st.get("power-by-class"),
            "pd_type": st.get("pd-type"),
            "priority": st.get("priority"),
            "fault": st.get("fault", st.get("error")),
        }
        ports.append({k: v for k, v in row.items() if v is not None})
    return ports


# Fields RESTCONF does not expose on FastIron 09.0.10; filled from `show inline power`.
_SSH_ONLY_FIELDS = ("oper_state", "power_allocated_w", "pd_type", "priority", "fault")


def merge_ssh_poe(rest_ports: list[dict[str, Any]],
                  ssh_ports: list[dict[str, Any]]) -> list[str]:
    """Fill RESTCONF port rows with SSH-only fields, in place. Returns fields added."""
    by_port = {p["port"]: p for p in ssh_ports}
    added: set[str] = set()
    for row in rest_ports:
        extra = by_port.get(row["port"])
        if not extra:
            continue
        for f in _SSH_ONLY_FIELDS:
            if f not in row and f in extra:
                row[f] = extra[f]
                added.add(f)
        if "power_class" not in row and "power_class" in extra:
            row["power_class"] = extra["power_class"]
            added.add("power_class")
    return sorted(added)


_CAPACITY = re.compile(r"Total is\s+(\d+)\s*mWatts.*?Current Free is\s+(\d+)\s*mWatts", re.I | re.S)
_ROW = re.compile(
    r"^\s*(?P<port>\d+/\d+/\d+)\s+(?P<admin>\S+)\s+(?P<oper>\S+)\s+"
    r"(?P<consumed>\d+)\s+(?P<allocated>\d+)\s+(?P<rest>.*)$"
)
_REST = re.compile(
    r"^(?P<pdtype>.+?)\s+(?P<cls>Class\s*\d+|n/a|N/A|Unknown)\s+(?P<pri>\d+)\s*(?P<fault>.*)$"
)


def parse_show_inline_power(text: str) -> dict[str, Any]:
    """Parse FastIron `show inline power` into budget + per-port rows."""
    out: dict[str, Any] = {}
    m = _CAPACITY.search(text)
    if m:
        total, free = int(m.group(1)), int(m.group(2))
        out["budget"] = {"total_w": round(total / 1000, 2), "free_w": round(free / 1000, 2),
                         "allocated_w": round((total - free) / 1000, 2)}
    ports = []
    for line in text.splitlines():
        rm = _ROW.match(line)
        if not rm:
            continue
        g = rm.groupdict()
        row: dict[str, Any] = {
            "port": g["port"],
            "admin_enabled": g["admin"].lower() == "on",
            "oper_state": g["oper"],
            "power_used_w": round(int(g["consumed"]) / 1000, 2),
            "power_allocated_w": round(int(g["allocated"]) / 1000, 2),
        }
        rest = _REST.match(g["rest"].strip())
        if rest:
            r = rest.groupdict()
            row["pd_type"] = None if r["pdtype"].lower() == "n/a" else r["pdtype"].strip()
            row["power_class"] = None if r["cls"].lower() == "n/a" else r["cls"]
            row["priority"] = to_int(r["pri"])
            fault = r["fault"].strip()
            row["fault"] = None if fault.lower() in ("", "n/a") else fault
        else:
            row["unparsed"] = g["rest"].strip()
        ports.append({k: v for k, v in row.items() if v is not None})
    out["ports"] = ports
    return out


def _is_powered(p: dict[str, Any]) -> bool:
    return (p.get("power_used_w") or 0) > 0 or str(p.get("oper_state", "")).lower() in (
        "on", "delivering", "delivering-power", "true")


def _summarize(ports: list[dict[str, Any]], budget: dict[str, Any] | None) -> dict[str, Any]:
    used = round(sum(p.get("power_used_w") or 0 for p in ports), 2)
    s: dict[str, Any] = {
        "poe_capable_ports": len(ports),
        "powered_ports": sum(1 for p in ports if _is_powered(p)),
        "ports_with_faults": [p["port"] for p in ports if p.get("fault")],
        "total_power_used_w": used,
    }
    if budget:
        s.update(budget)
        if budget.get("total_w"):
            s["allocated_pct_of_budget"] = round(
                budget["allocated_w"] / budget["total_w"] * 100, 1)
    return s


def _filter(ports, port_filter, only_powered, only_faults):
    return [p for p in ports
            if name_matches(str(p.get("port", "")), port_filter)
            and (not only_powered or _is_powered(p))
            and (not only_faults or p.get("fault"))]


async def get_poe_status(
    b: Backends,
    port_filter: str | None = None,
    only_powered: bool = False,
    only_faults: bool = False,
    include_cli_details: bool = True,
) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    rest_ports: list[dict[str, Any]] | None = None
    rest_path = None
    try:
        res = await b.restconf.fetch("poe")
        rest_ports = normalize_poe(res.data) or None
        rest_path = res.path
        if rest_ports is None:
            errors.append({"type": "EmptyResult",
                           "message": f"{res.path} answered but contained no PoE containers"})
    except FALLBACK_ERRORS as exc:
        errors.append(describe_exc(exc))

    if rest_ports is not None:
        # RESTCONF answered: SSH is used only for what the REST API lacks
        # (chassis budget, allocation, PD type, priority, faults).
        out = b.envelope("restconf", ok=True, restconf_path=rest_path)
        budget = None
        if include_cli_details and b.ssh.enabled:
            try:
                parsed = parse_show_inline_power(await b.ssh.run_one("show inline power"))
                budget = parsed.get("budget")
                out["ssh_supplemented_fields"] = merge_ssh_poe(rest_ports, parsed["ports"]) + (
                    ["budget"] if budget else [])
            except FALLBACK_ERRORS as exc:
                out["warnings"] = [{"ssh_supplement_failed": describe_exc(exc)}]
        elif include_cli_details:
            out["note"] = ("Budget, allocation, PD type and priority are not in RESTCONF; "
                           "enable SSH to include them.")
        out["summary"] = _summarize(rest_ports, budget)
        out["ports"] = _filter(rest_ports, port_filter, only_powered, only_faults)
        return out

    if not b.ssh.enabled:
        return error_result(b, "PoE data not exposed via RESTCONF and SSH is disabled.",
                            restconf_errors=errors,
                            hint="Enable SSH fallback or set ICX_RESTCONF_PATH_POE.")
    try:
        text = await b.ssh.run_one("show inline power")
    except FALLBACK_ERRORS as exc:
        return error_result(b, "RESTCONF and SSH both failed.", restconf_errors=errors,
                            ssh_error=describe_exc(exc))
    parsed = parse_show_inline_power(text)
    ports = parsed["ports"]
    out = b.envelope("ssh", ok=True, summary=_summarize(ports, parsed.get("budget")),
                     ports=_filter(ports, port_filter, only_powered, only_faults),
                     restconf_errors=errors)
    if not ports:
        out["raw"] = text[:8000]
        out["note"] = "Could not parse per-port rows; raw output included."
    return out


def register(mcp: FastMCP, b: Backends) -> None:
    @mcp.tool(name="get_poe_status", annotations=RO)
    async def _get_poe_status(
        port_filter: str | None = None,
        only_powered: bool = False,
        only_faults: bool = False,
        include_cli_details: bool = True,
    ) -> dict[str, Any]:
        """Get Power over Ethernet (PoE/PoE+) status: chassis power budget and, per port,
        admin state, operational state, power consumed and allocated (watts), PD type
        (802.3af/at/bt/legacy), power class, priority, and faults.

        Use this to answer: which ports power APs/cameras/phones, how close the switch
        is to its PoE budget, which ports have PoE faults, or why a device isn't
        getting power.

        Args:
            port_filter: Substring or glob on port name, e.g. "1/1/1", "1/1/*".
            only_powered: Only ports currently delivering power.
            only_faults: Only ports reporting a PoE fault/error.
            include_cli_details: Add the fields RESTCONF lacks (chassis budget,
                allocated power, PD type, priority, faults) from `show inline power`
                over SSH. Set False for a faster RESTCONF-only answer.

        Returns {source, summary:{powered_ports, total_power_used_w, total_w, free_w,
        allocated_pct_of_budget, ports_with_faults}, ports:[...]}. Summary is always
        computed over ALL PoE ports, regardless of filters.
        """
        return await get_poe_status(b, port_filter, only_powered, only_faults,
                                    include_cli_details)

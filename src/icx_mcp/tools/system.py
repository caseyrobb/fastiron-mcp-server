"""System-level tools: device list, RESTCONF discovery, system info."""

from __future__ import annotations

import re
from typing import Any

from mcp.server.fastmcp import FastMCP

from ._common import (
    FALLBACK_ERRORS,
    RO,
    Backends,
    describe_exc,
    dig,
    error_result,
    find_list,
    first,
    strip_prefixes,
    to_float,
    to_int,
)
from .config import redact_json

# --- normalizers -------------------------------------------------------------

def normalize_system(data: Any) -> dict[str, Any]:
    """Normalize openconfig-system / openconfig-platform / ietf-system JSON."""
    d = strip_prefixes(data)
    system = d.get("system", d.get("system-state", d)) if isinstance(d, dict) else {}
    state = system.get("state", {}) if isinstance(system, dict) else {}

    out: dict[str, Any] = {
        "hostname": first(state, ("hostname",), default=dig(system, "config", "hostname")),
        "software_version": first(state, ("software-version",),
                                  default=dig(system, "platform", "os-version")),
        "current_datetime": first(state, ("current-datetime",),
                                  default=dig(system, "clock", "current-datetime")),
        "boot_time": first(state, ("boot-time",), default=dig(system, "clock", "boot-datetime")),
    }

    mem = dig(system, "memory", "state")
    if isinstance(mem, dict):
        physical, used, free = (to_int(mem.get(k)) for k in ("physical", "used", "free"))
        out["memory"] = {
            "physical_bytes": physical,
            "reserved_bytes": to_int(mem.get("reserved")),
            "used_bytes": used,
            "free_bytes": free,
            "used_pct": round(used / physical * 100, 1) if used and physical else None,
        }

    cpus = find_list(system.get("cpus", {}), "cpu") if isinstance(system, dict) else []
    if cpus:
        out["cpu"] = [
            {
                "index": c.get("index"),
                "total_instant_pct": to_float(dig(c, "state", "total", "instant")),
                "total_avg_pct": to_float(dig(c, "state", "total", "avg")),
                "total_max_pct": to_float(dig(c, "state", "total", "max")),
            }
            for c in cpus if isinstance(c, dict)
        ]

    return {k: v for k, v in out.items() if v not in (None, [], {})}


def _first_item(v: Any) -> Any:
    """ICX augments wrap per-stack-unit values in lists: [54] -> 54."""
    return v[0] if isinstance(v, list) and v else v


def _status_lines(state: dict[str, Any], kind: str) -> list[dict[str, Any]]:
    out = []
    for k, v in sorted(state.items()):
        if k.startswith(f"{kind}-") and k.endswith("-status"):
            text = " ".join(str(_first_item(v)).split()).rstrip(", ")
            out.append({"name": k.removesuffix("-status"), "status": text,
                        "ok": bool(re.search(r"\bok\b", text, re.I))})
    return out


def normalize_components(data: Any) -> dict[str, Any]:
    """Normalize openconfig-platform components, incl. icx-openconfig-platform-aug.

    On FastIron the module component carries switch-model, temperatures (per stack
    unit, as lists), and free-text PSU / fan status strings.
    """
    d = strip_prefixes(data)
    comps = [c for c in find_list(d, "component") if isinstance(c, dict)]
    if not comps:
        return {}
    out: dict[str, Any] = {}
    modules = []
    for c in comps:
        st = c.get("state", {})
        temp = st.get("temperature", {}) if isinstance(st.get("temperature"), dict) else {}
        row: dict[str, Any] = {
            "name": c.get("name"),
            "model": st.get("switch-model") or st.get("part-no"),
            "serial": st.get("serial-no"),
            "software_version": st.get("software-version"),
            "temperature_c": to_float(_first_item(temp.get("actual_temperature",
                                                           temp.get("instant")))),
            "temperature_warning_c": to_float(_first_item(temp.get("warning_temperature"))),
            "temperature_shutdown_c": to_float(_first_item(temp.get("shutdown_temperature"))),
        }
        psus = _status_lines(dig(c, "power-supply", "state", default={}), "power-supply")
        fans = _status_lines(dig(c, "fan", "state", default={}), "fan")
        if psus:
            row["power_supplies"] = psus
        if fans:
            row["fans"] = fans
        modules.append({k: v for k, v in row.items() if v is not None})
    out["components"] = modules
    main = modules[0]
    for key in ("model", "serial", "software_version"):
        if main.get(key):
            out[key] = main[key]
    if "temperature_c" in main:
        out["temperature_c"] = main["temperature_c"]
    alarms = [f"{x['name']}: {x['status']}" for m in modules
              for x in m.get("power_supplies", []) + m.get("fans", []) if not x["ok"]]
    t, warn = main.get("temperature_c"), main.get("temperature_warning_c")
    if t is not None and warn is not None and t >= warn:
        alarms.append(f"temperature {t}C >= warning {warn}C")
    out["environment_alarms"] = alarms
    return out


_SHOW_VERSION_PATTERNS = {
    "model": re.compile(r"HW:\s*(?:Stackable\s+)?(\S+)", re.I),
    "software_version": re.compile(r"SW:\s*Version\s+(\S+)", re.I),
    "serial": re.compile(r"Serial\s*#?\s*:\s*(\S+)", re.I),
    "uptime": re.compile(r"(?:system uptime is|uptime is)\s+(.+)", re.I),
    "boot_image": re.compile(r"booted from\s+(.+)", re.I),
    "license": re.compile(r"License:\s*(.+)", re.I),
}


def parse_show_version(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, rx in _SHOW_VERSION_PATTERNS.items():
        m = rx.search(text)
        if m:
            out[key] = m.group(1).strip()
    return out


def parse_show_cpu(text: str) -> dict[str, Any]:
    """Parse FastIron `show cpu-utilization` ("5   sec avg:  1 percent busy")."""
    out: dict[str, Any] = {}
    for m in re.finditer(r"(\d+)\s+sec\s+avg:\s*(\d+)\s+percent busy", text, re.I):
        out[f"busy_{m.group(1)}s_avg_pct"] = int(m.group(2))
    return out


def parse_show_memory(text: str) -> dict[str, Any]:
    """Parse FastIron `show memory` (per stack unit)."""
    out: dict[str, Any] = {}
    m = re.search(r"Total\s+DRAM:\s*(\d+)", text, re.I)
    if m:
        out["total_dram_bytes"] = int(m.group(1))
    m = re.search(
        r"Dynamic memory:\s*(\d+)\s*bytes total,\s*(\d+)\s*bytes free,\s*(\d+)%\s*used",
        text, re.I)
    if m:
        out["dynamic_total_bytes"] = int(m.group(1))
        out["dynamic_free_bytes"] = int(m.group(2))
        out["used_pct"] = int(m.group(3))
    return out


# --- implementations ---------------------------------------------------------

# FastIron 09.0.10 RESTCONF has no version/serial/CPU/memory model, so these normally
# come from the CLI; RESTCONF data (e.g. hostname) is used whenever it's present.
_KEY_FIELDS = ("model", "software_version", "serial", "cpu", "memory")


async def _ssh_system(b: Backends) -> tuple[dict[str, Any], dict[str, str]]:
    outs = await b.ssh.run("show version", "show cpu-utilization", "show memory")
    info = parse_show_version(outs["show version"])
    cpu = parse_show_cpu(outs["show cpu-utilization"])
    mem = parse_show_memory(outs["show memory"])
    if cpu:
        info["cpu"] = cpu
    if mem:
        info["memory"] = mem
    return info, outs


async def get_system_info(b: Backends, include_raw: bool = False) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    rest_info: dict[str, Any] = {}
    rest_paths: list[str] = []
    rest_raw = {}
    for resource, normalize in (("system", normalize_system),
                                ("components", normalize_components)):
        try:
            res = await b.restconf.fetch(resource)
            rest_info.update(normalize(res.data))
            rest_raw[resource] = res.data
            rest_paths.append(res.path)
        except FALLBACK_ERRORS as exc:
            errors.append(describe_exc(exc))
    rest_path = rest_paths or None
    rest_raw = redact_json(rest_raw)  # /system includes AAA users with password hashes

    missing = [f for f in _KEY_FIELDS if f not in rest_info]
    if not missing:
        out = b.envelope("restconf", ok=True, restconf_path=rest_path, system=rest_info)
        if include_raw:
            out["raw"] = rest_raw
        return out

    if not b.ssh.enabled:
        if rest_info:
            out = b.envelope("restconf", ok=True, restconf_path=rest_path, system=rest_info,
                             note=f"Not available via RESTCONF: {', '.join(missing)}. "
                                  "Enable SSH to include them.")
            if include_raw:
                out["raw"] = rest_raw
            return out
        return error_result(b, "Could not read system info via RESTCONF and SSH is disabled.",
                            restconf_errors=errors)
    try:
        ssh_info, outs = await _ssh_system(b)
    except FALLBACK_ERRORS as exc:
        if rest_info:
            return b.envelope("restconf", ok=True, restconf_path=rest_path, system=rest_info,
                              warnings=[{"ssh_supplement_failed": describe_exc(exc)}])
        return error_result(b, "RESTCONF and SSH both failed.", restconf_errors=errors,
                            ssh_error=describe_exc(exc))

    if rest_info:
        merged = {**ssh_info, **rest_info}  # RESTCONF wins where both have a value
        out = b.envelope("restconf+ssh", ok=True, restconf_path=rest_path, system=merged,
                         ssh_supplemented_fields=sorted(set(ssh_info) - set(rest_info)))
    else:
        out = b.envelope("ssh", ok=True, system=ssh_info)
        if errors:
            out["restconf_errors"] = errors
    if include_raw:
        out["raw"] = {"restconf": rest_raw, "ssh": outs}
    return out


def register(mcp: FastMCP, b: Backends) -> None:
    @mcp.tool(name="list_devices", annotations=RO)
    async def list_devices() -> dict[str, Any]:
        """List the switches this server can query (currently exactly one ICX 7450).

        Returns the device name, management host, and which backends (RESTCONF, SSH) are
        enabled. Never returns credentials. Call this first if unsure what device is
        configured or whether the server is set up.
        """
        return {"devices": [b.settings.public_view()],
                "resolved_restconf_paths": b.restconf.resolved_paths,
                "ssh_session": b.ssh.status()}

    @mcp.tool(name="discover_restconf", annotations=RO)
    async def discover_restconf() -> dict[str, Any]:
        """Diagnose RESTCONF connectivity and list the YANG modules the switch exposes.

        Probes /.well-known/host-meta, /restconf, RESTCONF capabilities and the YANG
        library. Use this to (1) verify reachability and credentials, and (2) find the
        correct data paths when another tool reports that no RESTCONF path worked.
        Output: reachable, auth_ok, modules [{name, revision}], per-probe HTTP status.
        """
        try:
            return {"device": b.settings.name, **(await b.restconf.discover())}
        except FALLBACK_ERRORS as exc:
            return error_result(b, "RESTCONF discovery failed", detail=describe_exc(exc))

    @mcp.tool(name="get_system_info", annotations=RO)
    async def _get_system_info(include_raw: bool = False) -> dict[str, Any]:
        """Get switch identity and health: model, serial, FastIron version, hostname,
        uptime/boot time, CPU utilization and memory usage.

        Uses RESTCONF (openconfig-system/platform) first and falls back to
        `show version` / `show cpu-utilization` / `show memory` over SSH.
        The `source` field says which backend answered.

        Args:
            include_raw: Also return the unmodified backend payload (large; only use
                when a field you need is missing from the normalized output).
        """
        return await get_system_info(b, include_raw=include_raw)

"""LLDP neighbor tool.

FastIron 09.0.10 RESTCONF exposes LLDP *configuration* (global + per-port enable) but
returns empty ``neighbors`` containers, so neighbor data comes from
``show lldp neighbors detail`` over SSH and is merged with the RESTCONF config.
If a later firmware fills ``neighbors``, the OpenConfig data is used directly.
"""

from __future__ import annotations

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
    port_sort_key,
    strip_prefixes,
    to_int,
)


def _merged(node: dict[str, Any]) -> dict[str, Any]:
    return {**node.get("config", {}), **node.get("state", {})}


def normalize_lldp(data: Any) -> dict[str, Any]:
    """Normalize openconfig-lldp: global/per-port enablement and any neighbors present."""
    d = strip_prefixes(data)
    lldp = d.get("lldp", d) if isinstance(d, dict) else {}
    port_enabled: dict[str, bool] = {}
    neighbors: list[dict[str, Any]] = []
    for itf in find_list(lldp.get("interfaces", {}), "interface"):
        if not isinstance(itf, dict) or "name" not in itf:
            continue
        port = canonical_port(itf["name"])
        enabled = _merged(itf).get("enabled")
        if enabled is not None:
            port_enabled[port] = bool(enabled)
        for n in find_list(itf.get("neighbors", {}), "neighbor"):
            if not isinstance(n, dict):
                continue
            st = _merged(n)
            row = {
                "local_port": port,
                "chassis_id": st.get("chassis-id"),
                "port_id": st.get("port-id"),
                "port_description": st.get("port-description"),
                "system_name": st.get("system-name"),
                "system_description": st.get("system-description"),
                "management_addresses": [a for a in [st.get("management-address")] if a],
                "ttl_s": to_int(st.get("ttl")),
                "system_capabilities": [
                    str(c.get("name")).split(":")[-1]
                    for c in find_list(n.get("capabilities", {}), "capability")
                    if isinstance(c, dict)
                ] or None,
            }
            neighbors.append({k: v for k, v in row.items() if v not in (None, [])})
    return {
        "enabled": _merged(lldp).get("enabled"),
        "port_enabled": port_enabled,
        "neighbors": neighbors,
    }


# --- SSH: `show lldp neighbors detail` -----------------------------------------

_LOCAL_PORT = re.compile(r"^Local port:\s*(\S+)", re.M)
_NEIGHBOR = re.compile(r"^\s*Neighbor:\s*(\S+?),\s*TTL\s+(\d+)\s+seconds", re.I)
_FIELD = re.compile(r"^\s*\+\s*([^:]+?)\s*:\s*(.*)$")
_CONT = re.compile(r"^\s{4,}(\S.*)$")
_KEYMAP = {
    "chassis id": "chassis_id",
    "port id": "port_id",
    "time to live": "ttl_s",
    "system name": "system_name",
    "system description": "system_description",
    "system capabilities": "system_capabilities",
    "enabled capabilities": "enabled_capabilities",
    "port description": "port_description",
    "med capabilities": "med_capabilities",
    "med device type": "med_device_type",
    "802.3 mac/phy": "autonegotiation",
    "advertised capabilities": "advertised_speeds",
    "operational mau type": "operational_mau_type",
    "port vlan id": "port_vlan_id",
    "link aggregation": "link_aggregation",
    "maximum frame size": "max_frame_size",
}
_LISTS = ("system_capabilities", "enabled_capabilities", "advertised_speeds")


def _unquote(v: str) -> str:
    v = v.strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] == '"' else v


def parse_lldp_neighbors_detail(text: str) -> list[dict[str, Any]]:
    """Parse FastIron `show lldp neighbors detail` (one block per neighbor)."""
    out: list[dict[str, Any]] = []
    starts = list(_LOCAL_PORT.finditer(text))
    for i, m in enumerate(starts):
        block = text[m.end(): starts[i + 1].start() if i + 1 < len(starts) else len(text)]
        row: dict[str, Any] = {"local_port": m.group(1)}
        mgmt: list[str] = []
        unknown_tlvs = 0
        last_key: str | None = None
        for line in block.splitlines():
            nm = _NEIGHBOR.match(line)
            if nm:
                row["ttl_remaining_s"] = int(nm.group(2))
                continue
            fm = _FIELD.match(line)
            # "Enabled capabilities" / "Advertised capabilities" lines have no "+".
            if not fm and re.match(r"^\s{2,}(Enabled capabilities|Advertised capabilities|"
                                   r"Operational MAU type)\s*:", line):
                fm = re.match(r"^\s*([^:]+?)\s*:\s*(.*)$", line)
            if fm:
                raw_key, value = fm.group(1), fm.group(2)
                key_l = raw_key.lower()
                if key_l.startswith("unknown organizationally-specific tlv"):
                    unknown_tlvs += 1
                    last_key = None
                    continue
                if key_l.startswith("management address"):
                    mgmt.append(value.strip())
                    last_key = None
                    continue
                id_type = re.match(r"(chassis id|port id)\s*\((.+)\)", key_l)
                if id_type:
                    base = _KEYMAP[id_type.group(1)]
                    row[base] = _unquote(value)
                    row[f"{base}_type"] = id_type.group(2)
                    last_key = None
                    continue
                key = _KEYMAP.get(key_l, re.sub(r"[^a-z0-9]+", "_", key_l).strip("_"))
                value = _unquote(value)
                if key == "ttl_s":
                    row[key] = to_int(value.split()[0]) if value else None
                elif key == "autonegotiation":
                    row[key] = "enabled" in value.lower()
                elif key in _LISTS:
                    row[key] = [v.strip() for v in value.split(",") if v.strip()]
                else:
                    row[key] = value
                last_key = key
                continue
            cm = _CONT.match(line)
            if cm and last_key in _LISTS:
                row[last_key].extend(v.strip() for v in cm.group(1).split(",") if v.strip())
        if mgmt:
            row["management_addresses"] = mgmt
        if unknown_tlvs:
            row["unknown_tlvs"] = unknown_tlvs
        out.append({k: v for k, v in row.items() if v not in (None, "", [])})
    return out


_COMPACT_FIELDS = ("local_port", "system_name", "port_id", "port_description", "chassis_id",
                   "management_addresses", "enabled_capabilities", "system_description",
                   "operational_mau_type")


async def get_lldp_neighbors(
    b: Backends,
    port_filter: str | None = None,
    neighbor_filter: str | None = None,
    detail: bool = False,
) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    rest: dict[str, Any] | None = None
    rest_path = None
    try:
        res = await b.restconf.fetch("lldp")
        rest, rest_path = normalize_lldp(res.data), res.path
    except FALLBACK_ERRORS as exc:
        errors.append(describe_exc(exc))

    neighbors: list[dict[str, Any]]
    if rest and rest["neighbors"]:
        neighbors, source = rest["neighbors"], "restconf"
    elif b.ssh.enabled:
        try:
            text = await b.ssh.run_one("show lldp neighbors detail")
        except FALLBACK_ERRORS as exc:
            return error_result(b, "Could not read LLDP neighbors over SSH.",
                                restconf_errors=errors or None, ssh_error=describe_exc(exc))
        neighbors = parse_lldp_neighbors_detail(text)
        source = "restconf+ssh" if rest else "ssh"
    else:
        if rest is None:
            return error_result(b, "LLDP not available via RESTCONF and SSH is disabled.",
                                restconf_errors=errors)
        neighbors, source = [], "restconf"

    def keep(n: dict[str, Any]) -> bool:
        if not name_matches(str(n.get("local_port", "")), port_filter):
            return False
        if neighbor_filter:
            hay = " ".join(str(n.get(k, "")) for k in
                           ("system_name", "system_description", "chassis_id", "port_id",
                            "port_description", "management_addresses"))
            return neighbor_filter.lower() in hay.lower()
        return True

    total = len(neighbors)
    rows = sorted((n for n in neighbors if keep(n)),
                  key=lambda n: port_sort_key(n.get("local_port", "")))
    if not detail:
        rows = [{k: n[k] for k in _COMPACT_FIELDS if k in n} for n in rows]

    out = b.envelope(source, ok=True, total_neighbors=total, returned=len(rows),
                     neighbors=rows)
    if rest_path:
        out["restconf_path"] = rest_path
    if rest:
        out["lldp_enabled"] = rest.get("enabled")
        disabled = sorted((p for p, en in rest["port_enabled"].items() if not en),
                          key=port_sort_key)
        out["lldp_disabled_ports"] = disabled
        if source == "restconf+ssh":
            out["note"] = ("FastIron RESTCONF returns LLDP config but no neighbor data; "
                           "neighbors are from `show lldp neighbors detail`.")
    elif errors:
        out["restconf_errors"] = errors
    if source == "restconf" and not neighbors and not b.ssh.enabled:
        out["note"] = "RESTCONF reported no neighbors; enable SSH to read the neighbor table."
    return out


def register(mcp: FastMCP, b: Backends) -> None:
    @mcp.tool(name="get_lldp_neighbors", annotations=RO)
    async def _get_lldp_neighbors(
        port_filter: str | None = None,
        neighbor_filter: str | None = None,
        detail: bool = False,
    ) -> dict[str, Any]:
        """List devices discovered via LLDP on each switch port: neighbor system name,
        remote port ID/description, chassis MAC, management IPs, capabilities (bridge,
        router, WLAN AP, phone...), system description (often model + firmware) and
        negotiated link type.

        Use this to map the physical topology ("what is plugged into 1/1/9?", "which
        port goes to the core switch?", "where are the access points?") before
        recommending port, VLAN, PoE or STP changes. Devices that don't speak LLDP
        (most PCs, many IoT devices) won't appear.

        Args:
            port_filter: Local port substring/glob, e.g. "1/1/9" or "1/2/*".
            neighbor_filter: Case-insensitive substring matched against neighbor name,
                description, chassis/port ID, or management address, e.g. "core" or "ap".
            detail: Include all TLVs (advertised speeds, MED info, TTLs, VLAN, unknown
                TLV counts). Default returns a compact view.

        Returns {source, total_neighbors, returned, neighbors:[...], lldp_enabled,
        lldp_disabled_ports}.
        """
        return await get_lldp_neighbors(b, port_filter, neighbor_filter, detail)

"""VLAN tool."""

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
    dig,
    error_result,
    find_list,
    name_matches,
    port_sort_key,
    strip_prefixes,
    to_int,
)


def normalize_vlans(data: Any) -> list[dict[str, Any]]:
    """Normalize openconfig-vlan JSON (vlans/vlan[] with optional members)."""
    d = strip_prefixes(data)
    out = []
    for v in find_list(d, "vlan"):
        if not isinstance(v, dict):
            continue
        st = {**v.get("config", {}), **v.get("state", {})}
        vid = to_int(v.get("vlan-id", st.get("vlan-id")))
        if vid is None:
            continue
        members = []
        for m in find_list(v.get("members", {}), "member"):
            name = (dig(m, "interface-ref", "state", "interface")
                    or dig(m, "interface-ref", "config", "interface")
                    or dig(m, "state", "interface") or m.get("interface"))
            if name:
                members.append(canonical_port(name))
        row: dict[str, Any] = {
            "vlan_id": vid,
            "name": st.get("name"),
            "status": str(st.get("status")).split(":")[-1] if st.get("status") else None,
        }
        if members:
            row["members"] = sorted(set(members), key=port_sort_key)
        out.append({k: v for k, v in row.items() if v is not None})
    return sorted(out, key=lambda r: r["vlan_id"])


def membership_from_interfaces(data: Any) -> dict[int, dict[str, list[str]]]:
    """Derive tagged/untagged membership from interfaces/*/ethernet/switched-vlan."""
    d = strip_prefixes(data)
    vlans: dict[int, dict[str, set[str]]] = {}

    def add(vid: Any, port: str, kind: str) -> None:
        v = to_int(vid)
        if v is not None:
            vlans.setdefault(v, {"untagged": set(), "tagged": set()})[kind].add(port)

    for itf in find_list(d, "interface"):
        if not isinstance(itf, dict):
            continue
        sv = dig(itf, "ethernet", "switched-vlan") or dig(itf, "aggregation", "switched-vlan")
        if not isinstance(sv, dict):
            continue
        st = {**sv.get("config", {}), **sv.get("state", {})}
        port = canonical_port(itf.get("name"))
        if st.get("access-vlan") is not None:
            add(st["access-vlan"], port, "untagged")
        if st.get("native-vlan") is not None:
            add(st["native-vlan"], port, "untagged")
        for t in st.get("trunk-vlans") or []:
            if isinstance(t, str) and ".." in t:
                lo, hi = (to_int(x) for x in t.split("..", 1))
                if lo is not None and hi is not None and hi - lo <= 4094:
                    for vid in range(lo, hi + 1):
                        add(vid, port, "tagged")
            else:
                add(t, port, "tagged")
    return {k: {kk: sorted(vv, key=port_sort_key) for kk, vv in v.items()}
            for k, v in vlans.items()}


# --- SSH: FastIron `show vlan` --------------------------------------------------

_VLAN_HDR = re.compile(r"PORT-VLAN\s+(\d+),\s*Name\s+(.*?),\s*Priority", re.I)
_PORTS_LINE = re.compile(r"^\s*(Untagged|Tagged|Uplink|Mac-Vlan)\s+Ports:\s*(.*)$", re.I)
_UNIT_GROUP = re.compile(r"\(U(\d+)/M(\d+)\)\s*([\d\s]+)")
_LAG = re.compile(r"\b(lg\d+)\b", re.I)


def _expand_ports(spec: str) -> list[str]:
    if spec.strip().lower() in ("none", ""):
        return []
    ports = [f"{u}/{m}/{p}" for u, m, nums in _UNIT_GROUP.findall(spec) for p in nums.split()]
    ports += _LAG.findall(spec)
    return ports


def parse_show_vlan(text: str) -> list[dict[str, Any]]:
    vlans: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for line in text.splitlines():
        h = _VLAN_HDR.search(line)
        if h:
            name = h.group(2).strip()
            cur = {"vlan_id": int(h.group(1)),
                   "name": None if name.upper() == "[NONE]" else name,
                   "untagged": [], "tagged": []}
            stp = re.search(r"Spanning tree\s+(\w+)", line, re.I)
            if stp:
                cur["spanning_tree"] = stp.group(1)
            vlans.append(cur)
            continue
        pm = _PORTS_LINE.match(line)
        if pm and cur is not None:
            kind = pm.group(1).lower()
            if kind in ("untagged", "tagged"):
                cur[kind].extend(_expand_ports(pm.group(2)))
    return vlans


def _filter(vlans, vlan_id, port):
    out = []
    for v in vlans:
        if vlan_id is not None and v["vlan_id"] != vlan_id:
            continue
        if port:
            all_ports = v.get("members", []) + v.get("untagged", []) + v.get("tagged", [])
            if not any(name_matches(p, port) for p in all_ports):
                continue
        out.append(v)
    return out


async def get_vlans(
    b: Backends, vlan_id: int | None = None, port: str | None = None,
    include_members: bool = True,
) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    try:
        res = await b.restconf.fetch("vlans")
        vlans = normalize_vlans(res.data)
        if vlans:
            if include_members and not any("members" in v for v in vlans):
                try:
                    itf = await b.restconf.fetch("interfaces")
                    mem = membership_from_interfaces(itf.data)
                    for v in vlans:
                        if v["vlan_id"] in mem:
                            v.update(mem[v["vlan_id"]])
                except FALLBACK_ERRORS as exc:
                    errors.append(describe_exc(exc))
            vlans = _filter(vlans, vlan_id, port)
            if not include_members:
                vlans = [{k: x for k, x in v.items()
                          if k not in ("members", "tagged", "untagged")} for v in vlans]
            return b.envelope("restconf", ok=True, restconf_path=res.path,
                              returned=len(vlans), vlans=vlans,
                              **({"warnings": errors} if errors else {}))
        errors.append({"type": "EmptyResult", "message": f"{res.path} had no VLANs"})
    except FALLBACK_ERRORS as exc:
        errors.append(describe_exc(exc))

    if not b.ssh.enabled:
        return error_result(b, "VLANs not exposed via RESTCONF and SSH is disabled.",
                            restconf_errors=errors)
    try:
        text = await b.ssh.run_one(f"show vlan {vlan_id}" if vlan_id is not None else "show vlan")
    except FALLBACK_ERRORS as exc:
        return error_result(b, "RESTCONF and SSH both failed.", restconf_errors=errors,
                            ssh_error=describe_exc(exc))
    vlans = _filter(parse_show_vlan(text), vlan_id, port)
    if not include_members:
        vlans = [{k: x for k, x in v.items() if k not in ("tagged", "untagged")} for v in vlans]
    out = b.envelope("ssh", ok=True, returned=len(vlans), vlans=vlans, restconf_errors=errors)
    if not vlans and vlan_id is None:
        out["raw"] = text[:8000]
    return out


def register(mcp: FastMCP, b: Backends) -> None:
    @mcp.tool(name="get_vlans", annotations=RO)
    async def _get_vlans(
        vlan_id: int | None = None,
        port: str | None = None,
        include_members: bool = True,
    ) -> dict[str, Any]:
        """List VLANs with ID, name, status and port membership (tagged/untagged).

        Use to answer "which VLANs exist", "what VLANs is port 1/1/12 in", or
        "which ports carry VLAN 30 tagged". FastIron port names look like "1/1/12"
        (unit/module/port); LAGs look like "lg1".

        Args:
            vlan_id: Only this VLAN.
            port: Only VLANs containing this port (substring/glob, e.g. "1/1/12").
            include_members: Set False for a compact list of VLAN IDs and names only.
        """
        return await get_vlans(b, vlan_id, port, include_members)

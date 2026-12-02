"""Spanning tree (STP / RSTP 802.1w / MSTP) status tool."""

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
    strip_prefixes,
    to_int,
)


def _enum(v: Any) -> Any:
    if isinstance(v, list):
        return [_enum(x) for x in v]
    return str(v).split(":")[-1] if v is not None else None


def _merged(node: dict[str, Any]) -> dict[str, Any]:
    return {**node.get("config", {}), **node.get("state", {})}


def _bridge_state(st: dict[str, Any]) -> dict[str, Any]:
    root_addr = st.get("designated-root-address")
    bridge_addr = st.get("bridge-address")
    out = {
        "bridge_priority": to_int(st.get("bridge-priority")),
        "bridge_address": bridge_addr,
        "root_priority": to_int(st.get("designated-root-priority")),
        "root_address": root_addr,
        "root_port": st.get("root-port"),
        "root_cost": to_int(st.get("root-cost")),
        "is_root_bridge": (root_addr == bridge_addr) if root_addr and bridge_addr else None,
        "hello_time_s": to_int(st.get("hello-time")),
        "max_age_s": to_int(st.get("max-age")),
        "forward_delay_s": to_int(st.get("forwarding-delay")),
        "topology_changes": to_int(st.get("topology-changes")),
        "last_topology_change": st.get("last-topology-change"),
    }
    return {k: v for k, v in out.items() if v is not None}


def _ports(node: dict[str, Any], edge_map: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for p in find_list(node.get("interfaces", {}), "interface"):
        if not isinstance(p, dict):
            continue
        st = _merged(p)
        name = canonical_port(p.get("name", st.get("name")))
        row = {
            "port": name,
            "role": _enum(st.get("role")),
            "state": _enum(st.get("port-state")),
            "cost": to_int(st.get("cost")),
            "priority": to_int(st.get("port-priority")),
            "designated_bridge": st.get("designated-bridge-address"),
            "bpdu_sent": to_int(dig(st, "counters", "bpdu-sent")),
            "bpdu_received": to_int(dig(st, "counters", "bpdu-received")),
            **edge_map.get(str(name), {}),
        }
        out.append({k: v for k, v in row.items() if v is not None})
    return out


def normalize_stp(data: Any) -> dict[str, Any]:
    """Normalize openconfig-spanning-tree JSON."""
    d = strip_prefixes(data)
    stp = d.get("stp", d) if isinstance(d, dict) else {}
    glob = _merged(stp.get("global", {}))
    protocols = _enum(glob.get("enabled-protocol"))

    edge_map: dict[str, dict[str, Any]] = {}
    for p in find_list(stp.get("interfaces", {}), "interface"):
        if isinstance(p, dict) and "name" in p:
            st = _merged(p)
            edge_map[canonical_port(p["name"])] = {k: v for k, v in {
                "edge_port_config": _enum(st.get("edge-port")),
                "link_type": _enum(st.get("link-type")),
                "bpdu_guard": st.get("bpdu-guard"),
                "guard": _enum(st.get("guard")),
            }.items() if v is not None}

    instances: list[dict[str, Any]] = []
    if isinstance(stp.get("rstp"), dict):
        r = stp["rstp"]
        instances.append({"protocol": "RSTP", "instance": "rstp",
                          **_bridge_state(_merged(r)), "ports": _ports(r, edge_map)})
    for v in find_list(stp.get("rapid-pvst", {}), "vlan"):
        if isinstance(v, dict):
            instances.append({"protocol": "RAPID_PVST", "vlan": to_int(v.get("vlan-id")),
                              **_bridge_state(_merged(v)), "ports": _ports(v, edge_map)})
    for m in find_list(stp.get("mstp", {}), "mst-instance"):
        if isinstance(m, dict):
            instances.append({"protocol": "MSTP", "instance": to_int(m.get("mst-id")),
                              **_bridge_state(_merged(m)), "ports": _ports(m, edge_map)})

    out: dict[str, Any] = {"enabled_protocols": protocols, "instances": instances,
                           "port_config": edge_map}
    g = {k.replace("-", "_"): v for k, v in glob.items()
         if k in ("bpdu-guard", "bpdu-filter", "loop-guard", "bridge-assurance",
                  "etherchannel-misconfig-guard")}
    if g:
        out["global"] = g
    return {k: v for k, v in out.items() if v not in (None, [])}


# --- SSH parsing: FastIron `show 802-1w` (per-VLAN RSTP) ----------------------

_VLAN_HDR = re.compile(r"^-+\s*VLAN\s+(\d+)\b", re.M)
_BRIDGE = re.compile(
    r"^\s*([0-9a-f]{16})\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\d+)\s*$", re.M | re.I)
_ROOT = re.compile(
    r"^\s*([0-9a-f]{16})\s+(\d+)\s+([0-9a-f]{16})\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$",
    re.M | re.I)
_PORT = re.compile(
    r"^\s*(\d+/\d+/\d+|lg\d+)\s+(\d+)\s+(\d+)\s+([TF])\s+([TF])\s+(\S+)\s+(\S+)"
    r"(?:\s+(\d+)\s+([0-9a-f]{16}))?", re.M | re.I)


def _split_bridge_id(bid: str) -> tuple[int | None, str]:
    """FastIron 802.1w bridge id: 4 hex priority + 12 hex MAC."""
    prio = int(bid[:4], 16) if len(bid) == 16 else None
    mac = bid[4:]
    return prio, ".".join(mac[i:i + 4] for i in range(0, 12, 4))


def parse_show_8021w(text: str) -> list[dict[str, Any]]:
    instances = []
    headers = list(_VLAN_HDR.finditer(text))
    for i, h in enumerate(headers):
        block = text[h.end(): headers[i + 1].start() if i + 1 < len(headers) else len(text)]
        inst: dict[str, Any] = {"protocol": "RSTP_802.1W", "vlan": int(h.group(1))}
        bm = _BRIDGE.search(block)
        if bm:
            prio, mac = _split_bridge_id(bm.group(1))
            inst.update(bridge_priority=prio, bridge_address=mac,
                        max_age_s=int(bm.group(2)), hello_time_s=int(bm.group(3)),
                        forward_delay_s=int(bm.group(4)))
        rm = _ROOT.search(block)
        if rm:
            prio, mac = _split_bridge_id(rm.group(1))
            is_root = rm.group(4).lower() == "root"
            inst.update(root_priority=prio, root_address=mac, root_cost=int(rm.group(2)),
                        is_root_bridge=is_root)
            if not is_root:  # FastIron prints "Root" here when this switch is the root
                inst["root_port"] = rm.group(4)
        ports = []
        for pm in _PORT.finditer(block):
            ports.append({
                "port": pm.group(1), "priority": int(pm.group(2)), "cost": int(pm.group(3)),
                "p2p": pm.group(4).upper() == "T", "edge_port": pm.group(5).upper() == "T",
                "role": pm.group(6).upper(), "state": pm.group(7).upper(),
            })
        inst["ports"] = ports
        instances.append(inst)
    return instances


def _filter(instances, vlan, port_filter, only_non_forwarding):
    out = []
    for inst in instances:
        if vlan is not None and inst.get("vlan") not in (vlan, None):
            continue
        ports = [p for p in inst.get("ports", [])
                 if name_matches(str(p.get("port", "")), port_filter)
                 and (not only_non_forwarding
                      or str(p.get("state", "")).upper() not in ("FORWARDING", "FORWARD"))]
        out.append({**inst, "ports": ports})
    return out


def _summary(instances: list[dict[str, Any]]) -> dict[str, Any]:
    blocked = sorted({f"{i.get('vlan', i.get('instance'))}:{p['port']}"
                      for i in instances for p in i.get("ports", [])
                      if str(p.get("state", "")).upper() in ("BLOCKING", "DISCARDING", "BLOCKED")})
    roots = {str(i.get("root_address")) for i in instances if i.get("root_address")}
    return {
        "instance_count": len(instances),
        "root_bridge_for": [i.get("vlan", i.get("instance")) for i in instances
                            if i.get("is_root_bridge")],
        "distinct_root_bridges": sorted(roots),
        "blocked_or_discarding_ports": blocked,
        "total_topology_changes": sum(i.get("topology_changes") or 0 for i in instances) or None,
    }


def _has_oper_state(instances: list[dict[str, Any]]) -> bool:
    """FastIron 09.0.10 RESTCONF returns STP *config* only (state containers are {})."""
    return any(i.get("root_address") or any("state" in p or "role" in p
                                            for p in i.get("ports", []))
               for i in instances)


def _merge_rest_config(ssh_insts: list[dict[str, Any]], rest: dict[str, Any]) -> None:
    """Add RESTCONF STP config (edge-port, BPDU guard, configured priority) to SSH state."""
    port_cfg = rest.get("port_config", {})
    prio = {i.get("vlan"): i.get("bridge_priority") for i in rest.get("instances", [])}
    for inst in ssh_insts:
        if prio.get(inst.get("vlan")) is not None:
            inst["configured_bridge_priority"] = prio[inst["vlan"]]
        for p in inst.get("ports", []):
            p.update(port_cfg.get(p["port"], {}))


async def get_stp_status(
    b: Backends,
    vlan: int | None = None,
    port_filter: str | None = None,
    only_non_forwarding: bool = False,
) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    rest: dict[str, Any] | None = None
    rest_path = None
    try:
        res = await b.restconf.fetch("stp")
        norm = normalize_stp(res.data)
        if norm.get("instances") or norm.get("enabled_protocols") or norm.get("port_config"):
            rest, rest_path = norm, res.path
        else:
            errors.append({"type": "EmptyResult", "message": f"{res.path} had no STP data"})
    except FALLBACK_ERRORS as exc:
        errors.append(describe_exc(exc))

    port_config = {k: v for k, v in (rest or {}).get("port_config", {}).items()
                   if name_matches(k, port_filter)}

    if rest is not None and _has_oper_state(rest.get("instances", [])):
        insts = rest.get("instances", [])
        return b.envelope("restconf", ok=True, restconf_path=rest_path,
                          enabled_protocols=rest.get("enabled_protocols"),
                          global_settings=rest.get("global"), summary=_summary(insts),
                          instances=_filter(insts, vlan, port_filter, only_non_forwarding),
                          port_config=port_config)

    if not b.ssh.enabled:
        if rest is not None:
            insts = rest.get("instances", [])
            return b.envelope("restconf", ok=True, restconf_path=rest_path,
                              note="RESTCONF only exposes STP configuration (bridge "
                                   "priorities, edge-port, BPDU guard), not live state "
                                   "(root bridge, port roles/states). Enable SSH for those.",
                              instances=_filter(insts, vlan, port_filter, False),
                              port_config=port_config)
        return error_result(b, "STP data not exposed via RESTCONF and SSH is disabled.",
                            restconf_errors=errors)

    cmd = f"show 802-1w vlan {vlan}" if vlan is not None else "show 802-1w"
    try:
        text = await b.ssh.run_one(cmd)
        insts = parse_show_8021w(text)
        if not insts:
            # 802.1D (classic STP) or STP disabled: return `show span` as raw text.
            span = await b.ssh.run_one(f"show span vlan {vlan}" if vlan is not None
                                       else "show span")
            return b.envelope("ssh", ok=True, restconf_errors=errors or None,
                              note="No 802.1w (RSTP) instances found. Showing `show span` "
                                   "raw output (classic 802.1D or STP disabled).",
                              raw=span[:12000], port_config=port_config or None)
    except FALLBACK_ERRORS as exc:
        return error_result(b, "RESTCONF and SSH both failed.", restconf_errors=errors,
                            ssh_error=describe_exc(exc))

    out = b.envelope("restconf+ssh" if rest else "ssh", ok=True,
                     enabled_protocols=["RSTP_802.1W (per-VLAN)"])
    if rest:
        _merge_rest_config(insts, rest)
        out["restconf_path"] = rest_path
        out["note"] = ("Live STP state (root, roles, port states) from `show 802-1w`; "
                       "edge-port/BPDU-guard config and priorities from RESTCONF.")
    else:
        out["restconf_errors"] = errors
    out["summary"] = _summary(insts)
    out["instances"] = _filter(insts, vlan, port_filter, only_non_forwarding)
    if port_config:
        out["port_config"] = port_config
    return out


def register(mcp: FastMCP, b: Backends) -> None:
    @mcp.tool(name="get_stp_status", annotations=RO)
    async def _get_stp_status(
        vlan: int | None = None,
        port_filter: str | None = None,
        only_non_forwarding: bool = False,
    ) -> dict[str, Any]:
        """Get spanning-tree state (STP 802.1D, RSTP 802.1w, rapid-PVST or MSTP).

        FastIron usually runs one 802.1w instance PER VLAN. For each instance returns:
        bridge priority/address, root bridge priority/address, whether this switch is
        root, root port, root path cost, timers, topology-change count, and per-port
        role (ROOT/DESIGNATED/ALTERNATE/BACKUP/DISABLED), state (FORWARDING/
        DISCARDING/LEARNING/BLOCKING), cost, priority, edge-port and BPDU guard.

        Use this to find blocked ports, unexpected root bridges, missing edge-port
        config on access ports, or loop/topology-change problems.

        Args:
            vlan: Only this VLAN's instance (per-VLAN STP/RSTP).
            port_filter: Substring or glob on port name, e.g. "1/1/4*" or "lg1".
            only_non_forwarding: Only ports NOT in forwarding state.

        On FastIron, RESTCONF only has STP *configuration*; live state comes from
        `show 802-1w` and is merged (source "restconf+ssh"). `port_config` lists the
        per-port edge-port / BPDU-guard / root-guard config for ALL ports (also ones
        not currently in an STP instance), handy for spotting access ports
        missing edge-port.

        Returns {source, enabled_protocols, summary:{root_bridge_for,
        distinct_root_bridges, blocked_or_discarding_ports, ...}, instances:[...],
        port_config:{port: {...}}}.
        Summary covers all instances regardless of filters.
        """
        return await get_stp_status(b, vlan, port_filter, only_non_forwarding)

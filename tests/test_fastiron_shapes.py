"""Regression tests built from the shapes a real ICX 7450 (FastIron 09.0.10k) returns.

Values are neutralized (no real hostnames, serials or MACs); the structure, key names,
module prefixes and units match what the switch sent on 2026-12-02.
"""

import httpx
import respx

from icx_mcp.tools import config as cfg_tool
from icx_mcp.tools import stp, system
from icx_mcp.tools._common import port_sort_key
from tests.conftest import FakeSSH

BASE = "https://192.0.2.10"

SYSTEM = {"openconfig-system:system": {
    "config": {"hostname": "ICX7450-48P Router",
               "icx-openconfig-system-aug:default_gateway": {}},
    "state": {},
    "aaa": {"authentication": {"users": {"user": [
        {"username": "mcp", "config": {"username": "mcp", "password": "$6$abc$def",
                                       "icx-openconfig-aaa-aug:privilege": 0}}]}}},
}}

COMPONENTS = {"openconfig-platform:components": {"component": [{
    "name": "ICX7450-48P POE 48-port Management Module",
    "config": {"name": "ICX7450-48P POE 48-port Management Module"},
    "state": {
        "temperature": {"icx-openconfig-platform-aug:stack_id": [1],
                        "icx-openconfig-platform-aug:actual_temperature": [54],
                        "icx-openconfig-platform-aug:warning_temperature": [70],
                        "icx-openconfig-platform-aug:shutdown_temperature": [80]},
        "icx-openconfig-platform-aug:switch-model": "ICX7450-48-HPOE"},
    "power-supply": {"state": {
        "icx-openconfig-platform-aug:power-supply-1-status": [
            "Power supply 1 (AC - PoE) present, status ok   Model Number: X  Serial Number: Y "],
        "icx-openconfig-platform-aug:power-supply-2-status": [
            "Power supply 2 not present"]}},
    "fan": {"state": {"icx-openconfig-platform-aug:fan-1-status": ["Fan 1 ok, "]}},
}]}}

# RESTCONF STP on FastIron: configuration only, every "state" is {}.
STP_CONFIG_ONLY = {"openconfig-spanning-tree:stp": {
    "rapid-pvst": {"vlan": [
        {"vlan-id": 1, "config": {"vlan-id": 1, "bridge-priority": 4096}, "state": {}},
        {"vlan-id": 20, "config": {"vlan-id": 20, "bridge-priority": 4096}, "state": {}}]},
    "interfaces": {"interface": [
        {"name": "ethernet 1/1/1", "config": {
            "name": "ethernet 1/1/1", "edge-port": "openconfig-spanning-tree-types:EDGE_ENABLE",
            "guard": "NONE", "bpdu-guard": True}, "state": {}},
        {"name": "ethernet 1/1/8", "config": {
            "name": "ethernet 1/1/8", "edge-port": "openconfig-spanning-tree-types:EDGE_DISABLE",
            "guard": "NONE", "bpdu-guard": True}, "state": {}}]},
    "icx-openconfig-spanning-tree-aug:pvst": {},
}}

SHOW_8021W_V1 = """\
--- VLAN 1 [ STP Instance owned by VLAN 1 ] ----------------------------
hex              sec    sec    sec    Default cnt
1000cc4e24000001 20     2      15     Default 3
hex                        hex                  sec sec sec
1000cc4e24000001 0         1000cc4e24000001 Root 20  15  2
1/1/1     128 20000    F   T    DESIGNATED    FORWARDING     0         1000cc4e24000001
1/1/2     128 0        F   F    DISABLED      DISABLED       0         1000cc4e24000001
"""


@respx.mock
async def test_system_info_components_and_redaction(backends):
    respx.get(f"{BASE}/restconf/data/system").mock(return_value=httpx.Response(200, json=SYSTEM))
    respx.get(f"{BASE}/restconf/data/components").mock(
        return_value=httpx.Response(200, json=COMPONENTS))
    out = await system.get_system_info(backends, include_raw=True)
    s = out["system"]
    assert s["hostname"] == "ICX7450-48P Router" and s["model"] == "ICX7450-48-HPOE"
    assert s["temperature_c"] == 54.0
    comp = s["components"][0]
    assert comp["temperature_warning_c"] == 70.0
    assert comp["power_supplies"][0]["ok"] is True
    assert comp["fans"] == [{"name": "fan-1", "status": "Fan 1 ok", "ok": True}]
    assert s["environment_alarms"] == ["power-supply-2: Power supply 2 not present"]
    assert "$6$" not in str(out["raw"])  # /system leaks AAA password hashes
    assert "SSH" in out["note"]  # version/serial/cpu/memory need SSH


@respx.mock
async def test_stp_config_only_restconf_merged_with_ssh_state(backends):
    respx.get(f"{BASE}/restconf/data/stp").mock(
        return_value=httpx.Response(200, json=STP_CONFIG_ONLY))
    backends.ssh = FakeSSH({"show 802-1w vlan 1": SHOW_8021W_V1})
    out = await stp.get_stp_status(backends, vlan=1)
    assert out["source"] == "restconf+ssh"
    inst = out["instances"][0]
    assert inst["is_root_bridge"] is True and inst["configured_bridge_priority"] == 4096
    p1 = inst["ports"][0]
    assert p1["state"] == "FORWARDING" and p1["edge_port"] is True  # live (SSH)
    assert p1["edge_port_config"] == "EDGE_ENABLE" and p1["bpdu_guard"] is True  # RESTCONF
    assert out["port_config"]["1/1/8"]["edge_port_config"] == "EDGE_DISABLE"


@respx.mock
async def test_stp_config_only_without_ssh_says_so(backends):
    respx.get(f"{BASE}/restconf/data/stp").mock(
        return_value=httpx.Response(200, json=STP_CONFIG_ONLY))
    out = await stp.get_stp_status(backends)
    assert out["source"] == "restconf" and "live state" in out["note"]
    assert [i["vlan"] for i in out["instances"]] == [1, 20]


@respx.mock
async def test_running_config_auto_prefers_restconf(backends):
    route = respx.get(f"{BASE}/restconf/data").mock(return_value=httpx.Response(200, json={
        "ietf-restconf:data": {"openconfig-spanning-tree:stp": {"rapid-pvst": {}}}}))
    backends.ssh = FakeSSH({})
    out = await cfg_tool.get_running_config(backends)
    assert out["source"] == "restconf" and out["config"] == {"stp": {"rapid-pvst": {}}}
    assert route.called and backends.ssh.calls == []


def test_section_filter_is_whole_word():
    text = ("interface ethernet 1/1/3\n stp-bpdu-guard\n!\n"
            "interface ethernet 1/1/30\n stp-bpdu-guard\n!\n")
    blocks = cfg_tool.filter_config(text, section="interface ethernet 1/1/3")
    assert [b[0] for b in blocks] == ["interface ethernet 1/1/3"]
    assert len(cfg_tool.filter_config(text, section="interface ethernet")) == 2


def test_port_natural_sort():
    ports = ["1/1/10", "ve98", "1/2/1", "1/1/2", "lg1", "1/1/1"]
    assert sorted(ports, key=port_sort_key) == ["1/1/1", "1/1/2", "1/1/10", "1/2/1", "lg1",
                                                "ve98"]

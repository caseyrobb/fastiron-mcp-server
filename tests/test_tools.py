"""Tool behaviour: RESTCONF normalization and SSH fallback parsing.

The CLI samples below are representative of FastIron 09.0.x output formats; adjust
them (and the parsers) if a real switch prints something different.
"""

import httpx
import respx

from icx_mcp.tools import config as cfg_tool
from icx_mcp.tools import interfaces, poe, stp, system, vlans
from tests.conftest import FakeSSH

BASE = "https://192.0.2.10"

OC_INTERFACES = {
    "openconfig-interfaces:interfaces": {"interface": [
        {"name": "1/1/1",
         "config": {"description": "AP-Lobby", "enabled": True, "mtu": 1500},
         "state": {"oper-status": "UP", "admin-status": "UP",
                   "counters": {"in-errors": "0", "out-errors": "0", "in-octets": "123"}},
         "openconfig-if-ethernet:ethernet": {
             "state": {"negotiated-port-speed": "openconfig-if-ethernet:SPEED_1GB",
                       "negotiated-duplex-mode": "FULL", "mac-address": "cc:4e:24:00:00:01"},
             "openconfig-if-poe:poe": {"config": {"enabled": True},
                                       "state": {"power-used": "6.5", "power-class": 4}}}},
        {"name": "1/1/2",
         "state": {"oper-status": "DOWN", "admin-status": "UP",
                   "counters": {"in-errors": "17"}},
         "openconfig-if-ethernet:ethernet": {
             "openconfig-if-poe:poe": {"config": {"enabled": True},
                                       "state": {"power-used": "0"}},
             "openconfig-vlan:switched-vlan": {"config": {"access-vlan": 20}}}},
        {"name": "1/2/1",
         "state": {"oper-status": "UP", "admin-status": "UP"},
         "openconfig-if-ethernet:ethernet": {
             "state": {"port-speed": "SPEED_10GB"},
             "openconfig-vlan:switched-vlan": {"config": {
                 "interface-mode": "TRUNK", "native-vlan": 1, "trunk-vlans": [20, "30..31"]}}}},
    ]}
}

SHOW_INTERFACES_BRIEF = """\
Port       Link    State   Dupl Speed Trunk Tag Pvid Pri MAC             Name
1/1/1      Up      Forward Full 1G    None  No  1    0   cc4e.2400.0001  AP-Lobby
1/1/2      Down    None    None None  None  No  20   0   cc4e.2400.0002
1/1/3      Disable None    None None  None  No  1    0   cc4e.2400.0003
1/2/1      Up      Forward Full 10G   lg1   Yes N/A  0   cc4e.2400.0031  uplink-core
mgmt1      Down    None    None None  None  No  None 0   cc4e.2400.0001
ve98       Up      N/A     N/A  N/A   None  N/A N/A  N/A cc4e.2400.0001
"""

SHOW_INLINE_POWER = """\
Power Capacity:      Total is 748000 mWatts. Current Free is 712500 mWatts.

Power Allocations:   Requests Honored 51 times

  Port   Admin   Oper    ---Power(mWatts)---  PD Type   PD Class  Pri  Fault/
         State   State   Consumed  Allocated                                 Error
--------------------------------------------------------------------------
  1/1/1  On      On      5100      30000      802.3at   Class 4   3    n/a
  1/1/2  On      Off     0         0          n/a       n/a       3    n/a
  1/1/3  On      Off     0         0          n/a       n/a       3    over current
  1/1/4  Off     Off     0         0          n/a       n/a       3    n/a
  1/1/5\tOn \tOn          6300      60000  4P-IEEE  n/a            3  n/a
--------------------------------------------------------------------------
 Total                   5100      30000
"""

SHOW_8021W = """\
--- VLAN 1 [ STP Instance owned by VLAN 1 ] ----------------------------
Bridge IEEE 802.1W Parameters:

Bridge           Bridge Bridge Bridge Force tx
Identifier       MaxAge Hello  FwdDly Version Hold
hex              sec    sec    sec    Default cnt
8000cc4e24000001 20     2      15     Default 3

RootBridge       RootPath  DesignatedBri-  Root Max Fwd Hel
Identifier       Cost      dge Identifier  Port Age Dly lo
hex                        hex                  sec sec sec
1000aabbccddeeff 2000      1000aabbccddeeff 1/2/1 20  15  2

Port IEEE 802.1W Parameters:

          <--- Config Params --><-------------- Current state ----------------->
Port      Pri PortPath P2P Edge Role          State          Designa-  Designated
Num           Cost     Mac Port                              ted cost  bridge
1/1/1     128 20000    T   T    DESIGNATED    FORWARDING     2000      8000cc4e24000001
1/1/2     128 20000    T   F    ALTERNATE     DISCARDING     2000      1000aabbccddeeff
1/2/1     128 2000     T   F    ROOT          FORWARDING     0         1000aabbccddeeff
--- VLAN 20 [ STP Instance owned by VLAN 20 ] ----------------------------
Bridge IEEE 802.1W Parameters:
hex              sec    sec    sec    Default cnt
8000cc4e24000001 20     2      15     Default 3
RootBridge       RootPath  DesignatedBri-  Root Max Fwd Hel
hex                        hex                  sec sec sec
8000cc4e24000001 0         8000cc4e24000001 Root 20  15  2
Port      Pri PortPath P2P Edge Role          State          Designa-  Designated
1/1/2     128 20000    T   F    DESIGNATED    FORWARDING     0         8000cc4e24000001
"""

SHOW_VLAN = """\
Total PORT-VLAN entries: 3
Maximum PORT-VLAN entries: 1024

Legend: [Stk=Stack-Id, S=Slot]

PORT-VLAN 1, Name DEFAULT-VLAN, Priority level0, Spanning tree On
 Untagged Ports: (U1/M1)   1   3   4
 Untagged Ports: (U1/M2)   2
   Tagged Ports: None
   Uplink Ports: None
 DualMode Ports: None
PORT-VLAN 20, Name Users, Priority level0, Spanning tree On
 Untagged Ports: (U1/M1)   2
   Tagged Ports: (U1/M2)   1
   Tagged Ports: lg1
PORT-VLAN 30, Name [None], Priority level0, Spanning tree Off
 Untagged Ports: None
   Tagged Ports: (U1/M2)   1
"""

RUNNING_CONFIG = """\
Current configuration:
!
ver 09.0.10kT213
!
stack unit 1
  module 1 icx7450-48p-poe-port-management-module
!
vlan 1 name DEFAULT-VLAN by port
!
vlan 20 name Users by port
 tagged ethe 1/2/1
 untagged ethe 1/1/2
 spanning-tree 802-1w
!
aaa authentication login default local
enable super-user-password 8 $1$abc$XYZ
username admin password 8 $1$def$UVW
snmp-server community public ro
!
interface ethernet 1/1/1
 port-name AP-Lobby
 inline power
 spanning-tree 802-1w admin-edge-port
!
interface ethernet 1/1/2
 inline power
!
end
"""


# ---------------------------------------------------------------- interfaces

@respx.mock
async def test_get_interfaces_restconf(backends):
    respx.get(f"{BASE}/restconf/data/interfaces").mock(
        return_value=httpx.Response(200, json=OC_INTERFACES))
    out = await interfaces.get_interfaces(backends)
    assert out["source"] == "restconf" and out["total_interfaces"] == 3
    p1 = out["interfaces"][0]
    assert p1["name"] == "1/1/1" and p1["speed_mbps"] == 1000 and p1["oper_status"] == "UP"
    assert p1["description"] == "AP-Lobby" and p1["duplex"] == "FULL"
    assert out["interfaces"][2]["speed_mbps"] == 10000

    out = await interfaces.get_interfaces(backends, only_with_errors=True)
    assert [i["name"] for i in out["interfaces"]] == ["1/1/2"]
    out = await interfaces.get_interfaces(backends, name_filter="1/2/*", status="up")
    assert [i["name"] for i in out["interfaces"]] == ["1/2/1"]
    out = await interfaces.get_interfaces(backends, name_filter="lobby")
    assert [i["name"] for i in out["interfaces"]] == ["1/1/1"]


@respx.mock
async def test_get_interfaces_ssh_fallback(backends):
    respx.get(url__startswith=f"{BASE}/restconf").mock(return_value=httpx.Response(404))
    backends.ssh = FakeSSH({"show interfaces brief": SHOW_INTERFACES_BRIEF})
    out = await interfaces.get_interfaces(backends)
    assert out["source"] == "ssh" and out["total_interfaces"] == 6
    by = {i["name"]: i for i in out["interfaces"]}
    assert by["1/1/1"]["description"] == "AP-Lobby"
    assert by["1/1/3"]["admin_status"] == "DOWN"
    assert by["1/2/1"]["lag"] == "lg1" and by["1/2/1"]["tagged"] is True
    assert by["ve98"]["oper_status"] == "UP" and "tagged" not in by["ve98"]
    assert out["restconf_errors"][0]["type"] == "RestconfUnavailable"


@respx.mock
async def test_restconf_fails_and_no_ssh_returns_error(backends):
    respx.get(url__startswith=f"{BASE}/restconf").mock(return_value=httpx.Response(404))
    out = await interfaces.get_interfaces(backends)
    assert out["ok"] is False and "restconf_errors" in out


# ---------------------------------------------------------------------- PoE

@respx.mock
async def test_poe_restconf(backends):
    respx.get(f"{BASE}/restconf/data/interfaces").mock(
        return_value=httpx.Response(200, json=OC_INTERFACES))
    out = await poe.get_poe_status(backends)
    assert out["source"] == "restconf"
    assert out["summary"]["poe_capable_ports"] == 2
    assert out["summary"]["powered_ports"] == 1
    assert out["summary"]["total_power_used_w"] == 6.5
    assert out["ports"][0]["power_class"] == 4


@respx.mock
async def test_poe_ssh_fallback_when_no_poe_in_restconf(backends):
    respx.get(f"{BASE}/restconf/data/interfaces").mock(
        return_value=httpx.Response(200, json={"interfaces": {"interface": [{"name": "1/1/1"}]}}))
    respx.get(url__startswith=f"{BASE}/restconf/data/o").mock(return_value=httpx.Response(404))
    respx.get(url__startswith=f"{BASE}/restconf/data/p").mock(return_value=httpx.Response(404))
    backends.ssh = FakeSSH({"show inline power": SHOW_INLINE_POWER})
    out = await poe.get_poe_status(backends)
    assert out["source"] == "ssh"
    s = out["summary"]
    assert s["total_w"] == 748.0 and s["free_w"] == 712.5 and s["allocated_w"] == 35.5
    assert s["powered_ports"] == 2 and s["ports_with_faults"] == ["1/1/3"]
    p5 = next(p for p in out["ports"] if p["port"] == "1/1/5")
    assert p5["pd_type"] == "4P-IEEE" and "power_class" not in p5 and p5["power_used_w"] == 6.3
    p1 = out["ports"][0]
    assert p1 == {"port": "1/1/1", "admin_enabled": True, "oper_state": "On",
                  "power_used_w": 5.1, "power_allocated_w": 30.0, "pd_type": "802.3at",
                  "power_class": "Class 4", "priority": 3}
    out = await poe.get_poe_status(backends, only_faults=True)
    assert [p["port"] for p in out["ports"]] == ["1/1/3"]


# ---------------------------------------------------------------------- STP

OC_STP = {"openconfig-spanning-tree:stp": {
    "global": {"config": {"enabled-protocol": ["openconfig-spanning-tree-types:RAPID_PVST"]}},
    "rapid-pvst": {"vlan": [{
        "vlan-id": 20,
        "state": {"bridge-priority": 32768, "bridge-address": "cc:4e:24:00:00:01",
                  "designated-root-priority": 4096, "designated-root-address": "aa:bb:cc:dd:ee:ff",
                  "root-port": "1/2/1", "root-cost": 2000, "topology-changes": 7},
        "interfaces": {"interface": [
            {"name": "1/1/1", "state": {"role": "DESIGNATED", "port-state": "FORWARDING",
                                        "cost": 20000}},
            {"name": "1/1/2", "state": {"role": "ALTERNATE", "port-state": "BLOCKING"}}]}}]},
    "interfaces": {"interface": [{"name": "1/1/1", "config": {"edge-port": "EDGE_ENABLE",
                                                              "bpdu-guard": True}}]},
}}


@respx.mock
async def test_stp_restconf(backends):
    respx.get(f"{BASE}/restconf/data/stp").mock(return_value=httpx.Response(200, json=OC_STP))
    out = await stp.get_stp_status(backends)
    assert out["enabled_protocols"] == ["RAPID_PVST"]
    inst = out["instances"][0]
    assert inst["vlan"] == 20 and inst["is_root_bridge"] is False and inst["topology_changes"] == 7
    assert inst["ports"][0]["edge_port_config"] == "EDGE_ENABLE"
    assert inst["ports"][0]["bpdu_guard"]
    assert out["summary"]["blocked_or_discarding_ports"] == ["20:1/1/2"]
    out = await stp.get_stp_status(backends, only_non_forwarding=True)
    assert [p["port"] for p in out["instances"][0]["ports"]] == ["1/1/2"]


@respx.mock
async def test_stp_ssh_fallback(backends):
    respx.get(url__startswith=f"{BASE}/restconf").mock(return_value=httpx.Response(404))
    backends.ssh = FakeSSH({"show 802-1w": SHOW_8021W})
    out = await stp.get_stp_status(backends)
    assert out["source"] == "ssh"
    v1, v20 = out["instances"]
    assert v1["vlan"] == 1 and v1["root_port"] == "1/2/1" and v1["is_root_bridge"] is False
    assert v1["root_priority"] == 0x1000 and v1["root_address"] == "aabb.ccdd.eeff"
    assert v1["bridge_priority"] == 0x8000 and v1["root_cost"] == 2000
    assert [p["role"] for p in v1["ports"]] == ["DESIGNATED", "ALTERNATE", "ROOT"]
    assert v1["ports"][0]["edge_port"] is True
    assert v20["is_root_bridge"] is True and "root_port" not in v20
    assert out["summary"]["root_bridge_for"] == [20]
    assert out["summary"]["blocked_or_discarding_ports"] == ["1:1/1/2"]


# -------------------------------------------------------------------- VLANs

OC_VLANS = {"openconfig-network-instance:vlans": {"vlan": [
    {"vlan-id": 1, "config": {"name": "DEFAULT-VLAN", "status": "ACTIVE"}},
    {"vlan-id": 20, "config": {"name": "Users"}},
    {"vlan-id": 30, "config": {"name": "IoT"}},
]}}


@respx.mock
async def test_vlans_restconf_with_membership_from_interfaces(backends):
    respx.get(f"{BASE}/restconf/data/network-instances/network-instance/default-vrf/vlans").mock(
        return_value=httpx.Response(200, json=OC_VLANS))
    respx.get(f"{BASE}/restconf/data/interfaces").mock(
        return_value=httpx.Response(200, json=OC_INTERFACES))
    out = await vlans.get_vlans(backends)
    by = {v["vlan_id"]: v for v in out["vlans"]}
    assert by[20]["untagged"] == ["1/1/2"] and by[20]["tagged"] == ["1/2/1"]
    assert by[30]["tagged"] == ["1/2/1"]
    out = await vlans.get_vlans(backends, port="1/1/2")
    assert [v["vlan_id"] for v in out["vlans"]] == [20]
    out = await vlans.get_vlans(backends, include_members=False)
    assert "tagged" not in out["vlans"][1]


@respx.mock
async def test_vlans_ssh_fallback(backends):
    respx.get(url__startswith=f"{BASE}/restconf").mock(return_value=httpx.Response(404))
    backends.ssh = FakeSSH({"show vlan": SHOW_VLAN})
    out = await vlans.get_vlans(backends)
    by = {v["vlan_id"]: v for v in out["vlans"]}
    assert by[1]["untagged"] == ["1/1/1", "1/1/3", "1/1/4", "1/2/2"]
    assert by[20]["tagged"] == ["1/2/1", "lg1"] and by[20]["name"] == "Users"
    assert by[30]["name"] is None and by[30]["spanning_tree"] == "Off"


# ------------------------------------------------------------ system / config

def test_parse_show_version_cpu_memory():
    ver = system.parse_show_version(
        "  UNIT 1: compiled on Jun 1 2024\n  SW: Version 09.0.10kT213\n"
        "  HW: Stackable ICX7450-48P\n  Serial  #:BZT1234X567\n"
        "  The system uptime is 12 days 3 hours 4 minutes 5 seconds\n")
    assert ver == {"model": "ICX7450-48P", "software_version": "09.0.10kT213",
                   "serial": "BZT1234X567",
                   "uptime": "12 days 3 hours 4 minutes 5 seconds"}
    cpu = system.parse_show_cpu("1    sec avg:  2 percent busy\n60   sec avg:  1 percent busy\n")
    assert cpu == {"busy_1s_avg_pct": 2, "busy_60s_avg_pct": 1}
    mem = system.parse_show_memory(
        "Stack unit 1:\nTotal DRAM: 2147483648 bytes\n"
        "  Dynamic memory: 2147483648 bytes total, 1191882752 bytes free, 44% used\n")
    assert mem["used_pct"] == 44 and mem["total_dram_bytes"] == 2147483648


@respx.mock
async def test_system_info_restconf(backends):
    respx.get(f"{BASE}/restconf/data/system").mock(return_value=httpx.Response(200, json={
        "openconfig-system:system": {
            "state": {"hostname": "icx-core", "software-version": "09.0.10k",
                      "boot-time": "1700000000"},
            "memory": {"state": {"physical": "2000", "used": "500"}},
            "cpus": {"cpu": [{"index": "ALL", "state": {"total": {"instant": 3}}}]}}}))
    respx.get(url__startswith=f"{BASE}/restconf/data").mock(return_value=httpx.Response(404))
    out = await system.get_system_info(backends)
    s = out["system"]
    assert s["hostname"] == "icx-core" and s["memory"]["used_pct"] == 25.0
    assert s["cpu"][0]["total_instant_pct"] == 3.0


def test_config_section_match_and_redaction():
    text = cfg_tool.redact_text(RUNNING_CONFIG)
    assert "$1$" not in text and "public" not in text
    assert "enable super-user-password 8 <redacted>" in text
    assert "snmp-server community <redacted> ro" in text
    blocks = cfg_tool.filter_config(text, section="interface ethe 1/1/1")
    assert blocks == [["interface ethernet 1/1/1", " port-name AP-Lobby", " inline power",
                       " spanning-tree 802-1w admin-edge-port"]]
    assert [b[0] for b in cfg_tool.filter_config(text, section="vlan")] == [
        "vlan 1 name DEFAULT-VLAN by port", "vlan 20 name Users by port"]
    assert [b[0] for b in cfg_tool.filter_config(text, match="inline power")] == [
        "interface ethernet 1/1/1", "interface ethernet 1/1/2"]


async def test_get_running_config_cli(backends):
    backends.ssh = FakeSSH({"show running-config": RUNNING_CONFIG})
    out = await cfg_tool.get_running_config(backends, section="interface ethernet 1/1/2")
    assert out["format"] == "cli" and out["matched_blocks"] == 1
    assert out["config"] == "interface ethernet 1/1/2\n inline power\n!"
    out = await cfg_tool.get_running_config(backends, list_sections=True)
    assert "stack unit 1" in out["sections"]


@respx.mock
async def test_get_running_config_yang_redacts_and_selects(backends):
    respx.get(f"{BASE}/restconf/data").mock(return_value=httpx.Response(200, json={
        "ietf-restconf:data": {"openconfig-system:system": {"aaa": {"password": "x"}},
                               "openconfig-interfaces:interfaces": {"interface": []}}}))
    out = await cfg_tool.get_running_config(backends, format="yang", yang_path="system")
    assert out["config"] == {"aaa": {"password": "<redacted>"}}


# ------------------------------------------- FastIron 09.0.10 API-guide JSON shapes

from icx_mcp.tools._common import canonical_port  # noqa: E402

ICX_INTERFACES = {"openconfig-interfaces:interfaces": {"interface": [
    {"name": "ethernet 1/1/1",
     "config": {"name": "ethernet 1/1/1", "type": "iana-if-type:ethernetCsmacd",
                "description": "AP-Lobby", "enabled": True},
     "state": {"admin-status": "UP", "oper-status": "UP",
               "counters": {"in-errors": "0", "out-errors": "0"}},
     "openconfig-if-ethernet:ethernet": {
         "state": {"negotiated-port-speed": "openconfig-if-ethernet:SPEED_1GB",
                   "negotiated-duplex-mode": "FULL"},
         "icx-openconfig-if-poe-aug:poe": {
             "config": {"enabled": True},
             "state": {"enabled": True, "power-used": "7000.0", "power-class": 4}},
         "openconfig-vlan:switched-vlan": {"config": {"access-vlan": 40}}}},
    {"name": "ethernet 1/1/2",
     "state": {"admin-status": "UP", "oper-status": "DOWN"},
     "openconfig-if-ethernet:ethernet": {
         "icx-openconfig-if-poe-aug:poe": {"state": {"enabled": True, "power-used": "0.0"}}}},
    {"name": "ve 98", "state": {"admin-status": "UP", "oper-status": "UP"}},
]}}


def test_canonical_port():
    assert canonical_port("ethernet 1/1/1") == "1/1/1"
    assert canonical_port("ethernet  1/2/4") == "1/2/4"
    assert canonical_port("ve 98") == "ve98"
    assert canonical_port("lag 1") == "lg1"
    assert canonical_port("management 1") == "mgmt1"
    assert canonical_port("1/1/3") == "1/1/3"


@respx.mock
async def test_icx_interfaces_names_are_canonical(backends):
    respx.get(f"{BASE}/restconf/data/interfaces").mock(
        return_value=httpx.Response(200, json=ICX_INTERFACES))
    out = await interfaces.get_interfaces(backends)
    assert [i["name"] for i in out["interfaces"]] == ["1/1/1", "1/1/2", "ve98"]
    out = await interfaces.get_interfaces(backends, name_filter="ethernet 1/1/1")
    assert out["returned"] == 0  # filters use CLI-style names...
    out = await interfaces.get_interfaces(backends, name_filter="1/1/1")
    assert out["returned"] == 1  # ...like the SSH backend


@respx.mock
async def test_icx_poe_aug_is_milliwatts_and_restconf_only_without_ssh(backends):
    respx.get(f"{BASE}/restconf/data/interfaces").mock(
        return_value=httpx.Response(200, json=ICX_INTERFACES))
    out = await poe.get_poe_status(backends)
    assert out["source"] == "restconf"
    p1 = out["ports"][0]
    assert p1["port"] == "1/1/1" and p1["power_used_w"] == 7.0 and p1["power_class"] == 4
    assert "budget" not in str(out["summary"]) and "enable SSH" in out["note"]


@respx.mock
async def test_icx_poe_restconf_supplemented_by_ssh(backends):
    respx.get(f"{BASE}/restconf/data/interfaces").mock(
        return_value=httpx.Response(200, json=ICX_INTERFACES))
    backends.ssh = FakeSSH({"show inline power": SHOW_INLINE_POWER})
    out = await poe.get_poe_status(backends)
    assert out["source"] == "restconf"
    p1 = out["ports"][0]
    assert p1["power_used_w"] == 7.0  # RESTCONF value kept
    assert p1["pd_type"] == "802.3at" and p1["power_allocated_w"] == 30.0  # from SSH
    assert out["summary"]["total_w"] == 748.0
    assert "budget" in out["ssh_supplemented_fields"]
    out = await poe.get_poe_status(backends, include_cli_details=False)
    assert backends.ssh.calls == ["show inline power"]  # no second SSH call


@respx.mock
async def test_icx_vlans_membership_canonical(backends):
    respx.get(f"{BASE}/restconf/data/network-instances/network-instance/default-vrf/vlans").mock(
        return_value=httpx.Response(200, json={"openconfig-network-instance:vlans": {"vlan": [
            {"vlan-id": 40, "config": {"vlan-id": 40, "name": "TRUSTED"}}]}}))
    respx.get(f"{BASE}/restconf/data/interfaces").mock(
        return_value=httpx.Response(200, json=ICX_INTERFACES))
    out = await vlans.get_vlans(backends)
    assert out["vlans"] == [{"vlan_id": 40, "name": "TRUSTED", "untagged": ["1/1/1"],
                             "tagged": []}]


@respx.mock
async def test_system_info_merges_restconf_and_ssh(backends):
    respx.get(f"{BASE}/restconf/data/system").mock(return_value=httpx.Response(200, json={
        "openconfig-system:system": {"state": {"hostname": "icx-core"}}}))
    backends.ssh = FakeSSH({
        "show version": "  SW: Version 09.0.10k_cd4T213\n  HW: Stackable ICX7450-48-HPOE\n"
                        "  Serial  #:ABC1234X567\n",
        "show cpu-utilization": "1    sec avg:  1 percent busy\n",
        "show memory": "Total DRAM: 2093289472 bytes\n"})
    respx.get(url__startswith=f"{BASE}/restconf/data").mock(return_value=httpx.Response(404))
    out = await system.get_system_info(backends)
    assert out["source"] == "restconf+ssh"
    s = out["system"]
    assert s["hostname"] == "icx-core" and s["model"] == "ICX7450-48-HPOE"
    assert "software_version" in out["ssh_supplemented_fields"]

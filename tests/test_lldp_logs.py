"""LLDP and log tools, using the shapes FastIron 09.0.10k actually returns
(neutralized names, MACs and addresses)."""

from datetime import datetime

import httpx
import respx

from icx_mcp.tools import lldp, logs
from tests.conftest import FakeSSH

BASE = "https://192.0.2.10"

# RESTCONF: config only, neighbors always {} on FastIron 09.0.10k.
LLDP_REST = {"openconfig-lldp:lldp": {
    "config": {"enabled": True}, "state": {"counters": {}},
    "interfaces": {"interface": [
        {"name": "ethernet 1/1/9", "config": {"name": "ethernet 1/1/9", "enabled": True},
         "state": {"counters": {}}, "neighbors": {}},
        {"name": "ethernet 1/1/20", "config": {"name": "ethernet 1/1/20", "enabled": False},
         "state": {"counters": {}}, "neighbors": {}},
        {"name": "ethernet 1/2/1", "config": {"name": "ethernet 1/2/1", "enabled": True},
         "state": {"counters": {}}, "neighbors": {}}]}}}

LLDP_DETAIL = """\
Local port: 1/1/9
  Neighbor: aaaa.bbbb.0001, TTL 116 seconds
  + Chassis ID (MAC address): aaaa.bbbb.0001
  + Port ID (interface name): ether1
  + Time to live: 121 seconds
  + System name         : "ap-downstairs"
  + System description    : "ExampleOS 7.25 ap-model-x"
  + System capabilities : bridge, router
    Enabled capabilities: bridge, router
  + Port description    : "bridgeLocal/ether1"
  + MED capabilities: capabilities
  + MED device type : Network Connectivity
  + 802.3 MAC/PHY          : auto-negotiation enabled
    Advertised capabilities: 10BaseT-HD, 10BaseT-FD, 100BaseT4, 100BaseTX-HD,
                             100BaseTX-FD, 1000BaseT-FD
    Operational MAU type   : 1000BaseT-FD
  + Management address (IPv4): 192.0.2.3
  + Management address (IPv6): fe80::1

Local port: 1/2/1
  Neighbor: aaaa.bbbb.0002, TTL 106 seconds
  + Chassis ID (MAC address): aaaa.bbbb.0002
  + Port ID (interface name): sfp-sfpplus1
  + Time to live: 121 seconds
  + System name         : "core-switch"
  + Port description    : "bridge/sfp-sfpplus1"
    Operational MAU type   : 10GigBaseX

Local port: 1/2/2
  Neighbor: aaaa.bbbb.0003, TTL 111 seconds
  + Chassis ID (MAC address): aaaa.bbbb.0003
  + Port ID (MAC address): aaaa.bbbb.0003
  + Time to live: 121 seconds
  + Unknown Organizationally-Specific TLV: OUI 0080C2, subtype 9

  + Unknown Organizationally-Specific TLV: OUI 0080C2, subtype 11
"""

SHOW_CLOCK = "08:31:29.204 UTC Wed Dec 02 2026"

SHOW_LOGGING = """\
Syslog logging: enabled ( 0 messages dropped, 0 flushes, 0 overruns)
    Buffer logging: level ACDMEINW, 1043 messages logged
    level code: A=alert C=critical D=debugging M=emergency E=error
I=informational N=notification W=warning

Static Log Buffer:
Nov 26 14:55:27:C:System: PoE Severe Error: Unexpected controller reset encountered on PoE module.  

Dynamic Log Buffer (4000 lines):
Dec 02 08:30:34:I:Security: ssh login by mcp from src IP 192.0.2.11, src MAC aaaa.bbbb.cccc, src PORT 44056 to dest IP 192.0.2.10, dest PORT 22 to PRIVILEGED EXEC mode  
Dec 02 08:30:30:I:Security: ssh login by mcp from src IP 192.0.2.11, src MAC aaaa.bbbb.cccc, src PORT 44056 to dest IP 192.0.2.10, dest PORT 22 to USER EXEC mode  
Dec 02 08:10:00:N:sshd: SSH access by user baduser rejected for incorrect login 
Dec 01 17:25:02:I:STP: VLAN 20 Port 1/1/13 STP State -> FORWARDING (DOT1wTransition)  
Dec 01 17:24:58:I:STP: VLAN 20 Port 1/1/13 STP State -> BLOCKING (DOT1wTransition)  
Dec 31 23:59:00:W:System: last year's warning  
Nov 26 14:55:23:D:snmpagentd: action start- not allowed  
"""


# --------------------------------------------------------------------- LLDP

def test_parse_lldp_detail():
    ns = lldp.parse_lldp_neighbors_detail(LLDP_DETAIL)
    assert [n["local_port"] for n in ns] == ["1/1/9", "1/2/1", "1/2/2"]
    a = ns[0]
    assert a["system_name"] == "ap-downstairs" and a["port_id"] == "ether1"
    assert a["port_id_type"] == "interface name" and a["chassis_id"] == "aaaa.bbbb.0001"
    assert a["enabled_capabilities"] == ["bridge", "router"]
    assert a["advertised_speeds"][-1] == "1000BaseT-FD" and len(a["advertised_speeds"]) == 6
    assert a["management_addresses"] == ["192.0.2.3", "fe80::1"]
    assert a["ttl_s"] == 121 and a["ttl_remaining_s"] == 116 and a["autonegotiation"] is True
    assert ns[1]["operational_mau_type"] == "10GigBaseX"
    assert ns[2]["port_id_type"] == "mac address" and ns[2]["unknown_tlvs"] == 2


@respx.mock
async def test_lldp_restconf_config_plus_ssh_neighbors(backends):
    respx.get(f"{BASE}/restconf/data/lldp").mock(return_value=httpx.Response(200, json=LLDP_REST))
    backends.ssh = FakeSSH({"show lldp neighbors detail": LLDP_DETAIL})
    out = await lldp.get_lldp_neighbors(backends)
    assert out["source"] == "restconf+ssh" and out["lldp_enabled"] is True
    assert out["lldp_disabled_ports"] == ["1/1/20"]
    assert out["total_neighbors"] == 3
    compact = out["neighbors"][0]
    assert "advertised_speeds" not in compact and compact["system_name"] == "ap-downstairs"
    out = await lldp.get_lldp_neighbors(backends, neighbor_filter="CORE", detail=True)
    assert [n["local_port"] for n in out["neighbors"]] == ["1/2/1"]
    out = await lldp.get_lldp_neighbors(backends, port_filter="1/2/*")
    assert out["returned"] == 2


@respx.mock
async def test_lldp_uses_restconf_neighbors_when_present(backends):
    data = {"openconfig-lldp:lldp": {"interfaces": {"interface": [
        {"name": "ethernet 1/1/9", "config": {"enabled": True}, "neighbors": {"neighbor": [
            {"id": "x", "state": {"system-name": "ap1", "port-id": "eth0",
                                  "chassis-id": "aaaa.bbbb.0001",
                                  "management-address": "192.0.2.3"}}]}}]}}}
    respx.get(f"{BASE}/restconf/data/lldp").mock(return_value=httpx.Response(200, json=data))
    backends.ssh = FakeSSH({})
    out = await lldp.get_lldp_neighbors(backends)
    assert out["source"] == "restconf" and backends.ssh.calls == []
    assert out["neighbors"][0]["system_name"] == "ap1"
    assert out["neighbors"][0]["local_port"] == "1/1/9"


@respx.mock
async def test_lldp_ssh_only_when_restconf_down(backends):
    respx.get(url__startswith=f"{BASE}/restconf").mock(return_value=httpx.Response(404))
    backends.ssh = FakeSSH({"show lldp neighbors detail": LLDP_DETAIL})
    out = await lldp.get_lldp_neighbors(backends)
    assert out["source"] == "ssh" and out["total_neighbors"] == 3 and "restconf_errors" in out


# ---------------------------------------------------------------------- logs

def test_parse_show_logging_and_year_inference():
    now, tz = logs.parse_show_clock(SHOW_CLOCK)
    assert now == datetime(2026, 12, 2, 8, 31, 29) and tz == "UTC"
    p = logs.parse_show_logging(SHOW_LOGGING, now)
    assert p["header"] == {"syslog_logging": "enabled", "messages_dropped": 0,
                           "messages_logged": 1043,
                           "buffer_levels": ["alert", "critical", "debugging", "emergency",
                                             "error", "informational", "notification",
                                             "warning"]}
    e = p["entries"]
    assert e[0]["buffer"] == "static" and e[0]["severity"] == "critical"
    assert e[0]["timestamp"] == "2026-11-26T14:55:27"
    last_year = next(x for x in e if x["message"] == "last year's warning")
    assert last_year["timestamp"] == "2025-12-31T23:59:00"
    assert last_year["severity"] == "warning"


def _as_user(backends, name="mcp"):
    backends.settings = backends.settings.model_copy(update={"username": name})
    return backends


async def test_get_logs_filters(backends):
    _as_user(backends)
    backends.ssh = FakeSSH({"show clock": SHOW_CLOCK, "show logging": SHOW_LOGGING})
    out = await logs.get_logs(backends)
    s = out["summary"]
    assert s["own_session_lines_hidden"] == 2  # this server's own SSH logins
    assert all("ssh login by" not in x["message"] for x in out["entries"])
    assert out["entries"][0]["facility"] == "sshd"  # newest first across buffers
    assert out["switch_timezone"] == "UTC"

    out = await logs.get_logs(backends, min_severity="notification")
    assert [x["severity"] for x in out["entries"]] == ["notification", "critical", "warning"]
    out = await logs.get_logs(backends, facility="stp", match="1/1/13")
    assert out["matched"] == 2
    out = await logs.get_logs(backends, since_minutes=60)
    assert [x["facility"] for x in out["entries"]] == ["sshd"]
    out = await logs.get_logs(backends, buffer="static")
    assert out["matched"] == 1
    out = await logs.get_logs(backends, limit=1)
    assert out["returned"] == 1 and out["truncated"] is True
    out = await logs.get_logs(backends, match="(")
    assert out["ok"] is False


async def test_get_logs_own_sessions_flag(backends):
    _as_user(backends)
    backends.ssh = FakeSSH({"show clock": SHOW_CLOCK, "show logging": SHOW_LOGGING})
    out = await logs.get_logs(backends, include_own_sessions=True, match="ssh login")
    assert out["matched"] == 2 and out["summary"]["own_session_lines_hidden"] == 0


async def test_get_logs_requires_ssh(backends):
    out = await logs.get_logs(backends)
    assert out["ok"] is False and "SSH" in out["error"]


# ------------------------------------------------ log clock offset calibration

CLOCK_NOW = "08:41:38.000 UTC Wed Dec 02 2026"
# Observed on 09.0.10k: log lines are exactly 1 h behind `show clock`.
SHIFTED_LOGGING = """\
Dynamic Log Buffer (4000 lines):
Dec 02 07:41:38:I:Security: ssh login by mcp from src IP 192.0.2.11, src MAC aaaa.bbbb.cccc, src PORT 1 to dest IP 192.0.2.10, dest PORT 22 to PRIVILEGED EXEC mode  
Dec 02 07:41:34:I:Security: ssh login by mcp from src IP 192.0.2.11, src MAC aaaa.bbbb.cccc, src PORT 1 to dest IP 192.0.2.10, dest PORT 22 to USER EXEC mode  
Dec 02 07:30:00:I:STP: VLAN 20 Port 1/1/13 STP State -> FORWARDING (DOT1wTransition)  
Dec 02 06:30:00:I:STP: VLAN 20 Port 1/1/13 STP State -> BLOCKING (DOT1wTransition)  
"""


def _ssh_connected_seconds_ago(backends, seconds):
    ssh = FakeSSH({"show clock": CLOCK_NOW, "show logging": SHIFTED_LOGGING})
    ssh.connected_at = __import__("time").time() - seconds
    backends.ssh = ssh
    return backends


async def test_log_offset_auto_detected_and_applied(backends):
    _as_user(backends)
    _ssh_connected_seconds_ago(backends, 6)  # session opened ~6 s before `show clock`
    out = await logs.get_logs(backends, facility="STP")
    assert out["log_clock_offset_minutes"] == -60
    assert out["log_clock_offset_source"].startswith("auto-detected")
    assert [e["timestamp"] for e in out["entries"]] == ["2026-12-02T08:30:00",
                                                       "2026-12-02T07:30:00"]
    assert out["entries"][0]["time"] == "Dec 02 07:30:00"  # raw text kept
    out = await logs.get_logs(backends, facility="STP", since_minutes=30)
    assert out["matched"] == 1  # 08:30 is within 30 min of 08:41 after correction


async def test_log_offset_configured_override(backends):
    _as_user(backends)
    _ssh_connected_seconds_ago(backends, 6)
    backends.settings = backends.settings.model_copy(update={"log_time_offset_minutes": 0})
    out = await logs.get_logs(backends, facility="STP")
    assert out["log_clock_offset_minutes"] == 0
    assert out["entries"][0]["timestamp"] == "2026-12-02T07:30:00"


async def test_log_offset_not_guessed_without_matching_login(backends):
    _as_user(backends, "someone-else")
    _ssh_connected_seconds_ago(backends, 6)
    out = await logs.get_logs(backends, facility="STP")
    assert out["log_clock_offset_minutes"] == 0
    assert out["log_clock_offset_source"].startswith("unknown")


def test_detect_log_offset_rejects_non_step_deltas():
    entries = [{"timestamp": "2026-12-02T07:34:00",
                "message": "ssh login by mcp from x to USER EXEC mode"}]
    # 67 min off is not within 3 min of a 15-min step -> no guess
    assert logs.detect_log_offset(entries, datetime(2026, 12, 2, 8, 41), "mcp") is None
    assert logs.detect_log_offset(entries, datetime(2026, 12, 2, 8, 35), "mcp") == -60

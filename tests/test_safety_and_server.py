import pytest
from starlette.testclient import TestClient

from icx_mcp.server import build_server
from icx_mcp.ssh_client import SSHCommandNotAllowed, validate_command
from icx_mcp.tools import cli
from tests.conftest import FakeSSH


@pytest.mark.parametrize("cmd", [
    "show version", "show interfaces brief", "SHOW  inline   power",
    "show lldp neighbors detail ports ethernet 1/1/1", "show 802-1w vlan 20",
])
def test_allowlist_accepts(cmd):
    assert validate_command(cmd)


@pytest.mark.parametrize("cmd", [
    "configure terminal", "reload", "write memory", "show version; reload",
    "show version | include SW", "show running-config\nconf t", "copy running tftp",
    "show versionx", "", "erase startup-config", "show run `id`",
])
def test_allowlist_rejects(cmd):
    with pytest.raises(SSHCommandNotAllowed):
        validate_command(cmd)


async def test_run_show_command_redacts(backends):
    backends.ssh = FakeSSH({"show running-config": "username admin password 8 $1$zz\n"})
    out = await cli.run_show_command(backends, "show running-config")
    assert out["ok"] and "$1$zz" not in out["output"]
    bad = await cli.run_show_command(backends, "conf t")
    assert bad["ok"] is False


def test_all_tools_read_only_and_described(settings):
    import asyncio

    mcp, _ = build_server(settings)
    tools = asyncio.run(mcp.list_tools())
    names = {t.name for t in tools}
    assert {"get_system_info", "get_interfaces", "get_poe_status", "get_stp_status",
            "get_vlans", "get_running_config"} <= names
    for t in tools:
        assert t.annotations and t.annotations.readOnlyHint is True, t.name
        assert t.description and len(t.description) > 80, t.name


def test_health_endpoint(settings):
    mcp, _ = build_server(settings)
    client = TestClient(mcp.streamable_http_app())
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["configured"] is True
    assert "s3cret" not in r.text

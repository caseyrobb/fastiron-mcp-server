"""SSH session reuse, reconnect and idle close (Netmiko replaced by a fake)."""

import asyncio

import pytest
from netmiko.exceptions import NetmikoAuthenticationException, ReadTimeout

from icx_mcp.ssh_client import SSHClient, SSHCommandNotAllowed, SSHError


class FakeConn:
    def __init__(self, registry, **params):
        self.params = params
        self.alive = True
        self.sent: list[str] = []
        self.disconnected = False
        self.fail_next = None
        registry.append(self)

    def is_alive(self):
        return self.alive

    def send_command(self, cmd, read_timeout=None):
        if self.fail_next:
            exc, self.fail_next = self.fail_next, None
            raise exc
        self.sent.append(cmd)
        return f"output of {cmd}"

    def enable(self):
        pass

    def disconnect(self):
        self.disconnected = True
        self.alive = False


def make_client(settings, idle=300.0, **kw):
    conns: list[FakeConn] = []
    s = settings.model_copy(update={"ssh_enabled": True, "ssh_idle_timeout": idle, **kw})
    client = SSHClient(s, connect_factory=lambda **p: FakeConn(conns, **p))
    return client, conns


async def test_session_is_reused(settings):
    client, conns = make_client(settings)
    await client.run_one("show version")
    await client.run("show clock", "show logging")
    await client.run_one("show vlan")
    assert len(conns) == 1 and client.connections_opened == 1
    assert conns[0].sent == ["show version", "show clock", "show logging", "show vlan"]
    assert conns[0].params["device_type"] == "ruckus_fastiron"
    assert client.status()["session_open"] is True
    await client.aclose()
    assert conns[0].disconnected and client.status()["session_open"] is False


async def test_dead_session_is_reopened(settings):
    client, conns = make_client(settings)
    await client.run_one("show version")
    conns[0].alive = False  # e.g. switch exec-timeout closed it
    assert await client.run_one("show vlan") == "output of show vlan"
    assert len(conns) == 2 and conns[1].sent == ["show vlan"]
    await client.aclose()


async def test_failure_on_reused_session_retries_once(settings):
    client, conns = make_client(settings)
    await client.run_one("show version")
    conns[0].fail_next = ReadTimeout("channel closed")  # is_alive() still True
    assert await client.run_one("show vlan") == "output of show vlan"
    assert len(conns) == 2 and conns[0].disconnected
    await client.aclose()


async def test_failure_on_fresh_session_does_not_loop(settings):
    client, conns = make_client(settings)

    def factory(**p):
        c = FakeConn(conns, **p)
        c.fail_next = OSError("broken pipe")
        return c

    client._connect_factory = factory
    with pytest.raises(SSHError, match="broken pipe"):
        await client.run_one("show version")
    assert len(conns) == 1 and client.session_open is False


async def test_auth_failure_raises_without_retry(settings):
    client, conns = make_client(settings)

    def factory(**p):
        raise NetmikoAuthenticationException("bad creds")

    client._connect_factory = factory
    with pytest.raises(SSHError, match="authentication failed"):
        await client.run_one("show version")
    assert client.connections_opened == 0


async def test_idle_timeout_closes_session(settings):
    client, conns = make_client(settings, idle=0.6)
    await client.run_one("show version")
    assert client.session_open
    await asyncio.sleep(1.0)
    assert not client.session_open and conns[0].disconnected
    await client.run_one("show vlan")  # transparently reopens
    assert len(conns) == 2
    await client.aclose()


async def test_idle_timer_resets_on_use(settings):
    client, conns = make_client(settings, idle=0.8)
    await client.run_one("show version")
    await asyncio.sleep(0.5)
    await client.run_one("show vlan")  # resets timer
    await asyncio.sleep(0.5)
    assert client.session_open and len(conns) == 1
    await client.aclose()


async def test_zero_idle_timeout_means_per_call_sessions(settings):
    client, conns = make_client(settings, idle=0)
    await client.run_one("show version")
    await client.run_one("show vlan")
    assert len(conns) == 2 and all(c.disconnected for c in conns)


async def test_concurrent_calls_are_serialized_on_one_session(settings):
    client, conns = make_client(settings)
    await asyncio.gather(*(client.run_one(c) for c in
                           ("show version", "show vlan", "show clock", "show lldp")))
    assert len(conns) == 1 and len(conns[0].sent) == 4
    await client.aclose()


async def test_disallowed_command_never_opens_session(settings):
    client, conns = make_client(settings)
    with pytest.raises(SSHCommandNotAllowed):
        await client.run_one("configure terminal")
    assert conns == []

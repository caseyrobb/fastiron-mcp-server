import pytest
from pydantic import SecretStr

from icx_mcp.inventory import Settings
from icx_mcp.restconf_client import RestconfClient
from icx_mcp.ssh_client import SSHClient
from icx_mcp.tools._common import Backends


@pytest.fixture
def settings(monkeypatch) -> Settings:
    for k in list(__import__("os").environ):
        if k.startswith("ICX_"):
            monkeypatch.delenv(k, raising=False)
    return Settings(_env_file=None, host="192.0.2.10", username="ro",
                    password=SecretStr("s3cret!"), retries=0, ssh_enabled=False)


@pytest.fixture
def backends(settings) -> Backends:
    return Backends(settings=settings, restconf=RestconfClient(settings), ssh=SSHClient(settings))


class FakeSSH:
    """Stand-in for SSHClient returning canned command output."""

    def __init__(self, outputs: dict[str, str]):
        self.outputs = outputs
        self.calls: list[str] = []
        self.enabled = True

    async def run(self, *commands: str) -> dict[str, str]:
        self.calls.extend(commands)
        return {c: self.outputs[c] for c in commands}

    async def run_one(self, command: str) -> str:
        return (await self.run(command))[command]

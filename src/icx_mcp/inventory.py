"""Settings and (single-device) inventory.

All configuration comes from environment variables (prefix ``ICX_``), optionally
from a ``.env`` file. Credentials are held as ``SecretStr`` so they never appear in
reprs or logs. An optional YAML inventory file (``ICX_INVENTORY_FILE``) may supply
non-secret device fields; environment variables always win.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Logical resources whose RESTCONF path can be overridden via
# ICX_RESTCONF_PATH_<RESOURCE> (e.g. ICX_RESTCONF_PATH_POE="/restconf/data/...").
RESOURCES = ("system", "components", "interfaces", "poe", "vlans", "stp", "lldp", "config")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="ICX_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # --- device -------------------------------------------------------------
    host: str = Field(default="", description="Switch management IP or hostname")
    name: str = Field(default="icx7450", description="Friendly device name")
    username: str = ""
    password: SecretStr = SecretStr("")

    # --- RESTCONF -----------------------------------------------------------
    restconf_port: int = 443
    restconf_scheme: Literal["https", "http"] = "https"
    # "true" | "false" | path to a CA bundle. ICX ships a self-signed cert, so most
    # home setups need either a CA bundle (preferred) or "false".
    verify_tls: str = "true"
    timeout: float = 15.0
    retries: int = 2
    restconf_enabled: bool = True

    # --- SSH fallback -------------------------------------------------------
    ssh_enabled: bool = True
    ssh_port: int = 22
    ssh_timeout: float = 30.0
    # Keep one SSH session open this long after the last command (0 = per-call sessions).
    ssh_idle_timeout: float = 300.0
    # Minutes FastIron log timestamps differ from `show clock` (log - clock). Unset =
    # auto-detect from this server's own SSH login line. Observed: -60 on 09.0.10k.
    log_time_offset_minutes: float | None = None
    # Optional separate SSH creds; default to the RESTCONF ones.
    ssh_username: str = ""
    ssh_password: SecretStr = SecretStr("")
    enable_password: SecretStr = SecretStr("")

    # --- server -------------------------------------------------------------
    transport: Literal["stdio", "streamable-http"] = "stdio"
    http_host: str = "0.0.0.0"
    http_port: int = 8000
    log_level: str = "INFO"
    debug: bool = False

    inventory_file: str = ""

    @field_validator("verify_tls")
    @classmethod
    def _norm_verify(cls, v: str) -> str:
        return v.strip()

    @property
    def tls_verify(self) -> bool | str:
        v = self.verify_tls.lower()
        if v in ("true", "1", "yes", ""):
            return True
        if v in ("false", "0", "no"):
            return False
        return self.verify_tls  # CA bundle path

    @property
    def restconf_base_url(self) -> str:
        default_port = 443 if self.restconf_scheme == "https" else 80
        port = "" if self.restconf_port == default_port else f":{self.restconf_port}"
        return f"{self.restconf_scheme}://{self.host}{port}"

    @property
    def effective_ssh_username(self) -> str:
        return self.ssh_username or self.username

    @property
    def effective_ssh_password(self) -> SecretStr:
        return self.ssh_password if self.ssh_password.get_secret_value() else self.password

    def path_overrides(self) -> dict[str, str]:
        """RESTCONF path overrides from ICX_RESTCONF_PATH_<RESOURCE> env vars."""
        out: dict[str, str] = {}
        for res in RESOURCES:
            val = os.environ.get(f"ICX_RESTCONF_PATH_{res.upper()}", "").strip()
            if val:
                out[res] = val
        return out

    def public_view(self) -> dict[str, Any]:
        """Non-secret summary, safe to return from tools or log."""
        return {
            "name": self.name,
            "host": self.host,
            "restconf": {
                "enabled": self.restconf_enabled,
                "base_url": self.restconf_base_url if self.host else None,
                "verify_tls": self.tls_verify if isinstance(self.tls_verify, bool) else "ca-bundle",
            },
            "ssh": {"enabled": self.ssh_enabled, "port": self.ssh_port,
                    "idle_timeout_s": self.ssh_idle_timeout},
            "username_set": bool(self.username),
            "password_set": bool(self.password.get_secret_value()),
        }


def _apply_yaml_inventory(settings: Settings) -> Settings:
    """Fill unset non-secret fields from a YAML inventory file (env wins)."""
    if not settings.inventory_file:
        return settings
    path = Path(settings.inventory_file)
    data = yaml.safe_load(path.read_text()) or {}
    device = data.get("device", data)
    updates: dict[str, Any] = {}
    for key in ("host", "name", "restconf_port", "ssh_port", "verify_tls"):
        env_key = f"ICX_{key.upper()}"
        if key in device and env_key not in os.environ:
            updates[key] = device[key]
    for secret in ("password", "ssh_password", "enable_password"):
        if secret in device:
            raise ValueError(
                f"Inventory file must not contain secrets ({secret!r}); use env vars/Secrets."
            )
    return settings.model_copy(update=updates) if updates else settings


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return _apply_yaml_inventory(Settings())

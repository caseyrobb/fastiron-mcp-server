"""Shared helpers for tools: backend context, error envelopes, YANG JSON helpers."""

from __future__ import annotations

import fnmatch
import logging
import re
from dataclasses import dataclass
from typing import Any

from mcp.types import ToolAnnotations

from ..inventory import Settings
from ..restconf_client import (
    RestconfAuthError,
    RestconfClient,
    RestconfError,
    RestconfUnavailable,
)
from ..ssh_client import SSHClient, SSHError

log = logging.getLogger(__name__)

# Every tool here only reads from the switch.
RO = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True,
                     openWorldHint=False)


@dataclass
class Backends:
    settings: Settings
    restconf: RestconfClient
    ssh: SSHClient

    def envelope(self, source: str, **kw: Any) -> dict[str, Any]:
        return {"device": self.settings.name, "source": source, **kw}


def error_result(backends: Backends, message: str, **extra: Any) -> dict[str, Any]:
    return {"device": backends.settings.name, "ok": False, "error": message, **extra}


def describe_exc(exc: Exception) -> dict[str, Any]:
    out: dict[str, Any] = {"type": type(exc).__name__, "message": str(exc)}
    if isinstance(exc, RestconfUnavailable) and exc.attempts:
        out["attempts"] = exc.attempts
    return out


RESTCONF_SOFT_ERRORS = (RestconfUnavailable, RestconfError)
FALLBACK_ERRORS = (RestconfUnavailable, RestconfAuthError, RestconfError, SSHError)


# --- YANG JSON helpers ------------------------------------------------------

def strip_prefixes(obj: Any) -> Any:
    """Recursively drop ``module:`` prefixes from dict keys (RFC 7951 JSON)."""
    if isinstance(obj, dict):
        return {k.split(":", 1)[-1]: strip_prefixes(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [strip_prefixes(v) for v in obj]
    return obj


def dig(obj: Any, *keys: str, default: Any = None) -> Any:
    """Safe nested get on dicts; returns default on any miss."""
    cur = obj
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return cur


def first(obj: Any, *paths: tuple[str, ...], default: Any = None) -> Any:
    """Return the first non-None value among several key paths."""
    for p in paths:
        v = dig(obj, *p)
        if v is not None:
            return v
    return default


def find_list(obj: Any, key: str) -> list[Any]:
    """Find the first list stored under ``key`` anywhere in a JSON tree (BFS)."""
    queue = [obj]
    while queue:
        cur = queue.pop(0)
        if isinstance(cur, dict):
            if key in cur:
                val = cur[key]
                if isinstance(val, list):
                    return val
                if isinstance(val, dict):
                    return [val]
            queue.extend(cur.values())
        elif isinstance(cur, list):
            queue.extend(cur)
    return []


_ETH_RX = re.compile(r"^(?:ethernet|ethe|eth)\s*(\d+/\d+/\d+)$", re.I)
_NUMBERED_RX = re.compile(r"^(ve|lag|lg|loopback|mgmt|management|tunnel)\s*(\d+)$", re.I)
_PREFIX_ALIASES = {"lag": "lg", "management": "mgmt"}


def canonical_port(name: Any) -> str:
    """Map RESTCONF names to CLI-style names so both backends agree.

    "ethernet 1/1/1" -> "1/1/1", "ve 98" -> "ve98", "lag 1" -> "lg1".
    Unknown forms are returned stripped but otherwise unchanged.
    """
    n = " ".join(str(name).split())
    m = _ETH_RX.match(n)
    if m:
        return m.group(1)
    m = _NUMBERED_RX.match(n)
    if m:
        prefix = m.group(1).lower()
        return f"{_PREFIX_ALIASES.get(prefix, prefix)}{m.group(2)}"
    return n


def port_sort_key(name: str) -> tuple:
    """Natural sort: 1/1/2 < 1/1/10 < 1/2/1 < lg1 < ve98."""
    return tuple((0, int(t)) if t.isdigit() else (1, t)
                 for t in re.split(r"(\d+)", str(name)) if t)


def name_matches(name: str, pattern: str | None) -> bool:
    """Case-insensitive glob or substring match (``1/1/*``, ``ethernet1/1/5``, ``1/2``)."""
    if not pattern:
        return True
    n, p = name.lower(), pattern.lower()
    if any(c in p for c in "*?["):
        return fnmatch.fnmatch(n, p)
    return p in n


def to_int(v: Any) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def to_float(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def truncate_text(text: str, max_chars: int) -> tuple[str, bool]:
    if len(text) <= max_chars:
        return text, False
    return text[:max_chars], True

"""Async, read-only RESTCONF client for FastIron (httpx).

Design notes
------------
* GET only. There is deliberately no method for POST/PUT/PATCH/DELETE.
* FastIron 09.0.x exposes mostly OpenConfig models. Public examples show
  un-prefixed paths such as ``/restconf/data/lldp`` and
  ``/restconf/data/network-instances/network-instance/default-vrf``, but the exact
  module set varies by release. Every logical resource therefore has an ordered list
  of *candidate* paths; the first one that answers 200 is cached for the process
  lifetime. Any candidate list can be replaced via ``ICX_RESTCONF_PATH_<RESOURCE>``.
* 401/403 abort immediately (no point trying other paths with bad creds).
  404/400/405/501 mean "this path isn't supported here" -> try the next candidate.
  Connect errors, timeouts and 5xx are retried with exponential backoff.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from .inventory import Settings

log = logging.getLogger(__name__)

ACCEPT = (
    "application/yang-data+json, application/yang.data+json;q=0.9, application/json;q=0.8"
)

# Ordered best-guess candidates. Prefixed and un-prefixed variants are both tried
# because FastIron examples omit module prefixes but RFC 8040 requires them.
CANDIDATE_PATHS: dict[str, list[str]] = {
    "system": [
        "/restconf/data/system",
        "/restconf/data/openconfig-system:system",
    ],
    # Model, temperatures, PSU and fan status (icx-openconfig-platform-aug).
    "components": [
        "/restconf/data/components",
        "/restconf/data/openconfig-platform:components",
    ],
    "interfaces": [
        "/restconf/data/interfaces",
        "/restconf/data/openconfig-interfaces:interfaces",
        "/restconf/data/ietf-interfaces:interfaces-state",
        "/restconf/data/ietf-interfaces:interfaces",
    ],
    "poe": [
        # openconfig-platform-poe hangs PoE off interfaces/interface/ethernet/poe;
        # fetching interfaces and extracting poe is the most portable approach.
        "/restconf/data/interfaces",
        "/restconf/data/openconfig-interfaces:interfaces",
        "/restconf/data/poe",
        "/restconf/data/power-over-ethernet",
    ],
    "vlans": [
        "/restconf/data/network-instances/network-instance/default-vrf/vlans",
        "/restconf/data/network-instances/network-instance=default-vrf/vlans",
        "/restconf/data/openconfig-network-instance:network-instances/network-instance=default/vlans",
        "/restconf/data/network-instances/network-instance=default/vlans",
        "/restconf/data/vlans",
        "/restconf/data/openconfig-vlan:vlans",
    ],
    "stp": [
        "/restconf/data/stp",
        "/restconf/data/openconfig-spanning-tree:stp",
        "/restconf/data/spanning-tree",
    ],
    "lldp": [
        "/restconf/data/lldp",
        "/restconf/data/openconfig-lldp:lldp",
    ],
    "config": [
        "/restconf/data?content=config",
    ],
}

DISCOVERY_PATHS = {
    "host_meta": "/.well-known/host-meta",
    "root": "/restconf",
    "capabilities": "/restconf/data/restconf-state/capabilities",
    "capabilities_prefixed": "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities",
    "modules_state": "/restconf/data/ietf-yang-library:modules-state",
    "yang_library": "/restconf/data/ietf-yang-library:yang-library",
}

_UNSUPPORTED = {400, 404, 405, 501}

# After a 401/403, skip RESTCONF for this long so every tool call doesn't produce
# another failed login on the switch (log noise, possible lockout).
AUTH_FAILURE_COOLDOWN_S = 300.0

_NOT_RESTCONF = (
    "The switch's HTTPS server returned {ctype} instead of RESTCONF JSON. RESTCONF is "
    "likely not enabled on the switch (the web UI answers every URL). Enable RESTCONF "
    "or rely on the SSH fallback."
)


class RestconfError(Exception):
    """Base RESTCONF error."""


class RestconfAuthError(RestconfError):
    """401/403 from the switch."""


class RestconfUnavailable(RestconfError):
    """No candidate path worked / device unreachable."""

    def __init__(self, message: str, attempts: list[dict[str, Any]] | None = None):
        super().__init__(message)
        self.attempts = attempts or []


@dataclass
class FetchResult:
    resource: str
    path: str
    data: Any
    attempts: list[dict[str, Any]] = field(default_factory=list)


class RestconfClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self._settings = settings
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._lock = asyncio.Lock()
        self._resolved: dict[str, str] = {}
        self._auth_failed_until = 0.0
        overrides = settings.path_overrides()
        self._candidates = {
            res: ([overrides[res]] if res in overrides else list(paths))
            for res, paths in CANDIDATE_PATHS.items()
        }

    # -- lifecycle ------------------------------------------------------------
    async def _get_client(self) -> httpx.AsyncClient:
        async with self._lock:
            if self._client is None or self._client.is_closed:
                s = self._settings
                self._client = httpx.AsyncClient(
                    base_url=s.restconf_base_url,
                    auth=httpx.BasicAuth(s.username, s.password.get_secret_value()),
                    verify=s.tls_verify,
                    timeout=httpx.Timeout(s.timeout, connect=min(s.timeout, 10.0)),
                    headers={"Accept": ACCEPT},
                    limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
                    transport=self._transport,
                    follow_redirects=False,
                )
            return self._client

    async def aclose(self) -> None:
        async with self._lock:
            if self._client is not None:
                await self._client.aclose()
                self._client = None

    # -- low level ------------------------------------------------------------
    async def get(self, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
        """GET with retry on transport errors / 5xx. Returns the final response."""
        if not self._settings.host:
            raise RestconfUnavailable("ICX_HOST is not set")
        client = await self._get_client()
        retries = max(0, self._settings.retries)
        last_exc: Exception | None = None
        for attempt in range(retries + 1):
            try:
                resp = await client.get(path, params=params)
                if resp.status_code >= 500 and resp.status_code != 501 and attempt < retries:
                    log.warning("RESTCONF %s -> %s, retrying", path, resp.status_code)
                else:
                    return resp
            except (httpx.TransportError, httpx.TimeoutException) as exc:
                last_exc = exc
                log.warning("RESTCONF %s transport error (%s), attempt %d", path,
                            type(exc).__name__, attempt + 1)
            if attempt < retries:
                await asyncio.sleep(min(0.5 * 2**attempt, 4.0))
        raise RestconfUnavailable(
            f"RESTCONF unreachable at {self._settings.restconf_base_url}: "
            f"{type(last_exc).__name__}: {last_exc}"
        )

    @staticmethod
    def _is_yang_json(resp: httpx.Response) -> bool:
        """True if the body is RESTCONF JSON (not, e.g., the web UI's HTML catch-all)."""
        ctype = resp.headers.get("content-type", "").lower()
        return not resp.content or "json" in ctype

    @staticmethod
    def _parse(resp: httpx.Response) -> Any:
        if not resp.content:
            return {}
        try:
            return resp.json()
        except ValueError:
            return {"_raw": resp.text[:20000]}

    async def get_json(self, path: str, params: dict[str, Any] | None = None) -> Any:
        resp = await self.get(path, params=params)
        if resp.status_code in (401, 403):
            raise RestconfAuthError(f"RESTCONF auth failed ({resp.status_code}) for {path}")
        if resp.status_code >= 400:
            raise RestconfError(f"RESTCONF GET {path} -> HTTP {resp.status_code}")
        if not self._is_yang_json(resp):
            raise RestconfUnavailable(_NOT_RESTCONF.format(
                ctype=resp.headers.get("content-type", "?")))
        return self._parse(resp)

    # -- resource level -------------------------------------------------------
    async def fetch(self, resource: str, params: dict[str, Any] | None = None) -> FetchResult:
        """Fetch a logical resource, trying candidate paths until one works."""
        if not self._settings.restconf_enabled:
            raise RestconfUnavailable("RESTCONF disabled (ICX_RESTCONF_ENABLED=false)")
        candidates = self._candidates.get(resource)
        if not candidates:
            raise ValueError(f"Unknown resource {resource!r}")
        remaining = self._auth_failed_until - time.monotonic()
        if remaining > 0:
            raise RestconfAuthError(
                f"RESTCONF login was rejected recently; not retrying for {remaining:.0f}s "
                "(avoids repeated failed logins on the switch)."
            )
        if resource in self._resolved:
            candidates = [self._resolved[resource]] + [
                c for c in candidates if c != self._resolved[resource]
            ]

        attempts: list[dict[str, Any]] = []
        for path in candidates:
            resp = await self.get(path, params=params)
            attempts.append({"path": path, "status": resp.status_code})
            if resp.status_code in (401, 403):
                self._auth_failed_until = time.monotonic() + AUTH_FAILURE_COOLDOWN_S
                raise RestconfAuthError(
                    f"RESTCONF auth failed ({resp.status_code}) for user "
                    f"{self._settings.username!r}. Check the password, and note that FastIron "
                    "only allows privilege-0 users on RESTCONF. "
                    f"RESTCONF is skipped for {AUTH_FAILURE_COOLDOWN_S:.0f}s."
                )
            if resp.status_code in (200, 204) and not self._is_yang_json(resp):
                # FastIron's web UI answers every unknown URL with 200 text/html, which
                # means RESTCONF is not enabled; every other candidate would do the same.
                ctype = resp.headers.get("content-type", "?")
                attempts[-1]["note"] = f"non-RESTCONF response ({ctype})"
                raise RestconfUnavailable(_NOT_RESTCONF.format(ctype=ctype), attempts)
            if resp.status_code in (200, 204):
                self._resolved[resource] = path
                return FetchResult(resource, path, self._parse(resp), attempts)
            if resp.status_code in _UNSUPPORTED or resp.status_code >= 500:
                continue
            attempts[-1]["note"] = "unexpected status"
        raise RestconfUnavailable(
            f"No RESTCONF path for {resource!r} answered 200. Override with "
            f"ICX_RESTCONF_PATH_{resource.upper()} once you know the right path "
            "(see discover_restconf).",
            attempts,
        )

    async def discover(self) -> dict[str, Any]:
        """Probe RESTCONF root, capabilities and YANG library. Never raises on 4xx."""
        out: dict[str, Any] = {"base_url": self._settings.restconf_base_url, "probes": {}}
        for key, path in DISCOVERY_PATHS.items():
            try:
                resp = await self.get(path)
            except RestconfUnavailable as exc:
                out["probes"][key] = {"path": path, "error": str(exc)}
                out["reachable"] = False
                return out
            entry: dict[str, Any] = {"path": path, "status": resp.status_code,
                                     "content_type": resp.headers.get("content-type")}
            if resp.status_code in (401, 403):
                entry["www_authenticate"] = resp.headers.get("www-authenticate")
                out["probes"][key] = entry
                out["reachable"] = True
                out["restconf_detected"] = True
                out["auth_ok"] = False
                out["hint"] = (
                    f"RESTCONF is enabled but rejected user {self._settings.username!r}. "
                    "FastIron only allows privilege-0 users on RESTCONF. Probing stopped "
                    "to avoid repeated failed logins."
                )
                self._auth_failed_until = time.monotonic() + AUTH_FAILURE_COOLDOWN_S
                return out
            if resp.status_code == 200:
                if "/restconf/data" in path and not self._is_yang_json(resp):
                    entry["note"] = "non-RESTCONF response (web UI catch-all?)"
                else:
                    entry["body"] = self._parse(resp)
            out["probes"][key] = entry
        out["reachable"] = True
        data_probes = [p for p in out["probes"].values() if "/restconf/data" in p["path"]]
        detected = any(p["status"] == 200 and "body" in p for p in data_probes)
        out["restconf_detected"] = detected
        if any(p.get("status") in (401, 403) for p in out["probes"].values()):
            out["auth_ok"] = False
        else:
            out["auth_ok"] = True if detected else None  # unknown: nothing checked creds
        if not detected:
            out["hint"] = (
                "The HTTPS server answered, but not with RESTCONF JSON. RESTCONF is probably "
                "not enabled on the switch; tools will use the SSH fallback."
            )
        out["modules"] = _extract_modules(out["probes"])
        out["resolved_paths"] = dict(self._resolved)
        return out

    @property
    def resolved_paths(self) -> dict[str, str]:
        return dict(self._resolved)


def _extract_modules(probes: dict[str, Any]) -> list[dict[str, str]]:
    """Pull module name/revision pairs from yang-library responses, if present."""
    mods: list[dict[str, str]] = []
    for key in ("modules_state", "yang_library"):
        body = probes.get(key, {}).get("body")
        if not isinstance(body, dict):
            continue
        for item in _walk_lists(body, "module"):
            if isinstance(item, dict) and "name" in item:
                mods.append({"name": str(item["name"]), "revision": str(item.get("revision", ""))})
    seen: set[tuple[str, str]] = set()
    uniq = []
    for m in mods:
        k = (m["name"], m["revision"])
        if k not in seen:
            seen.add(k)
            uniq.append(m)
    return sorted(uniq, key=lambda m: m["name"])


def _walk_lists(obj: Any, key_suffix: str):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.split(":")[-1] == key_suffix and isinstance(v, list):
                yield from v
            else:
                yield from _walk_lists(v, key_suffix)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_lists(v, key_suffix)

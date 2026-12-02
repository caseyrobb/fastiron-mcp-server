import httpx
import pytest
import respx

from icx_mcp.restconf_client import RestconfAuthError, RestconfClient, RestconfUnavailable

BASE = "https://192.0.2.10"


@respx.mock
async def test_fetch_falls_through_candidates_and_caches(settings):
    first = respx.get(f"{BASE}/restconf/data/interfaces").mock(return_value=httpx.Response(404))
    second = respx.get(f"{BASE}/restconf/data/openconfig-interfaces:interfaces").mock(
        return_value=httpx.Response(200, json={"openconfig-interfaces:interfaces": {}}))
    c = RestconfClient(settings)
    res = await c.fetch("interfaces")
    assert res.path == "/restconf/data/openconfig-interfaces:interfaces"
    assert [a["status"] for a in res.attempts] == [404, 200]
    await c.fetch("interfaces")  # cached path tried first
    assert first.call_count == 1 and second.call_count == 2
    await c.aclose()


@respx.mock
async def test_basic_auth_and_accept_header(settings):
    route = respx.get(f"{BASE}/restconf/data/stp").mock(return_value=httpx.Response(200, json={}))
    c = RestconfClient(settings)
    await c.fetch("stp")
    req = route.calls[0].request
    assert req.headers["authorization"].startswith("Basic ")
    assert "application/yang-data+json" in req.headers["accept"]
    assert req.method == "GET"
    await c.aclose()


@respx.mock
async def test_auth_error_stops_immediately(settings):
    respx.get(f"{BASE}/restconf/data/system").mock(return_value=httpx.Response(401))
    other = respx.get(f"{BASE}/restconf/data/openconfig-system:system")
    c = RestconfClient(settings)
    with pytest.raises(RestconfAuthError):
        await c.fetch("system")
    assert not other.called
    await c.aclose()


@respx.mock
async def test_all_candidates_fail(settings):
    respx.get(url__startswith=f"{BASE}/restconf/data").mock(return_value=httpx.Response(404))
    c = RestconfClient(settings)
    with pytest.raises(RestconfUnavailable) as ei:
        await c.fetch("stp")
    assert len(ei.value.attempts) >= 2
    assert "ICX_RESTCONF_PATH_STP" in str(ei.value)
    await c.aclose()


@respx.mock
async def test_path_override(settings, monkeypatch):
    monkeypatch.setenv("ICX_RESTCONF_PATH_POE", "/restconf/data/custom-poe")
    route = respx.get(f"{BASE}/restconf/data/custom-poe").mock(
        return_value=httpx.Response(200, json={"x": 1}))
    c = RestconfClient(settings)
    res = await c.fetch("poe")
    assert route.called and res.data == {"x": 1}
    await c.aclose()


@respx.mock
async def test_retries_transport_errors(settings):
    s = settings.model_copy(update={"retries": 2})
    route = respx.get(f"{BASE}/restconf/data/lldp").mock(
        side_effect=[httpx.ConnectError("boom"), httpx.Response(200, json={"ok": True})])
    c = RestconfClient(s)
    res = await c.fetch("lldp")
    assert res.data == {"ok": True} and route.call_count == 2
    await c.aclose()


@respx.mock
async def test_unreachable_raises_unavailable(settings):
    respx.get(f"{BASE}/restconf/data/lldp").mock(side_effect=httpx.ConnectTimeout("t"))
    c = RestconfClient(settings)
    with pytest.raises(RestconfUnavailable):
        await c.fetch("lldp")
    await c.aclose()


@respx.mock
async def test_discover_extracts_modules(settings):
    respx.get(f"{BASE}/restconf/data/ietf-yang-library:modules-state").mock(
        return_value=httpx.Response(200, json={"ietf-yang-library:modules-state": {"module": [
            {"name": "openconfig-interfaces", "revision": "2021-04-06"},
            {"name": "openconfig-spanning-tree", "revision": "2019-11-28"}]}}))
    respx.get(url__regex=rf"{BASE}/.*").mock(return_value=httpx.Response(404))
    c = RestconfClient(settings)
    out = await c.discover()
    assert out["reachable"] and out["auth_ok"]
    assert [m["name"] for m in out["modules"]] == ["openconfig-interfaces",
                                                   "openconfig-spanning-tree"]
    await c.aclose()


async def test_password_not_in_repr(settings):
    assert "s3cret" not in repr(settings)
    assert "s3cret" not in str(settings.public_view())


WEB_UI_HTML = "<!DOCTYPE html><html><head><title>Commscope ICX</title></head></html>"


@respx.mock
async def test_web_ui_html_catch_all_is_not_restconf(settings):
    """Observed on a real ICX 7450 with RESTCONF disabled: every URL -> 200 text/html."""
    route = respx.get(url__startswith=BASE).mock(return_value=httpx.Response(
        200, text=WEB_UI_HTML, headers={"content-type": "text/html"}))
    c = RestconfClient(settings)
    with pytest.raises(RestconfUnavailable) as ei:
        await c.fetch("interfaces")
    assert "not enabled" in str(ei.value)
    assert route.call_count == 1  # short-circuits instead of trying every candidate
    assert c.resolved_paths == {}
    d = await c.discover()
    assert d["restconf_detected"] is False and d["auth_ok"] is None and "hint" in d
    await c.aclose()


@respx.mock
async def test_auth_failure_cooldown_avoids_repeated_logins(settings):
    route = respx.get(url__startswith=BASE).mock(return_value=httpx.Response(
        401, text="<html>401</html>", headers={"www-authenticate": 'Basic realm="x"'}))
    c = RestconfClient(settings)
    with pytest.raises(RestconfAuthError):
        await c.fetch("interfaces")
    with pytest.raises(RestconfAuthError, match="not retrying"):
        await c.fetch("stp")
    assert route.call_count == 1
    await c.aclose()


@respx.mock
async def test_discover_stops_on_401(settings):
    route = respx.get(url__startswith=BASE).mock(return_value=httpx.Response(401))
    c = RestconfClient(settings)
    d = await c.discover()
    assert d["auth_ok"] is False and d["restconf_detected"] is True
    assert route.call_count == 1
    await c.aclose()

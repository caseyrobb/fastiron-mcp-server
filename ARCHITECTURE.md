# Architecture

## Overview

MCP server for a single ICX 7450 (FastIron 09.0.10k). Its tools only query the switch.  
RESTCONF is the primary data path; SSH is used only for data the REST API does not expose.  
Designed to run both locally (stdio) and in Kubernetes (streamable HTTP).

```
LLM Client (Claude Desktop / Cursor / custom)
        │
        │  MCP (stdio locally or streamable HTTP in k8s)
        ▼
┌─────────────────────────────┐
│        ICX MCP Server       │
│         (FastMCP)           │
│  ┌───────────────────────┐  │
│  │ Tool Router + Inventory│  │
│  └───────────┬───────────┘  │
│              │              │
│     ┌────────▼────────┐     │
│     │  RESTCONF Client│◄──── Primary (httpx)
│     └────────┬────────┘     │
│              │              │
│     ┌────────▼────────┐     │
│     │   SSH Client    │◄──── Fallback (Netmiko)
│     └─────────────────┘     │
└─────────────┬───────────────┘
              │
              ▼
        ICX 7450 Switch
     (RESTCONF :443 + SSH :22)
```

## Key Components

### RESTCONF Client (primary)

- Base URL: `https://<host>/restconf/data/...`
- Auth: HTTP Basic. FastIron requires a **privilege-0** user for RESTCONF (privilege 5 gets HTTP 401).
- `restconf enable` must be configured; until then the HTTPS web UI answers every URL with 200 `text/html`, which the client detects and treats as "RESTCONF not available".
- GET only. After a 401/403 the client stops trying RESTCONF for 5 minutes.
- OpenConfig models plus ICX augments (`icx-openconfig-*`). 103 YANG modules (`ietf-yang-library:modules-state`).
- Verified resources (live, 09.0.10k):

| Resource | Path | Notes |
|---|---|---|
| Interfaces | `/restconf/data/interfaces` | names like `ethernet 1/1/1`, `ve 98`, `management 1` → normalized to CLI style |
| PoE | same, `ethernet/icx-openconfig-if-poe-aug:poe` | `power-used` / `power-allocated` in **mW**, `priority`, `power-by-class` |
| VLANs | `/restconf/data/network-instances/network-instance/default-vrf/vlans` | names only; membership from each port's `switched-vlan` (`access-vlan`, `trunk-vlans`) |
| STP | `/restconf/data/stp` | `rapid-pvst` per VLAN; **config only**: all `state` containers are empty |
| System | `/restconf/data/system` | hostname, DNS, NTP, AAA users (includes password hashes, redact) |
| Platform | `/restconf/data/components` | model, temperatures, PSU and fan status |
| LLDP | `/restconf/data/lldp` | global and per-port `enabled` only; `neighbors` is always `{}` (also per-interface and with `content=nonconfig`) |
| Config datastore | `/restconf/data?content=config` | ~40 KB JSON |

- Not available via RESTCONF (SSH fills in): firmware version, serial, uptime, CPU,
  memory; live STP state (root, roles, port states); PoE oper state, PD type, class,
  chassis budget; LLDP neighbors; the log buffer (no YANG model); CLI-format
  running config.

### SSH Client (fallback)

- Netmiko with `device_type` that works for FastIron (or generic)
- Always sends `terminal length 0` (or equivalent)
- One reused session: opened on first use, serialized, closed after
  `ICX_SSH_IDLE_TIMEOUT` idle seconds (default 300) and on shutdown; a dropped session
  is reopened once (safe because only show commands are sent)
- Log buffer timestamps on 09.0.10k are 60 min behind `show clock`; `get_logs`
  calibrates using the session's own login line (override: `ICX_LOG_TIME_OFFSET_MINUTES`)
- Strict allowlist of show commands
- Light parsing into structured dicts when easy

### Tools (v1 set)

| Tool                  | Primary source | Notes                              |
|-----------------------|----------------|------------------------------------|
| `list_devices`        | Local          | Single switch for now              |
| `discover_restconf`   | RESTCONF       | Reachability, auth, YANG modules   |
| `get_system_info`     | RESTCONF + SSH | Hostname, model, temps, PSU/fans (REST); version, serial, uptime, CPU, memory (SSH) |
| `get_interfaces`      | RESTCONF       | Status, speed, errors, description |
| `get_poe_status`      | RESTCONF + SSH | Power used/allocated, priority (REST); oper state, PD type, class, budget (SSH) |
| `get_vlans`           | RESTCONF       | VLAN list + membership             |
| `get_stp_status`      | RESTCONF + SSH | Priorities, edge-port, BPDU guard (REST); root, roles, port states (SSH) |
| `get_running_config`  | RESTCONF or SSH| YANG by default; CLI text for section/match filters |
| `get_lldp_neighbors`  | RESTCONF + SSH | LLDP enablement (REST); neighbor table (SSH) |
| `get_logs`            | SSH            | `show logging` + `show clock`; severity/facility/regex/time filters; hides this server's own SSH logins |
| `run_show_command`    | SSH            | Allowlist only                     |

### Deployment

- **Local**: `python -m icx_mcp.server` (stdio)
- **Kubernetes**:
  - Deployment with liveness/readiness probes on `/health`
  - Service (ClusterIP or NodePort)
  - Secrets for username/password (privilege-0 account: treat as admin credentials)
  - ConfigMap or env for host, preferred transport, timeouts
  - Non-root container user
  - Resource requests/limits suitable for a lightweight MCP server

### Transport Recommendation

- Development / Claude Desktop: **stdio**
- Kubernetes / remote agents: **streamable HTTP** (FastMCP supports this)

## Future (explicitly out of scope for v1)

- Write tools with dry-run + human approval
- Multi-switch parallel queries
- Caching layer
- Multi-switch inventory
- Full OpenConfig compliance beyond what Ruckus exposes

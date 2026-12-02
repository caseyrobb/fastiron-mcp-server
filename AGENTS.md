# AGENTS.md

## Project Overview

MCP server for a Ruckus/CommScope ICX 7450 running FastIron 09.0.10k.  
Primary goal: give a personal AI agent live, structured access to switch state (including PoE and STP/RSTP) so it can recommend configuration changes.  
No write tools in v1: tools only query the switch.

## Core Principles

- RESTCONF first (09.0.10k supports it). SSH/CLI is only for data the FastIron REST API does not expose.
- RESTCONF has priority over a least-privilege switch account: FastIron only allows privilege-0 users on RESTCONF, so the switch account is privilege 0.
- No write tools. Any write/configure/reload idea must be explicitly approved and designed with dry-run + confirmation.
- Credentials via environment variables or Kubernetes Secrets. Never commit secrets.
- Tool outputs must be structured and filterable (especially large configs).
- LLM-friendly tool descriptions are mandatory.
- Docker + Kubernetes ready from day one.

## Tech Stack

- Python 3.12+
- MCP: FastMCP (supports both stdio and streamable HTTP)
- RESTCONF: `httpx` (async)
- SSH fallback: Netmiko
- Config: environment variables + optional YAML inventory
- Container: multi-stage Dockerfile, non-root user, health endpoint
- Target platform: Kubernetes (Deployment + Service + Secret/ConfigMap)

## Expected Layout

icx-mcp/
├── src/icx_mcp/
│   ├── server.py
│   ├── restconf_client.py
│   ├── ssh_client.py
│   ├── inventory.py
│   └── tools/
│       ├── system.py
│       ├── interfaces.py
│       ├── vlans.py
│       ├── poe.py
│       ├── stp.py
│       └── config.py
├── docker/
│   └── Dockerfile
├── k8s/
│   ├── deployment.yaml
│   ├── service.yaml
│   └── secret-example.yaml
├── tests/
├── AGENTS.md
├── ARCHITECTURE.md
├── README.md
├── pyproject.toml
├── .env.example
└── .dockerignore

## Coding Rules for Agents

- Prefer RESTCONF endpoints. Only drop to SSH when RESTCONF does not expose the data (see "What comes from where" in README.md). When a tool mixes both, report `source: "restconf+ssh"` and list the SSH-filled fields.
- The RESTCONF client must only send GET requests; the SSH client must only run allowlisted `show` commands.
- Every tool must have a clear description, type hints, and return a dict (or list of dicts).
- Include PoE and STP/RSTP tools in the first milestone.
- Add a `/health` endpoint for Kubernetes probes.
- Support both stdio (local) and streamable HTTP (k8s) transports.
- Never log credentials or full configs unless explicitly in debug mode with redaction.

## Safety

- No write tools.
- The switch account is privilege 0 (full admin), which RESTCONF requires. Treat its credentials as admin credentials: keep them only in `.env` / Kubernetes Secrets, never log them, and keep the MCP endpoint off untrusted networks.
- Redact secrets (passwords, hashes, keys, SNMP communities) from every output, including raw RESTCONF payloads: `/restconf/data/system` includes AAA user password hashes.
- After a RESTCONF 401/403, back off instead of retrying, so failed logins don't pile up on the switch.
- Connection timeouts, retries, and proper session cleanup are required. Reuse one SSH session (idle timeout + close on shutdown) rather than logging in per call.

"""Running-configuration tool (CLI text via SSH, or YANG config datastore via RESTCONF)."""

from __future__ import annotations

import json
import re
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP

from ._common import FALLBACK_ERRORS, RO, Backends, describe_exc, error_result, strip_prefixes

# Keyword followed by optional encryption-type digit, then the secret value.
_SECRET_RX = re.compile(
    r"(?i)\b(password|super-user-password|secret|key|community|passphrase|auth-key|md5-key)"
    r"(\s+\d)?(\s+)(\S+)"
)
_SECRET_KEYS = re.compile(r"(?i)(password|secret|key|community|passphrase)")


def redact_line(line: str) -> str:
    return _SECRET_RX.sub(lambda m: f"{m.group(1)}{m.group(2) or ''}{m.group(3)}<redacted>",
                          line)


def redact_text(text: str) -> str:
    return "\n".join(redact_line(line) for line in text.splitlines())


def redact_json(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: ("<redacted>" if _SECRET_KEYS.search(k) and not isinstance(v, dict | list)
                    else redact_json(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_json(v) for v in obj]
    return obj


def split_blocks(text: str) -> list[list[str]]:
    """Split FastIron config into blocks: a column-0 header plus its indented children.

    Lines that are only "!" separate blocks and are dropped.
    """
    blocks: list[list[str]] = []
    cur: list[str] | None = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.strip() == "!":
            cur = None
            continue
        if line[0] in " \t" and cur is not None:
            cur.append(line)
        else:
            cur = [line]
            blocks.append(cur)
    return blocks


def filter_config(
    text: str,
    section: str | None = None,
    match: str | None = None,
) -> list[list[str]]:
    blocks = split_blocks(text)
    if section:
        prefixes = [s.strip().lower() for s in section.split(",") if s.strip()]
        # Accept common abbreviations FastIron itself uses in running-config.
        expanded = []
        for p in prefixes:
            expanded.append(p)
            expanded.append(
                re.sub(r"^interface\s+(eth|ethe|ethernet)\s+", "interface ethernet ", p))
        def header_matches(header: str, prefix: str) -> bool:
            # Whole-word prefix: "interface ethernet 1/1/3" must not match ".../1/1/30".
            h = " ".join(header.lower().split())
            return h == prefix or h.startswith(prefix + " ")

        blocks = [b for b in blocks if any(header_matches(b[0], p) for p in expanded)]
    if match:
        rx = re.compile(match, re.I)
        blocks = [b for b in blocks if any(rx.search(line) for line in b)]
    return blocks


async def _cli(b: Backends, section, match, list_sections, max_lines) -> dict[str, Any]:
    text = await b.ssh.run_one("show running-config")
    text = redact_text(text)
    if list_sections:
        headers = [blk[0] for blk in split_blocks(text)]
        return b.envelope("ssh", ok=True, format="cli", section_count=len(headers),
                          sections=headers)
    blocks = filter_config(text, section, match)
    lines = [line for blk in blocks for line in (*blk, "!")]
    truncated = len(lines) > max_lines
    out = b.envelope("ssh", ok=True, format="cli", matched_blocks=len(blocks),
                     total_lines=len(lines), truncated=truncated,
                     config="\n".join(lines[:max_lines]), redacted=True)
    if truncated:
        out["hint"] = "Output truncated; narrow with `section` or `match`, or raise max_lines."
    if not blocks and (section or match):
        out["hint"] = "Nothing matched. Call with list_sections=true to see block headers."
    return out


async def _yang(b: Backends, yang_path: str | None, max_chars: int) -> dict[str, Any]:
    res = await b.restconf.fetch("config")
    data = redact_json(strip_prefixes(res.data))
    if isinstance(data, dict) and set(data) == {"data"}:
        data = data["data"]
    if yang_path:
        node: Any = data
        for part in [p for p in yang_path.replace("/", ".").split(".") if p]:
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                avail = sorted(node) if isinstance(node, dict) else []
                return error_result(b, f"yang_path segment {part!r} not found",
                                    available_keys=avail[:200])
        data = node
    blob = json.dumps(data, separators=(",", ":"))
    if len(blob) > max_chars:
        keys = (
            {k: len(json.dumps(v)) for k, v in data.items()} if isinstance(data, dict) else None
        )
        return b.envelope("restconf", ok=True, format="yang", restconf_path=res.path,
                          truncated=True, size_chars=len(blob), top_level_sizes=keys,
                          hint="Too large; pass yang_path (e.g. 'interfaces' or "
                               "'stp.global') to select a subtree.")
    return b.envelope("restconf", ok=True, format="yang", restconf_path=res.path,
                      redacted=True, config=data)


async def get_running_config(
    b: Backends,
    format: Literal["auto", "cli", "yang"] = "auto",
    section: str | None = None,
    match: str | None = None,
    list_sections: bool = False,
    yang_path: str | None = None,
    max_lines: int = 400,
    max_chars: int = 60000,
) -> dict[str, Any]:
    max_lines = max(10, min(max_lines, 5000))
    max_chars = max(1000, min(max_chars, 500_000))
    # REST first: "auto" uses the RESTCONF config datastore unless a CLI-only option
    # (section / match / list_sections) is requested.
    wants_cli_features = bool(section or match or list_sections)
    use_cli = format == "cli" or (format == "auto" and wants_cli_features and b.ssh.enabled
                                  and not yang_path)
    errors: list[dict[str, Any]] = []
    if use_cli:
        try:
            return await _cli(b, section, match, list_sections, max_lines)
        except FALLBACK_ERRORS as exc:
            if format == "cli":
                return error_result(b, "SSH running-config fetch failed",
                                    ssh_error=describe_exc(exc))
            errors.append(describe_exc(exc))
    try:
        out = await _yang(b, yang_path, max_chars)
        if errors:
            out["ssh_errors"] = errors
        if section or match:
            out["note"] = "`section`/`match` apply to CLI format only; use `yang_path` here."
        return out
    except FALLBACK_ERRORS as exc:
        return error_result(b, "Could not fetch running config.", ssh_errors=errors,
                            restconf_error=describe_exc(exc))


def register(mcp: FastMCP, b: Backends) -> None:
    @mcp.tool(name="get_running_config", annotations=RO)
    async def _get_running_config(
        format: Literal["auto", "cli", "yang"] = "auto",
        section: str | None = None,
        match: str | None = None,
        list_sections: bool = False,
        yang_path: str | None = None,
        max_lines: int = 400,
        max_chars: int = 60000,
    ) -> dict[str, Any]:
        """Read the switch's running configuration, filtered to what you need.
        Secrets (passwords, keys, SNMP communities) are always redacted.

        Formats:
          - "cli": FastIron CLI text (`show running-config` over SSH). Best for
            recommending config changes, since it matches what an admin would type.
          - "yang": structured JSON from the RESTCONF config datastore.
          - "auto" (default): YANG via RESTCONF, unless you pass a CLI-only option
            (section, match, list_sections), which uses CLI.

        YANG workflow: call with no args to get top-level subtree sizes if large, then
        pass yang_path (e.g. "interfaces", "openconfig-spanning-tree:stp" -> use "stp").
        CLI workflow: list_sections=true to see block headers, then fetch only the
        blocks you need with `section` or `match`. Prefer CLI when writing a change
        recommendation, since it matches what an admin types.

        Args:
            section: CLI only. Comma-separated block-header prefixes, e.g.
                "interface ethernet 1/1/5", "vlan 20", "vlan", "spanning-tree",
                "interface ethernet 1/1/1,interface ethernet 1/1/2".
            match: CLI only. Case-insensitive regex; returns whole blocks with any
                matching line, e.g. "inline power", "802-1w", "port-name .*AP".
            list_sections: CLI only. Return just the block headers (cheap overview).
            yang_path: YANG only. Dotted path to a subtree, e.g. "interfaces" or
                "stp.global".
            max_lines: CLI output line cap (default 400, max 5000).
            max_chars: YANG output size cap (default 60000).
        """
        return await get_running_config(b, format, section, match, list_sections, yang_path,
                                        max_lines, max_chars)

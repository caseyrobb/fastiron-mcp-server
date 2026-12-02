# Changelog

## 0.2.0 (unreleased)

### Added
- `get_lldp_neighbors`: LLDP neighbors per port (system name, remote port,
  chassis ID, management addresses, capabilities, description, MAU type), with
  port and neighbor filters and a compact or detailed view. LLDP enablement comes
  from RESTCONF; the neighbor table from `show lldp neighbors detail`, because
  FastIron 09.0.10k's RESTCONF always returns empty `neighbors`.
- `get_logs`: the switch log buffer, newest first, with filters for minimum
  severity, facility, message regex, time window (`since_minutes`) and buffer
  (static or dynamic), plus counts by severity and facility. Years and the time
  zone come from `show clock`. This server's own SSH login/logout lines are hidden
  by default.

### Changed
- SSH is now one reused session instead of a login per call. It closes after
  `ICX_SSH_IDLE_TIMEOUT` seconds idle (default 300; `0` restores per-call sessions),
  reconnects once if the switch dropped it, and closes on shutdown. SSH-backed calls
  after the first drop from about 10 s to about 1–2 s, and the switch log no longer
  gets 4 login/logout lines per call. `list_devices` reports the session state.

### Fixed
- Log timestamps are aligned to the switch clock. FastIron 09.0.10k stamps log lines
  60 minutes behind `show clock` (seen with `clock summer-time` configured), which
  shifted timestamps and broke `since_minutes`. `get_logs` detects the offset from
  this server's own SSH login line (`log_clock_offset_minutes`); set
  `ICX_LOG_TIME_OFFSET_MINUTES` to override.

## 0.1.0

First release: `list_devices`, `discover_restconf`, `get_system_info`,
`get_interfaces`, `get_poe_status`, `get_stp_status`, `get_vlans`,
`get_running_config`, `run_show_command`. RESTCONF first with SSH used for the gaps;
stdio and streamable HTTP transports; container image and Kubernetes manifests.

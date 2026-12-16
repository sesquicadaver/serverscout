# Changelog

## 1.1.0

### Fixed
- Outgoing connections are classified by the peer port. A local listener on 4444, 9999, 1337, or 31337 is no longer reported as a suspicious outgoing connection.
- `iptables` output no longer hides `ip6tables` or an nftables input chain. IPv6 catch-all addresses (`::/0`) are recognized.
- One critical finding is "Needs attention". "Minor issues" is reserved for warnings.
- SSH connect uses a 10 second TCP and banner timeout, so a blackholed route cannot hang the scan.

### Changed
- Results are keyed by `host:port` (`[2001:db8::1]:22` for IPv6). Two ports on one address stay separate, and a duplicate target is an error instead of a silent overwrite.

## 1.0.0

### Added
- Inventory files: `--inventory hosts.toml` and `--group` scan several servers in one run.
- Integration tests against sshd in a Docker container (`pytest -m integration`), run in CI.
- `Connector.run_full()` returns stdout, stderr and exit status; commands time out after 30 s.

### Changed
- SSH host keys are now verified. Unknown hosts are rejected unless `--accept-new` (or `accept_new` in the Python API) is set; changed keys are always rejected. Previously any key was accepted.
- CLI and `scan()` share one scanning engine.
- CLI exit codes: 0 clean, 1 warnings or critical findings, 2 scan error.
- Progress spinner goes to stderr, so `--json` output is clean.

### Fixed
- `~` in key paths is expanded.
- User names are quoted in the crontab check.
- `PermitRootLogin no` and `forced-commands-only` are no longer reported as unsafe.
- ClickHouse port names corrected, missing ports added.
- IPv6 listeners in `ss` output are detected.
- Scans without root no longer crash or report a false "no firewall".
- Connection errors in the CLI no longer end in a traceback.

## 0.1.1
- Initial public releases.

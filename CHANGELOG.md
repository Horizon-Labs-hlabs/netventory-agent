# Changelog

All notable changes to netventory-agent are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). The agent talks to Netventory ≥ 0.6.0.

## [Unreleased]

### Changed
- Updated `golang.org/x/net` 0.65.0, `golang.org/x/sys` 0.51.0 and the CI tools. None of them fixes a vulnerability
  known in 0.3.1.

## [0.3.1] – 2026-12-13

### Security
- Built with Go 1.27.5, which fixes six denial-of-service and connection-pooling vulnerabilities in the standard
  library (GO-2026-7037, -7038, -7039, -7049, -7051, -7052).
- `golang.org/x/net` 0.64.0 (GO-2026-7051, GO-2026-7052).
- CI runs fixed versions of govulncheck and golangci-lint instead of `latest`.

## [0.3.0] – 2026-12-09

### Added
- `NV_NET_ALLOW` (IPs, CIDRs): a local limit for network scans and SNMP that the server cannot widen, like
  `NV_HTTP_ALLOW` for HTTP sources. Scan targets outside are skipped; SNMP host names are resolved by the agent
  and queried at an address inside the list.

### Security
- The agent warns on every start when `NV_HTTP_ALLOW` or `NV_NET_ALLOW` is not set: without them a
  compromised server decides alone which systems and networks the agent reaches.
- A refused HTTP connection no longer tells the server what the host name resolved to; the agent could be used
  as a DNS oracle for the internal network.
- `NV_HTTP_ALLOW` refuses `0.0.0.0/0` and `::/0`, which looked like a limit and were none.
- Connector module 0.1.1: transport errors no longer contain the URL query. Pi-hole v5 takes the API token as a
  query parameter, so a timeout or connection error put the token into the agent log and the job error.

### Changed
- CONTRIBUTING: project layout includes the HTTP source collector and `NV_HTTP_ALLOW`.

## [0.2.0] – 2026-12-05

### Added
- HTTP sources: the agent fetches Proxmox VE, vCenter, Checkmk, Wazuh, Rancher (incl. Velero) and Pi-hole sources
  assigned to it in Netventory, with the same connector code as the server (module
  `github.com/Horizon-Labs-hlabs/netventory/connector`). Inventory uploads carry DNS records and vulnerabilities.
  Registers with the capabilities `netscan`, `snmp` and `http`; needs Netventory ≥ 0.8.0 for HTTP sources.
- `NV_HTTP_ALLOW` (optional): limits which systems HTTP sources may contact (host names, `*.domain`, IPs, CIDRs),
  checked when a source is loaded and on every connection after the agent's own DNS resolution.
- Community files: changelog, contributing guide, code of conduct, issue and pull request templates.

### Changed
- README is English-only, like the main repository.
- README points to netventory-vulnscan for vulnerability scans.
- Still works with Netventory 0.6.0 and later for network scan and SNMP (verified against 0.6.3).

## [0.1.0] – 2026-12-04

### Added
- First release. Registers with Netventory using `NV_URL` and `NV_TOKEN`, polls for configuration and jobs
  (honours the server's `poll_interval`) and pushes results over HTTPS (`/api/agent/v1`).
- Network scan collector (`agent_netscan`): ICMP echo (raw or unprivileged ping socket, TCP fallback), TCP-connect
  port scan, MAC from the neighbour table, reverse DNS, vendor from the embedded IEEE OUI list, TTL-based OS hint,
  type heuristics. Targets up to /16, configurable rate, concurrency and timeout.
- SNMP collector (`agent_snmp`): v2c and v3, profiles `auto`, `switch`, `firewall`, `synology`, `qnap`, `custom`;
  ENTITY-MIB serials, LLDP neighbours as relations, VLANs/ports, firewall vendor/version, NAS disk/RAID/volume health,
  custom OIDs. Broadcast and anycast entries of the `ipAddressTable` are ignored.
- Server-specific error handling: retries on `409 running`, stops on `409 source_disabled`, clear log for
  `403 agent_disabled`. Lists accept comma, semicolon, whitespace or newline separators.
- Hardened multi-arch image (`linux/amd64`, `linux/arm64`): distroless, non-root, read-only, all capabilities
  dropped (optional `NET_RAW`), signed with cosign, SBOM and provenance.

[Unreleased]: https://github.com/Horizon-Labs-hlabs/netventory-agent/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/Horizon-Labs-hlabs/netventory-agent/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Horizon-Labs-hlabs/netventory-agent/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Horizon-Labs-hlabs/netventory-agent/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Horizon-Labs-hlabs/netventory-agent/releases/tag/v0.1.0

# Security Policy

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's private vulnerability reporting
("Security" → "Report a vulnerability") for this repository.

Please include affected version, impact and steps to reproduce. You will get an initial answer
within 3 working days.

## Supported versions

Only the latest minor release receives security fixes. Target: patch release **within 72 h** of a
confirmed critical vulnerability in the agent or one of its dependencies.

## Design

- Pull only: the agent opens outbound HTTPS connections to netventory; it listens on no port.
- Minimal dependencies: Go standard library, `golang.org/x/net`, `golang.org/x/sys`,
  `github.com/gosnmp/gosnmp` (≥ v1.47.0, fixes GHSA-w96x-5v55-24xx) and Netventory's own connector module
  (`github.com/Horizon-Labs-hlabs/netventory/connector`, standard library only). No nmap, no Python/Node runtime.
- TLS 1.2+, optional private CA (`NV_CA_FILE`), redirects are never followed (the token cannot leak to
  another host). Disabling verification (`NV_INSECURE_TLS`) is logged as a warning on every start.
- The agent token, SNMP credentials and the credentials of HTTP sources are kept in memory only and never
  logged.
- HTTP sources: Netventory hands the agent the credentials of the sources assigned to it. The optional
  `NV_HTTP_ALLOW` (host names, `*.domain`, IPs, CIDRs) limits which systems the agent contacts for them,
  enforced when a source is loaded and on every connection after the agent's own DNS resolution; the server
  cannot widen it. Connectors never follow redirects. Refusals do not tell the server what a name resolved
  to. Unset, it is reported as a warning on every start.
- Network scans and SNMP: the optional `NV_NET_ALLOW` (IPs, CIDRs) limits which networks the server can make
  the agent scan or query. Scan targets outside are skipped; SNMP host names are resolved by the agent and the
  session goes to an address inside the list. Unset, it is reported as a warning on every start. Set both
  lists: without them a compromised server decides alone what the agent reaches.
- Only targets configured in netventory are scanned (max. /16 per netscan target); collectors only read
  (SNMP GET/GETNEXT/GETBULK, TCP connect, ICMP echo).
- Container: distroless static (no shell, no package manager), non-root (65532), read-only root file
  system, `cap_drop: [ALL]` with optional `NET_RAW`, `no-new-privileges`.

## What we do to stay secure

- CI on every change: `go vet`, `go test -race`, `govulncheck` as a gate, golangci-lint (gosec), Trivy
  image scan (fails on HIGH/CRITICAL). Weekly rebuild with fresh base images plus `govulncheck`.
- Renovate: security updates immediately, everything else weekly; GitHub Actions and base images pinned
  by digest.
- Release images: SBOM (SPDX), SLSA provenance, keyless cosign signature.
  Verify: `cosign verify ghcr.io/horizon-labs-hlabs/netventory-agent:<version> --certificate-identity-regexp 'https://github.com/Horizon-Labs-hlabs/netventory-agent/' --certificate-oidc-issuer https://token.actions.githubusercontent.com`

# Contributing to netventory-agent

Thanks for taking the time to contribute! Bug reports, feature ideas, documentation fixes and pull requests are all welcome.

## Before you start

- **Security issues** must not be reported publicly – see [SECURITY.md](SECURITY.md).
- Problems with the web UI or the server side of agents belong to the
  [Netventory repository](https://github.com/Horizon-Labs-hlabs/netventory/issues).
- For larger changes (new collector, new SNMP profile, protocol change) please open an issue first so we can agree on
  the approach before you invest time. Protocol changes need a matching change in Netventory.
- Be kind – this project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Development setup

Go is enough; Docker is only needed for the multi-arch image.

```sh
go vet ./... && go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
docker run --rm -v "$PWD":/src -w /src golangci/golangci-lint:latest golangci-lint run ./...
docker buildx build --platform linux/amd64,linux/arm64 .
```

### Project layout

| Path | Content |
|---|---|
| `cmd/netventory-agent` | entry point |
| `internal/runner` | register/poll loop, job scheduling |
| `internal/client` | HTTPS client for the agent API, error handling and retries |
| `internal/protocol` | wire types shared with Netventory (`/api/agent/v1`) |
| `internal/collector/netscan` | ping, port scan, neighbour table, OUI lookup |
| `internal/collector/snmp` | SNMP v2c/v3 and device profiles |
| `internal/collector/httpsrc` | HTTP sources (Proxmox, vCenter, Checkmk, Wazuh, Rancher, Pi-hole) via the shared `connector` module |
| `internal/httpallow` | the local limit `NV_HTTP_ALLOW` for HTTP sources |
| `internal/netallow` | the local limit `NV_NET_ALLOW` for network scans and SNMP |
| `internal/config`, `internal/health` | environment parsing, healthcheck |
| `tools/ouigen` | generator for the embedded IEEE OUI table |

## Guidelines

- **Read-only towards devices.** Collectors may observe (ping, connect, SNMP get/walk, read-only API calls) but never
  change anything – no SNMP set, no write API calls, no exploits.
- **Connector changes belong upstream.** HTTP sources use `github.com/Horizon-Labs-hlabs/netventory/connector`; change
  the connector in the Netventory repository and bump the module here.
- **Be gentle on networks.** Keep rate limits and timeouts; new probes need a sensible default and an option to turn
  them down.
- **Tests:** add or update tests for logic you change; SNMP profiles are tested against the mock agent in `internal/collector/snmp`.
- **Dependencies:** prefer the Go standard library. New dependencies need a good reason (maintenance, security record,
  transitive footprint).
- **Style:** `gofmt`, `go vet` and `golangci-lint` must pass. Keep functions small and comments about the *why*.

## Pull requests

1. Fork the repository and create a branch from `main`.
2. Make your change with tests and documentation (README, CHANGELOG) where relevant.
3. Make sure `go test -race ./...` and the lint pass.
4. Open a pull request describing **what** changed and **why**; link the related issue.

By contributing you agree that your contribution is licensed under the [AGPL-3.0](LICENSE).

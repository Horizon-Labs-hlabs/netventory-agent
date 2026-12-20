<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
    <img src="docs/logo.svg" alt="Netventory" width="320">
  </picture>
</p>

<h1 align="center">netventory-agent</h1>

<p align="center"><b>Brings networks into Netventory that the server cannot reach.</b></p>

<p align="center">
  <a href="https://github.com/Horizon-Labs-hlabs/netventory-agent/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Horizon-Labs-hlabs/netventory-agent/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/Horizon-Labs-hlabs/netventory-agent/releases"><img alt="Latest version" src="https://img.shields.io/github/v/tag/Horizon-Labs-hlabs/netventory-agent?sort=semver&label=version"></a>
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-blue"></a>
  <a href="https://github.com/Horizon-Labs-hlabs/netventory-agent/pkgs/container/netventory-agent"><img alt="Container image on ghcr.io" src="https://img.shields.io/badge/image-ghcr.io-2496ED?logo=docker&logoColor=white"></a>
  <img alt="Platforms: amd64 and arm64" src="https://img.shields.io/badge/platforms-amd64%20%7C%20arm64-555">
</p>

<p align="center"><a href="https://hlabs.biz/netventory.html">Website</a> · <a href="https://github.com/Horizon-Labs-hlabs/netventory">Netventory</a> · <a href="https://github.com/Horizon-Labs-hlabs/netventory/blob/main/docs/agents.md">Agent documentation</a> · <a href="CHANGELOG.md">Changelog</a></p>

Data collection agent for [Netventory](https://github.com/Horizon-Labs-hlabs/netventory), the self-hosted security
observability tool. It runs inside
networks that Netventory cannot reach directly, discovers hosts, polls devices over SNMP, fetches the HTTP
sources (Proxmox, vCenter, Checkmk, Wazuh, Rancher, Pi-hole) and pushes the results to Netventory over HTTPS.
The agent only needs **`NV_URL`** and **`NV_TOKEN`** – data sources, scan targets, credentials and intervals are
configured centrally in Netventory and fetched by the agent.

Multi-arch image (`linux/amd64`, `linux/arm64` – including Raspberry Pi 4/5 with a 64-bit OS):
`ghcr.io/horizon-labs-hlabs/netventory-agent`

Vulnerability scans over the network are not part of this agent: they run in the separate, more tightly locked-down
[netventory-vulnscan](https://github.com/Horizon-Labs-hlabs/netventory-vulnscan).

## Quick start

1. In Netventory, create an agent under **Data sources → Agents** and copy its token (`nva_…`).
2. Start the agent:

```bash
docker run -d --name netventory-agent --restart unless-stopped \
  --network host --read-only --tmpfs /tmp:size=1m \
  --cap-drop ALL --cap-add NET_RAW --security-opt no-new-privileges:true \
  -e NV_URL=https://netventory.example.com \
  -e NV_TOKEN=nva_xxxxxxxxxxxxxxxxxxxx \
  ghcr.io/horizon-labs-hlabs/netventory-agent:latest
```

Or use Compose: [`docker-compose.example.yml`](docker-compose.example.yml).

3. The agent shows up as online in Netventory. Create data sources of kind **Network scan (agent)** or
   **SNMP (agent)** there and assign them to the agent. HTTP sources (Proxmox, vCenter, Checkmk, Wazuh,
   Rancher, Pi-hole) can also be assigned to an agent under **Fetched by**. "Test" and "Sync now" run as jobs
   on the agent.

## Configuration (environment)

| Variable | Meaning |
|---|---|
| `NV_URL` | Netventory base URL (required, `https://` recommended) |
| `NV_TOKEN` | agent token `nva_…` (required) |
| `NV_CA_FILE` | PEM file of a private CA if Netventory uses a private certificate |
| `NV_INSECURE_TLS` | `true` disables certificate verification (not recommended, logged as a warning) |
| `NV_LOG_LEVEL` | `debug`, `info` (default), `warn`, `error` |
| `NV_NAME` | display name in Netventory (default: host name) |
| `NV_HTTP_ALLOW` | Optional. Limits which systems the agent may contact for HTTP sources: host names (`pve.lab.local`), domains (`*.lab.local`, subdomains only), IPs or CIDRs, comma-separated, at most 256 entries. Unset means no limit (logged as a warning on every start). `0.0.0.0/0` and `::/0` are refused. |
| `NV_NET_ALLOW` | Optional. Limits which networks network scans and SNMP sources may reach: IPs or CIDRs, comma-separated, at most 256 entries. Addresses outside are skipped; SNMP host names must resolve into it. Unset means no limit (logged as a warning on every start). |

## Capabilities and networking

- `network_mode: host` is recommended: only then does the scanner see MAC addresses (the kernel's ARP/NDP
  table) in its own layer-2 segment. MACs behind routers are never visible.
- `NET_RAW` (optional) enables ICMP echo through a raw socket. Without it the agent uses unprivileged ping
  sockets (if `net.ipv4.ping_group_range` allows) and otherwise a TCP-connect ping.
- Everything else stays off: `cap_drop: [ALL]`, `read_only: true`, `no-new-privileges`, user 65532.
  The healthcheck needs a writable `/tmp` (tmpfs).

## Raspberry Pi

Runs on Raspberry Pi 4/5 with 64-bit Raspberry Pi OS (arm64). Install Docker
(`curl -fsSL https://get.docker.com | sh`) and start the agent as above. On the Pi
`net.ipv4.ping_group_range` is usually closed, so add `--cap-add NET_RAW`. Memory use: about 20–40 MB.

## Data sources

**Network scan (`agent_netscan`)** – pure Go, no nmap: ICMP echo, TCP-connect port scan (`ports`: `common`
= small default list, `none`, or e.g. `22,80,443,8000-8100`), MAC from the neighbour table, reverse DNS,
vendor from the IEEE OUI list, TTL-based OS hint, type heuristics. Options: `exclude`, `ports`, `rate`
(probes/s, default 300), `concurrency` (default 64), `timeout` (ms). At most /16 per target.
Status: reachable = `ok`, unreachable = `off`.

**SNMP (`agent_snmp`)** – v2c or v3 (auth MD5/SHA/SHA224/SHA256/SHA384/SHA512, priv DES/AES/AES192/AES256).
Profiles `auto` (default), `switch`, `firewall`, `synology`, `qnap`, `custom`: SYSTEM-MIB, IF-MIB, IP-MIB,
ENTITY-MIB (model/serial), LLDP neighbours as `connected_to` relations, VLANs/ports for switches,
vendor/version for firewalls (Fortinet, Sophos, Palo Alto, Juniper, Cisco, pfSense/OPNsense), disk/RAID/volume
health for Synology and QNAP. `custom_oids` as JSON `[{"name":"x","oid":"1.3.6…","mode":"get|walk"}]`
become attributes.

**HTTP sources (`proxmox`, `vcenter`, `checkmk`, `wazuh`, `rancher`, `pihole`)** – the same code as the server
(Go module `github.com/Horizon-Labs-hlabs/netventory/connector`). The agent delivers assets, status, DNS
records (Pi-hole) and vulnerabilities reported by Wazuh and Rancher/Trivy. Without an agent the server fetches
the source directly; with an agent it also reaches systems in networks the server cannot see. Netventory hands
the agent the credentials of these sources; the agent keeps them in memory only and never logs them.

`NV_HTTP_ALLOW` is the local boundary only the operator sets: even a compromised server then cannot point the
agent and those credentials at other systems in the network. A base URL outside it is refused when the source
is loaded; host names not allowed by name must resolve to an IP inside one of the CIDRs on every connection
(the agent resolves them itself and connects only to the checked IP). Redirects are never followed. A refused
test or sync shows `outside NV_HTTP_ALLOW` in Netventory; the message does not reveal what a name resolved to.

```bash
-e NV_HTTP_ALLOW='pve.lab.local,*.mgmt.lab.local,10.20.0.0/24'
```

Requires Netventory 0.8.0 or later. Netventory does not offer older agents without the `http` capability for
HTTP sources.

## Development

```bash
go vet ./... && go test -race ./...
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
go run ./tools/ouigen          # refresh the embedded IEEE OUI table
docker buildx build --platform linux/amd64,linux/arm64 .
```

Wire protocol: `NV_URL` + `/api/agent/v1` (`register`, `poll`, `config`, `results/{id}`, `jobs/{id}/result`),
see [`internal/protocol`](internal/protocol/protocol.go).

## License

[AGPL-3.0](LICENSE) – same as Netventory. Made by [Horizon Labs](https://hlabs.biz). Contributions are welcome, see
[CONTRIBUTING.md](CONTRIBUTING.md). Please report security issues privately, see [SECURITY.md](SECURITY.md).

# netventory-agent

Data collection agent for [Netventory](https://github.com/Horizon-Labs-hlabs/netventory): it runs inside
networks that Netventory cannot reach directly, discovers hosts and polls devices over SNMP, and pushes the
results to Netventory over HTTPS. The agent only needs **`NV_URL`** and **`NV_TOKEN`** – data sources,
scan targets, credentials and intervals are configured centrally in Netventory and fetched by the agent.

Multi-arch image (`linux/amd64`, `linux/arm64` – including Raspberry Pi 4/5 with a 64-bit OS):
`ghcr.io/horizon-labs-hlabs/netventory-agent`

[Deutsch](#deutsch) · [English](#english)

---

## Deutsch

### Schnellstart

1. In Netventory unter **Datenquellen → Agents** einen Agent anlegen und das Token (`nva_…`) kopieren.
2. Agent starten:

```bash
docker run -d --name netventory-agent --restart unless-stopped \
  --network host --read-only --tmpfs /tmp:size=1m \
  --cap-drop ALL --cap-add NET_RAW --security-opt no-new-privileges:true \
  -e NV_URL=https://netventory.example.com \
  -e NV_TOKEN=nva_xxxxxxxxxxxxxxxxxxxx \
  ghcr.io/horizon-labs-hlabs/netventory-agent:latest
```

Alternativ mit Compose: [`docker-compose.example.yml`](docker-compose.example.yml).

3. Der Agent erscheint in Netventory als online. Dort Datenquellen vom Typ **Netzwerkscan (Agent)** oder
   **SNMP (Agent)** anlegen und dem Agent zuweisen. „Testen" und „Jetzt synchronisieren" laufen als Jobs über den Agent.

### Konfiguration (Umgebungsvariablen)

| Variable | Bedeutung |
|---|---|
| `NV_URL` | Basis-URL von Netventory (Pflicht, `https://` empfohlen) |
| `NV_TOKEN` | Agent-Token `nva_…` (Pflicht) |
| `NV_CA_FILE` | PEM-Datei einer eigenen CA, wenn Netventory ein privates Zertifikat nutzt |
| `NV_INSECURE_TLS` | `true` schaltet die Zertifikatsprüfung ab (nicht empfohlen, wird als Warnung geloggt) |
| `NV_LOG_LEVEL` | `debug`, `info` (Standard), `warn`, `error` |
| `NV_NAME` | Anzeigename in Netventory (Standard: Hostname) |

### Capabilities und Netzwerk

- `network_mode: host` ist empfohlen: Nur so sieht der Scanner MAC-Adressen (ARP-/NDP-Tabelle des Kernels)
  im eigenen Layer-2-Segment. MACs hinter Routern sind grundsätzlich nicht sichtbar.
- `NET_RAW` (optional) erlaubt ICMP-Echo über einen Raw-Socket. Ohne die Capability nutzt der Agent
  unprivilegierte Ping-Sockets (wenn `net.ipv4.ping_group_range` es erlaubt) und sonst einen TCP-Connect-Ping.
- Alles andere bleibt aus: `cap_drop: [ALL]`, `read_only: true`, `no-new-privileges`, Benutzer 65532.
  Für den Healthcheck braucht der Agent ein beschreibbares `/tmp` (tmpfs).

### Raspberry Pi

Läuft auf Raspberry Pi 4/5 mit 64-Bit-Raspberry-Pi-OS (arm64). Docker installieren
(`curl -fsSL https://get.docker.com | sh`), dann wie oben starten. Auf dem Pi ist
`net.ipv4.ping_group_range` meist nicht freigegeben, daher `--cap-add NET_RAW` verwenden. Speicherbedarf: ca. 20–40 MB.

### Datenquellen

**Netzwerk-Scan (`agent_netscan`)** – reiner Go-Scanner, kein nmap: ICMP-Echo, TCP-Connect-Portscan
(`ports`: `common` = kleine Standardliste, `none` oder z. B. `22,80,443,8000-8100`), MAC aus der
Neighbor-Tabelle, Reverse-DNS, Hersteller aus der IEEE-OUI-Liste, TTL-basierter OS-Hinweis, Typ-Heuristik.
Optionen: `exclude`, `ports`, `rate` (Probes/s, Standard 300), `concurrency` (Standard 64), `timeout` (ms).
Maximal /16 pro Ziel. Status: erreichbar = `ok`, nicht erreichbar = `off`.

**SNMP (`agent_snmp`)** – v2c oder v3 (Auth MD5/SHA/SHA224/SHA256/SHA384/SHA512, Priv DES/AES/AES192/AES256).
Profile `auto` (Standard), `switch`, `firewall`, `synology`, `qnap`, `custom`: SYSTEM-MIB, IF-MIB, IP-MIB,
ENTITY-MIB (Modell/Seriennummer), LLDP-Nachbarn als `connected_to`-Beziehungen, VLANs/Ports bei Switches,
Hersteller/Version bei Firewalls (Fortinet, Sophos, Palo Alto, Juniper, Cisco, pfSense/OPNsense),
Disk-/RAID-/Volume-Status bei Synology und QNAP. `custom_oids` als JSON
`[{"name":"x","oid":"1.3.6…","mode":"get|walk"}]` werden zu Attributen.

---

## English

### Quick start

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
   **SNMP (agent)** there and assign them to the agent. "Test" and "Sync now" run as jobs on the agent.

### Configuration (environment)

| Variable | Meaning |
|---|---|
| `NV_URL` | Netventory base URL (required, `https://` recommended) |
| `NV_TOKEN` | agent token `nva_…` (required) |
| `NV_CA_FILE` | PEM file of a private CA if Netventory uses a private certificate |
| `NV_INSECURE_TLS` | `true` disables certificate verification (not recommended, logged as a warning) |
| `NV_LOG_LEVEL` | `debug`, `info` (default), `warn`, `error` |
| `NV_NAME` | display name in Netventory (default: host name) |

### Capabilities and networking

- `network_mode: host` is recommended: only then does the scanner see MAC addresses (the kernel's ARP/NDP
  table) in its own layer-2 segment. MACs behind routers are never visible.
- `NET_RAW` (optional) enables ICMP echo through a raw socket. Without it the agent uses unprivileged ping
  sockets (if `net.ipv4.ping_group_range` allows) and otherwise a TCP-connect ping.
- Everything else stays off: `cap_drop: [ALL]`, `read_only: true`, `no-new-privileges`, user 65532.
  The healthcheck needs a writable `/tmp` (tmpfs).

### Raspberry Pi

Runs on Raspberry Pi 4/5 with 64-bit Raspberry Pi OS (arm64). Install Docker
(`curl -fsSL https://get.docker.com | sh`) and start the agent as above. On the Pi
`net.ipv4.ping_group_range` is usually closed, so add `--cap-add NET_RAW`. Memory use: about 20–40 MB.

### Data sources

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

---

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

[AGPL-3.0](LICENSE) – same as Netventory.

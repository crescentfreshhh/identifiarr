<p align="center"><img src="frontend/public/icon.png" width="96" alt="Identifiarr"></p>
<h1 align="center">Identifiarr</h1>
<p align="center"><b>See every device. Know what it is. Map how it connects.</b><br>
Network discovery, device fingerprinting and topology mapping, built for Unraid.</p>

![Topology](docs/screenshots/topology.png)

## What it does

- **Finds everything, across VLANs**:
  - ARP sweeps on directly attached networks
  - ICMP/TCP/UDP probes on routed subnets
  - Continuous **passive listening** for DHCP, ARP, mDNS, SSDP, LLDP/CDP and NetBIOS
  - Active **mDNS/Bonjour** and **UPnP** discovery
  - Reverse DNS and NetBIOS name queries
- **Identifies what each device is.** A weighted-evidence engine combines more than twenty signal types into a vendor, device type (40+ types), OS and model, with a confidence score and a plain-English explanation of *how* it decided. The signals are:
  - MAC vendor (IEEE OUI, including MA-M/MA-S, randomized-MAC detection)
  - DHCP option 55 and 60 fingerprints and hostnames
  - mDNS service types and TXT records (Apple model identifiers, HomeKit categories, Chromecast models, printer models). It also queries devices directly over unicast mDNS and LLMNR, so this works across VLANs.
  - UPnP device descriptions
  - **Web interfaces:** page titles, server headers, login realms, favicons and HTTPS certificates
  - **Vendor discovery protocols:**
    - TP-Link Kasa, Tuya, Xiaomi, LIFX, Yeelight
    - Ubiquiti, Hikvision SADP
    - WS-Discovery (ONVIF cameras, printers, Windows)
    - Roku, Chromecast, Shelly, WLED, Hue, Sonos and Samsung TV info pages
  - **OS hints:** packet TTL, plus an anonymous SMB/NTLM handshake that gives the exact Windows build and computer name
  - SNMP sysDescr and vendor enterprise numbers, including trying the read-only `public` community on each device
  - nmap OS detection and service/version banners
  - LLDP capabilities
  - Open ports and hostname patterns
  - **Pi-hole DNS lookups** (optional): the domains a device contacts, e.g. `tuyaus.com` means a Tuya plug and `playstation.net` a PlayStation
  - **Fingerbank** (optional, opt-in, needs a free API key). Only the MAC vendor prefix, DHCP fingerprint and hostname of still-unknown devices are sent.
  - **Your own labels:** correct one device and look-alikes (same vendor prefix, DHCP fingerprint, ports, hostname pattern, web page…) are identified the same way. You can apply the label to all of them in one click.
- **Maps the topology simply.** Add your managed switches over SNMP (v1/v2c/v3, read-only) and Identifiarr reads their MAC forwarding tables, ARP tables and LLDP/CDP neighbours to work out **which switch port every device is plugged into** and how switches connect to each other. It also infers unmanaged switches, access points with their wireless clients, and VMs behind hypervisors. Devices it can't place still appear under their VLAN, so nothing goes missing.
- **Watches for change.** It records new devices, online/offline transitions, IP changes, newly opened ports and new vulnerabilities on a timeline, with 7-day presence bars per device.
- **Checks security exposure.** It flags risky open ports (Telnet, exposed Docker API, Redis, ADB…) and looks up service versions against the **NIST NVD** for known CVEs, including actively exploited ones.
- **Alerts you.** **Pushbullet** pushes and a signed **generic webhook** cover Apprise, n8n, Node-RED and similar tools. Out of the box you're alerted only when a **new device is discovered**. Turn on **Notify me** for any device (off by default) to also hear when it goes offline or comes back. Rules can be customised by event, device scope, network and cooldown.
- **Integrates with your home automation.** It publishes to **MQTT** with **Home Assistant discovery**, providing `device_tracker` presence for the devices you choose plus network sensors. It also has a full REST API with bearer tokens and Swagger docs at `/api/docs`.
- **Is GUI first.** Everything is configured in the web UI, including setup, networks, SNMP credentials, alert rules and integrations. The UI has dark and light modes, live updates over WebSocket, and works on your phone.
- **Always requires a login.** Secrets (SNMP communities, tokens) are encrypted at rest.

| Dashboard | Device details |
|---|---|
| ![Dashboard](docs/screenshots/dashboard.png) | ![Device](docs/screenshots/device.png) |

## Install on Unraid

1. Put the template on your flash drive by running this from the Unraid terminal:
   ```bash
   wget -O /boot/config/plugins/dockerMan/templates-user/my-identifiarr.xml https://raw.githubusercontent.com/crescentfreshhh/identifiarr/main/unraid/identifiarr.xml
   ```
   Then go to **Docker → Add Container** and choose **Identifiarr** from the **Template** dropdown (under *User templates*).
2. Leave **Network Type: Host**. Host networking plus `NET_ADMIN`/`NET_RAW` (already in *Extra Parameters*) are required for ARP scanning and passive listening.
3. Apply, then open the WebUI at `http://<unraid-ip>:8484`.
4. The setup wizard walks you through:
   - creating your admin account
   - confirming the detected networks and adding other VLANs
   - adding your managed switches
   - adding a Pushbullet token
   - starting the first scan

The image is `ghcr.io/crescentfreshhh/identifiarr:latest` (amd64 and arm64), built by GitHub Actions on every push to `main`.

### Multiple VLANs

There are two ways to watch a VLAN. You can mix them.

| Mode | How | You get |
|---|---|---|
| **Direct (L2)** | Give Unraid an interface on the VLAN (*Settings → Network Settings → Enable VLANs*, e.g. `br0.20`). Identifiarr auto-detects it. | ARP sweeps, passive DHCP/mDNS/SSDP/LLDP fingerprinting, mDNS browsing: the best identification. |
| **Routed** | Add the subnet in *Networks → Add network* (or the `SCAN_SUBNETS` variable). | Ping/port probes through your router. Add your router or L3 switch as an SNMP device so MAC addresses come from its ARP table. |

### Managed switches (SNMP)

Enable read-only SNMP on each switch (v2c community or v3 user), then add it under **Networks → Add device**. Use **Test connection** to verify it. Turn on **LLDP** on your switches too, if they support it: it gives exact switch-to-switch links.

## Configuration

Almost everything lives in the web UI. Container variables:

| Variable | Default | Purpose |
|---|---|---|
| `WEBUI_PORT` | `8484` | Web UI port |
| `TZ` | `UTC` | Timezone for nightly deep scans |
| `SCAN_INTERFACES` | *(auto)* | Comma separated interfaces for ARP/sniffing, e.g. `br0,br0.20` |
| `SCAN_SUBNETS` | | Extra routed subnets, e.g. `10.0.30.0/24,10.0.40.0/24` |
| `LOG_LEVEL` | `INFO` | `DEBUG` for troubleshooting |

Data is stored in `/config`: the SQLite database, the encryption key and the OUI cache.

### docker compose

```yaml
services:
  identifiarr:
    image: ghcr.io/crescentfreshhh/identifiarr:latest
    network_mode: host
    cap_add: [NET_ADMIN, NET_RAW]
    environment: [TZ=America/New_York]
    volumes: [./config:/config]
    restart: unless-stopped
```

## First-run checklist on Unraid

- [ ] The dashboard badges show **nmap**, **Passive** and **mDNS** in green.
- [ ] Each VLAN you care about appears under **Networks**: "Direct" if Unraid has an interface on it, "Routed" otherwise.
- [ ] Each SNMP device shows **Polled** with non-zero MACs under **Networks**.
- [ ] **Topology → Physical** shows devices with port labels. The counter at the bottom says how many are placed on a switch port.
- [ ] **Settings → Notifications → Send test push** reaches your phone.
- [ ] Optional: MQTT shows **Connected**, and Home Assistant creates the *Identifiarr* device.

## API

Create a token under **Settings → Account & API**, then:

```bash
curl -H "Authorization: Bearer idf_…" http://unraid:8484/api/devices
```

Interactive docs are at `/api/docs`. Live events stream over the WebSocket at `/api/ws`.

## Development

```bash
# backend
cd backend && python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]" && pytest
CONFIG_DIR=./config python -m identifiarr.main      # needs root/NET_RAW for scanning

# frontend (proxies /api to :8484)
cd frontend && npm install && npm run dev
```

Architecture:
- **Backend:** FastAPI with async SQLAlchemy on SQLite.
- **Discovery:** nmap, arp-scan, scapy, zeroconf and pysnmp.
- **Frontend:** React, Vite, Tailwind, React Flow with an ELK layout, Recharts and Motion.

Fingerprint signatures live in `backend/identifiarr/fingerprint/signatures.py`, and pull requests with new signatures are very welcome.

MAC vendor data comes from the IEEE registry. It is bundled and refreshed weekly when the registry is reachable.

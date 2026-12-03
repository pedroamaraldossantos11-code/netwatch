> 🌐 **Language:** **English** | [Português (BR)](README.pt-br.md) · [Install manual (EN)](INSTALL.md) · [Manual de instalação (PT-BR)](INSTALL.pt-br.md)

# NetWatch — Local Network Monitor (Python)

Terminal monitor that lists devices visible on your local network: IP, MAC, name, manufacturer,
status, latency and history. 100% Python, no telemetry — nothing leaves your machine.
It is **host discovery only**: no port scanning, no sniffing, no ARP spoofing, and it does not access the devices.

```
netwatch/
├── netwatch.py            # entry point
├── config.json            # configuration (created with defaults if missing)
├── requirements.txt
├── netwatch/
│   ├── cli.py             # arguments and run modes
│   ├── network.py         # interface, IP, mask, gateway, subnet, local MAC
│   ├── scanner.py         # orchestrates ARP + ICMP + neighbor table
│   ├── probes.py          # low-level probes (raw ARP, ICMP, ip neigh, ping)
│   ├── resolver.py        # names: reverse DNS, mDNS and NetBIOS
│   ├── devices.py         # device state and events (new/gone/back)
│   ├── monitor.py         # ties it together: scan, manufacturer, names, history
│   ├── oui.py + data/     # MAC → OUI → manufacturer (local IEEE database)
│   ├── database.py        # history in SQLite
│   ├── exporter.py        # JSON / CSV
│   ├── terminal.py, views.py, keyboard.py   # Rich interface
│   └── config.py, utils.py
├── tests/                 # pytest, no real network access
└── tools/update_oui.py    # (optional) updates the manufacturer database
```

## Installation

Requires **Python 3.9+**. On Linux the only dependency is the `rich` library.
Full step-by-step manual: **[INSTALL.md](INSTALL.md)** (English) / **[INSTALL.pt-br.md](INSTALL.pt-br.md)** (Português).

```bash
git clone <this repository URL> netwatch
cd netwatch                      # the project folder
python -m venv .venv
source .venv/bin/activate        # Linux/macOS (fish: source .venv/bin/activate.fish; Windows: .venv\Scripts\Activate.ps1)
pip install -r requirements.txt
```

## Usage

```bash
python netwatch.py                          # continuous monitoring (live interface)
python netwatch.py --scan                   # one scan and exit
python netwatch.py --interface wlan0        # force the interface (default: automatic)
python netwatch.py --interval 10            # seconds between scans
python netwatch.py --export devices.json    # scan once and export (.json or .csv)
python netwatch.py --export devices.csv
python netwatch.py --ascii                  # no Unicode (old terminals)
python netwatch.py --help                   # all options
```

`--export` performs a single scan and writes the found devices with
`ip, mac, hostname, manufacturer, status, first_seen, last_seen` (+ latency, interface and detection count).

### Keys (continuous monitoring)

| Key | Action |
|---|---|
| `R` | refresh now |
| `↑`/`↓` (or `J`/`K`) | select device |
| `D` or `Enter` | selected device details |
| `L` | history (first/last detection, count, events) |
| `S` | settings (interval, timeout, names, OUI, history; `W` writes to config.json) |
| `H` | help |
| `Esc` | back |
| `Q` / `Ctrl+C` | quit |

Legend: 🟢/`●` green **ONLINE** responded now · yellow **UNKNOWN** only on the ARP table, no
confirmation · red **OFFLINE** did not respond in several consecutive scans (configurable tolerance,
default 3, to avoid false positives from a single lost ping).

## How discovery works

1. **Network**: reads the system default route (`/proc/net/route` on Linux) to find interface, IP, mask,
   gateway and MAC; computes the subnet. Networks larger than `max_hosts` are limited to the range around your IP.
2. **Scan** combines sources — a device can be online without answering ping:
   - **Direct ARP** (with root): asks "who has IP X?" to every address; almost every host answers.
   - **ICMP/ping** (no root, via ICMP socket or `ping` command) to trigger ARP resolution and measure latency.
   - **System neighbor table** (`ip neigh`, `/proc/net/arp`). Old entries (STALE) do not confirm
     presence: they show as UNKNOWN.
3. **Name** only when the network provides it: reverse DNS (servers from `resolv.conf` and the gateway),
   mDNS and NetBIOS. No answer → `unknown`. Nothing is invented.
4. **Manufacturer**: MAC → OUI → name, with a local IEEE database. Modern phones use
   **random/private MAC** (per Wi-Fi); in those cases the manufacturer cannot be known and shows as `private MAC`.
5. **History** in local SQLite (`netwatch.db`) and **log** in `logs/netwatch.log` (masked MACs, no names).

The shown "connection" (e.g. `wlan0 · Wi-Fi`) is the interface **of your computer** through which the host was seen;
it is not possible to know whether the other device is on Wi-Fi or cable.

## Privileges (root)

Works **without root** (ICMP + neighbor table). With root, NetWatch uses **direct ARP**, more precise and
finding also hosts that block ping. It never runs administrative commands on its own.
To use direct ARP inside the venv:

```bash
sudo .venv/bin/python netwatch.py
```

Files created with `sudo` are owned by root; if you later run without `sudo` and get a permission error on
`netwatch.db` or `logs/`, fix with `sudo chown -R "$USER": .` or use `--data-dir ~/.netwatch`.

If running without root shows few devices, the ICMP socket may be disabled
(`cat /proc/sys/net/ipv4/ping_group_range` shows `1 0`). To allow:
`sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"` — or just run with `sudo`.

## Important limitations

Discovery depends on the router, firewall and the devices themselves:

- **Client isolation / AP Isolation** (common on guest and public Wi-Fi) prevents devices from seeing each
  other — only the gateway will appear.
- **Sleeping** devices (phones) may not respond for a while.
- Only the **local subnet** (same broadcast domain) is visible; different VLANs or networks behind another
  router do not appear. IPv6-only networks are not supported (the program warns).
- Linux is the focus. Windows and macOS use ICMP + `arp -a` (`pip` installs `psutil` for them) and have fewer tests.

## Configuration (`config.json`)

```json
{"scan_interval": 5, "timeout": 1, "history_enabled": true, "oui_enabled": true,
 "hostname_resolution": true, "max_workers": 64, "max_hosts": 1024, "miss_tolerance": 3, "unicode": "auto"}
```

`unicode`: `"auto"`, `true` or `false`. Invalid values produce a warning and fall back to the default (the file is
not overwritten). Command-line options apply only to that run.

## Tests

```bash
pip install pytest
python -m pytest
```

Tests do not access the real network (subnet, parsing, tracker, SQLite, config, export, resolver, screens,
monitor and CLI with simulated network).

## Troubleshooting

| Symptom | What to do |
|---|---|
| `missing library (rich)` | activate the venv and run `pip install -r requirements.txt` |
| `No active network interface` | connect Wi-Fi/cable; list with `ip -br addr` and use `--interface` |
| Only the gateway appears | AP Isolation or guest network; try the main network |
| Many `UNKNOWN` | run with `sudo` for direct ARP |
| All names `unknown` | normal if the router does not publish local DNS; mDNS requires the device to announce |
| Broken characters | use `--ascii` |
| Permission denied on `netwatch.db`/`logs` | see the privileges section above |

Updating the manufacturer database (optional, only downloads the public IEEE list): `python tools/update_oui.py`.

License: MIT.

> 🌐 **Language:** **English** | [Português (BR)](INSTALL.pt-br.md) · Back to [README](README.md)

# NetWatch — Installation Manual

This manual explains, step by step, how to install **NetWatch** (a local network monitor written in
pure Python) on Linux, macOS and Windows, with and without administrator privileges, and how to verify
that everything is working. No telemetry is sent; nothing leaves your machine.

---

## 1. Requirements

| Requirement | Detail |
|---|---|
| **Python** | **3.9 or newer** (`python3 --version`). The project uses `python3` on Linux/macOS and `python`/`py` on Windows. |
| **pip** | Usually bundled with Python; `python3 -m pip --version`. |
| **git** | Only to clone the repository. (Or download the ZIP from GitHub.) |
| **Library `rich>=13.0`** | Only third-party dependency on **Linux**; installed automatically by `pip install -r requirements.txt`. |
| **`psutil>=5.9`** | Required only on **Windows/macOS** (not on Linux); installed automatically. |
| **pytest** | Only to run the test suite (`pip install pytest`); not required to run the program. |

### System tools used on Linux (no need to install anything extra; used if present)

- `ip` (`iproute2`) for the neighbor table and route — `ip neigh`, `/proc/net/route`, `/proc/net/arp`.
- `ping` for ICMP when the unprivileged ICMP socket is unavailable.
- `resolv.conf` for reverse DNS; mDNS and NetBIOS are attempted automatically.
- **root** is optional: it enables **direct ARP**, which is more precise and finds hosts that block ping.

### Supported operating systems

- **Linux** is the focus (fully tested).
- **Windows** and **macOS** work with ICMP + `arp -a` and install `psutil`, but have fewer tests.

---

## 2. Get the code

```bash
git clone <this repository URL> netwatch
cd netwatch
```

or download the ZIP from GitHub, extract it, and `cd netwatch`.

You should see: `netwatch.py`, `netwatch/`, `tests/`, `requirements.txt`, `config.json`, `LICENSE`, `pytest.ini`, `tools/`.

---

## 3. Create a virtual environment (recommended)

A virtual environment keeps dependencies isolated and avoids touching your system Python.

**Linux / macOS (bash/zsh):**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Linux (fish shell):**

```fish
python3 -m venv .venv
source .venv/bin/activate.fish
```

**Windows (PowerShell):**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

**Windows (cmd.exe):**

```bat
python -m venv .venv
.venv\Scripts\activate.bat
```

When activated, your prompt shows `(.venv)`. To leave the environment later, run `deactivate`.

---

## 4. Install dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

On Linux this installs only `rich>=13`. On Windows/macOS it also installs `psutil>=5.9`.
(If you are not using a virtual environment, you may need `pip install --user ...` or administrator rights;
using a venv is strongly recommended.)

### Verify

```bash
python -m pip show rich          # should list Name: rich, Version: >=13
python -c "import rich; print('rich OK')"
```

---

## 5. Run NetWatch

From the project folder, with the venv activated:

```bash
python netwatch.py                          # continuous monitoring (live interface)
python netwatch.py --scan                   # one scan and exit
python netwatch.py --help                   # all options
python netwatch.py --version                # prints: netwatch 1.0.0
```

Equivalent alternative:

```bash
python -m netwatch                          # same as python netwatch.py
```

### Main options

```text
--scan                     one scan and exit
-i, --interface NAME       network interface (default: auto-detected)
--interval SECONDS         seconds between scans in continuous mode (1–3600)
--timeout SECONDS          max wait per host (0.2–10)
--export FILE              one scan + export (.json or .csv)
--no-history               do not read or write local history
--no-hostnames             do not try to discover device names
--no-oui                   do not identify manufacturer from MAC
--ascii                    ASCII only (no Unicode)
--data-dir FOLDER          folder for config.json, database and logs (default: project folder)
-v, --verbose              debug logging
--version                  version
```

### Data location

By default, runtime data is written next to the project: `config.json`, `netwatch.db`, `logs/netwatch.log`.
`config.json` is created with defaults if missing. You can change the location with `--data-dir FOLDER` or
the `NETWATCH_HOME` environment variable. Resolution order: `--data-dir` → `NETWATCH_HOME` → project folder
(if writable) → per-user data folder.

---

## 6. (Optional) Run with administrator privileges

NetWatch works without root. With administrator privileges it uses **direct ARP**, which is more precise and
finds devices that block ping. It never runs administrative commands on its own; you choose to elevate.

**Linux (venv):**

```bash
sudo .venv/bin/python netwatch.py
```

**Files created as root:** if you run with `sudo`, `netwatch.db`, `logs/` and `config.json` may be created
owned by root. Later non-root runs may then fail with permission errors. Fix:

```bash
sudo chown -R "$USER": .
```

or use a separate data folder that you own: `sudo .venv/bin/python netwatch.py --data-dir ~/.netwatch`
(then also `chown` that folder to your user, or run without `sudo`).

**If running without root shows few devices (Linux):** the unprivileged ICMP socket may be disabled. Check
`cat /proc/sys/net/ipv4/ping_group_range` (`1 0` means disabled). To allow:

```bash
sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"
```

or simply run NetWatch with `sudo`. **Windows/macOS:** run your terminal "as administrator" / with `sudo`
where supported; direct ARP depends on OS permissions.

---

## 7. (Optional) Create a `netwatch` shortcut

So you can type `netwatch` anywhere in your terminal:

**Linux/macOS — symlink into a PATH directory (e.g. `~/.local/bin`):**

```bash
mkdir -p ~/.local/bin
cat > ~/.local/bin/netwatch <<'EOF'
#!/bin/sh
PROJECT_DIR="/path/to/netwatch"
if [ -x "$PROJECT_DIR/.venv/bin/python" ]; then PY="$PROJECT_DIR/.venv/bin/python"; else PY="python3"; fi
exec "$PY" "$PROJECT_DIR/netwatch.py" "$@"
EOF
chmod +x ~/.local/bin/netwatch
```

Replace `/path/to/netwatch` with the absolute path to this project. Ensure `~/.local/bin` is on your `PATH`
(e.g. add `export PATH="$HOME/.local/bin:$PATH"` to `~/.bashrc`, or `fish_add_path ~/.local/bin` in fish).
With `sudo`, call the full path: `sudo ~/.local/bin/netwatch`.

**Simpler alias (bash/zsh):** add to `~/.bashrc` or `~/.zshrc`:
`alias netwatch="python /path/to/netwatch/netwatch.py"` (with venv activated, or point to `.venv/bin/python`).
**fish:** `alias netwatch "python /path/to/netwatch/netwatch.py"` saved in `~/.config/fish/config.fish`.

---

## 8. (Optional) Run tests

```bash
pip install pytest
python -m pytest
```

`pytest.ini` sets `testpaths = tests` and `pythonpath = .`. Tests do not access the real network.

---

## 9. (Optional) Update the manufacturer database

```bash
python tools/update_oui.py
```

Only downloads the public IEEE OUI list to refresh `netwatch/data/oui.tsv`. Not required to use NetWatch.

---

## 10. Troubleshooting

| Symptom | What to do |
|---|---|
| `NetWatch requires Python 3.9 or newer.` | Install a newer Python; check `python3 --version`. |
| `missing library (rich)` / `ModuleNotFoundError: No module named 'rich'` | Activate the venv and `pip install -r requirements.txt`. |
| `No active network interface` | Connect Wi-Fi/cable; list with `ip -br addr`; use `--interface NAME`. |
| Only the gateway appears | AP Isolation / guest network; try the main network; try `sudo`. |
| Many `UNKNOWN` | Run with `sudo` for direct ARP; see `net.ipv4.ping_group_range`. |
| All names `unknown` | Normal if the router does not publish local DNS; mDNS requires the device to announce. |
| Broken characters | Use `--ascii`. |
| Permission denied on `netwatch.db` / `logs` | See section 6 (`sudo chown -R "$USER": .` or `--data-dir ~/.netwatch`). |
| `pip` not found | Use `python3 -m pip ...`; on Debian/Ubuntu `sudo apt install python3-pip python3-venv`. |
| Windows activation fails | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` (PowerShell) then `.venv\Scripts\Activate.ps1`. |

---

## 11. Uninstall

- Remove the virtual environment: delete the `.venv` folder.
- Remove runtime data: delete `netwatch.db`, `logs/`, and any `--data-dir` folder you used. `config.json` in the
  project folder is just your local configuration; delete it if you want defaults restored.
- Remove a shortcut: delete `~/.local/bin/netwatch` or remove the alias from your shell rc file.
- Remove the project folder.

License: **MIT** (see `LICENSE`).

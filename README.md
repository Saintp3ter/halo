# Halo

**Halo by Saint**: offline IP intelligence and log triage for defenders.

Point Halo at an auth log, web server log or firewall export. It pulls out every IP,
counts hits and failed logins, and tells you where each address is, who owns the
network, and whether it's a Tor exit or on a known blocklist. No API keys, and lookups
never leave your machine.

```
$ halo logs /var/log/auth.log --html report.html
Scanned 10 lines: 5 unique IPs, 7 failed-login events. Showing all.
 Hits  Failed  IP              Location                 Network               Flags
    3       3  45.155.205.233  Moscow, Russia           AS208677 Cloud.ru     hosting
    2       2  218.92.0.107    Nanjing, Jiangsu, China  AS4134 Chinanet       -
    1       1  185.220.101.4   Berlin, Germany          AS60729               Tor exit
```

## Features

- **Log triage**: finds IPv4 and IPv6 addresses (including `::ffff:` mapped) in any text
  log, counts hits and failed logins (SSH, PAM, HTTP 401/403), and ranks the worst first.
- **Offline geolocation and ASN** from local databases.
- **Threat flags** from the Tor exit list, FireHOL Level 1 and Spamhaus DROP, plus a
  "hosting" guess from the network owner's name.
- **Your own blocklists**: drop `.txt` or `.netset` files (one IP or CIDR per line) into
  `~/.halo/blocklists/`.
- **Reports**: terminal table, JSON, or a self-contained HTML report with a map.

## Install

You need **Python 3.10 or newer** and **Git**. Check with `python --version`
(on Linux/macOS it may be `python3`).

### Option 1: pipx (easiest)

[pipx](https://pipx.pypa.io) installs command-line tools in their own environment and puts
`halo` on your PATH:

```
pipx install git+https://github.com/Saintp3ter/halo.git
```

Upgrade later with `pipx upgrade halo`.

### Option 2: clone and install

**Linux / macOS**

```bash
git clone https://github.com/Saintp3ter/halo.git
cd halo
python3 -m venv .venv
source .venv/bin/activate
pip install .
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/Saintp3ter/halo.git
cd halo
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install .
```

If PowerShell refuses to run the activate script, run
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once, then try again.

When you open a new terminal later, `cd halo` and activate the environment again before
running `halo`.

## Quick start

**1. Download the data** (once, then about weekly). This is the only step that goes
online; it fetches the free location databases and blocklists (about 130 MB the first time):

```
halo update
```

**2. Check it worked:**

```
halo status
```

**3. Look up an IP:**

```
halo ip 8.8.8.8
```

**4. Triage a log.** On a Linux server, SSH logins are in `/var/log/auth.log` (Debian/Ubuntu)
or `/var/log/secure` (RHEL/Fedora). Reading them usually needs `sudo`, so copy one first:

```bash
sudo cp /var/log/auth.log ~/auth.log && sudo chown $USER ~/auth.log
halo logs ~/auth.log --html report.html
```

Then open `report.html` in your browser. No server handy? Try the sample log in this repo:

```
halo logs samples/auth.log
```

Run `halo --help` or `halo logs --help` to see every option.

## Usage

```
halo ip 8.8.8.8 1.1.1.1                 # look up IPs
halo ip -f ips.txt --json               # from a file, as JSON
halo logs auth.log                      # triage a log (top 25 by failed logins)
halo logs access.log --sort hits -t 50  # top 50 by hits
halo logs auth.log --html report.html   # also write an HTML report
halo logs auth.log --no-rdns            # no network traffic at all
halo update                             # refresh data (run weekly; blocklists change daily)
halo status                             # what's installed and how old it is
```

## Data and privacy

`halo update` is the only command that downloads anything. Lookups use local files.
Reverse DNS is the one exception: it asks your normal DNS resolver, which could alert an
attacker who watches DNS for their own PTR records. Use `--no-rdns` to turn it off.

The HTML report loads map tiles from OpenStreetMap when you open it.

| Data | Source | License |
|---|---|---|
| City and ASN | [DB-IP Lite](https://db-ip.com) (monthly) | CC BY 4.0 |
| City and ASN (optional) | MaxMind GeoLite2: put `GeoLite2-City.mmdb` / `GeoLite2-ASN.mmdb` in `~/.halo` and Halo uses them instead | GeoLite2 EULA |
| Tor exits | [Tor Project](https://check.torproject.org/torbulkexitlist) | public |
| Blocklists | [FireHOL Level 1](https://iplists.firehol.org/), [Spamhaus DROP](https://www.spamhaus.org/drop/) | see each source |

IP geolocation by DB-IP. Geolocation is approximate: usually right to the country, often
to the city, and VPNs or mobile networks throw it off. It can't locate a person.

Set `HALO_DATA` to use a different data folder.

## Development

```
pip install -e ".[dev]"
pytest
```

## License

MIT, see [LICENSE](LICENSE). The downloaded databases keep their own licenses.

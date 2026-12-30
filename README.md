# Python Network Intrusion Detection System (NIDS)

A passive, testable network monitor built with Python, Scapy, and SQLite. It
captures packets visible on one network interface, summarizes traffic, raises
reviewable alerts for configured indicators, and stores alert and monitoring
history. It **never blocks packets, changes firewall rules, or attempts to
interrupt a connection**.

Only capture networks and devices you own or are explicitly authorized to
monitor. An alert is a signal to investigate, not proof of an attack.

## Backend architecture

```text
.
|-- main.py                    # CLI and coordination
|-- traffic_analysis.py        # Backward-compatible imports
|-- nids/
|   |-- config.py              # Validated settings and JSON configuration
|   |-- models.py              # Packet, statistics, and alert data objects
|   |-- packet_capture.py      # Passive Scapy sniff adapter
|   |-- traffic_analysis.py   # Packet normalization, counters, direction
|   |-- detection_rules.py     # Port scan, SYN, volume, and ARP rules
|   |-- alert_manager.py       # Alert logging and persistence coordination
|   `-- database.py            # SQLite schema and read/write operations
|-- dashboard/
|   |-- app.py                 # Streamlit interface and monitor controls
|   |-- monitoring.py          # Thread-safe capture worker and live snapshots
|   |-- components.py          # Status and alert presentation
|   `-- charts.py              # Interactive Plotly charts
|-- .streamlit/
|   `-- config.toml            # Dashboard dark theme
|-- tests/
|   |-- test_backend.py        # Rule, config, capture, and database tests
|   `-- test_dashboard.py      # Worker, persistence, charts, and UI smoke tests
|-- test_main.py               # Existing packet-analysis tests
|-- requirements.txt
|-- README.md
`-- LEARNING_GUIDE.md
```

Packet capture is isolated from analysis. The analyzer converts Scapy packets
into small typed packet records, updates traffic counters, and sends those
records to the detection engine. Rules return alert data; the alert manager
logs and stores it. SQLite operations are kept in their own module. The
dashboard's `MonitoringService` owns one cooperative background capture thread
per Streamlit server process and reuses these backend modules; a lock protects
shared in-memory statistics, while SQLite supplies persisted alerts and
history. The root `traffic_analysis.py` remains as a compatibility import for
earlier code.

## Installation
A learning project that captures and summarizes network packets, tracks traffic
statistics, and raises a reviewable alert for possible port scanning. This is a
passive monitor: it does **not** block IP addresses or change firewall rules.

Only monitor networks you own or are authorized to inspect.

Python 3.10 or newer is recommended. From the project directory on Windows:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Or use the existing environment if one is already set up:
- `main.py` captures packets with Scapy, prints packet summaries, classifies
  traffic direction, and displays security alerts and statistics.
- `traffic_analysis.py` contains the reusable `TrafficAnalyzer` and
  `PortScanDetector`. The detector reports possible port scans; it does not
  decide that an attack is confirmed.
- `test_main.py` builds Scapy packets in memory and tests statistics, direction,
  TCP handshakes, alert thresholds, time windows, and common HTTPS/DNS cases.
- `requirements.txt` lists Scapy, the only third-party package currently used.

```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

The runtime dependencies are Scapy for packet capture, Streamlit for the
dashboard, and Plotly for interactive charts. Live capture on Windows requires
Npcap. Install Npcap using its official installer and run the terminal with
the permissions required for the selected interface. On Linux, packet capture
may require root or the appropriate packet-capture capabilities. Unit tests
use packets constructed in memory and do not require Npcap, administrator
access, or a live network.

## Initialize and run

Initialize the default database (`nids.db`) without capturing:
From this project folder, activate the virtual environment:

```powershell
python main.py --init-db
```

Capture 25 packets on Wi-Fi, then print a summary and persist a history
snapshot:

```powershell
python main.py --interface "Wi-Fi" --count 25
```

Capture continuously until `Ctrl+C`:

```powershell
python main.py --interface "Wi-Fi"
```

Set thresholds directly on the command line:

```powershell
python main.py --interface "Wi-Fi" --window-seconds 10 `
  --port-scan-threshold 10 --syn-flood-threshold 100 `
  --syn-incomplete-ratio-threshold 0.5 --syn-handshake-timeout 3 `
  --suspicious-packet-threshold 1000 --arp-mapping-ttl 300
```

Print the most recent stored alerts or traffic-history snapshots:

```powershell
python main.py --show-alerts --limit 20
python main.py --show-history --limit 20
```

Other useful options:

- `--count N`: stop after N packets; `0` means capture until interrupted.
- `--local-ip ADDRESS`: specify an address assigned to this monitor; repeat
  for multiple addresses. Otherwise, Scapy attempts to find addresses on the
  selected interface.
- `--db-path PATH`: override the configured SQLite path.
- `--history-interval SECONDS`: interval for saving history during capture
  (default 10 seconds). A final snapshot is saved when capture ends.
- `python main.py --help`: list all options.

The CLI is passive: it does not send crafted packets, block traffic, or apply
any automatic response to an alert.

## Dashboard

Start the dashboard from the project root:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

Streamlit prints a local URL (normally `http://localhost:8501`). Choose an
interface in the sidebar and select **Start monitoring** to begin; **Stop
monitoring** requests a cooperative shutdown. The dashboard displays packet
counts and recent rates, protocol and traffic-direction charts, source and
destination endpoints, and recent security alerts. Separate tabs filter
port-scan candidates, SYN-flood indicators, and ARP mapping changes. The
History tab reads persisted traffic snapshots from SQLite.

The dashboard uses the same detection configuration and SQLite database as the
CLI. It loads `nids-config.json` from the working directory when present, or
uses default settings otherwise. Set `NIDS_CONFIG` to select a different
configuration file:
Or run the environment's Python directly:

```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe -m unittest -v
```

Live capture on Windows requires Npcap. Install Npcap and run with any required
permissions for your selected network interface. Unit tests do not need Npcap
or administrator permissions.

## Run a capture

Capture 25 packets on Wi-Fi, analyze 10-second windows, and alert after more
than 10 distinct destination ports:

```powershell
python main.py --interface "Wi-Fi" --count 25 --window-seconds 10 --port-threshold 10
```

Run continuously until `Ctrl+C`:

```powershell
python main.py --interface "Wi-Fi"
```

To choose a different window and alert threshold:

```powershell
$env:NIDS_CONFIG = "nids-config.json"
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

The dashboard refreshes its view every two seconds. Capture runs in a
background daemon thread; timed Scapy polling allows stop requests to be
honored between capture cycles. A cached service prevents duplicate capture
workers across normal Streamlit reruns in one server process. Do not run
multiple dashboard server processes against the same interface unless
duplicate capture and concurrent database access are intended. The UI is for
local, authorized monitoring: Streamlit is not configured here with user
authentication, so do not expose it to an untrusted network. Live capture was
not exercised as part of the automated tests.

## Configuration

Create a JSON file, for example `nids-config.json`:

```json
{
  "window_seconds": 10,
  "port_scan_threshold": 10,
  "syn_flood_threshold": 100,
  "syn_incomplete_ratio_threshold": 0.5,
  "syn_handshake_timeout": 3,
  "suspicious_packet_threshold": 1000,
  "arp_mapping_ttl": 300,
  "database_path": "nids.db",
  "local_ips": ["192.168.1.25"]
}
```

Pass it to any CLI operation:

```powershell
python main.py --config nids-config.json --interface "Wi-Fi"
```

Command-line values override their JSON settings. All thresholds and durations
must be positive; unknown JSON settings and malformed IP addresses are rejected
with an error instead of being silently ignored. The incomplete-ratio
threshold must be in `(0, 1]`.

| Setting | Default | Meaning |
| --- | ---: | --- |
| `window_seconds` | 10 | Fixed time window used by volume, SYN, and port-scan rules |
| `port_scan_threshold` | 10 | Alert when distinct ports exceed this value |
| `syn_flood_threshold` | 100 | Initial SYN packets from one source to one target before evaluation |
| `syn_incomplete_ratio_threshold` | 0.5 | Minimum fraction of SYN attempts that time out without a completed handshake |
| `syn_handshake_timeout` | 3 | Seconds to wait for a TCP handshake before counting it as incomplete |
| `suspicious_packet_threshold` | 1000 | Alert when one source reaches this packet count in a window |
| `arp_mapping_ttl` | 300 | How long an observed IPv4-to-MAC mapping remains relevant |
| `database_path` | `nids.db` | SQLite file location |
| `local_ips` | `[]` | Addresses used for incoming/outgoing classification |

## What the detections mean

- **Traffic statistics and direction:** Counts source/destination addresses,
  protocols, ports, recent packet rates, and incoming/outgoing/internal/
  external traffic. With no known local address, direction is `unknown`.
- **Port scan candidate:** More than the configured number of distinct
  destination ports from one source to one destination in a fixed window.
  TCP contributes initial SYN packets; UDP contributes datagrams. Repeated
  packets to the same port count once. One alert is generated for the
  source/destination/window combination.
- **SYN-flood indicator:** Initial TCP SYN packets (SYN set, ACK clear) from
  one source to one target reach the configured threshold in a fixed window,
  and enough of those attempts time out without a completed handshake to meet
  `syn_incomplete_ratio_threshold`. The monitor correlates SYN, SYN-ACK, and
  final ACK packets and waits `syn_handshake_timeout` before considering a
  handshake incomplete. A periodic capture idle check also expires pending
  attempts if no further packets arrive. This is an indicator only; packet
  capture cannot confirm impact or intent.
- **Suspicious traffic-volume indicator:** A source reaches the configured
  total packet count in a window. High but legitimate activity can trigger it.
- **ARP mapping change:** An IPv4 address is advertised by a different sender
  MAC while an earlier mapping is still within its tracking lifetime. Address
  reassignment and other legitimate changes can also cause an alert.

Each alert has a UTC timestamp, rule name, severity (`medium` or `high`),
endpoints, explanatory text, and rule-specific details. Detection thresholds
are intentionally explicit and adjustable. Tune them for the network being
observed and investigate alerts rather than treating them as confirmed
incidents.

## Example security alerts

The CLI prints the rule and reason with its evidence; SQLite stores these as
separate alert fields. Example records (timestamps and addresses are illustrative):

```json
{
  "rule": "port_scan",
  "severity": "medium",
  "timestamp": "2026-12-29T12:00:00+00:00",
  "source_ip": "192.0.2.10",
  "destination_ip": "192.0.2.20",
  "message": "Port-diverse connection attempts may indicate scanning; investigate before concluding.",
  "detected_ports": [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 8080],
  "details": {
    "port_count": 11,
    "window_seconds": 10.0
  }
}
```

```json
{
  "rule": "syn_flood_indicator",
  "severity": "high",
  "timestamp": "2026-12-29T12:00:03+00:00",
  "source_ip": "192.0.2.10",
  "destination_ip": "192.0.2.20",
  "detected_ports": [],
  "message": "High initial SYN volume and timed-out TCP handshakes indicate possible SYN-flood behavior; verify the destination and capture visibility.",
  "details": {
    "syn_count": 100,
    "incomplete_handshakes": 60,
    "completed_handshakes": 40,
    "pending_handshakes": 0,
    "incomplete_ratio": 0.6,
    "syn_threshold": 100,
    "incomplete_ratio_threshold": 0.5,
    "handshake_timeout_seconds": 3.0
  }
}
```

```json
{
  "rule": "arp_mapping_change",
  "severity": "high",
  "timestamp": "2026-12-29T12:00:05+00:00",
  "source_ip": "192.0.2.1",
  "destination_ip": "192.0.2.10",
  "detected_ports": [],
  "message": "An ARP sender IP was observed with a different MAC address; verify whether the change is legitimate.",
  "details": {
    "previous_mac": "00:11:22:33:44:55",
    "current_mac": "00:11:22:33:44:66"
  }
}
```

Capture sees only traffic visible to the selected interface. Packet loss,
switching, NAT, asymmetric routing, incorrect local-address settings, and
capture permissions affect what can be observed. The rules are simple
indicators, not a replacement for a mature IDS or incident-response process.
The SYN rule is source/target scoped and does not identify distributed floods;
it requires seeing enough of the TCP exchange to classify completion. Delayed
or asymmetric replies can look incomplete. Port-scan and ARP changes can also
be caused by normal software, device replacement, or address reassignment.
For continuous capture, idle polling evaluates handshake timeouts even when
traffic pauses. A finite `--count` capture ends observation at its packet
limit, so handshakes still pending at shutdown cannot be classified after the
capture stops.

## Storage

The SQLite database is initialized automatically when the CLI runs; use
`--init-db` to create it explicitly. The `alerts` table stores timestamp,
severity, rule, endpoints, message, detected ports, and JSON details.
`traffic_history` stores timestamped summaries including packet totals, rates,
protocol counts, direction counts, and destination-port counts. `--show-alerts`
and `--show-history` print recent records as JSON. The default database file is
ignored by Git.

## Test and initialize without live traffic

Run all tests with Python's built-in `unittest` runner:

```powershell
python -m unittest discover -v
```

Tests create Scapy Ethernet/IP/TCP/ICMP/ARP packets directly, so no live packet
capture is performed. They cover existing statistics and compatibility,
direction, positive and negative port-scan cases, completed and incomplete
handshakes, SYN thresholds and time windows, ARP changes and mapping expiry,
configuration validation, capture timeout and stop callbacks, SQLite
persistence of generated alerts, dashboard worker lifecycle and error
reporting, Plotly data, and a Streamlit UI smoke test using an isolated
temporary database. The CLI capture-flow test uses a mocked capture callback;
it does not send or sniff packets on a real interface.

Run just the deterministic detection simulations:

```powershell
python -m unittest tests.test_backend.DetectionRuleTests -v
```

Run one specific positive scenario:

```powershell
python -m unittest `
  tests.test_backend.DetectionRuleTests.test_port_scan_alert_scopes_distinct_syn_ports_to_one_target -v
```

The SYN positive test sends constructed SYN/SYN-ACK/ACK sequences, leaves
other attempts incomplete, advances past the configured timeout, and verifies
the alert's incomplete ratio and evidence. The normal-traffic test completes
ordinary handshakes before timeout and verifies that no SYN-flood alert is
produced. ARP tests compare a stable mapping, a changed MAC, and an expired
mapping. These are controlled detector simulations, not claims about live
network behavior.

For the networking vocabulary and Python building blocks used here, see
[LEARNING_GUIDE.md](./LEARNING_GUIDE.md).
The alert condition is **more than** the threshold, so a threshold of 20 alerts
when the same source has attempted connections to at least 21 distinct ports
on the same destination during one window.

Direction is classified by comparing packet addresses with the local addresses
on the selected interface. If automatic interface address detection is not
right for your setup, provide one or more local addresses explicitly:

```powershell
python main.py --interface "Wi-Fi" --local-ip 192.168.0.110
```

Repeat `--local-ip` to specify multiple local IPv4 or IPv6 addresses. Use
`python main.py --help` to see all options.

## How the analysis works

### Direction and address statistics

`TrafficAnalyzer` counts packets by source IP, destination IP, protocol, and
direction. If exactly the destination address is local, a packet is incoming;
if exactly the source is local, it is outgoing. Packets between two local
addresses are internal, and packets with neither endpoint local are external.
When no local address is known, direction is marked unknown rather than
guessing.

TCP and UDP destination ports are counted and tracked as unique sets for each
`(source IP, destination IP)` pair. Thus, a host contacting several different
servers does not combine those ports into one scan of a single server.

### TCP SYN and completed connections

The analyzer counts initial TCP SYN packets (SYN set, ACK not set) separately
from completed TCP handshakes. It recognizes a completed handshake only when
it observes the initial SYN, the returning SYN-ACK, and the final ACK in order
within the configured window. SYN-ACK packets also have their own counter.
This avoids treating every SYN attempt as a completed connection.

### Port-scan alerts

The detector uses fixed, consecutive time windows of `--window-seconds`
seconds. It groups connection attempts by source IP, destination IP, and
window. For each group it counts distinct destination ports:

- TCP contributes initial SYN packets, not SYN-ACK or established-connection
  data packets.
- UDP contributes datagrams, since UDP has no TCP-style handshake.
- Repeated packets to the same port count once.
- A security alert is generated when the number of distinct ports exceeds
  `--port-threshold`. Each source/destination pair produces at most one alert
  in a given window. It may alert again in a later window if the behavior
  continues.

Every alert includes the source IP, destination IP, ports observed when the
threshold was crossed, an ISO-8601 UTC timestamp, and severity (`medium`).
Alerts are printed as they occur and counted in the final report. The
`SecurityAlert` data object can also be consumed by a later logging or
dashboard component.

One ordinary HTTPS connection generally contacts TCP port 443, and ordinary
DNS generally contacts UDP port 53. Repeated connections or queries to those
ports do not build up distinct-port counts. The destination-specific threshold
also prevents activity aimed at unrelated servers from being combined.

### Limits and interpretation

An alert means **suspicious port-diverse behavior**, not a confirmed attack.
Legitimate software can contact many ports. Tune the window and threshold for
your network and investigate an alert before drawing conclusions.

Detection is limited to packets visible on the selected interface. Packet
loss, NAT, asymmetric routing, incorrect local-IP configuration, and encrypted
or otherwise unobserved traffic can affect the result. Fixed windows are
aligned to Unix time boundaries; a scan split across two windows may not reach
the threshold in either one. The handshake counter likewise requires observing
all three handshake packets in order.

No detection result triggers automatic blocking.

## Verify without live network traffic

Run the deterministic tests:

```powershell
python -m unittest -v
```

The port-scan tests construct SYN and UDP packets with chosen source IPs,
destination IPs, ports, and timestamps. They verify the threshold crossing,
alert contents, one-alert-per-window behavior, a fresh alert in the next
window, and that repeated HTTPS/DNS ports do not trigger an alert. A separate
test constructs the three TCP handshake packets and checks that the SYN and
completed-connection counters differ as intended.

For a live, passive check on an authorized interface, run:

```powershell
python main.py --interface "Wi-Fi" --count 25 --window-seconds 10 --port-threshold 10
```

Browse normally while it captures. The final report should show directions
and protocol/address counts for packets visible on that interface. This
ordinary-traffic check is informational; the constructed-packet unit tests are
the deterministic way to verify alert behavior.

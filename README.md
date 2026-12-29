# Python Network Intrusion Detection System

A learning project that captures and summarizes network packets, tracks traffic
statistics, and raises a reviewable alert for possible port scanning. This is a
passive monitor: it does **not** block IP addresses or change firewall rules.

Only monitor networks you own or are authorized to inspect.

## What is implemented

- `main.py` captures packets with Scapy, prints packet summaries, classifies
  traffic direction, and displays security alerts and statistics.
- `traffic_analysis.py` contains the reusable `TrafficAnalyzer` and
  `PortScanDetector`. The detector reports possible port scans; it does not
  decide that an attack is confirmed.
- `test_main.py` builds Scapy packets in memory and tests statistics, direction,
  TCP handshakes, alert thresholds, time windows, and common HTTPS/DNS cases.
- `requirements.txt` lists Scapy, the only third-party package currently used.

## Windows setup

From this project folder, activate the virtual environment:

```powershell
.\venv\Scripts\Activate.ps1
```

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
python main.py --window-seconds 30 --port-threshold 20
```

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

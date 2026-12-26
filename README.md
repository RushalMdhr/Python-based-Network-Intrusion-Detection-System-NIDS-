# Python Network Intrusion Detection System

A learning project that will grow into a network intrusion detection system
(NIDS). It captures packets, prints summaries, and maintains traffic statistics
that a later detection engine can consume. It does not block traffic.

Only capture traffic on a network you own or are authorized to monitor.

## What is implemented

- `main.py` captures packets with Scapy, prints packet summaries, and displays
  a final report.
- `traffic_analysis.py` independently tracks source/destination packet counts,
  TCP/UDP/ICMP/ARP counts, destination port counts, per-source distinct
  destination ports, and packet frequencies over a sliding time window. It
  also exposes source IPs meeting a configurable distinct-port threshold as
  port-scan candidates; this is a statistical signal, not a definitive verdict.
- `test_main.py` verifies summaries and traffic statistics with constructed
  packets; it does not capture real network traffic.
- `requirements.txt` lists Scapy, the only third-party package needed so far.
- `.gitignore` keeps the local virtual environment and Python cache files out
  of source control.

Pandas, Streamlit, automated alerting, and automatic blocking are not included.

## Windows setup

The project currently has a virtual environment in its `venv` folder. From
this project folder, activate it in PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

If PowerShell does not allow activation, you can run commands through the
environment's Python directly instead:

```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
.\venv\Scripts\python.exe -m unittest
```

The current environment was checked with Python 3.13.5. Install Scapy into this
environment; no other project packages are needed yet.

Live packet capture on Windows also requires Npcap. Install it from the
official Npcap website and follow its installation options. Capturing may
require administrator privileges depending on the Npcap configuration and
network interface.

## Run

Capture 10 packets:

```powershell
python main.py --count 10
```

Capture continuously until you press `Ctrl+C`:

```powershell
python main.py
```

Choose a 30-second sliding frequency window and flag sources that contact at
least 20 unique destination ports:

```powershell
python main.py --window-seconds 30 --port-threshold 20
```

Capture 25 packets on Wi-Fi using a 5-second window and a threshold of 10:

```powershell
python main.py --interface "Wi-Fi" --count 25 --window-seconds 5 --port-threshold 10
```

If your computer has multiple network interfaces, select one by name:

```powershell
python main.py --interface "Wi-Fi" --count 10
```

To see the available command-line options:

```powershell
python main.py --help
```

The interface name depends on your computer. Scapy chooses a default interface
if `--interface` is omitted.

## How the code works

1. `argparse` reads optional interface and packet-count settings.
2. Scapy's `sniff` captures packets. `store=False` means packets are handled
   immediately instead of accumulated in memory.
3. `summarize_packet` checks which network or transport layers are present and
   formats a readable line.
4. `TrafficAnalyzer.process_packet` updates cumulative counters and a deque
   containing timestamps for only the recent time window. Expired timestamps
   are removed as newer packets arrive or a report is requested. Its typed
   `TrafficWindowStats` result gives the next detection module a stable
   interface for window counts and rates.
5. `TrafficAnalyzer.get_window_stats` reports recent packet totals and rates.
   Rates use `packet count / configured window seconds`, including during the
   initial partial window. The sliding interval is `(now - window, now]`, so a
   packet exactly one full window old is expired.
6. `TrafficAnalyzer.get_port_scan_candidates` reports source addresses that
   have contacted at least the configured number of distinct TCP/UDP
   destination ports. Repeated connections to the same port count once toward
   this threshold. Normal software can contact many ports, so candidates need
   investigation rather than automatic action.
7. `unittest` builds example packets in memory and verifies summaries and
   analysis without requiring Npcap or administrator privileges.

`--count 0` means continue capturing until interrupted. A positive count stops
after that many packets. The report shows cumulative counters for the capture
and sliding-window frequency for the most recent interval. Source/destination
and protocol counters are cumulative; window expiry does not erase them.

### Run the tests

```powershell
python -m unittest -v
```

### Manually verify the analysis

1. Install Npcap and run a short capture on an interface you are authorized to
   monitor: `python main.py --interface "Wi-Fi" --count 25 --window-seconds 10 --port-threshold 3`.
2. Generate ordinary traffic yourself (for example, browse a few websites)
   while the capture runs. The final report should show nonzero source,
   destination, protocol, port, and recent packet counters for traffic visible
   to the selected interface.
3. The recent packet count and displayed rate should reflect packets from
   approximately the last 10 seconds at report time. Captures shorter than the
   window use the same fixed denominator, so rates may be lower at startup.
4. The port candidate map should be empty unless one source contacted at least
   three distinct TCP/UDP destination ports during the capture. This test only
   observes traffic; it sends no scan traffic.
5. For deterministic checks that do not depend on network activity, run
   `python -m unittest -v`.

## Roadmap

1. Environment and project setup (complete)
2. Packet capture and basic packet summaries (complete)
3. Protocol, address, port, and frequency analysis (implemented here)
4. Intrusion detection engine using the analyzer's statistics
5. Suspicious-traffic rules and alerts
6. Logging and dashboard
7. Controlled tests on authorized traffic

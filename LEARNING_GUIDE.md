# Beginner's Learning Guide: NIDS Backend

This guide explains the networking ideas and Python tools used by the passive
backend. It assumes no prior experience with intrusion detection.

## 1. What an IDS does

An **Intrusion Detection System (IDS)** watches activity and reports behavior
that may be suspicious. A **Network IDS (NIDS)** observes packets moving
through a network interface. It is different from an Intrusion Prevention
System: this project only observes and reports. It does not block a host,
change a firewall, or interrupt a connection.

Detection is not proof. A busy backup, health check, or misconfigured program
can look unusual. The alert includes evidence to help a person decide what to
investigate.

## 2. Packets, addresses, and protocols

A **packet** is a unit of data sent across a network. The network layer
contains addresses, and the transport layer helps deliver data to an
application:

- **IPv4 and IPv6** identify source and destination network addresses.
- **TCP** tracks connections. It uses flags such as SYN and ACK.
- **UDP** sends independent datagrams and does not establish a TCP-style
  connection.
- **ICMP** carries network-control messages, such as echo requests.
- **ARP** helps a local IPv4 network find the hardware (MAC) address associated
  with an IPv4 address.
- A **port** identifies a transport-layer service endpoint. For example,
  HTTPS commonly uses TCP port 443.

Scapy represents packets as layers. In a test, `Ether() / IP() / TCP()` builds
a packet with Ethernet, IP, and TCP layers. The slash combines layers; it does
not send the packet. The backend's tests analyze these in-memory examples.

## 3. Capturing packets with Scapy

`nids/packet_capture.py` wraps Scapy's `sniff` function. A callback receives
each observed packet and hands it to the analyzer. `store=False` avoids keeping
a second copy of every captured packet in memory. Packet capture generally
requires an installed capture driver and elevated or specially configured
permissions.

This application does not use Scapy's packet-sending functions. Capture only
networks you are authorized to inspect.

## 4. Traffic direction and statistics

The analyzer compares packet endpoints with the local addresses configured for
the monitored interface:

- **Incoming:** destination is local, source is not.
- **Outgoing:** source is local, destination is not.
- **Internal:** both endpoints are local.
- **External:** neither endpoint is local.
- **Unknown:** no local address is known.

It also counts packets by source, destination, protocol, and destination port.
A sliding time window uses packet timestamps to estimate recent packet rates.
Direction and address statistics describe what the capture observed, not
necessarily every packet on the entire network.

## 5. TCP SYN, scans, and flood indicators

TCP starts a connection with a handshake:

1. The client sends **SYN** to request a connection.
2. The server answers with **SYN-ACK**.
3. The client responds with **ACK**.

A **port scan** is activity that probes many service ports, often to discover
which services respond. This backend counts distinct destination ports from
one source to one destination during a fixed time window. Repeated probes to
the same port do not increase the distinct-port total.

A **SYN flood** is a denial-of-service pattern involving many connection
requests that do not complete. The backend reports a SYN-flood *indicator*
when initial SYN volume from one source to one target reaches a configured
count in a fixed window and enough handshakes remain incomplete. The analyzer
matches SYN, SYN-ACK, and final ACK packets using their source/destination
addresses and ports. If a handshake does not finish before
`syn_handshake_timeout`, its SYN attempt is counted as incomplete. Once the
fraction of timed-out attempts reaches `syn_incomplete_ratio_threshold`, the
detector raises an alert. Periodic idle checks allow timeouts to be evaluated
even when no more packets arrive during continuous capture. The alert evidence
includes the incomplete count and ratio.

A finite packet-count capture can end before an attempt times out; keep
monitoring if you need to observe its outcome. Packet loss, asymmetric routes,
or capture starting mid-connection can hide handshake packets and make
legitimate connections appear incomplete. This indicator does not confirm
malicious intent or measure service impact.

## 6. Suspicious traffic and ARP changes

A **traffic-volume spike** is a source sending at least the configured packet
count during one observation window. It is a deliberately simple indicator:
legitimate high-volume services may also cross the threshold.

An **ARP mapping** associates an IPv4 address with a MAC address on a local
network. The ARP rule remembers an observed mapping for a configurable
duration. If the same IPv4 address is then advertised by a different MAC, the
system raises an alert. Device replacement and valid address reassignment can
also explain such a change.

## 7. Severity, evidence, and thresholds

Severity helps prioritize review; it is not a certainty score. The current
rules label port-diversity and volume indicators `medium`, and SYN-volume and
ARP mapping changes `high`. Alert details record counts, observed addresses,
ports, or MAC mappings that explain why the rule fired.

A threshold controls how much observed activity is needed before a rule
reports. Lower thresholds detect more behavior but can create more false
positives. Higher thresholds reduce noise but can miss smaller events.
Thresholds must be positive and can be set in JSON or on the command line.

The port-scan threshold is exceeded (for example, threshold 10 means 11
distinct ports). SYN and packet-volume thresholds are reached (threshold 100
means the 100th matching observation). The incomplete SYN ratio is a
fraction from greater than zero through 1. A fixed window starts at regular
time boundaries, so behavior split across two windows may not hit either
threshold.

## 8. Python structure and data types

The code is split by responsibility so each part can be understood and tested
separately:

- `config.py` loads and validates settings.
- `models.py` defines small data records shared across modules.
- `packet_capture.py` adapts Scapy capture.
- `traffic_analysis.py` extracts packet fields and updates statistics.
- `detection_rules.py` contains independent rules.
- `alert_manager.py` coordinates logging and alert persistence.
- `database.py` owns SQLite tables and queries.
- `main.py` connects these parts into CLI workflows.

Python **modules** are `.py` files that group related code. A **dataclass**
provides a concise way to define a data object with named fields. **Type
annotations** such as `timestamp: float` make intended inputs clearer and help
editors find mistakes; they do not replace runtime validation.

`Counter` is a dictionary-like tool for counting items. `deque` is a
double-ended queue used for recent packet observations. `set` stores distinct
ports without duplicates. `dataclasses.replace` makes a validated settings
copy when CLI options override JSON settings.

## 9. SQLite, JSON, logging, and errors

**SQLite** is a small database stored in a local file. It needs no database
server. This project stores alert records and periodic traffic snapshots;
Python's built-in `sqlite3` module handles SQL operations.

**JSON** is a text format for configuration and structured details. The
configuration loader rejects unrecognized keys and invalid values, instead
of silently ignoring misspellings. The database stores structured details as
JSON text and the CLI can display saved records as JSON.

Python's `logging` module records alert and operational messages. Errors are
reported rather than being treated as successful capture. During live capture,
the operating system may reject access if the interface or permissions are
incorrect.

## 10. Tests and safe development

`unittest` is included with Python. Tests build packets in memory and check
observable results: counters, direction, threshold behavior, alert evidence,
database records, and the Scapy capture arguments. Run:

```powershell
python -m unittest discover -v
```

These tests are deterministic and do not sniff a real interface. Before using
live capture, confirm that you are authorized, choose the correct interface,
and understand that only visible packets can be analyzed.

## 11. The monitoring dashboard

The frontend is a small Python dashboard built with **Streamlit**. Streamlit
turns Python code into a browser interface, including sidebar controls,
tabs, status messages, tables, and metric cards. Run it from the project root
with:

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

The sidebar lets an operator choose a capture interface and start or stop
monitoring. Charts use **Plotly**, a library for interactive visualizations.
The overview combines protocol counts, traffic direction, and the busiest
source and destination addresses. Other tabs filter stored alerts by port
scan, SYN-flood indicator, or ARP mapping change. Historical charts and rows
come from saved SQLite traffic snapshots.

Streamlit reruns application code as users interact with controls. The
`st.cache_resource` decorator keeps the `MonitoringService` instance alive
across those reruns, avoiding a second capture worker for the same server
process. The capture thread sends packets to the same analyzer and detection
rules used by the command-line application. A `threading.Lock` protects
statistics while the dashboard reads them; a `threading.Event` communicates a
stop request. Scapy's short timed capture cycles check that event regularly.
The dashboard only observes packets and shows alerts: it does not block,
modify, or reply to network traffic.

The dashboard shares `nids-config.json` and the configured SQLite database
with the CLI. `NIDS_CONFIG` can point it to another JSON configuration. For
automated UI tests, a temporary configuration can direct the application to
an isolated temporary database, leaving a user's existing data untouched.

The app displays what Scapy can observe on the selected interface. Capture
permissions, packet loss, switching, and network topology affect visibility.
The dashboard's local development server has no authentication configured;
do not expose it to an untrusted network. Automated tests validate UI
rendering, simulated packets, worker lifecycle, and database integration;
they do not verify packet capture on a live network.

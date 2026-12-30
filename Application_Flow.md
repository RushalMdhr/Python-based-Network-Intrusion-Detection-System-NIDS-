# Application Flow

## 1. Application purpose

This project is a passive network intrusion detection application. It captures
packets from an authorized network interface, converts packets into traffic
statistics and normalized records, evaluates four detection rules, stores alerts
and traffic snapshots in SQLite, and displays the results through a Streamlit
dashboard.

The application never sends packets, modifies firewall rules, blocks traffic, or
automatically responds to an alert.

## 2. Configuration input

There are two supported entry paths:

1. `main.py` for command-line use.
2. `dashboard/app.py` for browser-based use.

Both paths use `nids/config.py`, specifically `DetectionConfig`.

`nids-config.json` supplies the default detection settings for the dashboard and
can also be supplied to the CLI with `--config`. The settings include the
detection window, port-scan threshold, SYN-flood threshold, incomplete SYN ratio,
handshake timeout, packet-volume threshold, ARP mapping lifetime, SQLite path,
and known local IP addresses.

Configuration flow:

```text
nids-config.json or CLI arguments
    -> nids/config.py DetectionConfig
    -> TrafficAnalyzer
    -> nids/detection_rules.py DetectionEngine and detector classes
    -> nids/database.py NidsDatabase
```

For the CLI, command-line values replace matching values loaded from JSON.
`main.py` also validates the arguments before starting the backend.

In the dashboard, `dashboard/app.py` loads `NIDS_CONFIG` when that environment
variable is set. Otherwise, it reads `nids-config.json` from the working
directory when the file exists, or uses `DetectionConfig` defaults.

## 3. CLI startup flow

The CLI entry point is `main.py`.

1. `_build_parser()` defines the supported arguments.
2. `main()` parses the arguments.
3. `DetectionConfig` is loaded from JSON or created with defaults.
4. CLI overrides are applied with `dataclasses.replace`.
5. `NidsDatabase` is created using the configured database path.
6. `NidsDatabase.initialize()` creates the `alerts` and `traffic_history`
   tables if they do not exist.
7. The CLI handles one of these utility actions and exits:
   - `--init-db`: initializes SQLite.
   - `--show-alerts`: reads recent rows from the `alerts` table and prints JSON.
   - `--show-history`: reads recent rows from `traffic_history` and prints JSON.

For continuous monitoring, the flow continues:

```text
main.py
    -> get_interface_addresses() from nids/packet_capture.py
    -> TrafficAnalyzer
    -> AlertManager
    -> PacketCapture
```

If no `--local-ip` values are supplied, Scapy's interface-address helpers in
`nids/packet_capture.py` provide the local IPv4 and IPv6 addresses. These
addresses are used to classify packets as incoming, outgoing, internal,
external, or unknown.

## 4. Packet capture flow

Packet capture is isolated in `nids/packet_capture.py`.

`main.py` creates `PacketCapture(interface, count)`. `PacketCapture.capture()`
passes each captured Scapy packet to the `handle_packet` callback. The callback
is not the capture implementation itself; it is the handoff from packet capture
to the traffic analysis engine.

When an idle callback is used, `PacketCapture` captures packets in timed
polling cycles and calls `on_idle` between cycles. This allows detection
timeouts to be processed even if no new packets arrive.

CLI packet handoff:

```text
PacketCapture.capture()
    -> Scapy Packet
    -> main.py handle_packet(packet)
    -> TrafficAnalyzer.process_packet(packet)
    -> packet counters and detection rules
    -> AlertManager.publish(alert) for every generated alert
    -> NidsDatabase.save_alert(alert)
```

`PacketCapture` only reads traffic; it does not construct or transmit packets.

## 5. Packet normalization and traffic statistics

`nids/traffic_analysis.py` contains `TrafficAnalyzer`.

For every supported Scapy packet, `TrafficAnalyzer.process_packet()` calls
`TrafficAnalyzer._packet_details()`. That method creates a `PacketDetails`
record in `nids/models.py`.

The normalized data can contain:

- source IP
- destination IP
- protocol
- source port
- destination port
- traffic direction
- TCP flags
- source MAC
- ARP operation

Packet normalization then updates:

- packets per source IP
- packets per destination IP
- protocol counts
- direction counts
- destination-port counts
- destination ports seen by source
- TCP SYN, SYN-ACK, and established-handshake counters
- a rolling recent-packet window
- TCP pending-handshake records

The flow is:

```text
Scapy Packet
    -> nids/traffic_analysis.py TrafficAnalyzer._packet_details()
    -> nids/models.py PacketDetails
    -> TrafficAnalyzer counters
    -> nids/detection_rules.py DetectionEngine
```

`PacketDetails` is frozen data rather than an exchange of the original Scapy
packet. This keeps the detection rules independent of Scapy and makes rule
testing possible with constructed records.

Unsupported packets, such as packets without IP, IPv6, or ARP, are ignored by
packet normalization and return `False` from `process_packet()`.

The root `traffic_analysis.py` is a backward-compatible re-export module. It
imports the main data classes and `TrafficAnalyzer` from `nids/`. Application
code should use the implementation in `nids/traffic_analysis.py`.

## 6. Detection engine flow

`nids/detection_rules.py` contains the detection implementation.

`TrafficAnalyzer` sends each `PacketDetails` and packet timestamp to
`DetectionEngine.process_packet()`. `DetectionEngine` runs the normalized packet
through each configured detector.

The detectors are:

1. `PortScanDetector`
   - tracks distinct TCP SYN or UDP destination ports
   - groups attempts by source, destination, and fixed time window
   - emits a medium-severity `port_scan` alert

2. `SynFloodDetector`
   - tracks initial SYN packets
   - correlates SYN, SYN-ACK, and final ACK packets
   - expires incomplete handshakes after `handshake_timeout`
   - emits a high-severity `syn_flood_indicator` alert

3. `SuspiciousTrafficDetector`
   - counts all packets from one source in each fixed window
   - emits a medium-severity `traffic_volume_spike` alert

4. `ArpAnomalyDetector`
   - tracks IPv4-to-MAC mappings
   - emits a high-severity `arp_mapping_change` alert when the MAC changes

Detection flow:

```text
PacketDetails
    -> DetectionEngine.process_packet(details, timestamp)
    -> PortScanDetector
    -> SynFloodDetector
    -> SuspiciousTrafficDetector
    -> ArpAnomalyDetector
    -> list of SecurityAlert objects
    -> TrafficAnalyzer._queue_alerts()
```

The SYN-flood detector can generate alerts later through
`DetectionEngine.flush()` or `SynFloodDetector.flush()`, even if no packet arrives
after the handshake timeout. The CLI calls `handle_idle()` while capture polling
is active and during shutdown. The dashboard similarly calls its idle callback.

Each alert is a `SecurityAlert` dataclass from `nids/models.py`. It carries the
timestamp, severity, rule, source IP, destination IP, detected ports, explanatory
message, and rule-specific evidence.

## 7. Alert publishing and database storage

`nids/alert_manager.py` contains `AlertManager`.

When `TrafficAnalyzer` produces alerts, it stores them in an internal deque and
also adds them to its alert history list. The coordinator then calls
`TrafficAnalyzer.drain_alerts()` to obtain alerts not yet published.

Each alert follows this path:

```text
SecurityAlert
    -> AlertManager.publish(alert)
    -> NidsDatabase.save_alert(alert)
    -> alerts SQLite table
    -> alert logger
```

`NidsDatabase.save_alert()` writes:

- UTC timestamp
- severity
- rule name
- source IP
- destination IP
- message
- detected ports as JSON
- rule details as JSON

The CLI additionally prints the alert to the terminal. The dashboard does not
print each alert; it reads the stored records from SQLite.

## 8. Traffic snapshot and history flow

`TrafficAnalyzer.snapshot()` creates a JSON-serializable traffic summary. It
contains:

- total packet count
- overall packets per second
- packet counts grouped by source
- destination packet counts
- protocol counts
- direction counts
- destination-port counts

The snapshot handoff is:

```text
TrafficAnalyzer counters
    -> TrafficAnalyzer.snapshot()
    -> NidsDatabase.save_traffic_history(snapshot)
    -> traffic_history SQLite table
```

The database stores the snapshot data and a separate timestamp. The full snapshot
is also stored as JSON in `snapshot_json`.

In the CLI, history is saved:

- when the history interval has elapsed during packet processing,
- from `handle_idle()` when the interval has elapsed,
- once at final shutdown.

The CLI default history interval is 10 seconds.

In the dashboard worker, history is saved every 5 seconds by default and once
during final worker cleanup.

## 9. SQLite data flow

`nids/database.py` contains `NidsDatabase`.

SQLite is the shared persisted data store for the CLI and dashboard. The default
path is `nids.db`, and both applications can override it through configuration
or command-line settings.

The `alerts` table receives alert records from `AlertManager`.

The `traffic_history` table receives periodic summaries from
`TrafficAnalyzer.snapshot()`.

Read flow:

```text
SQLite alerts table
    -> NidsDatabase.recent_alerts(limit)
    -> list of dictionaries
    -> CLI JSON output or dashboard alert views

SQLite traffic_history table
    -> NidsDatabase.recent_traffic_history(limit)
    -> list of dictionaries
    -> CLI JSON output or dashboard history chart
```

The database module converts stored JSON strings back into Python lists and
dictionaries before returning records to the caller.

## 10. Dashboard startup flow

The dashboard entry point is `dashboard/app.py`.

At module startup:

1. Streamlit page settings and CSS are applied.
2. `_load_config()` loads the detection configuration.
3. `_get_monitoring_service()` creates or reuses a cached `MonitoringService`.
4. `MonitoringService.__init__()` creates `NidsDatabase` and initializes the
   SQLite schema.
5. The sidebar obtains the available Scapy interfaces.
6. The dashboard calls `MonitoringService.get_data()` and renders the current
   status, traffic metrics, charts, and alert history.

The dashboard refreshes its fragment every two seconds.

## 11. Dashboard start and stop flow

When the user presses **Start monitoring**, `dashboard/app.py` calls:

```text
MonitoringService.start(interface)
    -> stop Event created
    -> daemon capture thread created
    -> status changed to starting
    -> thread target: MonitoringService._run_capture()
```

Inside `_run_capture()`:

1. `NidsDatabase.initialize()` is called.
2. Local interface addresses are resolved if they were not configured.
3. `TrafficAnalyzer` is created.
4. `AlertManager` is created.
5. The shared in-memory analyzer is assigned under the service lock.
6. Status changes to `running`.
7. `PacketCapture.capture()` starts the timed Scapy loop.

The live packet callback is:

```text
Scapy Packet
    -> MonitoringService.on_packet(packet)
    -> TrafficAnalyzer.process_packet(packet)
    -> AlertManager.publish(alert)
    -> NidsDatabase.save_alert(alert)
    -> periodic TrafficAnalyzer.snapshot()
    -> NidsDatabase.save_traffic_history(snapshot)
```

The thread also calls `TrafficAnalyzer.flush_detections()` from `on_idle()` to
process expired SYN attempts while capture is running.

When the user presses **Stop monitoring**:

```text
MonitoringService.stop()
    -> stop Event is set
    -> current capture timeout exits
    -> PacketCapture stops requesting new cycles
    -> final detection flush
    -> final history snapshot
    -> status changes to stopped
```

Because capture runs in a daemon thread, a lock in `MonitoringService` protects
the shared status and current analyzer from concurrent Streamlit refreshes.
Database operations use the configured SQLite file and remain available to the
dashboard reader.

## 12. Dashboard read flow

Every two seconds, `_render_dashboard()` calls:

```text
MonitoringService.get_data()
    -> TrafficAnalyzer.snapshot()
    -> TrafficAnalyzer.get_window_stats()
    -> NidsDatabase.recent_alerts(limit)
    -> NidsDatabase.recent_traffic_history(limit)
    -> dashboard/app.py
```

`dashboard/app.py` separates the returned data:

- `traffic` supplies packet, protocol, direction, source, and destination metrics.
- `window_stats` supplies the recent packet count and packet rate.
- `alerts` supplies the alert tables and filtered rule tabs.
- `history` supplies the traffic-history chart.
- `status`, `interface`, and `error` supply capture status information.

The rendering modules are:

- `dashboard/components.py`: status and alert presentation.
- `dashboard/charts.py`: Plotly protocol, direction, endpoint, and history charts.

The dashboard is therefore a read view over live in-memory analysis plus persisted
SQLite records. SQLite alerts and history are read from the database, while live
window and packet counters come from the active `TrafficAnalyzer`.

## 13. Complete application data flow

```text
Configuration
    nids-config.json / CLI arguments
        -> nids/config.py DetectionConfig

Capture
    Scapy network interface
        -> nids/packet_capture.py PacketCapture
        -> Scapy Packet objects

Normalization
    -> nids/traffic_analysis.py TrafficAnalyzer
    -> nids/models.py PacketDetails

Statistics
    -> source, destination, protocol, direction, port counters
    -> rolling packet-window statistics
    -> TrafficAnalyzer.snapshot()

Detection
    -> nids/detection_rules.py DetectionEngine
    -> PortScanDetector
    -> SynFloodDetector
    -> SuspiciousTrafficDetector
    -> ArpAnomalyDetector
    -> nids/models.py SecurityAlert

Alert persistence
    -> nids/alert_manager.py AlertManager
    -> nids/database.py NidsDatabase.save_alert()
    -> SQLite alerts table

History persistence
    -> NidsDatabase.save_traffic_history()
    -> SQLite traffic_history table

Presentation
    -> CLI print/JSON output
    -> dashboard/app.py
    -> dashboard/components.py
    -> dashboard/charts.py
```

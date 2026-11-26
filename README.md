# NetGuard Triage

**A local network-investigation workspace: import evidence, explain findings,
document decisions, and export a defensible incident report.**

The application extends NetGuard-Probe with a complete graphical investigation
workflow. It distinguishes domain lookups, sinkhole responses, connection
attempts, and observed TCP handshakes, keeping source evidence and intelligence
context attached to each finding.

Independent portfolio project. No affiliation with or endorsement by NASK or
CERT Polska. Included `.test` indicators are simulated demonstration data.

## Open the application

Requires Python 3.10+ and a modern browser. The Triage application has **no pip,
npm, compiler, administrator, or cloud-service requirements**.

On Windows, double-click **`Start-NetGuard.cmd`** in this folder. It starts the
local server and opens your browser.

Or use a terminal on Windows, Linux, or macOS:

```bash
python run_triage.py --open-browser
```

Open **http://127.0.0.1:8765**. On systems where Python is named `python3`, use
`python3 run_triage.py --open-browser`. Keep the terminal open while using the
application; press Ctrl+C there to stop it. To select a different port:

```bash
python run_triage.py --port 8766 --open-browser
```

The first launch opens a reproducible simulated office dataset. Your own imports,
notes, and case statuses persist between restarts in the ignored `data/` folder.
Demo loading is idempotent and preserves existing investigations.

## What you can do

- **Investigation inbox:** filter findings by host/domain, priority, and lifecycle
  status; see observed traffic, source devices, and sinkhole outcomes.
- **Case investigation:** trace DNS and connection evidence, inspect original
  packet bytes, save notes, update status, and view the audit trail.
- **Device views:** inspect domains, peers, evidence counts, and related cases.
- **Evidence explorer:** search and paginate original normalized observations;
  download a single packet as valid PCAP or the unmodified source artifact.
- **Intelligence:** import domain lists or immutable JSON snapshots, or explicitly
  fetch CERT Polska's public warning list. Existing cases retain their snapshot.
- **Reports:** generate English or Polish HTML, Markdown, and JSON reports with
  source hashes, rule context, evidence, notes, recommendations, and limitations.
  HTML reports support browser printing and Save as PDF.

The GUI is responsive and includes keyboard navigation, focus containment for
dialogs, accessible labels, reduced-motion support, and escaped untrusted data.
It uses local HTML/CSS/JavaScript without external scripts, fonts, or trackers.

## Five-minute demo

The bundled simulation has **291 packets, eight devices, and four findings**:

| Source | Observation | Expected interpretation |
| --- | --- | --- |
| `10.24.1.23` | Listed-domain DNS answer followed by a complete TCP handshake | Connection to a resolved address; hostname attribution and infection remain unproven |
| `10.24.1.41` | Listed-domain reply points to an explicitly configured sinkhole | Consistent with DNS blocking; separate from communication with the original target |
| `10.24.1.18` | Listed-domain query receives NXDOMAIN | DNS evidence only; incomplete visibility |
| `10.24.1.52` | SYN probes to 25 destination ports | Port-probing pattern; check whether the scanner was authorized |

Normal simulated HTTPS clients `10.24.1.12` and `10.24.1.16` have no findings.
The fixture generates no transmitted traffic and requires no malware execution.
The simulated TLS-shaped payloads are not cryptographic TLS sessions.

See [the interview demonstration](docs/INTERVIEW-DEMO.md) for a concise walkthrough.

## Import your own evidence

Click **Import evidence**, select a format, choose a file and intelligence
snapshot, then select **Analyze evidence**. Each import is limited to 20 MiB and
50000 packets/events. Files stay on this computer.

Supported formats:

- **Classic Ethernet PCAP 2.4:** both byte orders and microsecond/nanosecond
  timestamps. Decode Ethernet, up to two VLAN tags, IPv4, TCP, UDP, ICMP, and DNS
  over UDP. Convert PCAPNG to classic PCAP in Wireshark before importing.
- **Zeek JSON lines:** `conn.log` and `dns.log` records, one JSON object per line.
  Use JSON logging rather than Zeek's tab-separated default. DNS correlation uses
  `answers` and `TTLs`; absent TTLs do not create an invented address lifetime.
- **NetGuard flow JSON lines:** one `{window_seconds, flows}` object per line,
  compatible with the existing C++ exporter's `--out-json` output. Optional
  top-level `timestamp` provides the window's wall-clock time. Existing exports
  without it retain an explicit time-unknown label. Flow summaries cannot supply
  DNS names, packet bytes, or proof of completed TCP handshakes.

The existing sample PCAP at `netlab/sample_attack.pcap` can also be imported to
inspect the original SYN-flood and port-scan examples in the GUI.

To run against your own indicators, open **Intelligence**, import a newline
domain list, or use this JSON snapshot format:

```json
{
  "source": "Internal incident intelligence",
  "fetched_at": "2026-11-26T08:00:00Z",
  "domains": [
    {"domain": "suspicious.example.test", "added_at": "2026-11-25T12:00:00Z"}
  ],
  "sinkhole_ips": ["192.0.2.254"]
}
```

Subdomains match their listed parent at label boundaries. Addition timestamps
are optional; retrieval time is used when they are unavailable. Intelligence
that became available after the observed event is labeled retrospective.

**Fetch CERT list** downloads the fixed public domain feed on request. It does
not submit captures or case data. A network failure preserves existing snapshots.
The public domain text feed does not itself define sinkhole IP addresses; these
must be explicitly supplied if required. Review the [official list documentation](https://cert.pl/lista-ostrzezen/).

Re-importing a source with another snapshot creates a separate analysis. Repeating
the same source/snapshot/rule combination opens the existing investigation and
preserves notes. To start without the simulation:

```bash
python run_triage.py --no-demo --data-dir private-investigations
```

Import intelligence first when starting with an empty data directory.

## Verification

Version 1.1 adds three selectable investigation labs. Click **Demo lab** in the
inbox to choose Municipal office (291 packets), Evidence under uncertainty
(1,150 packets), or Flood and reconnaissance (338 packets). The advanced lab
includes benign workstations, expired DNS/CNAME lifetimes, reset and incomplete
handshakes, shared hosting, mixed sinkhole answers, and retrospective intelligence.
See [training exercises and expected findings](docs/TRAINING-LABS.md).

Export portable captures and their exact indicator snapshots for Wireshark or
manual re-import:

```bash
python -m triage.demo --export training-labs
```

Old investigations and notes remain available after a rule upgrade. Reopen a
lab to create its analysis with the current rules; an old analysis is preserved
with its original rule version.

The application tests require only Python:

```bash
python -m unittest discover -s tests -p "test_triage*.py"
python tests/evaluate_triage.py --scenario all
```

The suite covers malformed and truncated input, DNS compression, byte orders,
timestamp precision, label matching, TTL expiry, CNAME scope, incomplete and
incorrect handshakes, Zeek/flow adapters, benign SYN-ACK replies, retrospective
intelligence, original artifact hashes, packet downloads, persistence, duplicate
imports, status conflicts, escaped bilingual reports, Host/Origin/token checks,
and a real HTTP import-to-annotation-to-report round trip.

The evaluation script measures five fresh imports per selected lab and reports fixture
coverage and observed latency. These measurements do not establish real-world
detection accuracy or production throughput. GitHub Actions includes a separate
Triage matrix for Windows/Linux with Python 3.10/3.12, plus the original Linux
C++/libpcap pipeline. Added CI configuration is not a claim that remote CI has run.

## Scope and storage

The server is deliberately loopback-only and single-user. Runtime mutation
tokens, Host/Origin validation, bounded requests, parameterized SQL, and output
escaping protect the local application boundary. There is no public hosting,
multi-user authentication, automatic firewall action, live capture in the GUI,
HTTPS decryption, or automatic infection verdict.

PCAP parsing excludes IPv6, fragmented IPv4, and DNS-over-TCP. Zeek logs may
contain IPv6 addresses. Capture loss, shared IPs, NAT, encrypted DNS, and missing
packets can limit interpretation. Scan rules use fixed 60-second buckets; a
scan crossing a bucket boundary may be divided. No model is trained on imported
traffic by the Triage application.

The `data/` directory contains `triage.db` and hash-addressed original sources.
Back it up after stopping the server. There is no automatic retention purge.
It is excluded from Git to keep captures and notes out of your repository.

## Repository layout

```text
run_triage.py             Cross-platform application entry point
Start-NetGuard.cmd        Windows launcher
triage/
  server.py              Local API and static-file serving
  ingest.py              Safe PCAP and log normalization
  intelligence.py        Domain snapshots and matching
  correlate.py           Versioned evidence interpretation
  store.py               Transactional persistence and provenance
  reports.py             Bilingual report generation
  demo.py                Reproducible simulated network
  web/                   GUI: index.html, style.css, app.js
tests/test_triage.py      Application regression/integration tests
tests/evaluate_triage.py  Measured fixture evaluation
probe-cpp/               Original C++17 sensor
engine-python/           Original rule/ML detection and optional Linux IPS
netlab/                  Original namespace lab and attack PCAP generator
docs/                    Architecture, demo guide, original probe documentation
```

See [Triage architecture and API](docs/TRIAGE-ARCHITECTURE.md) for implementation
decisions. [Original probe documentation](docs/PROBE.md) retains the C++ build,
live capture, ML-baseline, and nftables instructions. The earlier probe validation
limits remain in `VALIDATION.md`; the GUI does not resolve those host restrictions.

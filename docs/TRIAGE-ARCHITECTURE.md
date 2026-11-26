# NetGuard Triage architecture

The application is an offline network-investigation workbench. A bounded Python
HTTP server serves the buildless HTML/CSS/JavaScript GUI and a same-origin JSON
API. The triage application itself uses only Python 3.10+ standard-library
modules. The original C++ probe and Python IPS remain independent components.

```text
  Browser GUI: inbox / devices / evidence / intelligence / reports
                              |
              Same-origin HTTP, loopback, runtime CSRF token
                              |
                 Bounded HTTP server (16 workers)
                              |
  PCAP / Zeek JSONL / probe JSONL -> validation and normalization
                              |
       Immutable intelligence snapshot + versioned correlation rules
                              |
         SQLite transaction: dataset + events + investigation cases
                    |                         |
        SHA-256-addressed source files   Notes + status audit log
                    |                         |
          Individual PCAP extraction     EN / PL HTML, Markdown, JSON
```

## Interpretation rules

DNS names are normalized using IDNA and matched by complete domain labels. The
DNS decoder follows bounded compression pointers and rejects loops, malformed
labels, and truncated records. Address correlation follows answer-owner and
CNAME relationships, using the minimum TTL in a chain, capped at 24 hours.
Unrelated answers and zero-TTL answers are not used to associate connections.

An established TCP finding requires an observed SYN, matching SYN-ACK, and final
ACK (which can carry data), including acknowledgment-number checks and a
120-second handshake bound. Zeek `SF`, `S1`, `S2`, and `S3` connection states can
also supply established-connection evidence. A SYN alone is an attempt.

A sinkhole outcome requires an address explicitly configured in the imported
snapshot. The public text warning list supplies no sinkhole IP configuration;
the application does not guess sinkholes from the destination address.

Port-probing findings require at least 20 destination ports and packet-weighted
entropy of at least 3.8 bits in fixed 60-second event-time buckets. PCAP scanning
considers initial SYN packets, excluding SYN-ACK replies. Flow-only scanning is
conservative: only flows with SYN > 0 and ACK = 0 contribute ports. SYN-activity
findings require SYN >= 80 and SYN/max(ACK,1) >= 4. Authorized scanners and
asymmetric capture can produce concerning patterns; findings require review.

Domain findings describe connections to resolved addresses. Shared hosting can
make hostname attribution ambiguous. Encrypted DNS, DNS-over-TCP, IPv6 packets,
fragmentation, capture loss, and out-of-view traffic may limit visibility. The
PCAP reader supports Ethernet, up to two VLAN tags, IPv4, TCP, UDP, ICMP, and
UDP DNS. Classic PCAP supports both byte orders and both timestamp precisions.
PCAPNG must be converted before import. Zeek imports can include IPv6 addresses,
but the classic packet decoder is IPv4-only. Packet checksums are not verified.

## Data integrity and lifecycle

Source files are retained byte-for-byte using their SHA-256 as their filename.
Dataset identity includes source hash, input format, snapshot ID, and rule
version. Importing the same combination returns the existing investigation and
preserves annotations. Re-analyzing with a new snapshot creates a separate
dataset. The deterministic demo follows the same ingestion path as uploads.

The SQLite transaction covers a dataset, its normalized events, and all initial
cases. A failed parse creates no partial investigation. Filesystem artifacts and
SQLite cannot share an atomic transaction; a database failure after artifact
storage may leave an unreferenced content-addressed file. No record is reported
as imported until the database commit succeeds.

Events preserve capture packet numbers and record offsets, or the imported log
record/UID. Cases attach at most 500 representative event references for bounded
responses. The full source and all normalized events remain available in the
evidence explorer. Case notes are append-only, while status changes use an
optimistic version check and are audited. This is application-level provenance,
not a tamper-proof forensic chain of custody or a signed evidentiary system.

Capture timestamps, indicator addition timestamps, and snapshot retrieval times
are separate concepts. Later intelligence produces an explicit retrospective
match. Supplied indicator dates are treated as source metadata, not independently
verified history. Plain text feed entries use retrieval time as known-at time.
Original probe exports without a wall-clock timestamp are labeled as time-unknown;
the application does not infer dates from flow durations.

## Local security boundary

- Bind only to `127.0.0.1`; validate the HTTP Host against localhost and the port.
- Require an unpredictable runtime token and validate Origin on mutations.
- Serve no cross-origin API permissions, arbitrary paths, or directory listings.
- Escape untrusted values in browser markup and generated HTML reports.
- Use parameterized SQL, a shared database lock, and 16 bounded HTTP workers.
- Limit imports to 20 MiB and 50000 packets/events; reject truncated source files.
- Disable caching, MIME sniffing, third-party scripts, embedding, and object loads.
- Fetch only the fixed public CERT feed when requested; captures are not uploaded.

This is a trusted, single-user local application, without accounts or multi-user
authorization. Another process running as the same user may access the local API.
Do not reverse-proxy it onto a public interface. There is no enforcement endpoint.
No threat-intelligence match automatically modifies a firewall. The original IPS
is a separate Linux-only opt-in component.

## API map

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/api/session` | Version and local runtime mutation token |
| GET | `/api/health` | Local server health |
| GET | `/api/runs` | Available datasets |
| GET | `/api/runs/{id}` | Summary, devices, traffic histogram, and cases |
| GET | `/api/runs/{id}/source` | Original source bytes |
| GET | `/api/events?run_id=...&q=...&kind=...&offset=0&limit=100` | Paginated search |
| GET | `/api/events/{id}` | Normalized evidence |
| GET | `/api/events/{id}/packet` | Exact packet record in a standalone PCAP |
| GET | `/api/cases/{id}` | Case, evidence, notes, and audit history |
| PATCH | `/api/cases/{id}` | Status with expected version |
| POST | `/api/cases/{id}/notes` | Append analyst note |
| GET | `/api/cases/{id}/report?lang=en&format=html` | EN/PL HTML, Markdown, or JSON |
| POST | `/api/import?format=pcap&name=...&snapshot_id=...` | Analyze raw upload bytes |
| GET | `/api/intelligence` | Snapshot catalog |
| GET | `/api/intelligence/{id}?q=...` | Snapshot metadata and up to 200 matching domains |
| POST | `/api/intelligence/import?name=...` | Import raw indicator text/JSON |
| POST | `/api/intelligence/refresh-cert` | Explicitly fetch public warning list |
| GET | `/api/labs` | Synthetic lab catalog with packet counts and learning topics |
| POST | `/api/demo?scenario=office` | Idempotently open office, edge-cases, or traffic-attacks |

Run `python -m unittest discover -s tests -p "test_triage*.py"` to exercise parser failure cases, interpretation,
database persistence, optimistic conflicts, escaping, security boundaries, and
the real HTTP import-to-report lifecycle. `python tests/evaluate_triage.py --scenario all`
measures repeatable fixture coverage and end-to-end import latency; it does not
estimate real-world detection accuracy or production throughput.

## Rule version 1.1

TCP resets invalidate pending handshake state in both directions. A final RST/ACK
cannot establish a connection, and a later ACK cannot revive that pending state.
CNAME resolution rejects cycles and contradictory alias records, follows at most
eight aliases, and uses the shortest lifetime in the chain. Flattened Zeek DNS
answers conservatively use the shortest reported TTL; absent or incomplete TTL
metadata cannot support a timed connection correlation. Mixed sinkhole and other
addresses do not establish blocking without further evidence.

Wire DNS names retain service underscores and root queries; other label octets
are escaped so embedded dots cannot impersonate domain boundaries. JSON imports
and mutation bodies reject non-finite numbers, excessive nesting, and missing
required fields before persistence. Indicator dates cannot postdate snapshots.

The inbox displays skipped-packet coverage and pages findings in groups of 100.
Workspace and intelligence requests discard stale responses. Device summaries
index cases by source once, retain capture-time availability, and include external
actors with findings. Reports carry source coverage and attached/total evidence
counts. These changes leave saved older analyses intact because the rule version
is part of each analysis identity.

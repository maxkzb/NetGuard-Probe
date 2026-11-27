# Session triage: user, data path and trust boundary

User: an administrator or analyst reviewing their own SSH/Telnet honeypot.
Task: distinguish observed connection, rejected/accepted authentication and
submitted commands, then record an evidence-backed decision.

```mermaid
flowchart LR
  client[Real SSH client] -->|SSH over TCP| sensor[Reference SSH sensor OR official Cowrie]
  http[Ordinary HTTP client] --> normal[Separate HTTP control service]
  sensor -->|Exact JSONL records| log[(Local sensor log)]
  log -->|Complete lines, persistent checkpoint| collector[Collector: every second]
  collector -->|One transaction| db[(SQLite: raw events, hashes, sessions)]
  db --> rules[Explainable per-session rules]
  rules --> ui[Local browser: queue and evidence]
  ui --> notes[Analyst notes and status audit]
  ui --> export[EN/PL reports and exact JSONL export]
```

The reference sensor uses Paramiko's SSH server API. It does not call a shell,
subprocess, eval or exec for submitted commands. All responses are fixed emulated
text. It is bound to loopback only and labels its producer in every event.
Official Cowrie is an alternative producer, not an embedded copy of this sensor.
Its optional Docker configuration is pinned by image digest and denies external
network egress with an internal network. Only loopback SSH is published.

The GUI and collector require only Python's standard library. Paramiko is needed
only for the reference lab. The portable Windows build includes that dependency.
The UI assets are local; there are no external fonts, scripts or analytics.

## Collection and interpretation

- A source is identified by its canonical path. Sessions are namespaced by
  source, sensor name and Cowrie session ID, not merely by source IP.
- Cursor, file identity, pre-cursor byte anchor, raw event and session updates are
  committed transactionally. Reopening a source does not reread committed bytes.
- Partial trailing lines wait for completion. Invalid complete records advance
  the cursor with a rejection record containing offset, generation, reason and hash.
- File replacement, truncation and rewritten checkpoint bytes trigger a new
  generation. Rotation warnings explicitly describe the potential visibility gap.
- Raw event bytes are stored with SHA-256, byte offset, generation, original
  sensor time and collection time. Downloads verify the stored bytes first.
- Unknown session-scoped Cowrie event types remain in evidence. Non-session
  operational events are counted separately. Contradictory source identities
  within one session are rejected.
- Five rejected authentications in one session produce a medium-priority finding;
  one rejection stays low. Accepted authentication is medium, command input high.
  These are review priorities and observed behaviors, not malicious-intent labels.
- Analyst status versions change independently of newly collected evidence.
  Notes and decisions survive session updates. Reports read one consistent
  database snapshot and include original hashes and source coverage counters.

The source and session API is under `/api/honeypot`. It retains the existing
loopback binding, Host/Origin checks, runtime mutation token, escaped HTML,
parameterized SQL and bounded HTTP worker pool. Windows uses exclusive socket
binding; an occupied preferred port falls back to an OS-selected loopback port.
The chosen URL is printed and recorded in the local `server.json`.

## Constraints

Per-session rules miss distributed/cross-session password guessing. No global
network scan rule is inferred from a single SSH log. A missing close event does
not establish that a connection is still alive. Sensor clocks are not attested.
Submitted commands do not prove successful execution. Source access assumes a
trusted local user; raw records may include submitted credentials. The source
files and SQLite database are not a cryptographically signed forensic store.

The optional Docker bridge reads a bounded full snapshot and appends only its new
suffix locally, preserving exact bytes without creating false host-file rotations.
Its polling cost grows with log size; archive logs before the 20 MiB bridge bound.

## Protocol sources

- [Cowrie event schema](https://docs.cowrie.org/en/latest/OUTPUT.html)
- [Cowrie official image source](https://github.com/cowrie/cowrie)
- [Paramiko ServerInterface](https://docs.paramiko.org/en/stable/api/server.html)

The lab implementation, collector, rules and UI integration are NetGuard code.
Cowrie and Paramiko remain separate third-party projects with their own licenses.

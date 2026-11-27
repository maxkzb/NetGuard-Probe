# NetGuard 2.0 validation — 27 November 2026

Environment: Windows 11 x64, Python 3.12.10. This report separates application
regressions, real controlled SSH interactions and optional Cowrie integration.
No Internet honeypot deployment, live malware or production network was used.

## Application checks

`python -m unittest discover -s tests -p "test_triage*.py"`: **94 tests passed**.
The suite includes 28 new honeypot tests and 66 retained PCAP/Zeek/flow tests.
Coverage includes partial JSONL writes, checkpoint persistence, duplicate polls,
file replacement, truncate-and-regrow detection, pause/resume, rejected records,
operational events, session identity separation, authentication thresholds,
annotation preservation, report escaping/translation/coverage, original byte
hashes, altered evidence rejection, bounded export size, pagination and actual
HTTP source/import/session/note/status/export workflows.

An occupied-port regression found that Windows' default reusable sockets could
allow two HTTP servers to bind the same endpoint. The local server now uses
exclusive binding on Windows and chooses an OS-allocated free loopback port
when its preferred port is occupied. The test checks the alternative port and
the explicit `--strict-port` failure mode. Unauthorized requests with small
unread bodies also return a useful 403 without a premature Windows TCP reset.

Python compilation, JavaScript syntax checks and Compose configuration validation
passed. The Windows executable was built using PyInstaller 6.16.0 and successfully
completed the 15-session SSH laboratory. The executable embeds its Python runtime
and reference-lab dependencies; building it is separate from running it.
An additional packaged-runtime test removed Python from PATH and started the EXE
from an unrelated directory: all 50 SSH scenarios matched, and HTTP health,
dashboard HTML, JavaScript and CSS were served successfully.

## Real SSH/HTTP laboratory

Command:

```text
python -m lab.run --check --port 0 --data-dir data/measurement-01
```

The reference sensor and clients exchange real SSH protocol traffic over TCP.
The sensor writes its own events to a JSONL file; the independently running
collector reads that file every second. The evaluator observes the database
without manually polling the log. This is different from generating event rows
directly in a database or replaying a hand-authored packet fixture.

The five predefined scenarios were each run three times. Ground truth describes
observable behavior: connection only, one rejected login, six rejected logins,
accepted authentication, and three submitted commands after authentication.

| Measurement | Observed result |
| --- | ---: |
| SSH sessions | 15 |
| Correct expected outcomes | 15 / 15 |
| Medium/high-priority expected findings | 9 |
| Lower-priority controls | 6 |
| Unexpected medium/high-priority findings | 0 |
| Missing medium/high-priority findings | 0 |
| Median event-to-collection delay | 194.02 ms |
| Scenario/evaluation elapsed time (excluding setup and HTTP control) | 1.389 s |
| Separate ordinary HTTP control requests | 20 |

The raw machine-readable measurement is in
[`results/reference-ssh-metrics.json`](results/reference-ssh-metrics.json).
Reruns produce different ports, timestamps and timings. The sensor host key and
raw logs are private runtime data and are excluded from the source archive.

Within these declared lab labels the confusion matrix is TP=9, FP=0, TN=6, FN=0.
That is fixture coverage, **not evidence of 100% real-world detection accuracy**.
Accepted honeypot authentication is a review lead; it does not establish malicious
intent or production compromise. The 20 HTTP requests are outside the SSH sensor
and are not added to the classifier's true-negative count. The median delay is
measured using wall clocks on one host, not an attested detection-latency metric.

## Browser verification

An isolated GUI and data directory were used. Verified: all session outcomes,
filtering, original JSON with its hash and file offset, persisted analyst notes,
status/audit changes, report selection, session reports, and pausing/resuming the
collector. No browser console errors were observed. Screenshots were taken from
the actual interface. The accompanying MP4 is a captioned walkthrough of these
screenshots, not a continuous screen recording. Desktop layout was inspected;
no claim of narrow-screen verification is made.

## Official Cowrie: separate validation status

`lab/cowrie.compose.yml` pins the official Cowrie v3.1.8 image by digest. Its
registry metadata and Compose syntax were checked. The host's Docker Engine was
unavailable, so **the official container runtime was not locally exercised**.
The supplied script reports that condition explicitly and points to the working
reference lab. Unit tests verify the bridge's exact-byte append behavior.

The collector is implemented against the published Cowrie event schema. That
and the reference sensor test do not substitute for executing official Cowrie.
The image's packaged version and future runtime compatibility must be confirmed
on a host with a working Docker Engine before claiming that integration tested.

## Remaining boundaries

- Per-session thresholds miss distributed or cross-session credential guessing.
- A single SSH log does not provide visibility into all LAN/Wi-Fi/IoT traffic.
- Log rotation can leave unread records in replaced files outside coverage.
- The reference shell records input and returns fixed text; it does not execute
  host commands or demonstrate real malware behavior.
- No large-scale throughput, extended endurance, multi-user deployment, original
  Linux C++ probe runtime or privileged firewall validation is claimed here.
- New Windows/Linux and portable-build CI steps are configured; remote CI results
  are not claimed as part of this local run.

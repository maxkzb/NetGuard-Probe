# NetGuard-Probe

A C++17 Ethernet/IPv4 telemetry probe and Python hybrid intrusion prevention
engine for Linux. Directional five-tuple flow aggregation connects bounded packet
capture to explainable rules, optional Isolation Forest inference, SQLite audit
records, and explicitly enabled nftables enforcement.

This is an engineering portfolio implementation with reproducible fixtures and
tests. Production deployment requires environment-specific performance testing,
trusted telemetry transport, retention policy, baseline curation, and review of
the firewall policy. Validation on the authoring host is recorded in
`VALIDATION.md`; unexecuted Linux checks are not presented as passing.

## Architecture

```text
 DATA PLANE (C++17, Linux)
 Ethernet / VLAN / IPv4 / TCP / UDP / ICMP
                  |
 main: Sniffer -- bounded SafeQueue<ParsedPacket> -- Worker
   libpcap / AF_PACKET / classic PCAP                 |
                                           mutex-protected FlowTable
                                                    |
                          live: periodic Exporter / offline: final flush
                                                    |
                                     JSONL + HTTP POST /api/v1/flows
                                                    |
 CONTROL PLANE (Python 3.10+)                        v
 REST API --> schema validation --> per-source window aggregation
                                      |               |
                       Shannon entropy + rules   IsolationForest
                                      |          known-good baseline
                                      +-------+-------+
                                              |
                                  SQLite telemetry + incidents
                                              |
                                LinuxFirewallIPS (dry-run default)
                                              |
                          nft inet netguard: timed blackhole sets
                              input / forward hooks, timeout 600s
```

## Quick start on Ubuntu / WSL2 Ubuntu

Run these commands inside a Linux shell, in this repository. Windows Python can
run the engine, fixture generator, and Python tests, but AF_PACKET, network
namespaces, and nftables require Linux. A Winsock compatibility path also permits
building and running the C++ offline reader on Windows; use a C++17 toolchain and
link `ws2_32`. Live WSL2 visibility depends on its
virtual network configuration; capture the relevant Linux interface.

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake python3 python3-venv python3-pip curl iproute2 nftables
# Optional: sudo apt-get install -y libpcap-dev
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r engine-python/requirements.txt
make -C probe-cpp
python3 netlab/traffic_generator.py --out-pcap netlab/sample_attack.pcap
make -C probe-cpp test
python3 tests/test_pipeline.py
bash tests/e2e.sh
```

`python tests/e2e.py` performs the same subprocess-and-curl verification on Linux
or Windows (choose another executable with `--probe`). Set `NETGUARD_PROBE` to a
native executable path to enable the C++ integration case in Python tests on
Windows. The Linux build and privileged networking checks still require Linux.

The PCAP fixture has 338 Ethernet frames spanning 3.37 seconds: a normal TLS-shaped
TCP session (client `192.168.10.25`, 23 frames including a server SYN-ACK),
250 SYN packets from `203.0.113.66`, and 65 probes to ports 20 through 84 from
`198.51.100.99`. The synthetic TLS application records illustrate telemetry,
not a cryptographically valid TLS session. No packets are transmitted by the
generator. The expected result is exactly `TCP_SYN_FLOOD` and `RECON_PORT_SCAN`.

Run the services manually in two terminals:

```bash
python3 engine-python/app.py --host 127.0.0.1 --port 8000 --db netguard.db
```

```bash
./probe-cpp/netguard-probe --pcap netlab/sample_attack.pcap --out-json flows.jsonl
curl -fsS http://127.0.0.1:8000/api/v1/incidents
curl -fsS http://127.0.0.1:8000/api/v1/health
```

Use a fresh database when checking the exact incident count. Every accepted
submission creates new telemetry and incidents; replay is intentionally not
deduplicated. `tests/e2e.sh` owns a temporary database and removes it at exit.
Port 8000 must be free before running that script.

An alternative build is:

```bash
cmake -S probe-cpp -B build
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

## Capture and flow semantics

```bash
sudo ./probe-cpp/netguard-probe --interface eth0 --host 127.0.0.1 --port 8000 --window 10 --out-json live.jsonl
```

CLI aliases: `-i/--interface`, `-r/--pcap`, `-o/--out-json`, `-H/--host`,
`-p/--port`, `-w/--window`. Choose exactly one capture source. Hosts are numeric
IPv4 addresses, avoiding unbounded DNS lookup. Output is append-only JSON Lines;
each line contains one complete window. Live capture needs root or `CAP_NET_RAW`;
offline reading needs neither.

The queue holds 65,536 decoded packets and drops new arrivals at capacity. The
flow table caps active keys at 100,000 per window. Shutdown drains the queue,
joins the worker and exporter, and flushes remaining flows. Queue overflow, flow
overflow, or export failure yields exit status 2; capture/configuration errors
yield 1. Logs report accepted, invalid, queue-dropped, and flow-dropped packets.
Kernel/libpcap capture losses are not included in these application counters.

Flows are directional `(src_ip, dst_ip, src_port, dst_port, protocol)` keys.
TCP flag counters count packets carrying each flag, rather than flag transitions.
ICMP uses zero ports. Bytes include Ethernet headers and VLAN tags through the
IPv4 total length; Ethernet padding and FCS are excluded. Payload bytes exclude
IP and transport headers. Duration is last minus first capture timestamp.
Truncated frames, invalid header lengths, unsupported protocols, and all IPv4
fragments are rejected. IPv6, IP reassembly, checksum verification, and tunnels
are outside this decoder's supported scope. At most two VLAN tags are accepted.

The fallback reads classic PCAP 2.4 Ethernet files in either byte order, with
microsecond or nanosecond timestamps. It bounds packet allocations to 16 MiB and
rejects structural truncation; PCAPNG requires libpcap. Header availability selects
the libpcap path with `__has_include`; both build systems verify its link library
and define `NETGUARD_NO_PCAP` when it cannot be linked.

Offline mode uses one window over the whole file, with a minimum duration of
1 ms. Live windows reflect worker processing time, not strict event-time buckets;
queue backlog can shift packets across boundaries. Threshold sensitivity depends
on window size. SYN/ACK ratios are measured per source across directional flows
and are heuristic; they do not reconstruct bidirectional TCP sessions.

## Detection and model lifecycle

| Incident | Condition per source and window |
| --- | --- |
| `TCP_SYN_FLOOD` | SYN >= 80 and SYN / max(ACK, 1) >= 4 |
| `RECON_PORT_SCAN` | >= 20 unique destination ports and packet-weighted Shannon entropy >= 3.8 bits |
| `UDP_VOLUMETRIC_FLOOD` | UDP Ethernet bytes * 8 / seconds >= 5,000,000 bits/s |
| `ML_FLOW_ANOMALY` | Trained IsolationForest predicts -1, with no deterministic finding |

Features are packet rate, byte rate, SYN/ACK ratio, distinct destination ports,
port entropy, and UDP Mbps. Models use 150 estimators, fixed seed 42, and
contamination 0.01. Rules can emit multiple findings for a source; ML runs only
when rules have not explained it.

The engine never self-trains on untrusted incoming telemetry. Provide a JSON
array of validated known-good windows via `--baseline baseline.json`; at least
32 source-window observations are required. Each window uses the same schema as
the POST API. Baseline selection and labels are operator responsibilities. A
missing scikit-learn installation disables ML training safely; rules remain
active. Without `--baseline`, health reports `ml_trained: false`. The test suite
trains a separate model on known-good fixture-derived observations to exercise
the inference path. Model persistence, drift management, and automatic retraining
are intentionally left to deployment policy.

## REST API and persistence

`POST /api/v1/flows` accepts a JSON object with positive finite
`window_seconds` (maximum 86400) and `flows` (maximum 100000). Flow objects carry
`src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `packets`, `bytes`,
`payload_bytes`, `syn`, `ack`, `rst`, `fin`, `psh`, `min_ttl`, `max_ttl`, and
`duration_us`. Addresses are IPv4 strings; other fields are bounded nonnegative
integers. A successful POST returns accepted flow and incident counts.

`GET /api/v1/incidents` returns the latest 100 incidents, newest first.
`GET /api/v1/health` returns readiness, dry-run mode, and ML training state.
SQLite stores windows and findings with UTC timestamps using parameterized SQL,
WAL journaling, and synchronized access across HTTP threads. Request bodies are
limited to 16 MiB, with a five-second socket timeout and at most 16 concurrent
HTTP worker threads (excess connections are closed). The native exporter uses
one two-second deadline covering connect, send, and response status reads.

The API trusts its local sender. It has no authentication or TLS and must remain
on loopback, or behind an authenticated TLS gateway with request/concurrency
limits. Do not expose it directly to untrusted networks. Keep the engine
unprivileged in dry-run mode. SQLite retention and rotation must be managed by
the operator; the repository does not automatically delete audit records.

HTTP delivery is best-effort. Flushing removes flows from memory; failed sends
are logged and cause a nonzero probe exit. Configure JSONL output for recovery.
There are no automatic retries, avoiding accidental duplicate enforcement; a
durable spool, acknowledgements, and idempotent ingestion are needed for stronger
delivery guarantees. SQLite window and incident writes are individually committed;
they are not an atomic ingestion transaction across the whole request.

## nftables enforcement and isolated lab

Dry-run is the default and never calls nftables. Enforce only in an authorized,
isolated environment:

```bash
sudo .venv/bin/python engine-python/app.py --enforce-nftables --db netguard.db
```

The engine creates `table inet netguard`, IPv4 `blackhole` and IPv6 `blackhole6`
sets with a 600-second timeout, and input/forward drop hooks. An existing table
causes startup failure so an unknown policy is never overwritten. Elements are
added with a 600-second timeout; do not rely on repeated adds extending an active
ban on every kernel version. See the [nftables timeout documentation](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts).
IP validation precedes command creation;
subprocesses use argument arrays and nft stdin without a shell. Loopback and
unspecified addresses are protected. The telemetry decoder itself is IPv4-only.
Review allowlists for your management addresses before enabling enforcement.
An enforcement failure is logged while the incident remains in SQLite.

```bash
sudo nft list table inet netguard
# Explicit cleanup after stopping the enforcing engine:
sudo nft delete table inet netguard
sudo bash netlab/setup_topology.sh
sudo ip netns exec ns_router ./probe-cpp/netguard-probe --interface ng-r1
# Stop the probe and namespace processes before teardown:
sudo bash netlab/teardown_topology.sh
```

```text
ns_attacker                  ns_router                    ns_victim
10.10.1.2/24 -- ng-a <-> ng-r1 10.10.1.1/24
                             10.10.2.1/24 ng-r2 <-> ng-v -- 10.10.2.2/24
                             IPv4 forwarding enabled
```

The generator writes documentation-address fixtures and does not inject traffic
into this lab. The API must be reachable from the probe's namespace: for a lab
run, start the engine in `ns_router` as well, or configure a reachable endpoint.
Setup refuses preexisting namespace/interface names and rolls back resources on
failure. Teardown refuses namespaces containing running processes. Forwarding is
enabled only inside `ns_router`.

## Verification and repository publishing

Python tests verify independent Scapy PCAP decoding, exactly two expected
incidents, absence of alerts for the normal source, boundary thresholds,
entropy, invalid inputs, dry-run/allowlist safety, SQLite persistence, ML
training/fallback, and HTTP round trips. A separate Linux-only test invokes the
real C++ binary against the API. C++ tests exercise length checks, VLAN, UDP,
ICMP, fragments, timestamps, and concurrent queue draining. Linux CI tests
libpcap and fallback builds, Make, CMake, and the full curl-based pipeline.

```bash
git remote add origin https://github.com/maxkzb/NetGuard-Probe.git
git push -u origin HEAD
```

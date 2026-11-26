# Triage validation — 26 November 2026

Environment: Windows, Python 3.12.10, Node.js 24 for JavaScript syntax checking.
The graphical application itself uses Python's standard library and local browser
assets; it does not depend on the legacy probe's compiler or ML packages.

## Completed

- `python -m unittest discover -s tests -p "test_triage*.py"`: **66 tests passed**, no skips. Includes a real
  HTTP import -> analysis -> annotation -> status update -> Polish report flow.
- Original `.venv` pipeline suite: **10 passed, 1 skipped**. The skipped case
  requires a runnable C++ probe binary. Original detector, database, firewall,
  fixture generator, and probe implementation were preserved.
- Python source compilation and `node --check triage/web/app.js`: passed.
- Three-lab evaluation: **1,779 source packets, 1,778 decoded events, all 15 expected
  findings, zero missing or unexpected findings**. The advanced lab's single
  valid ARP frame is deliberately skipped and disclosed. No findings for the
  normal workstation negative examples. Five fresh imports per lab were measured.
  Local medians: office 22.14 ms, advanced 62.82 ms, traffic 20.49 ms.
  See `tests/evaluate_triage.py --scenario all` for
  reproducible, machine-specific timings. Fixture coverage is not a claim of
  real-world precision/recall or production throughput.
- Fetched the fixed public CERT domain feed successfully; observed 127389 domain
  entries in that retrieval. Feed contents and counts change over time.
- Browser verification covered the inbox and evidence inspector, original hex
  bytes, persistent notes, status audit history, PCAP upload and duplicate
  preservation, device views, benign-device evidence, DNS filters, intelligence
  snapshot provenance, report language selection, and generated Polish HTML.
- Inspected the desktop layout and saved a full-page screenshot. The browser
  viewport override did not change the observed width, so narrow-screen visual
  verification was not established. Responsive CSS is included.

## Version 1.1 audit

The first 14 targeted regression cases failed against the previous code
(11 assertion failures and three errors). They exposed reset handshakes being
accepted, valid service/root DNS evidence being rejected, ambiguous sinkhole
interpretation, invalid CNAME paths, malformed JSON reaching incorrect HTTP
responses, and inconsistent indicator dates. Those cases now pass alongside the
original suite. Additional regressions cover flattened Zeek TTLs and TXT records,
mixed-answer Polish reports, lab selection, and analysis version preservation.

- TCP RST/ACK cannot complete or revive a pending handshake.
- Service/root DNS names survive ingestion; escaped label octets cannot create
  false hostname boundaries. CNAME cycles and contradictory owners do not resolve.
- Mixed sinkhole/ordinary answers remain DNS-only absent follow-on connections.
- JSON NaN/infinity, missing fields, fractional counters, and inconsistent
  snapshots are rejected before storage. Feed timeouts produce a useful HTTP 502.
- A deterministic 1,000-case byte-mutation/truncation exercise produced only valid
  parsed DNS objects or controlled ValueError rejections; no unexpected exception.
  This bounded exercise is not comprehensive fuzzing.
- Scapy independently decoded all three exported PCAPs and checked all 1,778
  IPv4 header checksums and each TCP checksum. It also confirmed valid ARP,
  service-discovery DNS, and the root query in the advanced fixture.
- Browser QA on isolated port 8767 covered the catalog, all labs, advanced case
  outcomes, retrospective context, notes/status, Polish report including coverage,
  public actor inventory, and 120 findings paged as 100 + 20. A filter applied on
  the second page correctly returns the matching final host. No browser console
  errors were observed. Synthetic QA data was separate from the user's workspace.
- An upgrade regression verifies old rule-1.0 analyses and notes survive a fresh
  rule-1.1 analysis. The original office PCAP hash remains unchanged.
- CI now discovers all triage test modules and evaluates all three labs.

No finite test suite proves absence of bugs. No new real-world accuracy, Linux
runtime, privileged enforcement, narrow-screen, or remote CI result is claimed.

The source file hash for the bundled demo is:

```text
d77284084e021c6b5b61e5a8eb1193eb35474ca2ff468a5cd33e3cb3b87bbe3f
```

## Remaining boundaries

The newly added Windows/Linux Python CI matrix has not been remotely executed
as part of this local change. No GitHub push or deployment was performed.

The original C++ link/run, Linux live capture, privileged namespace operations,
and nftables enforcement are outside the completed GUI validation. The earlier
host restrictions are documented in the root `VALIDATION.md`. The Triage GUI
does not expose live capture or enforcement controls.

The demo, sample reports, and screenshots contain synthetic data only. Personal
captures, runtime databases, and analyst notes are excluded from source control.

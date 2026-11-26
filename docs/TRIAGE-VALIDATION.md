# Triage validation — 26 November 2026

Environment: Windows, Python 3.12.10, Node.js 24 for JavaScript syntax checking.
The graphical application itself uses Python's standard library and local browser
assets; it does not depend on the legacy probe's compiler or ML packages.

## Completed

- `python tests/test_triage.py`: **38 tests passed**, no skips. Includes a real
  HTTP import -> analysis -> annotation -> status update -> Polish report flow.
- Original `.venv` pipeline suite: **10 passed, 1 skipped**. The skipped case
  requires a runnable C++ probe binary. Original detector, database, firewall,
  fixture generator, and probe implementation were preserved.
- Python source compilation and `node --check triage/web/app.js`: passed.
- Demo evaluation: **291 packets, eight devices, four expected findings, zero
  unexpected findings**, with no findings for the two normal workstations.
  Five independent imports were measured. See `tests/evaluate_triage.py` for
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

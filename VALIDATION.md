# Validation on the authoring workstation

Date: 2026-11-20 (Europe/Warsaw). Host: Windows, Python 3.12.10.

## Completed checks

- Created a project-local `.venv` and installed NumPy, scikit-learn, and Scapy.
- Generated `netlab/sample_attack.pcap`: 338 Ethernet frames, independently read
  with Scapy.
- Ran `python tests/test_pipeline.py`: 11 cases, 10 passed, one explicitly
  skipped because no runnable Linux probe binary was available. The passing
  cases include IsolationForest training/inference and missing-dependency
  fallback, entropy, threshold boundaries, normal-host behavior, SQLite,
  firewall dry-run/validation, schema validation, and HTTP integration.
- Started `engine-python/app.py --port 8000` as a separate process with a fresh
  temporary database. Submitted independently Scapy-decoded PCAP telemetry and
  queried the real API using `curl.exe`. It returned exactly two incidents:
  `203.0.113.66 / TCP_SYN_FLOOD` and
  `198.51.100.99 / RECON_PORT_SCAN`. Stopped the server and removed the temporary
  database. This checks the Python control plane, not C++ end-to-end execution.
- Compiled the C++ probe and decoder tests to Windows object files using
  Clang 23 with C++17, `-Wall -Wextra -Wpedantic -Werror`: zero diagnostics.
- Cross-compiled the C++ probe to x86_64 Linux/musl object files, both with
  fallback capture and with real libpcap 1.10.5 public headers, using the same
  warning flags: zero diagnostics. Cross-compiled decoder tests as well.
- Python source compilation completed successfully.

## Environment limitations

`wsl --list --verbose` and `wsl --status` returned `WSL/E_ACCESSDENIED`.
The Docker Linux engine was unavailable. Windows App Control blocked the
native linker (`ld.lld.exe`, error `0x11C7`). Zig runtime/library compilation
also failed in this restricted environment. These host restrictions were not
worked around.

Consequently, linking a runnable probe, executing C++ decoder tests, running
`make`/CMake on Linux, the complete C++ PCAP -> API pipeline, live AF_PACKET
capture, and privileged namespace/nftables behavior remain unverified here.
The repository includes Make/CMake builds, Linux CI for both capture backends,
and `tests/e2e.sh` / `tests/e2e.py` to perform those checks in a suitable host.

The project must not be represented as having passed all requested Linux
production validation until those checks run successfully.

# Five-minute investigation demonstration

Prepare by running `python run_triage.py --open-browser`. Start on the simulated
municipal-office dataset. It contains 291 Ethernet frames, eight private-address
devices, three simulated domain indicators, and four expected findings. All
`.test` domains are local simulation data, not entries attributed to CERT Polska.

1. Open the high-priority case for `10.24.1.23`. Explain the distinction between
   observed communication with a DNS-resolved address and proof of infection.
   Open its DNS answer, inspect TTL and answer owner, and inspect the matching
   SYN, SYN-ACK, and final ACK. Download one evidence packet and open it in
   Wireshark if installed.
2. Open `10.24.1.41`. Its answer points to an explicitly configured sinkhole.
   Explain why a blocked lookup calls for a different conclusion than an
   established connection to a non-sinkhole answer.
3. Open `10.24.1.18`. A DNS query receives NXDOMAIN. State what remains unknown
   about subsequent activity outside this capture.
4. Open `10.24.1.52`. Show the 25 destination ports and explain the entropy rule,
   the fixed analysis window, and the possibility of an authorized scanner.
5. Add a note recording facts and uncertainty, set a status, and inspect the
   audit history. Export an English or Polish incident report. Show its source
   hash, rule version, and retained intelligence context.

Open the device view for the normal IT or records workstation. Both participate
in ordinary simulated HTTPS traffic and have no findings. Explain that these
negative examples test only these scenarios, not general real-world accuracy.

Technical discussion topics to prepare:

- Packet bounds, DNS compression cycles, VLAN parsing, and malformed PCAP records.
- DNS TTLs, CNAME scope, NAT, shared hosting, encrypted DNS, and asymmetric capture.
- Fact versus inference in an analyst-facing security product.
- Immutable snapshots, retrospective intelligence, and deterministic run identity.
- Transaction boundaries, artifact hashes, status conflicts, and bounded HTTP work.
- The role of a packet sensor versus an analyst's investigation workflow.

Be candid about unsupported protocols and unexecuted Linux C++ checks. Describe
the actual evidence and tests you ran; do not present this portfolio application
as a national-scale operational deployment or a NASK-endorsed product.

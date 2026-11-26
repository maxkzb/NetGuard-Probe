# Investigation labs

Open the local app and click **Demo lab**. Each scenario is deterministic,
simulated, and analyzed offline. Opening it again preserves its case notes.
No packets are transmitted. Findings describe observable evidence; they are not
confirmed infections. The domains use `.test` and addresses include documentation
ranges. This is an independent portfolio project with no NASK endorsement.

| Lab | Source packets | Decoded events | Expected findings |
| --- | ---: | ---: | ---: |
| Municipal office | 291 | 291 | 4 |
| Evidence under uncertainty | 1,150 | 1,149 | 9 |
| Flood and reconnaissance | 338 | 338 | 2 |

## Municipal office

Follow `10.24.1.23` from a listed-domain lookup to a completed TCP handshake.
Compare the configured sinkhole response on `.41`, DNS-only evidence on `.18`,
and port probing on `.52`. The normal workstations `.12` and `.16` produce no
findings. Explain why a connection to a resolved address does not establish the
requested hostname, user, process, application action, or infection.

## Evidence under uncertainty

Capture time: 21 October 2026, beginning at 09:00 UTC. Intelligence snapshot:
22 October 2026 at 08:00 UTC; individual addition dates determine retrospective
matches. Source packet #1,150 is valid ARP, outside this decoder's scope. The
coverage warning is deliberate and must appear in the inbox and reports.

| Source device | Situation | Expected result | Analyst exercise |
| --- | --- | --- | --- |
| 10.24.2.21 | DNS TTL 2 seconds; connection 10 seconds later | DNS only | Find the later TCP evidence manually and explain why it was not correlated. |
| 10.24.2.22 | DNS answer followed by a SYN only | Attempt observed | Explain missing handshake visibility without claiming blocking. |
| 10.24.2.23 | SYN, SYN-ACK, RST/ACK, then ACK | Attempt observed | Show why a reset and later ACK cannot prove successful establishment. |
| 10.24.2.24 | CNAME TTL 20 seconds, address TTL 300 seconds | Connection observed | Calculate the effective TTL and verify all three handshake packets. |
| 10.24.2.25 | CNAME TTL 1 second, connection 5 seconds later | DNS only | Explain why the address's longer TTL does not extend the alias. |
| 10.24.2.26 | Indicator added on 22 October, after capture | Connection observed; retrospective | Separate event time, indicator addition time, and snapshot retrieval time. |
| 10.24.2.27 | Both configured sinkhole and ordinary addresses | DNS only | Explain why the response does not establish successful blocking. |
| 10.24.2.28 | Listed and ordinary domains resolve to one address | Connection observed | Document hostname attribution uncertainty; request proxy or endpoint evidence. |
| 10.24.2.52 | Authorized scanner contacts 24 ports | Port probing | Verify authorization and dismiss the finding with a defensible note. |

The backup and update workstations `.12` and `.16` each generate 90 routine
HTTPS sessions. They should produce no findings. Root DNS and
`_ldap._tcp.office.test` service discovery are retained as valid observations.

Try writing a Polish report for the retrospective case and an English report for
the shared-hosting case. Record both the evidence and the unanswered questions.
Use packet downloads to inspect the same source in Wireshark. Avoid turning
synthetic lab coverage into an accuracy claim on your CV.

## Flood and reconnaissance

This reuses the original `netlab/sample_attack.pcap` unchanged (14 November 2023).
Expected findings: SYN activity from `203.0.113.66`, and port probing from
`198.51.100.99`. The normal HTTPS client is `192.168.10.25`. Explain the effect of
asymmetric capture on a SYN/ACK ratio and check service impact before proposing
rate limiting. Authorized scanners can produce the same probing pattern.

## Portable data and reproducible checks

```bash
python -m triage.demo --export training-labs
python -m unittest discover -s tests -p "test_triage*.py"
python tests/evaluate_triage.py --scenario all
```

The export directory contains each PCAP, its exact indicator JSON, and a manifest
with source hashes. Import that indicator snapshot before importing its PCAP to
reproduce the same domain interpretation. Importing a PCAP manually does not
attach the lab's illustrative device names. The synthetic 120-finding dataset
used for GUI pagination QA is separate from these distributed training labs.

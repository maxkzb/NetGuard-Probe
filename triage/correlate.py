"""Evidence-based correlation; findings describe observations, not infection verdicts."""
import hashlib
import ipaddress
import math
from bisect import bisect_left
from collections import Counter, defaultdict

from .intelligence import epoch, match_domain

RULE_VERSION = 'triage-rules/1.1'
INTERNAL_NETWORKS = tuple(ipaddress.ip_network(value) for value in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'))


def _internal(ip):
    address = ipaddress.ip_address(ip)
    return any(address.version == network.version and address in network for network in INTERNAL_NETWORKS)


def connection_evidence(events):
    """Only a complete observed handshake, or explicit Zeek state, establishes TCP."""
    pending, synacks, connections = {}, {}, []
    for event in events:
        if event['kind'] == 'connection':
            state = event.get('conn_state', '')
            if event['protocol'] == 'TCP':
                connections.append(dict(src=event['src_ip'], dst=event['dst_ip'], port=event['dst_port'],
                    time=epoch(event['timestamp']), established=state in ('SF', 'S1', 'S2', 'S3'),
                    evidence=[event['id']], basis='Zeek connection state: ' + (state or 'unknown')))
            continue
        if event['kind'] != 'packet' or event['protocol'] != 'TCP':
            continue
        key = (event['src_ip'], event['dst_ip'], event['src_port'], event['dst_port'])
        reverse = (key[1], key[0], key[3], key[2])
        flags, now = event.get('tcp_flags', 0), epoch(event['timestamp'])
        if flags & 4:
            # A reset terminates both directions of a pending handshake.
            for candidate in (key, reverse):
                pending.pop(candidate, None)
                synacks.pop(candidate, None)
            continue
        if flags & 2 and not flags & 16:
            pending[key] = event
            synacks.pop(key, None)
            connections.append(dict(src=key[0], dst=key[1], port=key[3], time=now,
                                    established=False, evidence=[event['id']], basis='TCP SYN observed'))
        elif flags & 0x12 == 0x12 and reverse in pending:
            syn = pending[reverse]
            if now - epoch(syn['timestamp']) <= 120 and event['ack_number'] == (syn['seq'] + 1) % 2**32:
                synacks[reverse] = event
        elif flags & 16 and not flags & 2 and key in synacks:
            syn, synack = pending[key], synacks[key]
            if (now - epoch(syn['timestamp']) <= 120 and event['ack_number'] == (synack['seq'] + 1) % 2**32
                    and event['seq'] == (syn['seq'] + 1) % 2**32):
                connections.append(dict(src=key[0], dst=key[1], port=key[3], time=epoch(syn['timestamp']),
                    established=True, evidence=[syn['id'], synack['id'], event['id']],
                    basis='Observed SYN, matching SYN-ACK, and final ACK'))
                del synacks[key]
    return connections


def resolved_addresses(dns):
    """Follow answer-owner/CNAME relationships and use the shortest TTL in each path."""
    owner, minimum_ttl, visited = dns['domain'], 2**32 - 1, set()
    records = dns['answers']
    for _ in range(9):
        if owner in visited:
            return []
        visited.add(owner)
        aliases = [r for r in records if r['name'] == owner and r['type'] == 5]
        addresses = [r for r in records if r['name'] == owner and r['type'] in (1, 28)]
        if not aliases:
            return [(r['value'], min(r['ttl'], minimum_ttl)) for r in addresses]
        if addresses or len({r['value'] for r in aliases}) != 1:
            return []
        minimum_ttl = min(minimum_ttl, *(r['ttl'] for r in aliases))
        owner = aliases[0]['value']
    return []


def _case(key, title, category, severity, outcome, actor, domain, events, explanation, recommendation):
    identifiers = list(dict.fromkeys(e['id'] for e in events))
    return dict(id=hashlib.sha256(key.encode()).hexdigest()[:20], title=title, category=category,
                severity=severity, outcome=outcome, src_ip=actor, domain=domain,
                timestamp_known=all(e.get('timestamp_known', True) for e in events),
                first_seen=min(e['timestamp'] for e in events), last_seen=max(e['timestamp'] for e in events),
                evidence_ids=identifiers[:500], evidence_count=len(identifiers), explanation=explanation,
                recommendation=recommendation, rule_version=RULE_VERSION, status='open', version=1)


def analyze(events, snapshot, run_id):
    lookup = {e['id']: e for e in events}
    indicators = {d['domain']: d for d in snapshot['domains']}
    connections = connection_evidence(events)
    connection_index = defaultdict(list)
    established_index = defaultdict(list)
    for connection in connections:
        connection_index[(connection['src'], connection['dst'])].append(connection)
        if connection['established']:
            established_index[(connection['src'], connection['dst'])].append(connection)
    def indexed(groups):
        result = {}
        for key, values in groups.items():
            values.sort(key=lambda c: c['time'])
            result[key] = ([c['time'] for c in values], values)
        return result
    connection_index, established_index = indexed(connection_index), indexed(established_index)
    grouped, findings = defaultdict(list), []
    for event in events:
        if event['kind'] == 'dns' and match_domain(event['domain'], indicators):
            grouped[(event['actor_ip'], event['domain'])].append(event)
    for (actor, domain), group in grouped.items():
        matches, blocked, blocked_event, other_answers = [], False, None, set()
        for event in group:
            dns = event['dns']
            if (not dns['response'] or dns['rcode'] != 0 or dns.get('truncated')
                    or dns.get('opcode', 0) != 0 or dns.get('qclass', 1) != 1):
                continue
            for address, ttl in resolved_addresses(dns):
                if address in snapshot.get('sinkhole_ips', []):
                    blocked = True
                    blocked_event = event
                    continue
                begin = epoch(event['timestamp'])
                other_answers.add(address)
                if ttl <= 0:
                    continue
                end = begin + min(ttl, 86400)
                for index in (established_index, connection_index):
                    times, candidates = index.get((actor, address), ([], []))
                    position = bisect_left(times, begin)
                    if position < len(times) and times[position] <= end:
                        matches.append(dict(candidates[position], dns_id=event['id']))
        established = next((c for c in matches if c['established']), None)
        attempted = matches[0] if matches else None
        chosen = established or attempted
        if established:
            outcome, severity = 'established', 'high'
            title = 'Connection to an address resolved for a listed domain'
            explanation = ('A matching DNS answer was followed within its TTL by an established TCP connection. '
                           'The destination address is correlated with the domain; shared hosting means this does not prove the requested hostname or infection.')
        elif attempted:
            outcome, severity = 'attempted', 'medium'
            title = 'Connection attempt after a listed-domain lookup'
            explanation = 'A connection attempt to a matching DNS answer was observed within its TTL. A complete TCP handshake was not observed.'
        elif blocked and not other_answers:
            outcome, severity = 'blocked', 'low'
            title = 'Listed-domain lookup returned a configured sinkhole'
            explanation = ('The DNS answer contains an address explicitly identified as a sinkhole in this intelligence snapshot. '
                           'No connection to a non-sinkhole answer was correlated. This finding is consistent with DNS blocking; coverage may be incomplete.')
        else:
            outcome, severity = 'dns_only', 'low'
            title = 'Listed-domain lookup with limited follow-on evidence'
            explanation = ('The capture contains a matching DNS lookup. No related connection was correlated within the available DNS TTL and capture visibility. '
                           'A lookup alone does not establish access or compromise.')
            if blocked and other_answers:
                explanation = ('DNS evidence includes both configured sinkhole and other addresses. Blocking cannot be established from this mixed response context. '
                               'No follow-on connection was correlated within the available visibility.')
        extra = ([lookup[chosen['dns_id']]] + [lookup[i] for i in chosen['evidence']]) if chosen else ([blocked_event] if blocked_event else [])
        evidence = group[:490] + extra
        finding = _case(f'{run_id}:{actor}:{domain}', title, 'LISTED_DOMAIN', severity, outcome, actor, domain,
            evidence, explanation, 'Review endpoint and proxy logs, establish the user or process involved, and verify the scope before deciding on containment.')
        indicator = match_domain(domain, indicators)
        known_at = indicator.get('added_at') or snapshot['fetched_at']
        finding.update(indicator=indicator['domain'], snapshot_id=snapshot['id'],
                       mixed_sinkhole_answers=bool(blocked and other_answers),
                       evidence_count=len({e['id'] for e in group + extra}),
                       first_seen=min(e['timestamp'] for e in group + extra),
                       last_seen=max(e['timestamp'] for e in group + extra),
                       intel_source=snapshot['source'], intelligence_known_at=known_at,
                       retrospective=epoch(known_at) > epoch(finding['first_seen']),
                       connection_basis=chosen['basis'] if chosen else 'DNS evidence only',
                       destination=chosen['dst'] if chosen else '')
        findings.append(finding)

    # Analyze packet captures in 60-second event-time buckets; preserve original flow windows.
    windows = defaultdict(list)
    ack_counts = Counter((e['src_ip'], int(epoch(e['timestamp']) // 60)) for e in events
                         if e['kind'] == 'packet' and e['protocol'] == 'TCP' and e.get('tcp_flags', 0) & 16)
    for event in events:
        if event['protocol'] != 'TCP':
            continue
        if event['kind'] == 'packet' and event.get('tcp_flags', 0) & 2 and not event.get('tcp_flags', 0) & 16:
            windows[(event['src_ip'], int(epoch(event['timestamp']) // 60), 'packet')].append(event)
        elif event['kind'] == 'flow':
            windows[(event['src_ip'], event['window_index'], 'flow')].append(event)
    for (actor, bucket, mode), group in windows.items():
        ports = Counter()
        syn, ack = 0, 0
        for event in group:
            if mode != 'flow' or (event['flow'].get('syn', 0) > 0 and event['flow'].get('ack', 0) == 0):
                ports[event['dst_port']] += event['packets']
            syn += event.get('flow', {}).get('syn', 0) if mode == 'flow' else bool(event.get('tcp_flags', 0) & 2)
            ack += event.get('flow', {}).get('ack', 0) if mode == 'flow' else bool(event.get('tcp_flags', 0) & 16)
        total = sum(ports.values())
        entropy = -sum(n / total * math.log2(n / total) for n in ports.values()) if total else 0
        if len(ports) >= 20 and entropy >= 3.8:
            finding = _case(f'{run_id}:{actor}:scan:{bucket}', 'Broad TCP destination-port probing',
                'RECON_PORT_SCAN', 'medium', 'scan', actor, '', group,
                f'{len(ports)} destination ports and {entropy:.2f} bits of port entropy were observed in one analysis window. '
                'Authorized vulnerability scanners can produce the same pattern.',
                'Check asset ownership and the authorized scanning schedule; investigate unexpected sources.')
            finding.update(metrics=dict(unique_ports=len(ports), entropy=entropy, window='60 seconds' if mode == 'packet' else 'Original flow window'))
            findings.append(finding)
        if syn >= 80 and syn / max(ack, 1) >= 4:
            finding = _case(f'{run_id}:{actor}:syn:{bucket}', 'High-volume TCP SYN activity',
                'TCP_SYN_FLOOD', 'high', 'syn_flood', actor, '', group,
                f'{syn} SYN flags and {ack} ACK flags were counted in the source window. Packet-capture ACK counts are evaluated across all source TCP packets.',
                'Confirm service impact and capture coverage; validate asymmetric routing before considering rate limiting.')
            if mode == 'packet':
                all_acks = ack_counts[(actor, bucket)]
                if syn / max(all_acks, 1) < 4:
                    continue
                finding['explanation'] = f'{syn} SYN flags and {all_acks} ACK flags were observed in a 60-second source window; SYN/max(ACK,1) ≥ 4. Capture asymmetry can affect this heuristic.'
            findings.append(finding)
    findings.sort(key=lambda c: ({'high': 0, 'medium': 1, 'low': 2}[c['severity']], c['first_seen']))
    return findings


def summarize(events, findings):
    devices = {}
    addresses = {ip for e in events for ip in (e['src_ip'], e['dst_ip'])}
    internal = {ip for ip in addresses if _internal(ip)}
    selected = (internal or {e['src_ip'] for e in events}) | {c['src_ip'] for c in findings}
    for event in events:
        for address in {event['src_ip'], event['dst_ip']} & selected:
            d = devices.setdefault(address, dict(ip=address, events=0, bytes=0, domains=set(), peers=set(),
                                                  timestamp_known=True, first_seen=event['timestamp'], last_seen=event['timestamp']))
            d['events'] += 1
            d['bytes'] += event['bytes']
            d['last_seen'] = event['timestamp']
            d['timestamp_known'] = d['timestamp_known'] and event.get('timestamp_known', True)
            d['peers'].add(event['dst_ip'] if address == event['src_ip'] else event['src_ip'])
            if event['domain']:
                d['domains'].add(event['domain'])
    case_index = defaultdict(list)
    for finding in findings:
        case_index[finding['src_ip']].append(finding['id'])
    for d in devices.values():
        d['domains'], d['peers'] = sorted(d['domains']), sorted(d['peers'])
        d['case_ids'] = case_index[d['ip']]
    start, end = epoch(events[0]['timestamp']), epoch(events[-1]['timestamp'])
    bins = [dict(time=start + max(end - start, 1) * i / 32, events=0, bytes=0) for i in range(32)]
    for event in events:
        index = min(31, int((epoch(event['timestamp']) - start) / max(end - start, 1) * 32))
        bins[index]['events'] += 1
        bins[index]['bytes'] += event['bytes']
    return dict(event_count=len(events), total_bytes=sum(e['bytes'] for e in events),
                timestamp_known=all(e.get('timestamp_known', True) for e in events),
                first_seen=events[0]['timestamp'], last_seen=events[-1]['timestamp'],
                duration_seconds=end - start, devices=sorted(devices.values(), key=lambda d: (-len(d['case_ids']), d['ip'])),
                protocols=dict(Counter(e['protocol'] for e in events)), traffic=bins,
                dns_events=sum(e['kind'] == 'dns' for e in events))

"""Immutable domain-intelligence snapshots and label-boundary matching."""
import hashlib
import json
import re
from datetime import datetime, timezone
from urllib.request import Request, urlopen

CERT_URL = 'https://hole.cert.pl/domains/v2/domains.txt'
MAX_FEED_BYTES = 20 * 1024 * 1024


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def timestamp(value):
    if isinstance(value, bool):
        raise ValueError('Invalid timestamp')
    if isinstance(value, (int, float)):
        result = datetime.fromtimestamp(value, timezone.utc)
    elif isinstance(value, str):
        result = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if result.tzinfo is None:
            raise ValueError('Timestamps require a timezone')
    else:
        raise ValueError('Invalid timestamp')
    return result.astimezone(timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def epoch(value):
    return datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()


def normalize_domain(value):
    if not isinstance(value, str) or len(value) > 1000:
        raise ValueError('Invalid domain name')
    name = value.strip().rstrip('.').encode('idna').decode('ascii').lower()
    if len(name) > 253 or '.' not in name:
        raise ValueError('Expected a fully qualified domain name')
    for label in name.split('.'):
        if not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label):
            raise ValueError('Invalid domain label')
    return name


def build_snapshot(content, source='Imported intelligence', fetched_at=None, sinkholes=None):
    if isinstance(content, bytes):
        if len(content) > MAX_FEED_BYTES:
            raise ValueError('Intelligence file exceeds 20 MiB')
        content = content.decode('utf-8-sig')
    if not isinstance(content, str):
        raise ValueError('Intelligence content must be text')
    if content.lstrip().startswith(('{', '[')):
        document = json.loads(content)
        if isinstance(document, dict):
            entries = document['domains']
            source = document.get('source', source)
            fetched_at = document.get('fetched_at', fetched_at)
            sinkholes = document.get('sinkhole_ips', sinkholes)
        else:
            entries = document
    else:
        entries = [line.strip() for line in content.splitlines()
                   if line.strip() and not line.lstrip().startswith('#')]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 300000:
        raise ValueError('Expected between 1 and 300000 domain indicators')
    domains = {}
    for entry in entries:
        name = normalize_domain(entry['domain'] if isinstance(entry, dict) else entry)
        added = entry.get('added_at') if isinstance(entry, dict) else None
        domains[name] = {'domain': name, 'added_at': timestamp(added) if added else None}
    import ipaddress
    addresses = [str(ipaddress.ip_address(ip)) for ip in (sinkholes or [])]
    source = str(source).strip()[:160] or 'Imported intelligence'
    snapshot = dict(source=source, fetched_at=timestamp(fetched_at or utc_now()),
                    domains=list(sorted(domains.values(), key=lambda d: d['domain'])),
                    sinkhole_ips=addresses)
    canonical = json.dumps(snapshot, sort_keys=True, separators=(',', ':')).encode()
    snapshot['sha256'] = hashlib.sha256(canonical).hexdigest()
    snapshot['id'] = snapshot['sha256'][:24]
    return snapshot


def match_domain(domain, indicators):
    """a.example.test matches example.test; notexample.test does not."""
    try:
        labels = normalize_domain(domain).split('.')
    except (ValueError, UnicodeError):
        return None
    for offset in range(len(labels) - 1):
        candidate = '.'.join(labels[offset:])
        if candidate in indicators:
            return indicators[candidate]
    return None


def fetch_cert_snapshot():
    request = Request(CERT_URL, headers={'User-Agent': 'NetGuard-Triage/1.0 (local analyst tool)'})
    with urlopen(request, timeout=10) as response:
        if response.geturl() != CERT_URL:
            raise ValueError('Unexpected intelligence feed redirect')
        content = response.read(MAX_FEED_BYTES + 1)
    return build_snapshot(content, source='CERT Polska public warning list')

"""Immutable domain-intelligence snapshots and label-boundary matching."""
import hashlib
import json
import re
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from urllib.error import URLError

from .validation import json_document, object_fields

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
    name = value.strip()
    if name.endswith('.'):
        name = name[:-1]
    name = name.encode('idna').decode('ascii').lower()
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
        document = json_document(content)
        if isinstance(document, dict):
            object_fields(document, ('domains',))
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
    fetched_at = timestamp(utc_now() if fetched_at is None else fetched_at)
    for entry in entries:
        if isinstance(entry, dict):
            object_fields(entry, ('domain',))
        name = normalize_domain(entry['domain'] if isinstance(entry, dict) else entry)
        added = entry.get('added_at') if isinstance(entry, dict) else None
        record = {'domain': name, 'added_at': timestamp(added) if added is not None else None}
        if record['added_at'] is not None and epoch(record['added_at']) > epoch(fetched_at):
            raise ValueError('An indicator addition date cannot be later than its snapshot')
        if name in domains and record != domains[name]:
            raise ValueError('Conflicting addition dates for duplicate indicator: ' + name)
        domains[name] = record
    import ipaddress
    if sinkholes is not None and not isinstance(sinkholes, list):
        raise ValueError('sinkhole_ips must be a JSON array')
    if any(not isinstance(ip, str) for ip in (sinkholes or [])):
        raise ValueError('Sinkhole addresses must be strings')
    addresses = [str(ipaddress.ip_address(ip)) for ip in (sinkholes or [])]
    if not isinstance(source, str) or not source.strip():
        raise ValueError('Intelligence source must be a nonempty string')
    source = source.strip()[:160]
    snapshot = dict(source=source, fetched_at=fetched_at,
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
    try:
        with urlopen(request, timeout=10) as response:
            if response.geturl() != CERT_URL:
                raise ValueError('Unexpected intelligence feed redirect')
            content = response.read(MAX_FEED_BYTES + 1)
    except TimeoutError as error:
        raise URLError('Public intelligence feed timed out') from error
    return build_snapshot(content, source='CERT Polska public warning list')

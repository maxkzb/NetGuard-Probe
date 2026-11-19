"""Bounded JSON ingestion API. Bind to loopback unless protected by a trusted gateway."""
import argparse
import ipaddress
import json
import logging
import math
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from db import IncidentDB
from detector import HybridAnomalyDetector
from firewall import LinuxFirewallIPS


class BoundedHTTPServer(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True

    def __init__(self, *args, **kwargs):
        self._slots = threading.BoundedSemaphore(16)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def validate_window(data):
    if not isinstance(data, dict):
        raise ValueError('Expected a JSON object')
    seconds = data.get('window_seconds')
    if type(seconds) not in (int, float) or not math.isfinite(seconds) or not 0 < seconds <= 86400:
        raise ValueError('Invalid window_seconds')
    flows = data.get('flows')
    if not isinstance(flows, list) or len(flows) > 100000:
        raise ValueError('Expected at most 100000 flows')
    for f in flows:
        if not isinstance(f, dict):
            raise ValueError('Invalid flow')
        for field in ('src_ip', 'dst_ip'):
            if not isinstance(f[field], str):
                raise ValueError('IP addresses must be strings')
            ipaddress.IPv4Address(f[field])
        for field in ('src_port', 'dst_port', 'protocol', 'packets', 'bytes', 'payload_bytes',
                      'syn', 'ack', 'rst', 'fin', 'psh', 'min_ttl', 'max_ttl', 'duration_us'):
            value = f[field]
            maximum = 65535 if 'port' in field else 255 if field in ('protocol', 'min_ttl', 'max_ttl') else 2**63 - 1
            if type(value) is not int or not 0 <= value <= maximum:
                raise ValueError('Invalid numeric flow field: ' + field)
        if f['packets'] == 0 or any(f[k] > f['packets'] for k in ('syn', 'ack', 'rst', 'fin', 'psh')):
            raise ValueError('Invalid packet counters')
        if f['payload_bytes'] > f['bytes'] or f['min_ttl'] > f['max_ttl']:
            raise ValueError('Inconsistent flow counters')
    return flows, seconds


def create_server(host, port, db, firewall, detector=None):
    detector = detector or HybridAnomalyDetector()
    ingestion_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(5)

        def respond(self, status, data):
            payload = json.dumps(data, allow_nan=False).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            if self.path == '/api/v1/health':
                self.respond(200, dict(status='ok', dry_run=firewall.dry_run,
                                       ml_trained=detector.model is not None))
            elif self.path == '/api/v1/incidents':
                self.respond(200, dict(incidents=db.get_recent_incidents()))
            else:
                self.respond(404, dict(error='Route not found'))

        def do_POST(self):
            if self.path != '/api/v1/flows':
                self.respond(404, dict(error='Route not found'))
                return
            try:
                length = int(self.headers.get('Content-Length', '0'))
                if self.headers.get('Transfer-Encoding') or not 0 < length <= 16 * 1024 * 1024:
                    raise ValueError('Invalid request size or transfer encoding')
                raw = self.rfile.read(length)
                if len(raw) != length:
                    raise ValueError('Incomplete request body')
                flows, seconds = validate_window(json.loads(raw))
            except (ValueError, KeyError, TypeError, OverflowError) as error:
                self.respond(400, dict(error=str(error)))
                return
            with ingestion_lock:
                incidents = detector.detect(flows, seconds)
                db.log_telemetry_window(flows, seconds)
                for incident in incidents:
                    db.log_incident(incident)
                    try:
                        firewall.block(incident['src_ip'])
                    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                        logging.error('Firewall enforcement failed: %s', error)
            self.respond(200, dict(accepted=len(flows), incidents=len(incidents)))

    return BoundedHTTPServer((host, port), Handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8000)
    parser.add_argument('--db', default='netguard.db')
    parser.add_argument('--enforce-nftables', action='store_true')
    parser.add_argument('--baseline', help='JSON list of known-good {flows, window_seconds} windows')
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    db = IncidentDB(args.db)
    detector = HybridAnomalyDetector()
    if args.baseline:
        with open(args.baseline, encoding='utf-8') as source:
            baseline = [validate_window(window) for window in json.load(source)]
        if not detector.train_baseline(baseline):
            logging.warning('scikit-learn is unavailable; deterministic detection remains active')
    server = create_server(args.host, args.port, db, LinuxFirewallIPS(not args.enforce_nftables), detector)
    try:
        logging.info('Listening on %s:%s', args.host, args.port)
        server.serve_forever()
    except KeyboardInterrupt:
        logging.info('Stopping API server')
    finally:
        server.server_close()
        db.close()


if __name__ == '__main__':
    main()

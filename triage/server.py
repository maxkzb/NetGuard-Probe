"""Loopback-only application server with same-origin mutation protection."""
import argparse
import errno
import hmac
import json
import logging
import secrets
import socket
import sys
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit
from urllib.error import URLError

from . import __version__
from .demo import DEVICE_NAMES, LAB_CATALOG, seed_demo
from .ingest import MAX_BYTES
from .intelligence import build_snapshot, fetch_cert_snapshot
from .reports import report
from .store import ConflictError, InvestigationStore
from .validation import json_document, object_fields
from .honeypot import Collector, HoneypotStore
from .honeypot_api import dispatch as honeypot_dispatch

STATIC = Path(__file__).parent / 'web'


class LocalServer(ThreadingHTTPServer):
    daemon_threads = False
    block_on_close = True
    allow_reuse_address = not hasattr(socket, 'SO_EXCLUSIVEADDRUSE')

    def server_bind(self):
        # Windows SO_REUSEADDR can let two HTTP servers bind the same port.
        # Exclusive binding prevents accidentally sharing an unrelated service.
        if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def __init__(self, address, handler):
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def create_server(store, port=8765, honeypot=None):
    token = secrets.token_urlsafe(32)
    honeypot = honeypot or HoneypotStore(store)

    class Handler(BaseHTTPRequestHandler):
        server_version = 'NetGuardTriage/' + __version__

        def setup(self):
            super().setup()
            self.connection.settimeout(30)

        def send(self, status, content, content_type='application/json; charset=utf-8', filename=None):
            if isinstance(content, (dict, list)):
                content = json.dumps(content, ensure_ascii=False, allow_nan=False)
            body = content.encode('utf-8') if isinstance(content, str) else content
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
            if filename:
                self.send_header('Content-Disposition', f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(body)

        def request_info(self, mutate=False):
            hosts = {f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}
            if self.headers.get('Host') not in hosts:
                raise PermissionError('Only local application hosts are accepted')
            if mutate:
                origin = self.headers.get('Origin')
                if origin and origin not in {'http://' + host for host in hosts}:
                    raise PermissionError('Cross-origin mutations are not accepted')
                supplied = self.headers.get('X-NetGuard-Token', '')
                if not hmac.compare_digest(supplied, token):
                    raise PermissionError('Missing or invalid local session token')
            parsed = urlsplit(self.path)
            return unquote(parsed.path), parse_qs(parsed.query)

        def body(self):
            if self.headers.get('Transfer-Encoding'):
                raise ValueError('Chunked request bodies are not supported')
            if len(self.headers.get_all('Content-Length', [])) != 1:
                raise ValueError('A single Content-Length header is required')
            length = int(self.headers['Content-Length'])
            if not 0 < length <= MAX_BYTES:
                raise ValueError('Request body must contain between 1 byte and 20 MiB')
            content = self.rfile.read(length)
            if len(content) != length:
                raise ValueError('Incomplete request body')
            return content

        def do_GET(self):
            self.route(False)

        def do_POST(self):
            self.route(True)

        def do_PATCH(self):
            self.route(True)

        def route(self, mutate):
            try:
                path, query = self.request_info(mutate)
                value = lambda key, default='': query.get(key, [default])[0]
                parts = path.strip('/').split('/')
                if path == '/api/honeypot' or path.startswith('/api/honeypot/'):
                    honeypot_dispatch(self, honeypot, path, query)
                    return
                if not mutate:
                    if path == '/api/session':
                        self.send(200, dict(token=token, version=__version__, mode='local-offline'))
                    elif path == '/api/health':
                        self.send(200, dict(status='ok', version=__version__, enforcement=False))
                    elif path == '/api/runs':
                        self.send(200, store.runs())
                    elif path == '/api/labs':
                        self.send(200, LAB_CATALOG)
                    elif path == '/api/intelligence':
                        self.send(200, store.snapshots())
                    elif len(parts) == 3 and parts[:2] == ['api', 'intelligence']:
                        snapshot = store.snapshot(parts[2])
                        q = value('q').lower()[:253]
                        matches = [d for d in snapshot['domains'] if q in d['domain']]
                        snapshot['domains'] = matches[:200]
                        snapshot['matching_domains'] = len(matches)
                        self.send(200, snapshot)
                    elif len(parts) == 3 and parts[:2] == ['api', 'runs']:
                        workspace = store.workspace(parts[2])
                        workspace['device_names'] = workspace['metadata'].get('lab', {}).get('device_names',
                            DEVICE_NAMES if workspace['demo'] else {})
                        self.send(200, workspace)
                    elif len(parts) == 4 and parts[:2] == ['api', 'runs'] and parts[3] == 'source':
                        content, run = store.artifact(parts[2])
                        suffix = 'pcap' if run['format'] == 'pcap' else 'jsonl'
                        self.send(200, content, 'application/octet-stream', f'netguard-{run["id"]}.{suffix}')
                    elif path == '/api/events':
                        limit, offset = int(value('limit', '100')), int(value('offset', '0'))
                        if not 1 <= limit <= 200 or offset < 0 or len(value('q')) > 253:
                            raise ValueError('Invalid pagination or search query')
                        self.send(200, store.events(value('run_id'), value('q'), value('kind'), offset, limit))
                    elif len(parts) == 3 and parts[:2] == ['api', 'events']:
                        self.send(200, store.event(parts[2])[0])
                    elif len(parts) == 4 and parts[:2] == ['api', 'events'] and parts[3] == 'packet':
                        self.send(200, store.packet(parts[2]), 'application/vnd.tcpdump.pcap', 'netguard-evidence.pcap')
                    elif len(parts) == 3 and parts[:2] == ['api', 'cases']:
                        self.send(200, store.case(parts[2]))
                    elif len(parts) == 4 and parts[:2] == ['api', 'cases'] and parts[3] == 'report':
                        case = store.case(parts[2])
                        language, format = value('lang', 'en'), value('format', 'html')
                        result = report(case, store.workspace(case['run_id']), language, format)
                        types = {'html': 'text/html; charset=utf-8', 'md': 'text/markdown; charset=utf-8',
                                 'json': 'application/json; charset=utf-8'}
                        self.send(200, result, types[format], None if format == 'html' else f'netguard-{case["id"]}-{language}.{format}')
                    elif path in ('/', '/index.html', '/app.js', '/honeypot.js', '/style.css', '/honeypot.css', '/favicon.svg'):
                        name = 'index.html' if path == '/' else path[1:]
                        mime = {'index.html': 'text/html', 'app.js': 'text/javascript', 'honeypot.js': 'text/javascript', 'style.css': 'text/css', 'honeypot.css': 'text/css', 'favicon.svg': 'image/svg+xml'}[name]
                        self.send(200, (STATIC / name).read_bytes(), mime + '; charset=utf-8')
                    else:
                        self.send(404, dict(error='Route not found'))
                elif self.command == 'POST' and path == '/api/demo':
                    self.send(200, seed_demo(store, value('scenario', 'office')))
                elif self.command == 'POST' and path == '/api/import':
                    kind = value('format')
                    if kind not in ('pcap', 'zeek', 'netguard'):
                        raise ValueError('Choose pcap, zeek, or netguard format')
                    self.send(201, store.import_run(self.body(), kind, value('name', 'Imported dataset'), value('snapshot_id')))
                elif self.command == 'POST' and path == '/api/intelligence/import':
                    snapshot = build_snapshot(self.body(), value('name', 'Imported intelligence'))
                    store.save_snapshot(snapshot)
                    self.send(201, dict(id=snapshot['id'], domain_count=len(snapshot['domains'])))
                elif self.command == 'POST' and path == '/api/intelligence/refresh-cert':
                    snapshot = fetch_cert_snapshot()
                    store.save_snapshot(snapshot)
                    self.send(201, dict(id=snapshot['id'], domain_count=len(snapshot['domains'])))
                elif len(parts) == 3 and parts[:2] == ['api', 'cases'] and self.command == 'PATCH':
                    document = object_fields(json_document(self.body()), ('status', 'version'))
                    self.send(200, store.update_status(parts[2], document['status'], document['version']))
                elif len(parts) == 4 and parts[:2] == ['api', 'cases'] and parts[3] == 'notes' and self.command == 'POST':
                    document = object_fields(json_document(self.body()), ('text',))
                    self.send(201, store.add_note(parts[2], document['text']))
                else:
                    self.send(404, dict(error='Route not found'))
            except ConflictError as error:
                self.send(409, dict(error=str(error)))
            except PermissionError as error:
                # An unread small request body can turn a Windows socket close
                # into a reset before the client receives the 403 response.
                length = self.headers.get('Content-Length', '')
                if length.isdecimal() and int(length) <= 65536:
                    self.connection.settimeout(.25)
                    try:
                        self.rfile.read(int(length))
                    except (OSError, TimeoutError):
                        pass
                self.send(403, dict(error=str(error)))
            except KeyError as error:
                self.send(404, dict(error=str(error).strip("'")))
            except (ValueError, TypeError, UnicodeError, OverflowError) as error:
                self.send(400, dict(error=str(error)))
            except URLError:
                self.send(502, dict(error='The public intelligence feed could not be reached. Retry later or import a saved domain list.'))
            except (BrokenPipeError, ConnectionResetError, TimeoutError):
                logging.info('Client disconnected or timed out')
            except Exception:
                logging.exception('Application request failed')
                self.send(500, dict(error='The operation failed. Check the local server log.'))

    return LocalServer(('127.0.0.1', port), Handler)


def available_server(store, port, honeypot=None, strict=False):
    """Bind once; if occupied, ask the OS to allocate a free loopback port."""
    try:
        return create_server(store,port,honeypot)
    except OSError as error:
        if strict or (error.errno != errno.EADDRINUSE and getattr(error,'winerror',None) != 10048):
            raise
        logging.warning('Port %s is occupied; selecting a free local port',port)
        return create_server(store,0,honeypot)


def default_data_directory():
    if getattr(sys,'frozen',False):
        return Path(sys.executable).resolve().parent/'data'
    return Path(__file__).resolve().parents[1]/'data'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--data-dir', type=Path, default=default_data_directory())
    parser.add_argument('--no-demo', action='store_true')
    parser.add_argument('--demo', action='store_true', help='Explicitly load the synthetic PCAP office lab')
    parser.add_argument('--strict-port', action='store_true', help='Fail instead of selecting a free port')
    parser.add_argument('--cowrie-log', action='append', type=Path, default=[], help='Follow a local Cowrie JSONL file')
    parser.add_argument('--lab-source', action='store_true', help='Label command-line sources as controlled laboratory data')
    parser.add_argument('--open-browser', action='store_true')
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error('Port must be between 1 and 65535')
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    store = InvestigationStore(args.data_dir)
    try:
        if args.demo and not args.no_demo:
            seed_demo(store)
        hp = HoneypotStore(store)
        paths = args.cowrie_log or [args.data_dir.resolve()/'inbox'/'cowrie.json']
        for path in paths:
            hp.add_source(str(path.resolve()),'Controlled SSH lab' if args.lab_source else 'Cowrie log source',args.lab_source)
        server = available_server(store, args.port, hp, args.strict_port)
        collector = Collector(hp)
        collector.start()
        try:
            url = f'http://127.0.0.1:{server.server_port}'
            (store.directory/'server.json').write_text(json.dumps(dict(url=url,version=__version__)),encoding='utf-8')
            print(f'NetGuard Triage {__version__} is ready at {url}\nPress Ctrl+C to stop.', flush=True)
            if args.open_browser:
                webbrowser.open(url)
            server.serve_forever()
        except KeyboardInterrupt:
            logging.info('Stopping local investigation server')
        finally:
            collector.stop()
            server.server_close()
    finally:
        store.close()


if __name__ == '__main__':
    main()

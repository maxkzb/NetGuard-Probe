"""Start the real API process, invoke the real probe, and verify curl output."""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import sysconfig
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--probe', type=Path, default=ROOT / 'probe-cpp' / (
        'netguard-probe.exe' if sys.platform == 'win32' else 'netguard-probe'))
    args = parser.parse_args()
    curl = shutil.which('curl.exe') or shutil.which('curl')
    if curl is None:
        raise RuntimeError('curl is required for this end-to-end check')
    with socket.socket() as check:
        check.bind(('127.0.0.1', 8000))
    subprocess.run([sys.executable, str(ROOT / 'netlab/traffic_generator.py'),
                    '--out-pcap', str(ROOT / 'netlab/sample_attack.pcap')], check=True)
    with tempfile.TemporaryDirectory(prefix='netguard-e2e-') as temporary:
        with (Path(temporary) / 'server.log').open('w+', encoding='utf-8') as log:
            interpreter = sys.executable
            environment = os.environ.copy()
            if sys.platform == 'win32':
                # Avoid the venv redirector so terminate/wait own the actual server process.
                interpreter = str(Path(sys.base_prefix) / 'python.exe')
                environment['PYTHONPATH'] = os.pathsep.join(filter(None, [
                    sysconfig.get_paths()['purelib'], environment.get('PYTHONPATH')]))
            server = subprocess.Popen([interpreter, str(ROOT / 'engine-python/app.py'),
                '--port', '8000', '--db', str(Path(temporary) / 'incidents.db')],
                stdout=log, stderr=subprocess.STDOUT, env=environment)
            try:
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if server.poll() is not None:
                        raise RuntimeError('API exited during startup')
                    try:
                        with urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=1) as response:
                            if json.load(response)['status'] == 'ok':
                                break
                    except (urllib.error.URLError, TimeoutError):
                        time.sleep(0.1)
                else:
                    raise TimeoutError('API readiness timed out')
                subprocess.run([str(args.probe.resolve()), '--pcap', str(ROOT / 'netlab/sample_attack.pcap')],
                               check=True, timeout=20)
                output = subprocess.check_output([curl, '-fsS', 'http://127.0.0.1:8000/api/v1/incidents'],
                                                 text=True, timeout=10)
                incidents = json.loads(output)['incidents']
                expected = {('203.0.113.66', 'TCP_SYN_FLOOD'), ('198.51.100.99', 'RECON_PORT_SCAN')}
                actual = {(i['src_ip'], i['attack_type']) for i in incidents}
                if len(incidents) != 2 or actual != expected:
                    raise AssertionError(output)
                print(output)
                print('End-to-end passed: exactly two expected incidents; temporary database removed on exit')
            except BaseException:
                log.flush(); log.seek(0); print(log.read(), file=sys.stderr)
                raise
            finally:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill(); server.wait(timeout=5)


if __name__ == '__main__':
    main()

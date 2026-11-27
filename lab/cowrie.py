"""Run official Cowrie in Docker and bridge its unchanged JSON records to the GUI.

Requires a running Docker Engine. This optional runtime was not available on the
development Windows host; the reference SSH lab has a separate measured result.
"""

import argparse
import json
import re
import shutil
import subprocess
import threading
import time
import webbrowser
from pathlib import Path

from triage.honeypot import Collector, HoneypotStore
from triage.server import available_server, default_data_directory
from triage.store import InvestigationStore


def docker(*arguments, timeout=30):
    return subprocess.run(
        ["docker", *arguments], check=True, capture_output=True, timeout=timeout
    )


def bridge_snapshot(destination, content):
    """Append only the new suffix; preserve exact sensor bytes and host inode."""
    if len(content) > 20 * 1024 * 1024:
        raise ValueError(
            "Cowrie snapshot exceeds the 20 MiB bridge limit; archive its log"
        )
    destination = Path(destination)
    previous = destination.read_bytes() if destination.exists() else b""
    if not content.startswith(previous):
        destination.rename(
            destination.with_name(f"cowrie-rotated-{time.time_ns()}.json")
        )
        previous = b""
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("ab") as stream:
        stream.write(content[len(previous) :])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--data-dir", type=Path, default=default_data_directory() / "cowrie-lab"
    )
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open-browser", action="store_true")
    args = parser.parse_args()
    if not shutil.which("docker"):
        parser.exit(
            1,
            "Docker is required for official Cowrie. Use Start-Honeypot-Lab.cmd for the reference lab without Docker.\n",
        )
    if not 0 <= args.port <= 65535:
        parser.error("port must be 0..65535")
    try:
        docker("version", "--format", "{{.Server.Version}}", timeout=10)
    except (subprocess.SubprocessError, OSError):
        parser.exit(
            1,
            "Docker Engine is unavailable. Start Docker Desktop or use python -m lab.run for the independent reference SSH lab.\n",
        )
    compose = str(Path(__file__).with_name("cowrie.compose.yml"))
    prefix = ["compose", "-f", compose]
    previous = docker(*prefix, "ps", "-q", "cowrie").stdout.strip()
    print(
        "Starting the pinned official Cowrie image in an internal Docker network…",
        flush=True,
    )
    # Pull/build progress stays visible, and no shell-interpolated commands are used.
    subprocess.run(["docker", *prefix, "up", "-d"], check=True)
    cid = docker(*prefix, "ps", "-q", "cowrie").stdout.decode().strip()
    if not re.fullmatch("[a-f0-9]{12,64}", cid):
        raise RuntimeError("Docker returned an invalid container identifier")
    mapped = docker(*prefix, "port", "cowrie", "2222").stdout.decode().strip()
    store = InvestigationStore(args.data_dir)
    hp = HoneypotStore(store)
    target = store.directory / "inbox" / "cowrie.json"
    hp.add_source(str(target), "Official Cowrie v3.1.8 · Docker lab", lab=True)
    collector = Collector(hp)
    collector.start()
    server = available_server(store, args.port, hp)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    url = f"http://127.0.0.1:{server.server_port}/#/honeypot"
    print(
        f"GUI: {url}\nCowrie SSH: {mapped}\nHost log: {target}\nPress Ctrl+C to stop.",
        flush=True,
    )
    if args.open_browser:
        webbrowser.open(url)
    try:
        while True:
            try:
                raw = docker(
                    "exec",
                    cid,
                    "/cowrie/cowrie-env/bin/python3",
                    "-c",
                    "from pathlib import Path; import sys; sys.stdout.buffer.write(Path('var/log/cowrie/cowrie.json').read_bytes())",
                    timeout=10,
                ).stdout
                bridge_snapshot(target, raw)
            except subprocess.CalledProcessError:
                print(
                    "Waiting for Cowrie log; inspect docker compose logs if this persists.",
                    flush=True,
                )
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        collector.stop()
        server.shutdown()
        server.server_close()
        thread.join()
        store.close()
        if not previous:
            subprocess.run(["docker", *prefix, "down"], check=False)


if __name__ == "__main__":
    main()

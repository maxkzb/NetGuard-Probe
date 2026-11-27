"""Real loopback SSH/HTTP interactions with predeclared expected session outcomes."""

import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import urlopen

import paramiko

from .ssh_sensor import LAB_PASSWORD


def exercise(port, repeats=3):
    expected = []

    def connect():
        peer = socket.create_connection(("127.0.0.1", port), timeout=5)
        source_port = peer.getsockname()[1]
        return peer, source_port

    for index in range(repeats):
        # One banner-only probe: no submitted credentials.
        peer, source_port = connect()
        peer.recv(1000)
        peer.close()
        expected.append(
            dict(
                name=f"connection-{index}",
                src_port=source_port,
                outcome="connection_only",
                alert=False,
            )
        )
        for name, attempts, commands, outcome, alert in [
            ("single-rejection", 1, None, "failed_login", False),
            ("repeated-rejections", 6, None, "credential_guessing", True),
            ("accepted-login", 0, None, "authenticated", True),
            (
                "command-session",
                0,
                ["whoami", "id", "uname -a"],
                "shell_activity",
                True,
            ),
        ]:
            peer, source_port = connect()
            transport = paramiko.Transport(peer)
            try:
                transport.start_client(timeout=5)
                if attempts:
                    for count in range(attempts):
                        try:
                            transport.auth_password(
                                f"lab_{name}_{index}", f"incorrect-lab-password-{count}"
                            )
                        except paramiko.AuthenticationException:
                            pass
                        else:
                            raise AssertionError(
                                "A deliberately wrong lab password was accepted"
                            )
                else:
                    transport.auth_password(f"lab_{name}_{index}", LAB_PASSWORD)
                    if commands:
                        channel = transport.open_session(timeout=5)
                        channel.invoke_shell()
                        channel.settimeout(5)
                        channel.recv(4096)
                        for command in commands:
                            channel.sendall((command + "\n").encode())
                            channel.recv(4096)
                        channel.close()
                expected.append(
                    dict(
                        name=f"{name}-{index}",
                        src_port=source_port,
                        outcome=outcome,
                        alert=alert,
                    )
                )
            finally:
                transport.close()
                peer.close()
    return expected


def ordinary_http(requests=20):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"normal application health response\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        for _ in range(requests):
            with urlopen(
                f"http://127.0.0.1:{server.server_port}/health", timeout=3
            ) as response:
                assert response.status == 200
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
    return requests

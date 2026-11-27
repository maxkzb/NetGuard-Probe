"""Small loopback-only SSH lab sensor emitting the Cowrie JSON event schema.

This is a NetGuard reference sensor, NOT the Cowrie implementation. Commands
are recorded and answered from a fixed dictionary; no subprocess is executed.
"""

import json
import logging
import secrets
import socket
import threading
import time
from pathlib import Path

import paramiko

from triage.intelligence import timestamp

LAB_PASSWORD = "netguard-lab-only"


class SSHSensor:
    def __init__(self, directory, port=0):
        self.directory = Path(directory).resolve()
        self.directory.mkdir(parents=True, exist_ok=True)
        self.log_path = self.directory / "cowrie.json"
        key_path = self.directory / "ssh-host.key"
        if not key_path.exists():
            paramiko.RSAKey.generate(2048).write_private_key_file(str(key_path))
        self.key = paramiko.RSAKey.from_private_key_file(str(key_path))
        self.socket = socket.socket()
        self.socket.bind(("127.0.0.1", port))
        self.port = self.socket.getsockname()[1]
        self.socket.listen(8)
        self.socket.settimeout(0.3)
        self.stopping = threading.Event()
        self.lock, self.work_lock = threading.Lock(), threading.Lock()
        self.slots = threading.BoundedSemaphore(8)
        self.workers, self.transports = [], set()
        self.thread = threading.Thread(
            target=self.run, name="reference-ssh-sensor", daemon=True
        )

    def start(self):
        self.thread.start()

    def emit(self, base, eventid, **fields):
        record = dict(
            base,
            eventid=eventid,
            timestamp=timestamp(time.time()),
            producer="netguard-reference-ssh/1.0",
            **fields
        )
        raw = (json.dumps(record, ensure_ascii=False) + "\n").encode()
        with self.lock, self.log_path.open("ab") as output:
            output.write(raw)

    def run(self):
        while not self.stopping.is_set():
            try:
                peer, address = self.socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self.slots.acquire(False):
                peer.close()
                continue
            worker = threading.Thread(
                target=self.connection, args=(peer, address), daemon=True
            )
            with self.work_lock:
                self.workers = [w for w in self.workers if w.is_alive()] + [worker]
            worker.start()

    def connection(self, peer, address):
        base = dict(
            session=secrets.token_hex(6),
            sensor="netguard-local-ssh-lab",
            src_ip=address[0],
            src_port=address[1],
            dst_ip="127.0.0.1",
            dst_port=self.port,
            protocol="ssh",
        )
        transport = None
        try:
            self.emit(base, "cowrie.session.connect")
            transport = paramiko.Transport(peer)
            transport.local_version = "SSH-2.0-NetGuard_Reference_Lab"
            transport.banner_timeout = 5
            transport.auth_timeout = 20
            transport.add_server_key(self.key)
            with self.work_lock:
                self.transports.add(transport)
            sensor = self

            class Server(paramiko.ServerInterface):
                def __init__(self):
                    self.ready = threading.Event()
                    self.command = None
                    self.shell = False

                def get_allowed_auths(self, username):
                    return "password"

                def check_auth_password(self, username, password):
                    accepted = username.startswith("lab_") and password == LAB_PASSWORD
                    sensor.emit(
                        base,
                        "cowrie.login.success" if accepted else "cowrie.login.failed",
                        username=username[:500],
                        password=password[:500],
                    )
                    return (
                        paramiko.AUTH_SUCCESSFUL if accepted else paramiko.AUTH_FAILED
                    )

                def check_channel_request(self, kind, chanid):
                    return (
                        paramiko.OPEN_SUCCEEDED
                        if kind == "session"
                        else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
                    )

                def check_channel_exec_request(self, channel, command):
                    self.command = command.decode("utf-8", errors="replace")[:16000]
                    sensor.emit(base, "cowrie.command.input", input=self.command)
                    self.ready.set()
                    return True

                def check_channel_pty_request(self, *args):
                    return True

                def check_channel_shell_request(self, channel):
                    self.shell = True
                    self.ready.set()
                    return True

            server = Server()
            transport.start_server(server=server)
            self.emit(base, "cowrie.client.version", version=transport.remote_version)
            began = time.monotonic()
            while (
                transport.is_active()
                and not self.stopping.is_set()
                and time.monotonic() - began < 30
            ):
                channel = transport.accept(0.3)
                if channel is None:
                    continue
                if not server.ready.wait(5):
                    channel.close()
                    continue

                def answer(command):
                    return {
                        "whoami": "lab-user\n",
                        "id": "uid=1000(lab-user) gid=1000(lab-user) [emulated]\n",
                        "uname -a": "Linux netguard-lab [emulated]\n",
                        "pwd": "/home/lab-user\n",
                        "exit": "Goodbye\n",
                    }.get(
                        command.strip(),
                        "Command recorded; execution is disabled in this reference sensor.\n",
                    )

                if server.command is not None:
                    channel.sendall(answer(server.command).encode())
                    channel.send_exit_status(0)
                    channel.close()
                    server.command = None
                    server.ready.clear()
                else:
                    channel.sendall(b"NetGuard controlled emulated shell\n$ ")
                    channel.settimeout(0.3)
                    buffer = b""
                    while (
                        not self.stopping.is_set()
                        and transport.is_active()
                        and time.monotonic() - began < 30
                    ):
                        try:
                            chunk = channel.recv(1024)
                        except socket.timeout:
                            continue
                        if not chunk:
                            break
                        buffer += chunk
                        if len(buffer) > 16384:
                            break
                        while b"\n" in buffer:
                            line, buffer = buffer.split(b"\n", 1)
                            command = line.decode("utf-8", errors="replace").strip("\r")
                            self.emit(base, "cowrie.command.input", input=command)
                            channel.sendall(answer(command).encode() + b"$ ")
                            if command == "exit":
                                channel.close()
                                break
                    channel.close()
                    break
        except (paramiko.SSHException, EOFError, OSError):
            pass  # A banner-only probe/disconnect is a valid observed session.
        finally:
            if transport:
                transport.close()
                with self.work_lock:
                    self.transports.discard(transport)
            peer.close()
            self.emit(base, "cowrie.session.closed")
            self.slots.release()

    def stop(self):
        self.stopping.set()
        self.socket.close()
        with self.work_lock:
            for transport in list(self.transports):
                transport.close()
        if self.thread.is_alive():
            self.thread.join(2)
        for worker in self.workers:
            worker.join(6)

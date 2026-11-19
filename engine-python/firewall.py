"""Explicitly opt-in nftables enforcement; subprocesses never use a shell."""
import ipaddress
import logging
import subprocess
import threading


class LinuxFirewallIPS:
    def __init__(self, dry_run=True):
        self.dry_run = dry_run
        self._lock = threading.Lock()
        self.whitelist = {ipaddress.ip_address(ip) for ip in ('127.0.0.1', '::1', '0.0.0.0')}
        if not dry_run:
            self._initialize()

    @staticmethod
    def _run(script):
        subprocess.run(['nft', '-f', '-'], input=script, text=True, check=True,
                       capture_output=True, timeout=5)

    def _initialize(self):
        # Reuse only a table carrying the expected set and chain definitions.
        existing = subprocess.run(['nft', 'list', 'table', 'inet', 'netguard'],
                                  capture_output=True, text=True, timeout=5)
        if existing.returncode == 0:
            raise RuntimeError('Table inet netguard already exists; inspect and remove it before starting enforcement')
        self._run('''table inet netguard {
 set blackhole { type ipv4_addr; flags timeout; timeout 600s; }
 set blackhole6 { type ipv6_addr; flags timeout; timeout 600s; }
 chain input { type filter hook input priority -10; policy accept;
 ip saddr @blackhole drop
 ip6 saddr @blackhole6 drop
 }
 chain forward { type filter hook forward priority -10; policy accept;
 ip saddr @blackhole drop
 ip6 saddr @blackhole6 drop
 }
}
''')

    def block(self, address):
        ip = ipaddress.ip_address(address)
        if ip in self.whitelist or ip.is_loopback or ip.is_unspecified:
            return False
        if self.dry_run:
            logging.info('Dry-run block: %s for 600 seconds', ip)
            return True
        name = 'blackhole' if ip.version == 4 else 'blackhole6'
        with self._lock:
            self._run(f'add element inet netguard {name} {{ {ip} timeout 600s }}\n')
        return True

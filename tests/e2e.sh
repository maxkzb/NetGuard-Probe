#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python_bin=${PYTHON:-python3}
temp_dir=$(mktemp -d)
server_pid=''
cleanup() {
    if [[ -n $server_pid ]]; then
        kill -INT "$server_pid" 2>/dev/null || true
        kill -TERM "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    rm -f "$temp_dir/incidents.db" "$temp_dir/incidents.db-wal" "$temp_dir/incidents.db-shm" "$temp_dir/server.log"
    rmdir "$temp_dir"
}
trap cleanup EXIT
"$python_bin" netlab/traffic_generator.py --out-pcap netlab/sample_attack.pcap
"$python_bin" engine-python/app.py --port 8000 --db "$temp_dir/incidents.db" >"$temp_dir/server.log" 2>&1 &
server_pid=$!
ready=0
for attempt in {1..100}; do
    if ! kill -0 "$server_pid" 2>/dev/null; then cat "$temp_dir/server.log"; exit 1; fi
    if curl -fsS http://127.0.0.1:8000/api/v1/health >/dev/null; then ready=1; break; fi
    sleep 0.1
done
[[ $ready == 1 ]] || { cat "$temp_dir/server.log"; exit 1; }
./probe-cpp/netguard-probe --pcap netlab/sample_attack.pcap
curl -fsS http://127.0.0.1:8000/api/v1/incidents | "$python_bin" -c '
import json, sys
incidents = json.load(sys.stdin)["incidents"]
assert len(incidents) == 2, incidents
assert {i["attack_type"] for i in incidents} == {"TCP_SYN_FLOOD", "RECON_PORT_SCAN"}, incidents
print("End-to-end passed: exactly two expected incidents; firewall dry-run")
'

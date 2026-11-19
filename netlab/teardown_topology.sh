#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run as root to manage network namespaces.' >&2; exit 1; }
for namespace in ns_attacker ns_router ns_victim; do
    if ip netns list | awk '{print $1}' | grep -Fxq "$namespace"; then
        if [[ -n $(ip netns pids "$namespace") ]]; then
            echo "Namespace has running processes: $namespace. Stop them first." >&2
            exit 1
        fi
    fi
done
for namespace in ns_attacker ns_router ns_victim; do
    if ip netns list | awk '{print $1}' | grep -Fxq "$namespace"; then
        ip netns delete "$namespace"
    fi
done
echo 'NetGuard namespaces removed.'

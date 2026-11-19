#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'Run as root to manage network namespaces.' >&2; exit 1; }
command -v ip >/dev/null
for namespace in ns_attacker ns_router ns_victim; do
    if ip netns list | awk '{print $1}' | grep -Fxq "$namespace"; then
        echo "Namespace already exists: $namespace. Run teardown first." >&2
        exit 1
    fi
done
for device in ng-a ng-r1 ng-r2 ng-v; do
    if ip link show "$device" >/dev/null 2>&1; then
        echo "Interface already exists: $device" >&2
        exit 1
    fi
done
created=()
cleanup() {
    for namespace in "${created[@]}"; do ip netns delete "$namespace" || true; done
    for device in ng-a ng-r1 ng-r2 ng-v; do ip link delete "$device" 2>/dev/null || true; done
}
trap cleanup ERR
for namespace in ns_attacker ns_router ns_victim; do
    ip netns add "$namespace"
    created+=("$namespace")
    ip -n "$namespace" link set lo up
done
ip link add ng-a type veth peer name ng-r1
ip link add ng-r2 type veth peer name ng-v
ip link set ng-a netns ns_attacker
ip link set ng-r1 netns ns_router
ip link set ng-r2 netns ns_router
ip link set ng-v netns ns_victim
ip -n ns_attacker addr add 10.10.1.2/24 dev ng-a
ip -n ns_router addr add 10.10.1.1/24 dev ng-r1
ip -n ns_router addr add 10.10.2.1/24 dev ng-r2
ip -n ns_victim addr add 10.10.2.2/24 dev ng-v
ip -n ns_attacker link set ng-a up
ip -n ns_router link set ng-r1 up
ip -n ns_router link set ng-r2 up
ip -n ns_victim link set ng-v up
ip -n ns_attacker route add default via 10.10.1.1
ip -n ns_victim route add default via 10.10.2.1
ip netns exec ns_router sysctl -qw net.ipv4.ip_forward=1
trap - ERR
echo 'Topology ready: ns_attacker <-> ns_router <-> ns_victim'

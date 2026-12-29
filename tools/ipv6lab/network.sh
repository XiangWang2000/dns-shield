#!/system/bin/sh
# Disposable API 35 AOSP x86_64 guest only. Shutting down the AVD discards the lab.
set -eu

fail() {
    echo "IPv6 lab: $*" >&2
    exit 1
}

[ "$(id -u)" = 0 ] && [ "$(getprop ro.build.version.sdk)" = 35 ] &&
    [ "$(getprop ro.product.cpu.abi)" = x86_64 ] || fail "Expected rooted API 35 x86_64"
[ "$(getprop ro.boot.qemu)" = 1 ] || [ "$(getprop ro.kernel.qemu)" = 1 ] ||
    fail "Expected an emulator"
cd /data/local/tmp/net196
[ -x ./fixture ] && [ -x ./ra ] || fail "Missing lab binaries"

router() {
    nsenter -t "$gateway" -n -- "$@"
}

# The router lives outside Android's network namespace, including its IPv4 uplink.
check_router() {
    gateway=$(cat ns.pid)
    case "$gateway" in ''|*[!0-9]*) fail "Invalid router PID" ;; esac
    namespace=$(readlink "/proc/$gateway/ns/net")
    [ -n "$namespace" ] && [ "$namespace" != "$(readlink /proc/self/ns/net)" ] ||
        fail "Router did not enter an isolated network namespace"
}

check_services() {
    for file in dns.pid nat.pid cap.pid flags.pid; do
        pid=$(cat "$file")
        case "$pid" in ''|*[!0-9]*) fail "Invalid $file" ;; esac
        [ "$(readlink "/proc/$pid/ns/net")" = "$namespace" ] ||
            fail "$file is not running in the router namespace"
    done
}

check_http() {
    printf 'GET / HTTP/1.0\r\n\r\n' | nc -w 3 "$1" "$2" | grep -F "$3" ||
        fail "No HTTP marker from $1 port $2"
}

dual_stack() {
    [ ! -e ns.pid ] || fail "Use a fresh AVD"
    ip -4 addr show dev wlan0 | grep -F '10.0.2.16/24' || fail "Unexpected Wi-Fi address"
    ip -br link show dev eth0 | grep -F '52:54:00:12:34:56' || fail "Unexpected cellular interface"
    # On a clean boot Wi-Fi can validate before the radio finishes starting.
    # Retiring eth0 too early leaves Android advertising a stale IPv4 fallback.
    for attempt in $(seq 1 45); do
        ip -4 addr show dev eth0 | grep -qF '10.0.2.15/24' && break
        sleep 1
    done
    ip -4 addr show dev eth0 | grep -F '10.0.2.15/24' || fail "Cellular startup timed out"
    svc data disable
    for attempt in $(seq 1 15); do
        if ! dumpsys connectivity | grep -q 'NetworkAgentInfo.*InterfaceName: eth0'; then
            break
        fi
        sleep 1
    done
    if dumpsys connectivity | grep -q 'NetworkAgentInfo.*InterfaceName: eth0'; then
        fail "Android still advertises the cellular fallback"
    fi
    nohup unshare -n sleep 1200 >ns.log 2>&1 </dev/null &
    echo $! >ns.pid
    sleep 1
    check_router
    echo "$namespace" >ns.id

    ip link add lab0 type veth peer name lan0
    ip link set lan0 netns "$gateway"
    ip link set lab0 address "$(cat /sys/class/net/wlan0/address)"
    ip link set lab0 up
    tc qdisc add dev lab0 clsact
    tc filter add dev lab0 ingress protocol ipv6 pref 123 matchall action mirred ingress redirect dev wlan0
    ip link set eth0 netns "$gateway"
    router ip link set lo up
    router ip link set eth0 up
    router ip address replace 10.0.2.15/24 dev eth0
    router ip route replace default via 10.0.2.2 dev eth0
    router ip link set lan0 address 02:ca:fe:00:00:73
    router ip link set lan0 up
    router ip -6 addr add fe80::73/64 dev lan0 nodad
    router ip -6 addr add 2001:db8:73:1::53/64 dev lan0 nodad
    # The primary address exists but has no listeners on either DNS or HTTPS.
    router ip -6 addr add 2001:db8:73:1::99/64 dev lan0 nodad
    router ip addr add 192.0.2.80/32 dev lo
    router sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward && echo 1 >/proc/sys/net/ipv6/conf/all/forwarding'

    tc filter add dev wlan0 egress protocol ipv6 pref 123 matchall action mirred egress redirect dev lab0
    ip -6 route replace 2001:db8:73:1::/64 dev wlan0 table wlan0
    router ip -6 route add fec0::/64 dev lan0
    ip addr add 192.0.2.30/32 dev lab0
    ip route add 192.0.2.80/32 dev lab0 src 192.0.2.30 table wlan0
    router ip route add 192.0.2.30/32 dev lan0

    nohup nsenter -t "$gateway" -n -- ./fixture nat >nat.log 2>&1 </dev/null &
    echo $! >nat.pid
    nohup nsenter -t "$gateway" -n -- ./fixture plain >dns.log 2>&1 </dev/null &
    echo $! >dns.pid
    sleep 1
    cat nat.log dns.log
    router ip link set nat196 up
    router ip -6 route add 64:ff9b::/96 dev nat196
    router ip route add 192.0.2.112/28 dev nat196
    router iptables -t nat -A POSTROUTING -s 192.0.2.112/28 -o eth0 -j MASQUERADE
    ip -6 route add 64:ff9b::/96 via fe80::73 dev wlan0 table wlan0
    check_http 192.0.2.80 18080 DNS_SHIELD_NAT64_IPV4_OK
    check_http 64:ff9b::c000:250 18080 DNS_SHIELD_NAT64_IPV4_OK
    check_http 2001:db8:73:1::53 18081 DNS_SHIELD_NATIVE_IPV6_OK

    # Log only lab endpoint metadata. Keep full flags for Private DNS probes.
    nohup nsenter -t "$gateway" -n -- tcpdump -nni lan0 -l -q -tt \
        'ip6 and ((dst host fd29:1a5d:7c0d::1 and (port 53 or port 853)) or
          ((host 2001:db8:73:1::99 or host 2001:db8:73:1::53 or host 64:ff9b::808:808 or host 64:ff9b::c000:250)
          and (port 53 or port 443 or port 18080 or port 18081 or icmp6)))' \
        >flows.log 2>&1 </dev/null &
    echo $! >cap.pid
    nohup nsenter -t "$gateway" -n -- tcpdump -nni lan0 -l -tt \
        'ip6 and ((host fd29:1a5d:7c0d::1 and port 853) or
          (tcp and (host 2001:db8:73:1::99 or host 64:ff9b::808:808) and port 443 and (ip6[53] & 6 != 0)))' \
        >flags.log 2>&1 </dev/null &
    echo $! >flags.pid
    sleep 1
    for file in *.pid; do echo "$file $(cat "$file")"; done
    router ss -ltun
}

ipv6_only() {
    # Keep DHCP traffic on the lab link even when Android reconnects after losing IPv4.
    tc filter del dev wlan0 egress protocol ipv6 pref 123
    tc qdisc add dev wlan0 root handle 1: prio
    tc filter add dev wlan0 parent 1: protocol ip pref 124 matchall action mirred egress redirect dev lab0
    tc filter add dev wlan0 parent 1: protocol ipv6 pref 123 matchall action mirred egress redirect dev lab0
    ip addr del 192.0.2.30/32 dev lab0
    ip addr del 10.0.2.16/24 dev wlan0
    sleep 2
    for attempt in 1 2 3 4 5 6; do
        router ./ra
        sleep 2
        if dumpsys connectivity | grep 'NetworkAgentInfo.*WIFI.*IS_VALIDATED.*2001:db8:73:1:' | grep -qv '10.0.2.16'; then
            ip -6 route replace 64:ff9b::/96 via fe80::73 dev wlan0 table wlan0
            if ip -4 -br addr | grep -v '^lo ' | grep -q '/'; then
                fail "Unexpected IPv4 address without CLAT"
            fi
            return 0
        fi
    done
    fail "Android did not validate the IPv6-only link"
}

enable_clat() {
    old=$(cat dns.pid)
    [ "$(readlink "/proc/$old/exe")" = "$PWD/fixture" ] && [ "$old" != "$(cat nat.pid)" ] ||
        fail "Refusing to stop an unknown DNS process"
    kill "$old"
    sleep 1
    nohup nsenter -t "$gateway" -n -- ./fixture clat >>dns.log 2>&1 </dev/null &
    echo $! >dns.pid
    router ./ra clat
    for attempt in 1 2 3 4 5 6; do
        sleep 1
        if ip -4 route get 192.0.2.80 | grep 'dev v4-wlan0'; then
            check_http 192.0.2.80 18080 DNS_SHIELD_NAT64_IPV4_OK
            return 0
        fi
    done
    fail "Android did not install the CLAT route"
}

case "${1:-}" in
    LabDualStack) dual_stack ;;
    LabIPv6OnlyNoClat|LabIPv6Only)
        check_router
        [ "$namespace" = "$(cat ns.id)" ] || fail "Router namespace changed"
        check_services
        case "$(cat profile):$1" in
            LabDualStack:LabIPv6OnlyNoClat) ipv6_only ;;
            LabIPv6OnlyNoClat:LabIPv6Only) enable_clat ;;
            *) fail "Run dual-stack, IPv6-only without CLAT, then IPv6-only with CLAT" ;;
        esac
        ;;
    *) fail "Unknown lab profile" ;;
esac
check_services
ip -br addr
ip -6 route show table wlan0
dumpsys connectivity | grep -E 'Active default|NetworkAgentInfo.*(WIFI|CELLULAR)' | cut -c 1-1100
echo "$1" >profile

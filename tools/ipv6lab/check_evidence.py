"""Cross-check one isolated API 35 IPv6 lab run against its gateway observations."""

import argparse
import re
from pathlib import Path

PROFILES = ("LabDualStack", "LabIPv6OnlyNoClat", "LabIPv6Only")
TESTS = {"nativeIpv6Dns64Nat64AndBackupResolver", "strictDohBackupUsesIpv6BootstrapOverNat64"}
PRIMARY = "2001:db8:73:1::99"
BACKUP = "2001:db8:73:1::53"
DOH = "64:ff9b::808:808"
IPV4 = r"\b(?:[0-9]+\.){3}[0-9]+/"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_tests(result):
    methods = re.findall(r"^INSTRUMENTATION_STATUS: test=(\S+)", result, re.M)
    codes = re.findall(r"^INSTRUMENTATION_STATUS_CODE: (\S+)", result, re.M)
    require(codes == ["1", "0", "1", "0"] and methods[::2] == methods[1::2]
            and set(methods) == TESTS and len(methods) == 4
            and result.rstrip().endswith("INSTRUMENTATION_CODE: -1")
            and "OK (2 tests)" in result.splitlines(),
            "expected both controlled network tests to finish successfully")


def check_network(profile, net, dns):
    wlan = re.search(r"^wlan0 +UP +(.+)$", net, re.M)
    default = re.search(r"^Active default network: (\d+)", net, re.M)
    require(wlan and ":" in wlan[1] and re.search(r"^default via \S*:\S* dev wlan0\b", net, re.M)
            and default
            and any(f"network{{{default[1]}}}" in line and "WIFI CONNECTED" in line
                    and "IS_VALIDATED" in line for line in net.splitlines()),
            "missing validated default IPv6 Wi-Fi network")
    if profile == "LabDualStack":
        require("10.0.2.16/24" in wlan[1].split()
                and "GET DNS_SHIELD_NAT64_IPV4_OK from 192.0.2.30" in dns.splitlines(),
                "missing direct IPv4 path")
        return

    require(not re.search(IPV4, wlan[1]), "unexpected IPv4 Wi-Fi address")
    if profile == "LabIPv6OnlyNoClat":
        require("v4-wlan0" not in net and not re.search(
            rf"^(?!lo\s)\S+\s+(?:UP|UNKNOWN)\s+.*{IPV4}", net, re.M),
            "unexpected active IPv4 interface in no-CLAT profile")
    else:
        require("mIface: v4-wlan0, mState: RUNNING" in net
                and re.search(rf"^v4-wlan0\s+(?:UP|UNKNOWN)\s+{IPV4}", net, re.M),
                "CLAT not running")


def check_virtual_dns(flows, flags):
    # Android's automatic Private DNS probe sends empty SYNs. Match both captures
    # by source socket and count, including retransmits. Reject replies and payload.
    virtual = "fd29:1a5d:7c0d::1"
    error = "unexpected traffic to the virtual DNS endpoint escaped the VPN"
    require(f" > {virtual}.53:" not in flows, error)
    probes, syns = [], []
    for text, pattern, sockets in (
        (flows, r"tcp 0", probes),
        (flags, r"Flags \[S\], .*length 0", syns),
    ):
        for line in text.splitlines():
            if f"{virtual}.853" in line:
                match = re.search(rf"IP6 (\S+) > {virtual}\.853: {pattern}$", line)
                require(match, error)
                sockets.append(match[1])
    require(sorted(probes) == sorted(syns), error)
    return len(probes)


def check_failover(flows, flags):
    probes = check_virtual_dns(flows, flags)
    # Ignore background traffic, but match each response to the initiating socket.
    require(re.search(rf"IP6 ([\da-f:]+)\.\d+ > {PRIMARY}\.53: UDP,.*?"
                      rf"IP6 {PRIMARY} > \1: ICMP6, [^\n]*unreachable port, {PRIMARY} udp port 53,"
                      rf".*?IP6 (\S+) > {BACKUP}\.53: UDP,.*?IP6 {BACKUP}\.53 > \2: UDP,",
                      flows, re.S), "missing primary DNS rejection followed by a backup reply")
    require(re.search(rf"IP6 (\S+) > {PRIMARY}\.443: Flags \[S\].*?"
                      rf"IP6 {PRIMARY}\.443 > \1: Flags \[R\.?\].*?"
                      rf"IP6 (\S+) > {DOH}\.443: Flags \[S\].*?"
                      rf"IP6 {DOH}\.443 > \2: Flags \[S\.\]", flags, re.S),
            "missing primary DoH reset followed by a backup handshake")
    return probes


def check_profile(directory, profile):
    def read(suffix):
        return (directory / f"{profile}{suffix}.txt").read_text(encoding="utf-8-sig")

    check_tests(read(""))
    dns = read("-dns")
    check_network(profile, read("-net"), dns)
    probes = check_failover(read("-flows"), read("-flags"))
    print(f"{profile}: {probes} empty SYN probes to virtual DNS port 853")
    require(all(f"backup DNS64 ipv4-only.dns-shield.test type={t}" in dns.splitlines() for t in (1, 28)),
            "missing A or AAAA lookup on the backup DNS64 resolver")
    require(re.search(r"GET DNS_SHIELD_NATIVE_IPV6_OK from [0-9a-f]*:", dns), "missing native IPv6 HTTP")
    require(re.search(r"GET DNS_SHIELD_NAT64_IPV4_OK from 192\.0\.2\.(11[2-9]|12[0-6])$", dns, re.M),
            "missing translated IPv4 HTTP request")
    nat = read("-nat").splitlines()
    require("SYN-ACK 64:ff9b::c000:250 <> 192.0.2.80 port=18080" in nat, "missing NAT64 HTTP reply")
    require(f"SYN-ACK {DOH} <> 8.8.8.8 port=443" in nat, "missing NAT64 DoH reply")
    if profile == "LabIPv6Only":
        probe = (directory / "CLAT-probe.txt").read_text(encoding="utf-8-sig")
        require("192.0.2.80 dev v4-wlan0" in probe and "DNS_SHIELD_NAT64_IPV4_OK" in probe.splitlines(),
                "missing successful IPv4 request over CLAT")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="Result directory for one complete lab run")
    directory = parser.parse_args().directory
    for profile in PROFILES:
        try:
            check_profile(directory, profile)
        except (ValueError, OSError) as error:
            parser.exit(1, f"{profile}: {error}\n")
        print(f"{profile}: 2/2, network and gateway evidence confirmed")


if __name__ == "__main__":
    main()

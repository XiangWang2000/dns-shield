"""Exercise lab evidence validation without an Android emulator or network."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools.ipv6lab import check_evidence as lab

REPORT = "".join(
    f"INSTRUMENTATION_STATUS: test={method}\nINSTRUMENTATION_STATUS_CODE: {code}\n"
    for method in ("nativeIpv6Dns64Nat64AndBackupResolver", "strictDohBackupUsesIpv6BootstrapOverNat64")
    for code in (1, 0)
) + "OK (2 tests)\nINSTRUMENTATION_CODE: -1\n"

NET = """wlan0 UP 2001:db8::1/64
default via fe80::73 dev wlan0
Active default network: 105
NetworkAgentInfo{network{105} ni{WIFI CONNECTED extra: } Score(Policies : IS_VALIDATED)}
"""
DNS = """backup DNS64 ipv4-only.dns-shield.test type=1
backup DNS64 ipv4-only.dns-shield.test type=28
GET DNS_SHIELD_NATIVE_IPV6_OK from 2001:db8::1
GET DNS_SHIELD_NAT64_IPV4_OK from 192.0.2.126
"""
NAT = """SYN-ACK 64:ff9b::c000:250 <> 192.0.2.80 port=18080
SYN-ACK 64:ff9b::808:808 <> 8.8.8.8 port=443
"""
FLOWS = """IP6 fd00::1.1088 > 2001:db8:73:1::99.53: UDP, length 43
IP6 2001:db8:73:1::99 > fd00::1: ICMP6, destination unreachable, unreachable port, 2001:db8:73:1::99 udp port 53,
IP6 fd00::1.1024 > 2001:db8:73:1::53.53: UDP, length 43
IP6 2001:db8:73:1::53.53 > fd00::1.1024: UDP, length 59
"""
FLAGS = """IP6 fd00::1.1234 > 2001:db8:73:1::99.443: Flags [S]
IP6 2001:db8:73:1::99.443 > fd00::1.1234: Flags [R.]
IP6 fd00::1.2345 > 64:ff9b::808:808.443: Flags [S]
IP6 64:ff9b::808:808.443 > fd00::1.2345: Flags [S.]
"""


class LabEvidenceTest(unittest.TestCase):
    def test_requires_both_successful_methods_and_complete_report(self):
        lab.check_tests(REPORT)
        for invalid in (
            REPORT.replace("strictDohBackupUsesIpv6BootstrapOverNat64", "nativeIpv6Dns64Nat64AndBackupResolver"),
            REPORT.replace("STATUS_CODE: 0", "STATUS_CODE: -3", 1),
            REPORT.split("INSTRUMENTATION_CODE:")[0],
        ):
            with self.subTest(report=invalid), self.assertRaises(ValueError):
                lab.check_tests(invalid)

    def test_requires_ordered_rejection_and_matching_backup_socket(self):
        lab.check_failover(FLOWS, FLAGS)
        for packet in ("53: UDP, length 43", "853: tcp 0"):
            with self.subTest(packet=packet), self.assertRaisesRegex(ValueError, "escaped"):
                lab.check_failover(FLOWS + "IP6 fd00::1.1088 > fd29:1a5d:7c0d::1." + packet, FLAGS)
        for flows, flags in (
            (FLOWS.replace("unreachable port", "other"), FLAGS),
            (FLOWS.replace("> fd00::1.1024:", "> fd00::1.1000:"), FLAGS),
            (FLOWS, FLAGS.replace("[R.]", "[S.]")),
            (FLOWS, FLAGS.replace("> fd00::1.2345:", "> fd00::1.2000:")),
            (FLOWS, "\n".join(reversed(FLAGS.splitlines()))),
        ):
            with self.subTest(flows=flows, flags=flags), self.assertRaises(ValueError):
                lab.check_failover(flows, flags)

    def test_only_verified_empty_private_dns_syn_probes_are_accepted(self):
        endpoint = "fd29:1a5d:7c0d::1.853"
        outbound = f"IP6 fd00::1.1088 > {endpoint}: "
        flow = outbound + "tcp 0\n"
        syn = outbound + "Flags [S], seq 11, win 65535, length 0\n"
        lab.check_failover(FLOWS + flow * 2, FLAGS + syn * 2)
        for summary, detail in (
            (flow, ""),
            (flow * 2, syn),
            (flow, syn.replace(".1088", ".1099")),
            (flow, syn.replace("[S]", "[.]")),
            (flow, syn.replace("length 0", "length 1")),
            (flow.replace("tcp 0", "tcp 1"), syn),
            (flow.replace("tcp 0", "UDP, length 30"), syn),
            (flow, syn + f"IP6 {endpoint} > fd00::1.1088: Flags [S.], length 0\n"),
        ):
            with self.subTest(summary=summary, detail=detail), self.assertRaisesRegex(ValueError, "escaped"):
                lab.check_failover(FLOWS + summary, FLAGS + detail)

    def test_rejects_wrong_underlay(self):
        for profile, net in (
            ("LabDualStack", NET),
            ("LabIPv6Only", NET),
            ("LabIPv6Only", NET + "clat{mIface: v4-wlan0, mState: RUNNING}\n"),
            ("LabIPv6OnlyNoClat", NET.replace("fe80::73", "192.0.2.1")),
            ("LabIPv6OnlyNoClat", NET + "eth0 UP 192.0.2.7/24\n"),
            ("LabIPv6OnlyNoClat", NET.replace("IS_VALIDATED", "EVER_VALIDATED")),
            ("LabIPv6OnlyNoClat", NET.replace("network{105}", "network{106}")),
        ):
            with self.subTest(profile=profile, net=net), self.assertRaises(ValueError):
                lab.check_network(profile, net, DNS)

    def test_explicit_run_directory_and_missing_or_incomplete_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for profile in lab.PROFILES:
                net, dns = NET, DNS
                if profile == "LabDualStack":
                    net = NET.replace("UP ", "UP 10.0.2.16/24 ")
                    dns += "GET DNS_SHIELD_NAT64_IPV4_OK from 192.0.2.30\n"
                if profile == "LabIPv6Only":
                    net += "v4-wlan0 UNKNOWN 192.0.0.4/32\nclat{mIface: v4-wlan0, mState: RUNNING}\n"
                for suffix, text in (("", REPORT), ("-net", net), ("-dns", dns), ("-nat", NAT),
                                     ("-flows", FLOWS), ("-flags", FLAGS)):
                    (root / f"{profile}{suffix}.txt").write_text(text, encoding="utf-8-sig")
            probe = root / "CLAT-probe.txt"
            probe.write_text("192.0.2.80 dev v4-wlan0\nDNS_SHIELD_NAT64_IPV4_OK\n", encoding="utf-8")
            command = [sys.executable, "-B", "-O", lab.__file__, folder]
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.count("2/2"), 3)
            probe.write_text("192.0.2.80 dev v4-wlan0\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "CLAT"):
                lab.check_profile(root, "LabIPv6Only")
            nat = root / "LabDualStack-nat.txt"
            nat.write_text(NAT.replace("8.8.8.8", "8.8.4.4"), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "DoH"):
                lab.check_profile(root, "LabDualStack")
            nat.unlink()
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(nat.name, result.stderr)

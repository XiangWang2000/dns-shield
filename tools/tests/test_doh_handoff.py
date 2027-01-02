import unittest
from unittest.mock import patch

from tools import doh_handoff as lab


WIFI = "NetworkAgentInfo{network{100} handle{1} ni{WIFI CONNECTED extra: } Score(Policies : IS_VALIDATED)}"
CELL = "NetworkAgentInfo{network{101} handle{2} ni{MOBILE[HSPA] CONNECTED extra: } Score(Policies : IS_VALIDATED)}"
VPN = "NetworkAgentInfo{network{102} handle{3} ni{VPN CONNECTED extra: } Score(Policies : IS_VALIDATED)}"


class HandoffTest(unittest.TestCase):
    def test_telephony_must_be_registered_before_enabling_data(self):
        with patch.object(lab, "adb", side_effect=["Service phone: not found", "Service phone: found"]) as adb, \
                patch.object(lab.time, "sleep"):
            lab.wait_for_phone()
        self.assertEqual(adb.call_count, 2)
        adb.assert_called_with("shell", "service", "check", "phone")

    def test_missing_phone_service_fails_before_network_setup(self):
        with patch.object(lab, "adb", return_value="Service phone: not found"), \
                patch.object(lab.time, "monotonic", side_effect=[0, 1, 30]), patch.object(lab.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "phone service unavailable"):
                lab.wait_for_phone()

    def test_wifi_waits_for_currently_validated_mobile_before_first_switch(self):
        wifi = "Active default network: 100\n" + WIFI + "\n"
        states = [wifi + VPN, wifi + CELL.replace("IS_VALIDATED", "EVER_VALIDATED"), wifi + CELL]
        with patch.object(lab, "adb", side_effect=states) as adb, patch.object(lab.time, "sleep"):
            lab.wait_for_source("WIFI")
        self.assertEqual(adb.call_count, 3)

    def test_reverse_needs_mobile_default_without_old_wifi(self):
        mobile = "Active default network: 101\n" + CELL
        states = ["Active default network: 102\n" + VPN + "\n" + CELL, mobile + "\n" + WIFI, mobile]
        with patch.object(lab, "adb", side_effect=states) as adb, patch.object(lab.time, "sleep"):
            lab.wait_for_source("MOBILE")
        self.assertEqual(adb.call_count, 3)

    def test_unavailable_cellular_stops_before_instrumentation_or_switch(self):
        with patch.object(lab, "adb", return_value="Active default network: 100\n" + WIFI) as adb, \
                patch.object(lab.time, "monotonic", side_effect=[0, 1, 30]), patch.object(lab.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "Before VPN.*validated cellular"):
                lab.handoff(None, None, "wifi-to-cellular")
        adb.assert_called_once_with("shell", "dumpsys", "connectivity")

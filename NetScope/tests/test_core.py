"""Unit tests for parsing, authorisation rules, OUI lookup and report safety."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import oui  # noqa: E402
from app.config import Settings  # noqa: E402
from app.errors import NetworkNotAllowedError  # noqa: E402
from app.scanners import hosts, traffic  # noqa: E402
from app.services import report_service  # noqa: E402


class HostParserTests(unittest.TestCase):
    def test_mac_normalisation(self):
        self.assertEqual(hosts.normalise_mac("AA-BB-CC-DD-EE-FF"), "aa:bb:cc:dd:ee:ff")
        self.assertEqual(hosts.normalise_mac("aabb.ccdd.eeff"), "aa:bb:cc:dd:ee:ff")
        self.assertIsNone(hosts.normalise_mac("not-a-mac"))

    def test_windows_arp_table(self):
        text = (
            "Interface: 192.168.1.10 --- 0x5\n"
            "  Internet Address      Physical Address      Type\n"
            "  192.168.1.1            aa-bb-cc-dd-ee-ff     dynamic\n"
            "  192.168.1.42           00:11:22:33:44:55     dynamic\n"
        )
        parsed = hosts.parse_arp_text(text)
        self.assertEqual(parsed["192.168.1.1"]["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(parsed["192.168.1.42"]["mac"], "00:11:22:33:44:55")


class TrafficParserTests(unittest.TestCase):
    def test_netstat_connections(self):
        text = (
            "  Proto  Local Address          Foreign Address        State           PID\n"
            "  TCP    192.168.1.10:52344     93.184.216.34:443      ESTABLISHED     4242\n"
            "  TCP    0.0.0.0:8080           0.0.0.0:0              LISTENING       120\n"
            "  UDP    0.0.0.0:5353           *:*                                    900\n"
        )
        records = traffic.parse_connections(text)
        self.assertEqual(len(records), 3)
        self.assertEqual(records[0]["service"], "HTTPS")
        self.assertEqual(records[0]["pid"], 4242)
        self.assertEqual(records[1]["service"], "HTTP-alt")
        self.assertEqual(records[2]["transport"], "UDP")

    def test_netstat_e_counters(self):
        text = (
            "Interface Statistics\n"
            "                           Received            Sent\n"
            "Bytes                      1048576         524288\n"
            "Unicast Packets               2048           1024\n"
            "Errors                           0              0\n"
        )
        parsed = traffic.parse_netstat_e(text)
        self.assertEqual(parsed["bytes_recv"], 1048576)
        self.assertEqual(parsed["bytes_sent"], 524288)
        self.assertEqual(parsed["packets_recv"], 2048)


class ConfigTests(unittest.TestCase):
    def test_allowlist_rejects_unauthorised_subnet(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "config.json"
            path.write_text('{"allowed_networks": ["192.168.1.0/24"]}', encoding="utf-8")
            settings = Settings(path)
            self.assertEqual(
                str(settings.validate_target("192.168.1.128/25", [])), "192.168.1.128/25"
            )
            with self.assertRaises(NetworkNotAllowedError):
                settings.validate_target("10.10.0.0/24", [])
            with self.assertRaises(NetworkNotAllowedError):
                settings.validate_target("8.8.8.0/24", [])

    def test_auto_allowlist_uses_detected_networks(self):
        with tempfile.TemporaryDirectory() as folder:
            settings = Settings(Path(folder) / "config.json")
            import ipaddress

            detected = [ipaddress.IPv4Network("192.168.50.0/24")]
            self.assertEqual(str(settings.validate_target(None, detected)), "192.168.50.0/24")


class OuiTests(unittest.TestCase):
    def test_seed_vendor_lookup(self):
        vendor, source = oui.lookup_vendor("00:0C:29:11:22:33")
        self.assertIsNotNone(vendor)
        self.assertIn("VMware", vendor)
        self.assertIn(source, ("seed", "ieee"))
        self.assertEqual(oui.lookup_vendor(None), (None, None))


class ReportTests(unittest.TestCase):
    def test_html_escapes_untrusted_values(self):
        report = {
            "tool": {"name": "NetScope", "version": "1.0.0"},
            "generated_at": "2026-01-01T00:00:00+00:00",
            "scan": {
                "id": 1, "started_at": "now", "target": "192.168.1.0/24",
                "status": "completed", "gateway": "192.168.1.1", "duration_ms": 1200,
                "error": None,
            },
            "devices": [{
                "ip": "192.168.1.9", "mac": "aa:bb:cc:dd:ee:ff",
                "hostname": "<script>alert(1)</script>", "vendor": "Test",
                "response_ms": 2.0, "is_new": True, "discovery_method": "icmp",
            }],
            "traffic": {},
            "connections": {},
        }
        rendered = report_service.render_html(report)
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertIn("Rapport NetScope", rendered)


if __name__ == "__main__":
    unittest.main(verbosity=2)

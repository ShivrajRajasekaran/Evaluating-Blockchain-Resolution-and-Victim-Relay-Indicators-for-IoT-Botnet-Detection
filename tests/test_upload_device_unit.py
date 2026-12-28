"""
tests/test_upload_device_unit — the device unit on the product (upload) path.

Revision round 2, review item R3-NEW-1. The research track scores each IoT-23
capture on the device address its README documents; the upload path used to
fall back to Python's ``ipaddress.is_private``, which also matches 0.0.0.0/8,
240/4, broadcast, link-local, the documentation ranges and ``::``. These tests
pin the corrected product behaviour:

  (a) an upload that names a recognised IoT-23 scenario whose local README
      documents a device is scored on that address only;
  (b) otherwise devices are strict RFC 1918 IPv4 (10/8, 172.16/12,
      192.168/16), plus an explicit or configured device list, which wins.

They also pin that the research ``auto`` unit still uses the broad rule, so
the pre-revision totals stay reproducible.

All addresses are RFC 1918, RFC 5737, carrier-grade NAT, link-local or
unspecified; no real third-party host is named. No network access.
"""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

import pandas as pd

from src.api import pipeline as P
from src.config import ConfigNode, load_config
from src.ingest import iot23_devices as DU
from src.ingest import operational_zeek as op
from src.ingest.iot23 import (FALLBACK_PRIVATE, FALLBACK_RFC1918, IoT23Error,
                              identify_devices)
from src.schema import columns as K
from src.storage import Database, Repository, migrate

from tests.test_iot23_adapter import DEV, DEV2, PEER_A, T0, row, write_log
from tests.test_operational_zeek import PLAIN_FIELDS

# Addresses that is_private accepts but that are not LAN hosts.
NOT_LAN = ("0.0.0.0", "169.254.15.115", "255.255.255.255", "240.0.0.1",
           "192.0.2.10", "198.51.100.7", "::", "fe80::1")
HONEYPOT = "CTU-Honeypot-Capture-5-1"


def _frame(pairs) -> pd.DataFrame:
    return pd.DataFrame({"id.orig_h": [a for a, _ in pairs],
                         "id.resp_h": [b for _, b in pairs]})


def _rows(src, *, start=T0, n=6, dst=PEER_A):
    """n flows from ``src`` spread over two 300 s windows."""
    return [row(start + 60 * i, **{"id.orig_h": src, "id.resp_h": dst})
            for i in range(n)]


def _cfg(**product_overrides) -> ConfigNode:
    data = load_config().as_dict()
    data["product"].update(product_overrides)
    return ConfigNode(data)


class FallbackRule(unittest.TestCase):
    """identify_devices: the two fallbacks, side by side."""

    def setUp(self):
        self.df = _frame([(DEV, PEER_A)] + [(a, PEER_A) for a in NOT_LAN]
                         + [("10.1.2.3", PEER_A), ("172.20.0.5", PEER_A)])

    def test_rfc1918_fallback_keeps_only_lan_ipv4(self):
        scan = identify_devices(self.df, fallback=FALLBACK_RFC1918)
        self.assertEqual(scan.devices, {DEV, "10.1.2.3", "172.20.0.5"})
        self.assertIn("RFC 1918", scan.basis)
        for addr in NOT_LAN:
            self.assertNotIn(addr, scan.devices)

    def test_private_fallback_unchanged_for_research_auto_unit(self):
        scan = identify_devices(self.df)            # default = research 'auto'
        self.assertEqual(scan.basis,
                         "private address range (local_* not populated)")
        for addr in ("0.0.0.0", "169.254.15.115", "192.0.2.10", "::"):
            self.assertIn(addr, scan.devices)
        self.assertEqual(identify_devices(self.df, fallback=FALLBACK_PRIVATE)
                         .devices, scan.devices)

    def test_rfc1918_boundaries(self):
        for addr, lan in (("172.15.255.255", False), ("172.16.0.0", True),
                          ("172.31.255.255", True), ("172.32.0.0", False),
                          ("192.167.255.255", False), ("192.168.0.1", True),
                          ("11.0.0.1", False), ("100.64.0.10", False)):
            with self.subTest(addr=addr):
                self.assertEqual(DU.is_rfc1918(addr), lan)

    def test_no_lan_host_is_refused_not_guessed(self):
        df = _frame([("0.0.0.0", "255.255.255.255"), ("fe80::1", "ff02::fb")])
        with self.assertRaises(IoT23Error):
            identify_devices(df, fallback=FALLBACK_RFC1918)

    def test_unknown_fallback_rejected(self):
        with self.assertRaises(ValueError):
            identify_devices(self.df, fallback="everything")


class OperationalAdapterUsesRfc1918(unittest.TestCase):
    """The product conn.log adapter never scores a non-LAN address."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="als_devunit_"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_dhcp_and_link_local_are_not_devices(self):
        rows = (_rows(DEV) + _rows("0.0.0.0", dst="255.255.255.255")
                + _rows("169.254.15.115"))
        path = write_log(self.tmp / "conn.log", rows, fields=PLAIN_FIELDS)
        obs, report = op.ingest(path, scenario_id="op-devunit")
        self.assertEqual(report["devices"]["devices"], [DEV])
        self.assertIn("RFC 1918", report["devices"]["basis"])
        self.assertEqual(set(obs[K.DEVICE_ID]), {DEV})


class ScenarioRecognition(unittest.TestCase):
    def test_recognised_in_scenario_id_or_file_name(self):
        self.assertEqual(DU.recognise_iot23_scenario(None, "ctu-honeypot-capture-5-1"),
                         HONEYPOT)
        self.assertEqual(
            DU.recognise_iot23_scenario("", "CTU-IoT-Malware-Capture-34-1.conn.log"),
            "CTU-IoT-Malware-Capture-34-1")
        self.assertIsNone(DU.recognise_iot23_scenario("site-sensor-2026", "conn.log"))

    def test_documented_for_upload_reads_local_readme_only(self):
        tmp = Path(tempfile.mkdtemp(prefix="als_readme_"))
        try:
            (tmp / HONEYPOT).mkdir()
            (tmp / HONEYPOT / "README.md").write_text(
                f"Device: test device\nIP address: {DEV}\n", encoding="utf-8")
            (tmp / "CTU-IoT-Malware-Capture-99-1").mkdir()
            (tmp / "CTU-IoT-Malware-Capture-99-1" / "README.md").write_text(
                "no address line here\n", encoding="utf-8")
            doc = DU.documented_for_upload(tmp, HONEYPOT)
            self.assertEqual(doc.device_ips, [DEV])
            self.assertIsNone(DU.documented_for_upload(tmp, "CTU-IoT-Malware-Capture-99-1"))
            self.assertIsNone(DU.documented_for_upload(tmp, "CTU-IoT-Malware-Capture-98-1"))
            self.assertIsNone(DU.documented_for_upload(tmp, "conn.log"))
            self.assertIsNone(DU.documented_for_upload(None, HONEYPOT))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class UploadPathScope(unittest.TestCase):
    """run_pipeline, the function the dashboard upload calls."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="als_upload_unit_"))
        self.root = self.tmp / "scenarios"
        (self.root / HONEYPOT).mkdir(parents=True)
        (self.root / HONEYPOT / "README.md").write_text(
            f"Device: test device\nIP address: {DEV}\n", encoding="utf-8")
        self.db = Database(self.tmp / "app.db")
        migrate(self.db)
        rows = (_rows(DEV) + _rows(DEV2, start=T0 + 7)
                + _rows("0.0.0.0", dst="255.255.255.255", start=T0 + 11)
                + _rows("fe80::1", dst="ff02::fb", start=T0 + 13))
        self.capture = write_log(self.tmp / "conn.log.labeled", rows,
                                 fields=PLAIN_FIELDS)
        self.cfg = _cfg(iot23_scenario_root=str(self.root), device_ips=[])

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_upload(self, cfg=None, **kw):
        with self.db.transaction() as conn:
            return P.run_pipeline(self.capture, source=K.SOURCE_OP_ZEEK,
                                  repo=Repository(conn), cfg=cfg or self.cfg,
                                  source_file="conn.log.labeled", **kw)

    def test_a_recognised_iot23_scenario_uses_the_documented_device(self):
        out = self.run_upload(scenario_id=HONEYPOT)
        self.assertTrue(out.ok, out.error)
        self.assertEqual(out.devices, 1)
        scope = out.ingest_report["device_scope"]
        self.assertEqual(scope["basis"], P.SCOPE_DOCUMENTED)
        self.assertEqual(scope["device_ips"], [DEV])
        self.assertEqual(scope["scenario"], HONEYPOT)

    def test_b_otherwise_strict_rfc1918(self):
        out = self.run_upload(scenario_id="site-sensor-01")
        self.assertTrue(out.ok, out.error)
        self.assertEqual(out.ingest_report["device_scope"]["basis"],
                         P.SCOPE_FALLBACK)
        self.assertEqual(sorted(out.ingest_report["devices"]["devices"]),
                         sorted([DEV, DEV2]))
        self.assertEqual(out.devices, 2)

    def test_explicit_and_configured_lists_win(self):
        out = self.run_upload(scenario_id=HONEYPOT, device_ips=[DEV2])
        self.assertEqual(out.ingest_report["device_scope"]["basis"],
                         P.SCOPE_EXPLICIT)
        self.assertEqual(out.ingest_report["devices"]["devices"], [DEV2])
        cfg = _cfg(iot23_scenario_root=str(self.root), device_ips=[DEV2])
        out = self.run_upload(cfg=cfg, scenario_id=HONEYPOT)
        self.assertEqual(out.ingest_report["device_scope"]["basis"],
                         P.SCOPE_CONFIG)
        self.assertEqual(out.ingest_report["devices"]["devices"], [DEV2])

    def test_documented_address_absent_fails_loudly(self):
        (self.root / HONEYPOT / "README.md").write_text(
            "IP address: 10.9.9.9\n", encoding="utf-8")
        out = self.run_upload(scenario_id=HONEYPOT)
        self.assertFalse(out.ok)
        self.assertIn("README documents device", out.error)


if __name__ == "__main__":
    unittest.main()

"""
tests/test_positive_control — every bundle extractor fires on a known input.

Review item P1-6: the real-track zeros for the gateway, server-list and UPnP
features had no positive control, so a mis-join or parser mismatch would have
produced the same table. This test runs a HAND-WRITTEN, offline fixture of Zeek
TSV logs (tests/fixtures/positive_control, nothing captured or transmitted)
through the SAME bundle feature path the IoT-23 bundles use
(``src.ingest.zeek_bundle.ingest``) and asserts which extractors fire.

It also pins one extractor limitation that is by design: a UPnP control request
whose action is carried only in the SOAPAction header or the body is invisible,
because Zeek's default http.log records neither.
"""
from __future__ import annotations

import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from src.detection.engine import DetectionEngine
from src.ingest import iot23_devices as DU
from src.ingest import zeek_bundle

FIX = Path(__file__).resolve().parent / "fixtures" / "positive_control"
DEV = "192.168.1.50"
W = [pd.Timestamp("2019-01-01 00:00:00") + pd.Timedelta(minutes=5 * i)
     for i in range(4)]


class PositiveControl(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.obs, cls.rep = zeek_bundle.ingest(
            FIX / "bundle", FIX / "scenario", scenario_id="positive-control",
            device_unit=DU.UNIT_DOCUMENTED)
        cls.obs = cls.obs.assign(
            _w=pd.to_datetime(cls.obs["window_start"])).set_index("_w")
        cls.verdicts = {pd.Timestamp(v.window_start): v for v in
                        DetectionEngine().detect_frame(
                            cls.obs.reset_index(drop=True)).verdicts}

    def _at(self, w, feat):
        return float(self.obs.loc[w, feat])

    def test_fixture_yields_the_documented_device_and_four_windows(self):
        self.assertEqual(set(self.obs["device_id"]), {DEV})
        self.assertEqual(list(self.obs.index), W)
        self.assertEqual(self.rep["device_unit"], DU.UNIT_DOCUMENTED)

    # -- resolution group ------------------------------------------------
    def test_gateway_sni_extractor_fires(self):
        self.assertGreater(self._at(W[0], "ens_query_rate"), 0.0)
        self.assertAlmostEqual(self._at(W[0], "ens_query_rate"), 0.2)  # 1/5 min
        self.assertEqual(self.rep["app_layer"]["diagnostics"]
                         ["gateway_matches"], 17)

    def test_gateway_session_proportion_extractor_fires(self):
        # W0: 1 gateway session of 3 named sessions (TLS + 2 HTTP hosts)
        self.assertAlmostEqual(self._at(W[0], "rpc_endpoint_ratio"), 1 / 3)
        self.assertEqual(self._at(W[3], "rpc_endpoint_ratio"), 1.0)

    def test_server_list_extractor_fires_after_the_gateway_contact(self):
        self.assertEqual(self._at(W[0], "serverlist_pull"), 1.0)

    def test_resolved_name_entropy_extractor_fires(self):
        self.assertFalse(np.isnan(self._at(W[0], "resolution_entropy")))

    def test_gateway_rate_rule_fires_on_a_burst(self):
        # 16 contacts in one window = 3.2/min > the 3.0/min rule threshold
        self.assertAlmostEqual(self._at(W[3], "ens_query_rate"), 3.2)
        self.assertIn("ens_query_rate",
                      [h.feature for h in self.verdicts[W[3]].hits])

    # -- relay group -----------------------------------------------------
    def test_upnp_extractor_fires_on_the_configured_marker_with_ssdp(self):
        self.assertEqual(self._at(W[0], "upnp_addportmapping"), 1.0)
        self.assertEqual(self.rep["app_layer"]["diagnostics"]["ssdp_windows"],
                         2)

    def test_upnp_action_only_in_soapaction_header_cannot_fire(self):
        # Known false negative by design: /upnp/control/WANIPConn1 carries no
        # marker string, and the SOAPAction header is not in default http.log.
        self.assertEqual(self._at(W[1], "upnp_addportmapping"), 0.0)

    def test_rules_fire_for_retrieval_and_mapping(self):
        fired = [h.feature for h in self.verdicts[W[0]].hits]
        self.assertIn("serverlist_pull", fired)
        self.assertIn("upnp_addportmapping", fired)

    # -- the 0/0 case ----------------------------------------------------
    def test_session_less_window_has_nan_proportion_but_measured_rate(self):
        self.assertEqual(self._at(W[2], "ens_query_rate"), 0.0)
        self.assertTrue(np.isnan(self._at(W[2], "rpc_endpoint_ratio")))


class DeviceUnit(unittest.TestCase):
    def test_readme_parsing_variants(self):
        d = DU.parse_readme("# IP Addresses\n    - Infected device: 192.168.1.195"
                            "\n    - Default GW: 192.168.1.1\n- Probable Malware "
                            "Name: Mirai\n")
        self.assertEqual(d.device_ips, ["192.168.1.195"])
        self.assertEqual(d.default_gateway, "192.168.1.1")
        self.assertEqual(d.family, "Mirai")
        self.assertEqual(DU.parse_readme("- Infected host: 192.168.2.5\n")
                         .device_ips, ["192.168.2.5"])
        self.assertEqual(DU.parse_readme("Device: Amazon Echo Dot\n"
                                         "IP address: 192.168.2.3\n")
                         .device_ips, ["192.168.2.3"])

    def test_rfc1918_is_strict(self):
        # Python's is_private is True for all of these; none is a LAN host.
        for addr in ("0.0.255.98", "255.9.118.211", "240.1.2.3",
                     "169.254.15.115", "192.0.2.83", "198.18.0.1", "::",
                     "fe80::1"):
            self.assertFalse(DU.is_rfc1918(addr), addr)
        for addr in ("10.1.2.3", "172.16.0.1", "172.31.255.1", "192.168.1.1"):
            self.assertTrue(DU.is_rfc1918(addr), addr)

    def test_documented_unit_without_readme_refuses(self):
        with self.assertRaises(zeek_bundle.BundleError):
            zeek_bundle.ingest(FIX / "bundle", FIX / "scenario" / "bro",
                               scenario_id="x",
                               device_unit=DU.UNIT_DOCUMENTED)

    def test_unknown_unit_refuses(self):
        with self.assertRaises(zeek_bundle.BundleError):
            zeek_bundle.ingest(FIX / "bundle", FIX / "scenario",
                               scenario_id="x", device_unit="everything")


if __name__ == "__main__":
    unittest.main()

"""Materiality-determination timeline, AG 1.05(c) delay gate, Reg S-K 106 & CLI tests."""

from __future__ import annotations

import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest

from adapters.sec_cyber_8k_seal import (
    ITEM_105_REQUIRED_ELEMENTS,
    build_sample_sec_8k_package,
    evaluate_sec_8k_package,
)
from adapters.sec_cyber_8k_seal.sec_8k_seal import main
from sovereign_core.attest import sha256_hex


class TestSec8kMaterialityTimeline(unittest.TestCase):
    def test_same_instant_discovery_materiality_filing_passes(self) -> None:
        pkg = build_sample_sec_8k_package()
        ts = "2026-11-24T17:30:00Z"
        pkg["discovery_utc"] = ts
        pkg["materiality_determination_utc"] = ts
        pkg["form_8k_filed_utc"] = ts

        ev = evaluate_sec_8k_package(pkg)
        self.assertTrue(ev["sec_8k_pass"])
        self.assertEqual(ev["warnings"], [])
        self.assertEqual(ev["payload"]["assessment_window_days"], 0.0)
        self.assertTrue(ev["payload"]["filing_on_time"])

    def test_impossible_chronology_blockers(self) -> None:
        pkg1 = build_sample_sec_8k_package()
        pkg1["discovery_utc"] = "2026-11-25T10:00:00Z"
        pkg1["materiality_determination_utc"] = "2026-11-24T17:30:00Z"
        ev1 = evaluate_sec_8k_package(pkg1)
        self.assertFalse(ev1["sec_8k_pass"])
        self.assertIn("MATERIALITY_BEFORE_DISCOVERY_IMPOSSIBLE", ev1["blockers"])
        self.assertIsNone(ev1["payload"]["assessment_window_days"])

        pkg2 = build_sample_sec_8k_package()
        pkg2["discovery_utc"] = "2026-11-22T14:00:00Z"
        pkg2["materiality_determination_utc"] = "2026-11-24T17:30:00Z"
        pkg2["form_8k_filed_utc"] = "2026-11-24T17:29:59Z"
        ev2 = evaluate_sec_8k_package(pkg2)
        self.assertFalse(ev2["sec_8k_pass"])
        self.assertIn("FILING_BEFORE_MATERIALITY_IMPOSSIBLE", ev2["blockers"])
        self.assertFalse(ev2["payload"]["filing_on_time"])

        pkg3 = build_sample_sec_8k_package()
        pkg3["discovery_utc"] = "2026-11-22T14:00:00Z"
        pkg3["materiality_determination_utc"] = ""
        pkg3["form_8k_filed_utc"] = "2026-11-22T13:00:00Z"
        ev3 = evaluate_sec_8k_package(pkg3)
        self.assertFalse(ev3["sec_8k_pass"])
        self.assertIn("MISSING_MATERIALITY_DETERMINATION_TIMESTAMP", ev3["blockers"])
        self.assertIn("FILING_BEFORE_DISCOVERY_IMPOSSIBLE", ev3["blockers"])
        self.assertFalse(ev3["payload"]["filing_on_time"])

    def test_missing_vs_malformed_timestamps(self) -> None:
        pkg_missing = build_sample_sec_8k_package()
        pkg_missing["discovery_utc"] = ""
        pkg_missing["materiality_determination_utc"] = "   "
        pkg_missing["form_8k_filed_utc"] = ""
        ev_missing = evaluate_sec_8k_package(pkg_missing)
        self.assertIn("MISSING_DISCOVERY_TIMESTAMP", ev_missing["blockers"])
        self.assertIn("MISSING_MATERIALITY_DETERMINATION_TIMESTAMP", ev_missing["blockers"])
        self.assertIn("ITEM_105_MISSING_FORM_8K_FILING_TIMESTAMP", ev_missing["blockers"])

        pkg_bad = build_sample_sec_8k_package()
        pkg_bad["discovery_utc"] = "not-a-timestamp"
        pkg_bad["materiality_determination_utc"] = "2026-13-45T99:00:00Z"
        pkg_bad["form_8k_filed_utc"] = "2026/12/01"
        ev_bad = evaluate_sec_8k_package(pkg_bad)
        self.assertIn("INVALID_DISCOVERY_TIMESTAMP", ev_bad["blockers"])
        self.assertIn("INVALID_MATERIALITY_DETERMINATION_TIMESTAMP", ev_bad["blockers"])
        self.assertIn("ITEM_105_INVALID_FORM_8K_FILING_TIMESTAMP", ev_bad["blockers"])

    def test_timezone_offset_normalization_shifts_utc_deadline(self) -> None:
        pkg = build_sample_sec_8k_package()
        pkg["discovery_utc"] = "2026-11-24T12:00:00Z"
        # 22:30-05:00 -> 2026-11-25T03:30:00Z -> +4 SEC BD skipping Thu Nov 26 = Wed Dec 2, 2026
        pkg["materiality_determination_utc"] = "2026-11-24T22:30:00-05:00"
        pkg["form_8k_filed_utc"] = "2026-12-02T16:00:00Z"

        ev = evaluate_sec_8k_package(pkg)
        self.assertTrue(ev["sec_8k_pass"])
        self.assertEqual(ev["payload"]["statutory_4bd_deadline"], "2026-12-02")

    def test_unreasonable_delay_window_boundaries(self) -> None:
        # Exactly 5.00 days -> pass, no warning
        p_5 = build_sample_sec_8k_package()
        p_5["discovery_utc"] = "2026-11-19T17:30:00Z"
        p_5["materiality_determination_utc"] = "2026-11-24T17:30:00Z"
        ev_5 = evaluate_sec_8k_package(p_5)
        self.assertTrue(ev_5["sec_8k_pass"])
        self.assertEqual(ev_5["payload"]["assessment_window_days"], 5.0)
        self.assertEqual(ev_5["warnings"], [])

        # 5.01 days (5d + 864s = 5d + 14m24s) -> pass with extended window warning
        p_501 = build_sample_sec_8k_package()
        p_501["discovery_utc"] = "2026-11-19T17:15:36Z"
        p_501["materiality_determination_utc"] = "2026-11-24T17:30:00Z"
        ev_501 = evaluate_sec_8k_package(p_501)
        self.assertTrue(ev_501["sec_8k_pass"])
        self.assertEqual(ev_501["payload"]["assessment_window_days"], 5.01)
        self.assertEqual(ev_501["warnings"], ["EXTENDED_MATERIALITY_ASSESSMENT_WINDOW:5.01d"])

        # Exactly 10.00 days without justification -> pass with warning only
        p_10 = build_sample_sec_8k_package()
        p_10["discovery_utc"] = "2026-11-14T17:30:00Z"
        p_10["materiality_determination_utc"] = "2026-11-24T17:30:00Z"
        ev_10 = evaluate_sec_8k_package(p_10)
        self.assertTrue(ev_10["sec_8k_pass"])
        self.assertEqual(ev_10["payload"]["assessment_window_days"], 10.0)
        self.assertEqual(ev_10["warnings"], ["EXTENDED_MATERIALITY_ASSESSMENT_WINDOW:10.0d"])

        # 10.01 days without justification or whitespace-only justification -> blocked
        for just in (None, "", "   \t\n "):
            p_1001 = build_sample_sec_8k_package()
            p_1001["discovery_utc"] = "2026-11-14T17:15:36Z"
            p_1001["materiality_determination_utc"] = "2026-11-24T17:30:00Z"
            if just is not None:
                p_1001["unreasonable_delay_justification"] = just
            ev_1001 = evaluate_sec_8k_package(p_1001)
            self.assertFalse(ev_1001["sec_8k_pass"])
            self.assertIn("UNREASONABLE_DELAY_RISK:10.01d_WITHOUT_DOCUMENTED_JUSTIFICATION", ev_1001["blockers"])

        # 14.5 days with documented justification -> pass with warning
        p_just = build_sample_sec_8k_package()
        p_just["discovery_utc"] = "2026-11-10T05:30:00Z"
        p_just["materiality_determination_utc"] = "2026-11-24T17:30:00Z"
        p_just["unreasonable_delay_justification"] = "Forensic log reconstruction across isolated M&A subsidiary."
        ev_just = evaluate_sec_8k_package(p_just)
        self.assertTrue(ev_just["sec_8k_pass"])
        self.assertEqual(ev_just["payload"]["assessment_window_days"], 14.5)
        self.assertEqual(ev_just["warnings"], ["EXTENDED_MATERIALITY_ASSESSMENT_WINDOW:14.5d"])

    def test_deadline_exact_boundary_and_year_boundary_filing(self) -> None:
        p_on = build_sample_sec_8k_package()
        p_on["form_8k_filed_utc"] = "2026-12-01T23:59:59Z"
        ev_on = evaluate_sec_8k_package(p_on)
        self.assertTrue(ev_on["sec_8k_pass"])
        self.assertTrue(ev_on["payload"]["filing_on_time"])

        p_late = build_sample_sec_8k_package()
        p_late["form_8k_filed_utc"] = "2026-12-02T00:00:00Z"
        ev_late = evaluate_sec_8k_package(p_late)
        self.assertFalse(ev_late["sec_8k_pass"])
        self.assertIn("ITEM_105_4_BUSINESS_DAY_DEADLINE_BREACHED:filed=2026-12-02>deadline=2026-12-01", ev_late["blockers"])

        # Year-boundary Dec 27, 2027 (Mon) -> +4 BD skipping Fri Dec 31 (NYD 2028 observed) -> Mon Jan 3, 2028
        p_yb = build_sample_sec_8k_package()
        p_yb["discovery_utc"] = "2027-12-26T10:00:00Z"
        p_yb["materiality_determination_utc"] = "2027-12-27T15:00:00Z"
        p_yb["form_8k_filed_utc"] = "2028-01-03T22:00:00Z"
        ev_yb = evaluate_sec_8k_package(p_yb)
        self.assertTrue(ev_yb["sec_8k_pass"])
        self.assertEqual(ev_yb["payload"]["statutory_4bd_deadline"], "2028-01-03")

        p_yb["form_8k_filed_utc"] = "2028-01-04T00:01:00Z"
        ev_yb_late = evaluate_sec_8k_package(p_yb)
        self.assertFalse(ev_yb_late["sec_8k_pass"])
        self.assertIn("ITEM_105_4_BUSINESS_DAY_DEADLINE_BREACHED:filed=2028-01-04>deadline=2028-01-03", ev_yb_late["blockers"])

    def test_attorney_general_105c_delay_gate(self) -> None:
        # Pending request does not pause 4-BD clock
        ev_pending = evaluate_sec_8k_package(build_sample_sec_8k_package(fail_mode="ag_pending_not_approved"))
        self.assertFalse(ev_pending["sec_8k_pass"])
        self.assertEqual(ev_pending["payload"]["effective_deadline"], "2026-12-01")
        self.assertIn("AG_DELAY_REQUESTED_DOES_NOT_PAUSE_4_BUSINESS_DAY_CLOCK", ev_pending["warnings"])
        self.assertIn("ITEM_105_4_BUSINESS_DAY_DEADLINE_BREACHED:filed=2026-12-08>deadline=2026-12-01", ev_pending["blockers"])

        # Valid written AG determination (30 days from 2026-12-01 -> 2026-12-31)
        base_pkg = build_sample_sec_8k_package()
        base_root = evaluate_sec_8k_package(base_pkg)["payload"]["evidence_merkle_root"]

        p_ag = copy.deepcopy(base_pkg)
        p_ag["attorney_general_delay"] = {
            "delay_requested": True,
            "written_ag_determination_received": True,
            "approved_delay_days": 30,
            "ag_written_notice_sha256": sha256_hex(b"doj-ag-105c-written-determination-2026-11-30"),
        }
        p_ag["form_8k_filed_utc"] = "2026-12-31T20:00:00Z"
        ev_ag = evaluate_sec_8k_package(p_ag)
        self.assertTrue(ev_ag["sec_8k_pass"])
        self.assertEqual(ev_ag["payload"]["statutory_4bd_deadline"], "2026-12-01")
        self.assertEqual(ev_ag["payload"]["effective_deadline"], "2026-12-31")
        self.assertEqual(ev_ag["payload"]["ag_105c_written_delay_days"], 30)
        self.assertNotEqual(ev_ag["payload"]["evidence_merkle_root"], base_root)

        p_ag_late = copy.deepcopy(p_ag)
        p_ag_late["form_8k_filed_utc"] = "2027-01-01T00:00:01Z"
        ev_ag_late = evaluate_sec_8k_package(p_ag_late)
        self.assertFalse(ev_ag_late["sec_8k_pass"])
        self.assertIn("ITEM_105_4_BUSINESS_DAY_DEADLINE_BREACHED:filed=2027-01-01>deadline=2026-12-31", ev_ag_late["blockers"])

        # Invalid AG proofs
        valid_hash = sha256_hex(b"valid-ag-hash")
        bad_cases = [
            (0, valid_hash),
            (-5, valid_hash),
            (121, valid_hash),
            (True, valid_hash),
            ("thirty", valid_hash),
            (30, "short-hash"),
            (30, ""),
        ]
        for days, h in bad_cases:
            with self.subTest(days=days, hash_len=len(h)):
                p_bad_ag = build_sample_sec_8k_package()
                p_bad_ag["attorney_general_delay"] = {
                    "delay_requested": True,
                    "written_ag_determination_received": True,
                    "approved_delay_days": days,
                    "ag_written_notice_sha256": h,
                }
                ev_bad = evaluate_sec_8k_package(p_bad_ag)
                self.assertFalse(ev_bad["sec_8k_pass"])
                self.assertIn("INVALID_ITEM_105C_AG_DETERMINATION_PROOF", ev_bad["blockers"])
                self.assertEqual(ev_bad["payload"]["effective_deadline"], "2026-12-01")

    def test_cik_minutes_elements_and_reg_sk_106_controls(self) -> None:
        for bad_cik in ("", "0", "0000000000", "ABC", "12345678901"):
            with self.subTest(bad_cik=bad_cik):
                p = build_sample_sec_8k_package()
                p["registrant_cik"] = bad_cik
                ev = evaluate_sec_8k_package(p)
                self.assertFalse(ev["sec_8k_pass"])
                self.assertTrue(any(b.startswith("INVALID_SEC_CIK:") for b in ev["blockers"]))

        for bad_hash in ("", "abcd", "z" * 64):
            with self.subTest(bad_hash=bad_hash):
                p = build_sample_sec_8k_package()
                p["disclosure_committee_minutes_sha256"] = bad_hash
                ev = evaluate_sec_8k_package(p)
                self.assertFalse(ev["sec_8k_pass"])
                self.assertIn("MISSING_DISCLOSURE_COMMITTEE_MINUTES_SHA256", ev["blockers"])

        p_upper = build_sample_sec_8k_package()
        p_upper["disclosure_committee_minutes_sha256"] = p_upper["disclosure_committee_minutes_sha256"].upper()
        ev_upper = evaluate_sec_8k_package(p_upper)
        self.assertTrue(ev_upper["sec_8k_pass"])
        self.assertEqual(
            ev_upper["payload"]["disclosure_committee_minutes_sha256"],
            p_upper["disclosure_committee_minutes_sha256"].lower(),
        )

        for el in ITEM_105_REQUIRED_ELEMENTS:
            with self.subTest(missing_element=el):
                p_el = build_sample_sec_8k_package()
                p_el["item_105_elements"][el] = "   "
                ev_el = evaluate_sec_8k_package(p_el)
                self.assertFalse(ev_el["sec_8k_pass"])
                self.assertIn(f"ITEM_105_MISSING_ELEMENT:{el}", ev_el["blockers"])

        p_board = build_sample_sec_8k_package()
        p_board["reg_sk_106_governance"]["board_committee_notified"] = False
        ev_board = evaluate_sec_8k_package(p_board)
        self.assertFalse(ev_board["sec_8k_pass"])
        self.assertIn("REG_SK_106_BOARD_OVERSIGHT_NOTIFICATION_MISSING", ev_board["blockers"])

        ev_blackout = evaluate_sec_8k_package(build_sample_sec_8k_package(fail_mode="no_blackout"))
        self.assertFalse(ev_blackout["sec_8k_pass"])
        self.assertIn("INSIDER_TRADING_BLACKOUT_NOT_ENFORCED_PRE_8K", ev_blackout["blockers"])

    def test_immaterial_incident_path(self) -> None:
        p = {
            "registrant_cik": "1842910",
            "ticker": "acme",
            "incident_id": "SEC-2026-IMMAT-01",
            "discovery_utc": "2026-11-22T14:00:00Z",
            "materiality_determination_utc": "2026-11-24T17:30:00Z",
            "determined_material": False,
            "disclosure_committee_minutes_sha256": sha256_hex(b"immaterial-minutes"),
            "reg_sk_106_governance": {
                "board_committee_notified": True,
                "insider_trading_blackout_active": False,
            },
        }
        ev = evaluate_sec_8k_package(p)
        self.assertTrue(ev["sec_8k_pass"])
        self.assertFalse(ev["payload"]["filing_on_time"])
        self.assertEqual(ev["payload"]["registrant_cik"], "0001842910")
        self.assertEqual(ev["payload"]["ticker"], "ACME")

        p["discovery_utc"] = "2026-11-01T10:00:00Z"
        p["reg_sk_106_governance"]["board_committee_notified"] = False
        ev_fail = evaluate_sec_8k_package(p)
        self.assertFalse(ev_fail["sec_8k_pass"])
        self.assertIn("REG_SK_106_BOARD_OVERSIGHT_NOTIFICATION_MISSING", ev_fail["blockers"])
        self.assertTrue(any(b.startswith("UNREASONABLE_DELAY_RISK:") for b in ev_fail["blockers"]))

    def test_cli_main_pass_fail_and_input_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            key_dir = Path(td) / "keys"
            buf_pass = io.StringIO()
            with contextlib.redirect_stdout(buf_pass):
                rc_pass = main(["--key-dir", str(key_dir)])
            self.assertEqual(rc_pass, 0)
            out_pass = json.loads(buf_pass.getvalue())
            self.assertTrue(out_pass["sec_8k_pass"])
            self.assertEqual(out_pass["verdict"], "PASS_SEC_8K_ITEM_105_SEALED")
            self.assertEqual(out_pass["payload"]["statutory_4bd_deadline"], "2026-12-01")

            buf_fail = io.StringIO()
            with contextlib.redirect_stdout(buf_fail):
                rc_fail = main(["--fail-mode", "late_filing", "--key-dir", str(key_dir)])
            self.assertEqual(rc_fail, 2)
            out_fail = json.loads(buf_fail.getvalue())
            self.assertFalse(out_fail["sec_8k_pass"])
            self.assertEqual(out_fail["verdict"], "BLOCK_SEC_8K_NONCOMPLIANT")

            pkg_path = Path(td) / "pkg.json"
            pkg = build_sample_sec_8k_package()
            pkg["incident_id"] = "CLI-FILE-01"
            pkg_path.write_text(json.dumps(pkg), encoding="utf-8")
            buf_file = io.StringIO()
            with contextlib.redirect_stdout(buf_file):
                rc_file = main(["--input", str(pkg_path), "--key-dir", str(key_dir)])
            self.assertEqual(rc_file, 0)
            out_file = json.loads(buf_file.getvalue())
            self.assertEqual(out_file["payload"]["incident_id"], "CLI-FILE-01")


if __name__ == "__main__":
    unittest.main()

"""Tamper-evident bilateral Ed25519 + RFC 3161 + chained ledger negative tests."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from adapters.sec_cyber_8k_seal import (
    ADAPTER_NAME,
    COUNTERPARTY_ROLE,
    PRIMARY_ROLE,
    build_sample_sec_8k_package,
    evaluate_sec_8k_package,
    seal_sec_8k_attestation,
    verify_sec_8k_bundle,
)
from sovereign_core.attest import canonical_json, sha256_hex
from sovereign_core.cosign import (
    build_rfc3161_tsq,
    cosign_attestation,
    countersign_attestation,
    ensure_named_ed25519_keypair,
    initiate_cosign,
    verify_ledger_chain,
)


def _flip_first_byte_b64(b64_str: str) -> str:
    raw = bytearray(base64.b64decode(b64_str))
    raw[0] ^= 0xFF
    return base64.b64encode(bytes(raw)).decode("ascii")


class TestSec8kSealTamperNegative(unittest.TestCase):
    def _seal_valid(self, tmp: Path, *, ledger_path: Path | None = None, pkg: dict | None = None) -> dict:
        return seal_sec_8k_attestation(
            pkg or build_sample_sec_8k_package(),
            committee_key_dir=tmp / "committee",
            counsel_key_dir=tmp / "counsel",
            ledger_path=ledger_path,
            deterministic_tsq=True,
        )

    def test_fail_closed_refuses_certificate_and_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ledger = tp / "ledger.jsonl"
            for mode in ("late_filing", "ag_pending_not_approved", "no_blackout", "unreasonable_delay"):
                with self.subTest(fail_mode=mode):
                    res = seal_sec_8k_attestation(
                        build_sample_sec_8k_package(fail_mode=mode),
                        committee_key_dir=tp / "c",
                        counsel_key_dir=tp / "l",
                        ledger_path=ledger,
                        deterministic_tsq=True,
                    )
                    self.assertFalse(res["sec_8k_pass"])
                    self.assertEqual(res["exit_code"], 2)
                    self.assertEqual(res["verdict"], "BLOCK_SEC_8K_NONCOMPLIANT")
                    self.assertIsNone(res["certificate"])
                    self.assertIsNone(res["ledger_record"])
                    self.assertIn("HOLD-UNSEALED-FAIL-CLOSED", res["dossier_md"])
            self.assertFalse(ledger.exists())

    def test_payload_field_mutations_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cert = self._seal_valid(Path(td))["certificate"]
            self.assertTrue(verify_sec_8k_bundle(cert)[0])

            mutations = [
                ("effective_deadline", "2099-12-31"),
                ("statutory_4bd_deadline", "2026-12-10"),
                ("filing_on_time", False),
                ("evidence_merkle_root", "0" * 64),
                ("registrant_cik", "0009999999"),
                ("ag_105c_written_delay_days", 30),
                ("disclosure_committee_minutes_sha256", "f" * 64),
            ]
            for field, bad_val in mutations:
                with self.subTest(field=field):
                    tampered = copy.deepcopy(cert)
                    tampered["payload"][field] = bad_val
                    ok, reason = verify_sec_8k_bundle(tampered)
                    self.assertFalse(ok)
                    self.assertEqual(reason, "payload_sha256_mismatch")

    def test_cascading_payload_forgery_defeated_by_tsa_and_ed25519(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cert = self._seal_valid(Path(td))["certificate"]

            # 1. Forging payload + payload_sha256 hits RFC 3161 imprint check
            forged = copy.deepcopy(cert)
            forged["payload"]["effective_deadline"] = "2099-01-01"
            forged_hash = sha256_hex(canonical_json(forged["payload"]))
            forged["payload_sha256"] = forged_hash
            ok1, r1 = verify_sec_8k_bundle(forged)
            self.assertFalse(ok1)
            self.assertEqual(r1, "rfc3161_digest_mismatch")

            # 2. Replacing rfc3161_tsa for the forged digest hits primary envelope hash
            forged["rfc3161_tsa"] = build_rfc3161_tsq(forged_hash, include_nonce=False, include_cert=True)
            ok2, r2 = verify_sec_8k_bundle(forged)
            self.assertFalse(ok2)
            self.assertEqual(r2, "primary_envelope_sha256_mismatch")

            # 3. Recomputing primary envelope_sha256 still fails Ed25519 signature verification
            from sovereign_core.cosign import _primary_envelope_bytes

            forged["primary"]["envelope_sha256"] = sha256_hex(_primary_envelope_bytes(forged))
            ok3, r3 = verify_sec_8k_bundle(forged)
            self.assertFalse(ok3)
            self.assertEqual(r3, "primary_ed25519_signature_invalid")

    def test_signature_corruption_and_invalid_base64(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cert = self._seal_valid(Path(td))["certificate"]

            for party in ("primary", "counterparty"):
                with self.subTest(party=party, kind="bitflip"):
                    t = copy.deepcopy(cert)
                    t[party]["signature_b64"] = _flip_first_byte_b64(t[party]["signature_b64"])
                    ok, reason = verify_sec_8k_bundle(t)
                    self.assertFalse(ok)
                    self.assertEqual(reason, f"{party}_ed25519_signature_invalid")

                with self.subTest(party=party, kind="bad_b64"):
                    t = copy.deepcopy(cert)
                    t[party]["signature_b64"] = "!!!not-base64!!!"
                    ok, reason = verify_sec_8k_bundle(t)
                    self.assertFalse(ok)
                    self.assertEqual(reason, f"{party}_invalid_signature_base64")

    def test_public_key_substitution_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            cert = self._seal_valid(tp)["certificate"]
            _, attacker_pub, _ = ensure_named_ed25519_keypair(tp / "attacker", "attacker")
            attacker_pem = attacker_pub.read_text(encoding="utf-8")

            for party in ("primary", "counterparty"):
                with self.subTest(party=party):
                    t = copy.deepcopy(cert)
                    t[party]["pub_key_pem"] = attacker_pem
                    ok, reason = verify_sec_8k_bundle(t)
                    self.assertFalse(ok)
                    self.assertEqual(reason, f"{party}_key_fingerprint_mismatch")

    def test_same_key_self_cosign_blocked_at_sign_and_verify(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            p_priv, p_pub, _ = ensure_named_ed25519_keypair(tp / "primary_keys", PRIMARY_ROLE)

            # Copy the exact same keypair under counterparty role path
            cp_dir = tp / "cloned_counterparty_keys"
            cp_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p_priv, cp_dir / f"{COUNTERPARTY_ROLE}_ed25519.key.pem")
            shutil.copy2(p_pub, cp_dir / f"{COUNTERPARTY_ROLE}_ed25519.pub.pem")

            ev = evaluate_sec_8k_package(build_sample_sec_8k_package())
            pending = initiate_cosign(
                ADAPTER_NAME,
                ev["subject"],
                ev["payload"],
                primary_role=PRIMARY_ROLE,
                primary_key_dir=tp / "primary_keys",
                counterparty_role=COUNTERPARTY_ROLE,
                deterministic_tsq=True,
            )
            with self.assertRaisesRegex(ValueError, "same_key_self_cosign_forbidden"):
                countersign_attestation(
                    pending,
                    counterparty_role=COUNTERPARTY_ROLE,
                    counterparty_key_dir=cp_dir,
                    require_distinct_keys=True,
                )

            self_cosigned = countersign_attestation(
                pending,
                counterparty_role=COUNTERPARTY_ROLE,
                counterparty_key_dir=cp_dir,
                require_distinct_keys=False,
            )
            ok, reason = verify_sec_8k_bundle(self_cosigned)
            self.assertFalse(ok)
            self.assertEqual(reason, "same_key_self_cosign_forbidden")

    def test_pending_uncountersigned_and_role_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ev = evaluate_sec_8k_package(build_sample_sec_8k_package())

            pending = initiate_cosign(
                ADAPTER_NAME,
                ev["subject"],
                ev["payload"],
                primary_role=PRIMARY_ROLE,
                primary_key_dir=tp / "committee",
                counterparty_role=COUNTERPARTY_ROLE,
                deterministic_tsq=True,
            )
            ok_pending, r_pending = verify_sec_8k_bundle(pending)
            self.assertFalse(ok_pending)
            self.assertEqual(r_pending, "not_bilateral_cosigned")

            swapped = cosign_attestation(
                ADAPTER_NAME,
                ev["subject"],
                ev["payload"],
                primary_role=COUNTERPARTY_ROLE,
                primary_key_dir=tp / "counsel",
                counterparty_role=PRIMARY_ROLE,
                counterparty_key_dir=tp / "committee",
                deterministic_tsq=True,
            )
            ok_swap, r_swap = verify_sec_8k_bundle(swapped)
            self.assertFalse(ok_swap)
            self.assertEqual(r_swap, "expected_roles_mismatch")

            wrong_cp = cosign_attestation(
                ADAPTER_NAME,
                ev["subject"],
                ev["payload"],
                primary_role=PRIMARY_ROLE,
                primary_key_dir=tp / "committee",
                counterparty_role="ciso",
                counterparty_key_dir=tp / "ciso",
                deterministic_tsq=True,
            )
            ok_cp, r_cp = verify_sec_8k_bundle(wrong_cp)
            self.assertFalse(ok_cp)
            self.assertEqual(r_cp, "expected_roles_mismatch")

    def test_cross_adapter_and_invalid_payload_state_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ev = evaluate_sec_8k_package(build_sample_sec_8k_package())

            other_adapter = cosign_attestation(
                "other_adapter",
                ev["subject"],
                ev["payload"],
                primary_role=PRIMARY_ROLE,
                primary_key_dir=tp / "committee",
                counterparty_role=COUNTERPARTY_ROLE,
                counterparty_key_dir=tp / "counsel",
                deterministic_tsq=True,
            )
            ok_ad, r_ad = verify_sec_8k_bundle(other_adapter)
            self.assertFalse(ok_ad)
            self.assertEqual(r_ad, "invalid_sec_8k_adapter")

            for bad_payload_patch in (
                {"sec_8k_pass": False},
                {"sec_8k_pass": "false"},
                {"schema_version": "us.sec.form8k_item105.v99"},
            ):
                with self.subTest(patch=bad_payload_patch):
                    bad_payload = dict(ev["payload"], **bad_payload_patch)
                    cert = cosign_attestation(
                        ADAPTER_NAME,
                        ev["subject"],
                        bad_payload,
                        primary_role=PRIMARY_ROLE,
                        primary_key_dir=tp / "committee",
                        counterparty_role=COUNTERPARTY_ROLE,
                        counterparty_key_dir=tp / "counsel",
                        deterministic_tsq=True,
                    )
                    ok_st, r_st = verify_sec_8k_bundle(cert)
                    self.assertFalse(ok_st)
                    self.assertEqual(r_st, "invalid_sec_8k_payload_state")

    def test_envelope_metadata_and_missing_fields_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cert = self._seal_valid(Path(td))["certificate"]

            for meta_field, val in (
                ("subject", "cik:0000000001|ticker:EVIL|inc:FAKE"),
                ("nonce", "replayed-nonce"),
                ("issued_at", "2020-01-01T00:00:00Z"),
                ("cert_id", "SEC_CYBER_8K_SEAL-000000000000"),
            ):
                with self.subTest(meta_field=meta_field):
                    t = copy.deepcopy(cert)
                    t[meta_field] = val
                    ok, reason = verify_sec_8k_bundle(t)
                    self.assertFalse(ok)
                    self.assertEqual(reason, "primary_envelope_sha256_mismatch")

            t_top = copy.deepcopy(cert)
            del t_top["rfc3161_tsa"]
            ok_top, r_top = verify_sec_8k_bundle(t_top)
            self.assertFalse(ok_top)
            self.assertEqual(r_top, "missing_field:rfc3161_tsa")

            t_pri = copy.deepcopy(cert)
            del t_pri["primary"]["signature_b64"]
            ok_pri, r_pri = verify_sec_8k_bundle(t_pri)
            self.assertFalse(ok_pri)
            self.assertEqual(r_pri, "primary_missing_field:signature_b64")

            t_cp = copy.deepcopy(cert)
            del t_cp["counterparty"]["signature_b64"]
            ok_cp, r_cp = verify_sec_8k_bundle(t_cp)
            self.assertFalse(ok_cp)
            self.assertEqual(r_cp, "counterparty_missing_field:signature_b64")

    def test_rfc3161_tsa_anchor_tamper_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cert = self._seal_valid(Path(td))["certificate"]

            # 1. Bit-flipped TSQ DER without updating tsq_sha256
            t1 = copy.deepcopy(cert)
            t1["rfc3161_tsa"]["tsq_der_b64"] = _flip_first_byte_b64(t1["rfc3161_tsa"]["tsq_der_b64"])
            ok1, r1 = verify_sec_8k_bundle(t1)
            self.assertFalse(ok1)
            self.assertEqual(r1, "rfc3161_tsq_sha256_mismatch")

            # 2. Corrupt DER bytes with matching tsq_sha256 -> der digest check rejects
            t2 = copy.deepcopy(cert)
            bad_der = b"not-a-valid-der-tsq-blob"
            t2["rfc3161_tsa"]["tsq_der_b64"] = base64.b64encode(bad_der).decode("ascii")
            t2["rfc3161_tsa"]["tsq_sha256"] = sha256_hex(bad_der)
            ok2, r2 = verify_sec_8k_bundle(t2)
            self.assertFalse(ok2)
            self.assertEqual(r2, "rfc3161_der_digest_missing")

            # 3. Imprint bytes present inside non-ASN.1 blob with matching tsq_sha256 -> openssl rejects
            t3 = copy.deepcopy(cert)
            imprint_bytes = bytes.fromhex(t3["payload_sha256"])
            fake_der = b"\x30\x00" + imprint_bytes + b"\x00\x00"
            t3["rfc3161_tsa"]["tsq_der_b64"] = base64.b64encode(fake_der).decode("ascii")
            t3["rfc3161_tsa"]["tsq_sha256"] = sha256_hex(fake_der)
            ok3, r3 = verify_sec_8k_bundle(t3)
            self.assertFalse(ok3)
            self.assertEqual(r3, "rfc3161_openssl_tsq_invalid")

            # 4. Mutated message_imprint_sha256
            t4 = copy.deepcopy(cert)
            t4["rfc3161_tsa"]["message_imprint_sha256"] = "a" * 64
            ok4, r4 = verify_sec_8k_bundle(t4)
            self.assertFalse(ok4)
            self.assertEqual(r4, "rfc3161_digest_mismatch")

            # 5. Mutated schema
            t5 = copy.deepcopy(cert)
            t5["rfc3161_tsa"]["schema"] = "rfc3161.tsq.v99"
            ok5, r5 = verify_sec_8k_bundle(t5)
            self.assertFalse(ok5)
            self.assertEqual(r5, "rfc3161_unsupported_schema")

            # 6. Invalid base64
            t6 = copy.deepcopy(cert)
            t6["rfc3161_tsa"]["tsq_der_b64"] = "%%%bad-base64%%%"
            ok6, r6 = verify_sec_8k_bundle(t6)
            self.assertFalse(ok6)
            self.assertEqual(r6, "rfc3161_invalid_tsq_base64")

    def test_chained_ledger_and_tamper_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ledger = tp / "chain.jsonl"

            self.assertEqual(verify_ledger_chain(ledger), (False, "ledger_not_found", 0))

            pkg1 = build_sample_sec_8k_package()
            pkg2 = build_sample_sec_8k_package()
            pkg2["incident_id"] = "SEC-2026-INC-10"

            r1 = self._seal_valid(tp, ledger_path=ledger, pkg=pkg1)
            r2 = self._seal_valid(tp, ledger_path=ledger, pkg=pkg2)
            self.assertTrue(r1["sec_8k_pass"] and r2["sec_8k_pass"])
            self.assertEqual(r1["ledger_record"]["prev_ledger_hash"], "GENESIS")
            self.assertEqual(r2["ledger_record"]["prev_ledger_hash"], r1["ledger_record"]["entry_hash"])
            self.assertEqual(verify_ledger_chain(ledger), (True, "VERIFIED_LEDGER_CHAIN", 2))

            orig_lines = ledger.read_text(encoding="utf-8").splitlines()

            # 1. Tamper payload field in line 1 without updating hash
            rec1 = json.loads(orig_lines[0])
            rec1["subject"] = "cik:0000000001|ticker:FAKE|inc:1"
            p_mismatch = tp / "mismatch.jsonl"
            p_mismatch.write_text("\n".join([json.dumps(rec1), orig_lines[1]]) + "\n", encoding="utf-8")
            self.assertEqual(verify_ledger_chain(p_mismatch), (False, "entry_hash_mismatch_line:1", 0))

            # 2. Rehash line 1 without updating line 2 prev_ledger_hash
            rec1_rehashed = dict(rec1)
            body1 = {k: v for k, v in rec1_rehashed.items() if k != "entry_hash"}
            rec1_rehashed["entry_hash"] = sha256_hex(canonical_json(body1))
            p_broken_prev = tp / "broken_prev.jsonl"
            p_broken_prev.write_text(
                "\n".join([json.dumps(rec1_rehashed), orig_lines[1]]) + "\n",
                encoding="utf-8",
            )
            self.assertEqual(verify_ledger_chain(p_broken_prev), (False, "broken_prev_hash_line:2", 1))

            # 3. Corrupt JSON on line 2
            p_bad_json = tp / "bad_json.jsonl"
            p_bad_json.write_text(orig_lines[0] + "\n{not-json\n", encoding="utf-8")
            self.assertEqual(verify_ledger_chain(p_bad_json), (False, "invalid_json_line:2", 1))

            # 4. Missing entry_hash on line 1
            rec1_no_hash = {k: v for k, v in json.loads(orig_lines[0]).items() if k != "entry_hash"}
            p_no_hash = tp / "no_hash.jsonl"
            p_no_hash.write_text("\n".join([json.dumps(rec1_no_hash), orig_lines[1]]) + "\n", encoding="utf-8")
            self.assertEqual(verify_ledger_chain(p_no_hash), (False, "missing_entry_hash_line:1", 0))

    def test_evidence_merkle_root_sensitivity(self) -> None:
        base_pkg = build_sample_sec_8k_package()
        base_root = evaluate_sec_8k_package(base_pkg)["payload"]["evidence_merkle_root"]

        p_min = copy.deepcopy(base_pkg)
        p_min["disclosure_committee_minutes_sha256"] = sha256_hex(b"altered-minutes")
        self.assertNotEqual(evaluate_sec_8k_package(p_min)["payload"]["evidence_merkle_root"], base_root)

        p_105 = copy.deepcopy(base_pkg)
        p_105["item_105_elements"]["material_aspects_scope"] += " (updated)"
        self.assertNotEqual(evaluate_sec_8k_package(p_105)["payload"]["evidence_merkle_root"], base_root)

        p_106 = copy.deepcopy(base_pkg)
        p_106["reg_sk_106_governance"]["extra_board_attestation"] = True
        self.assertNotEqual(evaluate_sec_8k_package(p_106)["payload"]["evidence_merkle_root"], base_root)

        p_ag1 = copy.deepcopy(base_pkg)
        p_ag1["attorney_general_delay"] = {
            "delay_requested": True,
            "written_ag_determination_received": True,
            "approved_delay_days": 15,
            "ag_written_notice_sha256": sha256_hex(b"ag-notice-1"),
        }
        p_ag2 = copy.deepcopy(p_ag1)
        p_ag2["attorney_general_delay"]["ag_written_notice_sha256"] = sha256_hex(b"ag-notice-2")
        r_ag1 = evaluate_sec_8k_package(p_ag1)["payload"]["evidence_merkle_root"]
        r_ag2 = evaluate_sec_8k_package(p_ag2)["payload"]["evidence_merkle_root"]
        self.assertNotEqual(r_ag1, base_root)
        self.assertNotEqual(r_ag1, r_ag2)


if __name__ == "__main__":
    unittest.main()

import tempfile, unittest
from pathlib import Path
from adapters.sec_cyber_8k_seal import build_sample_sec_8k_package, seal_sec_8k_attestation, verify_sec_8k_bundle
class T(unittest.TestCase):
    def test_ok(self):
        with tempfile.TemporaryDirectory() as td:
            tp=Path(td)
            r=seal_sec_8k_attestation(build_sample_sec_8k_package(),committee_key_dir=tp/"c",counsel_key_dir=tp/"l",deterministic_tsq=True)
            self.assertTrue(r["sec_8k_pass"] and verify_sec_8k_bundle(r["certificate"])[0])
            b=seal_sec_8k_attestation(build_sample_sec_8k_package(fail_mode="late_filing"),committee_key_dir=tp/"c",counsel_key_dir=tp/"l",deterministic_tsq=True)
            self.assertFalse(b["sec_8k_pass"])
if __name__=="__main__": unittest.main()

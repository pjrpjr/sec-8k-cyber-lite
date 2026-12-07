# MAINLINE-M18-SEC-8K-CYBER Handoff

## Git Worktree & Branch
- Worktree: `ml18_sec_8k_cyber` (`.git` points to `.../worktrees/ml18_sec_8k_cyber`, outside sandbox; branch `cloud/<job_id>` managed by cloud worker).

## Files Changed & Added
- Modified `adapters/sec_cyber_8k_seal/sec_8k_seal.py`: added `us_sec_federal_holidays` (year-boundary Dec 31 observed NYD + pre-2021 Juneteenth cutoff), `add_sec_business_days` input validation, distinct missing vs malformed timestamp blockers, `FILING_BEFORE_MATERIALITY_IMPOSSIBLE` / `FILING_BEFORE_DISCOVERY_IMPOSSIBLE` checks, `approved_delay_days` bool/type hardening, strict `verify_sec_8k_bundle` adapter/state checks, and CLI `--key-dir` flag.
- Modified `adapters/sec_cyber_8k_seal/__init__.py`: exported `us_sec_federal_holidays`.
- Modified `.github/workflows/ci.yml`: added `python3 -W error::ResourceWarning -m unittest discover -s tests -v`.
- Added `tests/__init__.py`, `tests/test_sec_8k_calendar.py` (7 tests), `tests/test_materiality_timeline.py` (10 tests), `tests/test_seal_tamper_negative.py` (12 tests).
- Added `SOTA_SCOREBOARD.json` and `HANDOFF.md`.

## Passing Verification Commands
```bash
python3 -W error::ResourceWarning test_standalone.py -v
python3 -W error::ResourceWarning -m unittest discover -s tests -v
python3 -m adapters.sec_cyber_8k_seal.sec_8k_seal --key-dir /tmp/sec8k_cli_verify
python3 -m adapters.sec_cyber_8k_seal.sec_8k_seal --fail-mode late_filing --key-dir /tmp/sec8k_cli_verify
```

## Measured Results
- `test_standalone.py`: 1/1 passed in 0.103s (`0` ResourceWarnings).
- `tests/` suite: 29/29 passed in 2.672s (`0` ResourceWarnings; total 30/30 passed).
- Calendar invariant verified across 1,461 consecutive days (`2025-01-01`..`2028-12-31`), plus 2021-2023 year-boundary NYD & Juneteenth cutoffs.
- Materiality timeline verified: same-instant, impossible chronology, malformed vs missing timestamps, timezone offset normalization, 5d/10d delay boundaries, AG 1.05(c) proofs, Reg S-K 106 controls, immaterial path, and CLI exit codes (`0` PASS / `2` BLOCK).
- Tamper-negative suite verified: fail-closed unsealed holds, payload mutations, cascading TSA/Ed25519 forgery, signature corruption, pubkey substitution, same-key self-cosign rejection, role/adapter mismatches, RFC 3161 DER/imprint tampering, and chained JSONL ledger tamper modes.
- CLI receipt SHA-256: `7c23b6ff6d6cbc5076819d5f3eac29c9744b74336ce3ba06adda72b1e0583312`.

## Wave+1 Follow-Up (Owning Foreman: `ambition-fast-cash`)
- Consider optional SEC EDGAR 5:30 PM ET filing-date cutoff enforcement (filings after 17:30 ET count as next business day) and an OpenSSL CA-signed RFC 3161 `.tsr` round-trip verification test (`ca_file` branch in `verify_sec_8k_bundle`).
- Note minor Python `runpy` `RuntimeWarning` when invoking `-m adapters.sec_cyber_8k_seal.sec_8k_seal` due to eager import in `__init__.py` (worth adding `__main__.py` in Wave+1).

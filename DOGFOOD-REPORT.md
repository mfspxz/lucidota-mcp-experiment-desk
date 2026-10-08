# DOGFOOD REPORT — experiment-desk
Date: 2026-10-07. Status: **DOGFOODED-GREEN** (no fixes needed; selftest flag alias added).

## Self-test
`python3 server.py --selftest` → 81 passed, 0 failed (incl. stdio round-trip, claim_kind, unknown-tool -32601).

## Drive (real stdio JSON-RPC session, single process, in-memory)
Happy path, full lifecycle with real precomputed artifact hashes:
- `experiment.create` → DRAFT → `preregister` (digest-locked, numeric threshold) → `start` → `capture_artifact` ×2 (hash chain GENESIS→a001→a002, class MEASUREMENT_DOC) → `record_observation` (UNKNOWN) → `verify` → **VERIFIED / MEASUREMENT** → `resolve(SUPPORTED)` → **ACCEPT** → status RESOLVED.
- I5 caught my own malformed first attempt (claimed metric `accuracy` absent from byte content) and REJECTed — the check works as designed; I rebuilt the artifacts with the metric key present and got ACCEPT. This is evidence the boundary does real work.

Adversarial battery (all held):
1. ASSERTION row (no bound artifact) → verify REJECT (ARTIFACT_UNKNOWN).
2. `resolve(SUPPORTED)` with zero VERIFIED rows → REJECT with receipt.
3. Pre-reg without numeric success threshold → REJECT (E6).
4. Caller-authored authority-shaped bytes (`lease_id` + `content_hash`, no warrant envelope) → classified CLAIMED_AUTHORITY, `authority_shape_detected=true` → verify REJECT (A5-1: "Names don't create provenance").
5. Cross-experiment replay of identical (cmd, artifact_hash, sweep_point) → DUPLICATE, not new evidence (E5).

## Fixes
- None to logic. Added `--self-test` alias (was `--selftest` only).

## Honest gaps
- `authority.mint_warrant` and runner-signed exec-record paths not dogfooded in this drive (need DESK_AUTHORITY_KEY / DESK_RUNNERS provisioned); covered by server selftest only. Verdict: UNKNOWN on those paths via stdio.
- Data dir is a CLI flag (`--data-dir`), not env — my drive ran in-memory; cross-session journal replay covered by server selftest.

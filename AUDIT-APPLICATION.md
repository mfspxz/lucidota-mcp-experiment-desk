# AUDIT-APPLICATION.md

**Repository:** `~/workspace/mcp-servers/experiment-desk`  
**Date:** 2026-10-10  
**Auditor:** brutal-audit rollout slice 7/8 (parent orchestrator)
**Scope:** `server.py`, `attest_tool_test.py`, `DOGFOOD-REPORT.md`, `organelles/`

## Disposition

| R | Requirement | Repo status | Label |
|---|---|---|---|
| R-1 | No PROVEN/FIXED without dedicated re-attack sign-off | Battery PASS/HOLE is attack-matrix verification; instance-only | PROVEN as instance-only |
| R-2 | Honest bounds on every guardrail | Doctrine comments document bounds; pinned-root trust boundary added | PROVEN with documented bound |
| R-3 | Hash chain needs out-of-band head; no tamper-evidence until then | OOB head procedure documented; no checkpoint taken; chain is structured log | UNKNOWN for tamper-evidence; PROVEN as structured log |
| R-4 | Triage backlogs; standing HIGHs fixed or wont-fix with budget | No backlog doc; no standing HIGHs this pass | PROVEN |
| R-5 | Denylist/strip games best-effort with fixed budget | None in scope | NOT APPLICABLE |
| R-6 | No detector without named consumer and enforcement gate | `witness.attest` wired to `verify()`; staging-vs-promotion explicit | PROVEN |
| R-7 | Separate property tests from change-detection; protect property expectations | Battery is property-style; no change-detection suite present; `__main__` run by design | PROVEN |
| R-8 | No unsigned provenance invitation to misread | Attestations signed against pinned roots; staging declared as staging-not-promotion | PROVEN |
| R-9 | Claim logs frozen schema; superseded-by-bypass status | No fix-claim log; journal schema code-enforced | PROVEN |
| R-10 | Record-keeping in same motion as event | Journal and staged linkage written with events | PROVEN |
| R-11 | Explicit UNKNOWN list; no `probably` as PROVEN | UNKNOWN list below | UNKNOWN |
| R-12 | No unsourced oral footnotes; evidence or UNVERIFIED | `DOGFOOD-REPORT.md` claims not fully evidence-linked | UNKNOWN pending evidence links |

## Findings

### R-1 — Fix verification is instance-only until re-attack
**Label:** PROVEN as instance-only.

`attest_tool_test.py` wave-25 T-00C through T-16 is an attack-matrix battery. Its PASS/HOLE framing verifies only the listed T-cases against this build. It does not establish PROVEN/FIXED. Claims and defeats stay in one book: the battery results.

A dedicated re-attack wave with new variants must sign off before any PROVEN/FIXED statement.

### R-2 — Honest bounds on every guardrail
**Label:** PROVEN with documented bound.

Existing bounds in `server.py` doctrine comments:
- E4 artifacts are hash-chained via `capture_artifact()`; `prev_hash` is validated on restart.
- I2 `_apply_event` validates `prev_hash` links and rejects duplicate transitions.
- I11 `artifact_hash` must be full 64-character lowercase hex SHA-256.
- Staged witness attestations are never promotion.

Added honest bound: the gates assume `PINNED DESK_WITNESSES` roots are trustworthy. A compromised pin is outside the model. Hardening is frozen past that boundary.

### R-3 — Hash-chained log is structured until OOB head exists
**Label:** UNKNOWN for tamper-evidence; PROVEN as structured log.

E4 artifacts are hash-chained, but the chain lives in the runtime data dir, not the repo. The out-of-band head procedure is:
- An agent outside the desk’s write domain copies the artifact journal head (seq + head hash) to `~/workspace/dogfood/audit/oob-heads/experiment-desk.json`.

No checkpoint has been taken. Same-VM limitation is documented. Until a checkpoint exists, the chain is a structured log, not tamper-evident.

### R-4 — Backlog triage
**Label:** PROVEN.

No backlog document exists. No standing HIGHs were found in this pass. Nothing to wont-fix.

### R-5 — Denylist/strip games
**Label:** NOT APPLICABLE.

No signature/denylist/strip games in scope.

### R-6 — Detector with named consumer and enforcement gate
**Label:** PROVEN.

`witness.attest` is the detector. Named consumer: `verify()` on the merge path. The fail-closed gate chain is present. Staging-vs-promotion is explicit: staging != promotion. No detector-without-consumer found.

### R-7 — Property tests separated and protected
**Label:** PROVEN.

`attest_tool_test.py` is property-style: the attack matrix is stated as doctrine expectations (`forged witness -> REJECT W-FORGE`, etc.), not implementation terms. No change-detection tests are mixed in. The battery is not pytest-collectable by design; it runs via `python3 __main__`.

Policy: property-test expectations must never be rewritten to match behavior changes without adversarial sign-off.

### R-8 — Provenance story
**Label:** PROVEN.

Witness attestations are signed against pinned `DESK_WITNESSES` roots. Staged row-to-attestation linkage is described as staging, not promotion. No unsigned provenance invites misreading.

### R-9 — Claim log schema
**Label:** PROVEN.

No fix-claim log exists, so `SUPERSEDED-BY-BYPASS` is not applicable. The runtime journal is an event log with validated `prev_hash` links; schema is code-enforced with enum verdicts only.

### R-10 — Record-keeping timing
**Label:** PROVEN.

Journal entries and staged linkages are written in the same motion as the events.

### R-11 — Explicit UNKNOWN list
**Label:** UNKNOWN.

See UNKNOWN list below. No `probably` is treated as PROVEN.

### R-12 — Unsourced oral footnotes
**Label:** UNKNOWN pending evidence links.

`DOGFOOD-REPORT.md` claims should be evidence-linked before citation. No oral footnotes observed; unlinked report claims are UNVERIFIED until linked.

## Changes made today

- No code changes.
- Re-ran wave-25 battery: `attest_tool_test.py` via `python3 __main__`.
- This `AUDIT-APPLICATION.md` is the sole deliverable.

## Commits

- Code changes: none
- Documentation changes: `ac3183b` — this document
- Follow-up checkpoint or pin-ceremony doc: TBD

## Test counts

**MEASURED 2026-10-10:**

- `attest_tool_test.py`: 20/20 PASS via `python3 __main__`
- Not pytest-collectable by design.

## UNKNOWN list

- Who pins/rotates `DESK_WITNESSES` roots and under what ceremony: UNKNOWN.
- OOB head procedure is documented, but no checkpoint has been taken: UNKNOWN.
- Whether any production desk instance runs this build: UNKNOWN.

## Wont-fix / backlog triage

- R-4: none standing.
- Pin-ceremony doc for `DESK_WITNESSES` roots: QUEUED.

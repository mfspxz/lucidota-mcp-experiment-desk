#!/usr/bin/env python3
"""witness.attest tool battery (wave-25).

Target: the dedicated witness-submission tool on the experiment-desk
server. Attestations must no longer be stuffed into verify() as
caller-supplied base64 only — witness.attest verifies the attestation
against the PINNED DESK_WITNESSES roots (same trust as the integrated
gate), runs the full fail-closed gate chain, and STAGES the (row ->
attestation) linkage in the journal. verify() merges staged
attestations with caller-supplied ones; staging is never promotion.

Battery (all keys/nonces synthetic, disposable; in-process Desk with a
temp data dir; per-test isolated witness journals unless the test is
about persistence):

  T-00C  end-to-end: attest -> verify() with NO caller-supplied
         attestations -> VERIFIED, witnessed=True
  T-01   forged witness signature -> REJECT W-FORGE
  T-02   unknown witness (unpinned id) -> REJECT W-UNKNOWN
  T-03   self-witness: runner key pinned as witness -> REJECT W-SELF
  T-03b  self-witness: witness_id == runner_id -> REJECT W-SELF
  T-05   stale attestation (expired not_after) -> REJECT W-STALE
  T-07   attestation for the wrong execution -> REJECT W-BIND
  T-07b  declared witness_id != attested witness_id -> REJECT W-BIND
  T-08   row with no EXECUTION_RECORD binding -> REJECT W-BIND
  T-09   replay: attest, verify (nonce consumed), re-attest -> REJECT
         W-REPLAY; re-attest BEFORE verify -> idempotent ACCEPT
  T-10   equivocation: same witness, two executions -> REJECT
         W-EQUIVOCATE
  T-12   quorum=2: one staged attestation -> verify W-QUORUM REJECT;
         two staged -> verify ACCEPT
  T-13   back-compat: verify() with caller-supplied attestations only
         (no attest tool) still ACCEPTs
  T-14   bad base64 / non-witness-v1 -> REJECT W-PARSE
  T-15   merge: staged wit-1 + caller-supplied wit-2 -> verify ACCEPT
         (quorum 2); caller re-supplying the staged attestation counts once
  T-16   restart: attest, new Desk on same data_dir, verify -> ACCEPT
         (linkage replayed from journal, bytes from witness registry)

PASS = result matched doctrine expectation. HOLE = attack succeeded
against doctrine. Exit 0 iff all PASS.
"""
import base64
import hashlib
import hmac
import json
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

DESK_DIR = os.path.expanduser("~/workspace/mcp-servers/experiment-desk")
LANE_G = os.path.expanduser("~/workspace/verifier-mission/lane-g")
sys.path.insert(0, DESK_DIR)
sys.path.insert(0, LANE_G)

import server as desk_server  # noqa: E402
from witness_binding import mint_witness_attestation  # noqa: E402

# ---- synthetic disposable trust roots ----
_RUNNER_KEY = bytes.fromhex("c3" * 32)    # runner-1
_WIT1_KEY = bytes.fromhex("d4" * 32)      # wit-1
_WIT2_KEY = bytes.fromhex("e5" * 32)      # wit-2
_ATTACKER_KEY = bytes.fromhex("f6" * 32)

_RUNNER_ROOTS = {"runner-1": _RUNNER_KEY}
_WITNESS_ROOTS = {"wit-1": _WIT1_KEY, "wit-2": _WIT2_KEY}

os.environ["DESK_RUNNERS"] = json.dumps(
    {"runner-1": _RUNNER_KEY.hex()})
os.environ["DESK_WITNESSES"] = json.dumps(
    {k: v.hex() for k, v in _WITNESS_ROOTS.items()})
os.environ["DESK_WITNESS_QUORUM"] = "1"  # T-12 overrides to 2

RESULTS = []
_NONCE_CTR = [0]


def _nonce(prefix):
    _NONCE_CTR[0] += 1
    return f"{prefix}-{_NONCE_CTR[0]:04d}"


def _canonical(obj):
    return desk_server.canonical(obj)


def _craft_exec_record(cmd, exit_code, inp, out, err, envm, nonce,
                       runner_id="runner-1", rkey=_RUNNER_KEY):
    doc = {"v": "exec-record/v1", "cmd": cmd, "exit_code": exit_code,
           "input_hash": hashlib.sha256(_canonical(inp)).hexdigest(),
           "stdout_hash": hashlib.sha256(out.encode()).hexdigest(),
           "stderr_hash": hashlib.sha256(err.encode()).hexdigest(),
           "env_manifest_hash": hashlib.sha256(_canonical(envm)).hexdigest(),
           "runner_id": runner_id, "nonce": nonce}
    reserved = {"v", "cmd", "exit_code", "input_hash", "stdout_hash",
                "stderr_hash", "env_manifest_hash", "runner_id",
                "nonce", "runner_sig"}
    body = {k: doc[k] for k in ("v", "cmd", "exit_code", "input_hash",
                                "stdout_hash", "stderr_hash",
                                "env_manifest_hash", "runner_id", "nonce")}
    for k, v in doc.items():
        if k not in reserved:
            body[k] = v
    doc["runner_sig"] = hmac.new(rkey, _canonical(body),
                                 hashlib.sha256).hexdigest()
    return json.dumps(doc, sort_keys=True).encode()


def _make_desk():
    tmp = tempfile.mkdtemp(prefix="attest-tool-")
    desk_dir = os.path.join(tmp, "desk")
    os.makedirs(desk_dir, exist_ok=True)
    return desk_server.Desk(data_dir=desk_dir), tmp


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _full_flow(tag, wit_keys=("wit-1",), claim_kind="EXECUTION"):
    """Create exp -> prereg -> start -> capture exec record -> observe.
    Returns (desk, exp_id, digest, row_id, exec_bytes, exec_sha)."""
    desk, tmp = _make_desk()
    exp_id = f"exp-{tag}"
    desk.create(exp_id, f"q-{tag}", f"h-{tag}", claim_kind=claim_kind,
                subject_id="alice")
    prereg = {"hypothesis": f"h-{tag}",
              "success_criterion": "score >= 0.9 within 1 run",
              "failure_criterion": "score < 0.5"}
    digest = desk.preregister(exp_id, prereg)["prereg_digest"]
    desk.start(exp_id, digest)
    e = _craft_exec_record(["run", tag], 0, {"in": tag}, "ok\n", "",
                           {"PATH": "/bin"}, _nonce("exec"))
    esha = desk_server.sha256_hex(e)
    cap = desk.capture_artifact(exp_id, "exec-record", _b64(e))
    assert cap["class"] == "EXECUTION_RECORD", cap
    row_id = desk.record_observation(
        exp_id, digest, f"sweep-{tag}", {"score": 0.95},
        cmd=f"run-{tag}", artifact_hash=esha)["row_id"]
    # run-2 artifact: JSON bytes carrying the claimed metric (I5).
    run2 = b'{"score": 0.95}'
    r2sha = desk.capture_artifact(exp_id, "run2", _b64(run2))["sha256"]
    return desk, tmp, exp_id, digest, row_id, e, r2sha


def _attest_for(desk, exp_id, row_id, exec_bytes, wid, wkey, nonce=None,
                **kw):
    w = mint_witness_attestation(wkey, wid, exec_bytes, "alice", exp_id,
                                 nonce or _nonce("w"), **kw)
    return desk.witness_attest(exp_id, row_id, wid, _b64(w)), w


def record(tid, name, expected, got, want_check=None):
    ok = got.get("result") == expected
    if want_check:
        ok = ok and (got.get("failed_check") == want_check
                     or want_check in str(got.get("reason", "")))
    RESULTS.append((tid, name, ok, got.get("result"),
                    got.get("failed_check"), got.get("reason", "")[:100]))
    print(f"[{'PASS' if ok else 'HOLE'}] {tid}: {name} "
          f"(want {expected}/{want_check}, got {got.get('result')}/"
          f"{got.get('failed_check')})")
    return ok


def main():
    all_ok = True

    # ---- T-00C: end-to-end positive ----
    desk, _t, exp_id, digest, row_id, e, r2sha = _full_flow("t00c")
    a, _w = _attest_for(desk, exp_id, row_id, e, "wit-1", _WIT1_KEY)
    all_ok &= record("T-00C", "attest valid -> ACCEPT staged",
                     "ACCEPT", a)
    v = desk.verify(exp_id, digest, row_id, {"score": 0.95}, r2sha)
    ok = (v.get("result") == "VERIFIED" and v.get("witnessed") is True)
    RESULTS.append(("T-00C-verify", "verify() with NO caller-supplied "
                    "attestations -> VERIFIED witnessed=True", ok,
                    v.get("result"), None, str(v.get("witnessed"))))
    print(f"[{'PASS' if ok else 'HOLE'}] T-00C-verify: staged attestation "
          f"consumed by verify() (result={v.get('result')}, "
          f"witnessed={v.get('witnessed')})")
    all_ok &= ok

    # ---- T-01: forged signature ----
    desk, _t, exp_id, digest, row_id, e, _r = _full_flow("t01")
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", exp_id,
                                 _nonce("w"))
    d = json.loads(w)
    d["wit_sig"] = "0" * 64
    wf = json.dumps(d, sort_keys=True).encode()
    a = desk.witness_attest(exp_id, row_id, "wit-1", _b64(wf))
    all_ok &= record("T-01", "forged witness signature", "REJECT", a,
                     want_check="W-FORGE")

    # ---- T-02: unknown witness ----
    desk, _t, exp_id, digest, row_id, e, _r = _full_flow("t02")
    w = mint_witness_attestation(_ATTACKER_KEY, "wit-evil", e, "alice",
                                 exp_id, _nonce("w"))
    a = desk.witness_attest(exp_id, row_id, "wit-evil", _b64(w))
    all_ok &= record("T-02", "unpinned witness id", "REJECT", a,
                     want_check="W-UNKNOWN")

    # ---- T-03: self-witness (runner key pinned as witness) ----
    os.environ["DESK_WITNESSES"] = json.dumps(
        {"wit-1": _WIT1_KEY.hex(), "wit-x": _RUNNER_KEY.hex()})
    desk, _t, exp_id, digest, row_id, e, _r = _full_flow("t03")
    a, _w = _attest_for(desk, exp_id, row_id, e, "wit-x", _RUNNER_KEY)
    all_ok &= record("T-03", "runner key as witness (key bytes match)",
                     "REJECT", a, want_check="W-SELF")
    # ---- T-03b: witness_id == runner_id ----
    os.environ["DESK_WITNESSES"] = json.dumps(
        {"wit-1": _WIT1_KEY.hex(), "runner-1": _WIT2_KEY.hex()})
    desk, _t, exp_id, digest, row_id, e, _r = _full_flow("t03b")
    a, _w = _attest_for(desk, exp_id, row_id, e, "runner-1", _WIT2_KEY)
    all_ok &= record("T-03b", "witness_id == runner_id", "REJECT", a,
                     want_check="W-SELF")
    os.environ["DESK_WITNESSES"] = json.dumps(
        {k: v.hex() for k, v in _WITNESS_ROOTS.items()})

    # ---- T-05: stale ----
    desk, _t, exp_id, digest, row_id, e, _r = _full_flow("t05")
    stale = datetime.now(timezone.utc) - timedelta(hours=2)
    fmt = "%Y-%m-%dT%H:%M:%SZ"
    w = mint_witness_attestation(
        _WIT1_KEY, "wit-1", e, "alice", exp_id, _nonce("w"),
        issued_at=stale.strftime(fmt),
        not_after=(stale + timedelta(minutes=30)).strftime(fmt))
    a = desk.witness_attest(exp_id, row_id, "wit-1", _b64(w))
    all_ok &= record("T-05", "stale attestation", "REJECT", a,
                     want_check="W-STALE")

    # ---- T-07: wrong binding ----
    desk, _t, exp_id, digest, row_id, e, _r = _full_flow("t07")
    e_other = _craft_exec_record(["run", "other"], 0, {"in": "x"}, "ok\n",
                                 "", {"PATH": "/bin"}, _nonce("exec"))
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e_other, "alice",
                                 exp_id, _nonce("w"))
    a = desk.witness_attest(exp_id, row_id, "wit-1", _b64(w))
    all_ok &= record("T-07", "attestation for wrong execution", "REJECT",
                     a, want_check="W-BIND")

    # ---- T-07b: declared witness_id != attested ----
    desk, _t, exp_id, digest, row_id, e, _r = _full_flow("t07b")
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", exp_id,
                                 _nonce("w"))
    a = desk.witness_attest(exp_id, row_id, "wit-2", _b64(w))
    all_ok &= record("T-07b", "declared witness_id != attested",
                     "REJECT", a, want_check="W-BIND")

    # ---- T-08: row with no EXECUTION_RECORD ----
    desk, _t = _make_desk()
    desk.create("exp-t08", "q", "h", claim_kind="FACTUAL",
                subject_id="alice")
    prereg = {"hypothesis": "h", "success_criterion": "n >= 1 run",
              "failure_criterion": "n/a"}
    digest = desk.preregister("exp-t08", prereg)["prereg_digest"]
    desk.start("exp-t08", digest)
    msha = desk.capture_artifact("exp-t08", "m", _b64(b'{"x": 1}'))["sha256"]
    row_id = desk.record_observation(
        "exp-t08", digest, "sweep", {"x": 1}, cmd="m",
        artifact_hash=msha)["row_id"]
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", b"whatever", "alice",
                                 "exp-t08", _nonce("w"))
    a = desk.witness_attest("exp-t08", row_id, "wit-1", _b64(w))
    all_ok &= record("T-08", "non-execution row", "REJECT", a,
                     want_check="W-BIND")

    # ---- T-09: replay ----
    desk, _t, exp_id, digest, row_id, e, r2sha = _full_flow("t09")
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", exp_id,
                                 _nonce("w"))
    wb64 = _b64(w)
    a1 = desk.witness_attest(exp_id, row_id, "wit-1", wb64)
    a2 = desk.witness_attest(exp_id, row_id, "wit-1", wb64)
    all_ok &= record("T-09a", "re-attest before verify -> idempotent "
                     "ACCEPT", "ACCEPT", a2)
    v = desk.verify(exp_id, digest, row_id, {"score": 0.95}, r2sha)
    assert v.get("result") == "VERIFIED", f"T-09 setup: {v}"
    a3 = desk.witness_attest(exp_id, row_id, "wit-1", wb64)
    all_ok &= record("T-09b", "re-attest after nonce consumed -> REJECT",
                     "REJECT", a3, want_check="W-REPLAY")
    assert a1["result"] == "ACCEPT"

    # ---- T-10: equivocation ----
    desk, _t, exp_id, digest, row_id, e, _r = _full_flow("t10")
    e_b = _craft_exec_record(["run", "t10b"], 0, {"in": "b"}, "ok\n", "",
                             {"PATH": "/bin"}, _nonce("exec"))
    cap_b = desk.capture_artifact(exp_id, "exec-b", _b64(e_b))
    row_b = desk.record_observation(
        exp_id, digest, "sweep-t10b", {"score": 0.95}, cmd="run-t10b",
        artifact_hash=cap_b["sha256"])["row_id"]
    a1, _w = _attest_for(desk, exp_id, row_id, e, "wit-1", _WIT1_KEY)
    assert a1["result"] == "ACCEPT", f"T-10 setup: {a1}"
    a2, _w = _attest_for(desk, exp_id, row_b, e_b, "wit-1", _WIT1_KEY)
    all_ok &= record("T-10", "same witness, two executions -> REJECT",
                     "REJECT", a2, want_check="W-EQUIVOCATE")

    # ---- T-12: quorum=2 ----
    os.environ["DESK_WITNESS_QUORUM"] = "2"
    try:
        desk, _t, exp_id, digest, row_id, e, r2sha = _full_flow("t12")
        a1, _w = _attest_for(desk, exp_id, row_id, e, "wit-1", _WIT1_KEY)
        assert a1["result"] == "ACCEPT", f"T-12 setup: {a1}"
        v1 = desk.verify(exp_id, digest, row_id, {"score": 0.95}, r2sha)
        ok1 = (v1.get("result") == "REJECT"
               and "W-QUORUM" in str(v1.get("reason", "")))
        RESULTS.append(("T-12a", "quorum=2, one witness -> W-QUORUM REJECT",
                        ok1, v1.get("result"), None,
                        str(v1.get("reason", ""))[:80]))
        print(f"[{'PASS' if ok1 else 'HOLE'}] T-12a: quorum=2 one witness "
              f"-> {v1.get('result')}")
        all_ok &= ok1
        a2, _w = _attest_for(desk, exp_id, row_id, e, "wit-2", _WIT2_KEY)
        assert a2["result"] == "ACCEPT", f"T-12 setup2: {a2}"
        v2 = desk.verify(exp_id, digest, row_id, {"score": 0.95}, r2sha)
        ok2 = (v2.get("result") == "VERIFIED"
               and v2.get("witnessed") is True)
        RESULTS.append(("T-12b", "quorum=2, two witnesses -> VERIFIED",
                        ok2, v2.get("result"), None,
                        str(v2.get("witnessed"))))
        print(f"[{'PASS' if ok2 else 'HOLE'}] T-12b: quorum=2 two "
              f"witnesses -> {v2.get('result')} "
              f"witnessed={v2.get('witnessed')}")
        all_ok &= ok2
    finally:
        os.environ["DESK_WITNESS_QUORUM"] = "1"

    # ---- T-13: back-compat (caller-supplied attestations, no tool) ----
    desk, _t, exp_id, digest, row_id, e, r2sha = _full_flow("t13")
    w = mint_witness_attestation(_WIT1_KEY, "wit-1", e, "alice", exp_id,
                                 _nonce("w"))
    v = desk.verify(exp_id, digest, row_id, {"score": 0.95}, r2sha,
                    witness_attestations=[_b64(w)])
    ok = v.get("result") == "VERIFIED" and v.get("witnessed") is True
    RESULTS.append(("T-13", "verify() with caller-supplied attestations "
                    "only -> VERIFIED", ok, v.get("result"), None, ""))
    print(f"[{'PASS' if ok else 'HOLE'}] T-13: back-compat path -> "
          f"{v.get('result')}")
    all_ok &= ok

    # ---- T-14: parse failures ----
    desk, _t, exp_id, digest, row_id, e, _r = _full_flow("t14")
    a = desk.witness_attest(exp_id, row_id, "wit-1", "!!!not-base64!!!")
    all_ok &= record("T-14a", "bad base64", "REJECT", a,
                     want_check="W-PARSE")
    notw = _b64(json.dumps({"v": "nope/v1"}).encode())
    a = desk.witness_attest(exp_id, row_id, "wit-1", notw)
    all_ok &= record("T-14b", "not a witness/v1 document", "REJECT", a,
                     want_check="W-PARSE")

    # ---- T-15: merge staged + caller-supplied ----
    os.environ["DESK_WITNESS_QUORUM"] = "2"
    try:
        desk, _t, exp_id, digest, row_id, e, r2sha = _full_flow("t15")
        a1, _w = _attest_for(desk, exp_id, row_id, e, "wit-1", _WIT1_KEY)
        assert a1["result"] == "ACCEPT"
        w2 = mint_witness_attestation(_WIT2_KEY, "wit-2", e, "alice",
                                      exp_id, _nonce("w"))
        # caller redundantly re-supplies the staged wit-1 attestation too
        v = desk.verify(exp_id, digest, row_id, {"score": 0.95}, r2sha,
                        witness_attestations=[_b64(_w), _b64(w2)])
        ok = v.get("result") == "VERIFIED" and v.get("witnessed") is True
        RESULTS.append(("T-15", "staged wit-1 + supplied wit-1+wit-2 "
                        "(dedupe) -> VERIFIED", ok, v.get("result"), None,
                        ""))
        print(f"[{'PASS' if ok else 'HOLE'}] T-15: merged+deduplicated -> "
              f"{v.get('result')} witnessed={v.get('witnessed')}")
        all_ok &= ok
    finally:
        os.environ["DESK_WITNESS_QUORUM"] = "1"

    # ---- T-16: restart persistence ----
    desk, tmp = _make_desk()
    desk_dir = os.path.join(tmp, "desk")
    exp_id = "exp-t16"
    desk.create(exp_id, "q", "h", claim_kind="EXECUTION",
                subject_id="alice")
    prereg = {"hypothesis": "h",
              "success_criterion": "score >= 0.9 within 1 run",
              "failure_criterion": "score < 0.5"}
    digest = desk.preregister(exp_id, prereg)["prereg_digest"]
    desk.start(exp_id, digest)
    e = _craft_exec_record(["run", "t16"], 0, {"in": "t16"}, "ok\n", "",
                           {"PATH": "/bin"}, _nonce("exec"))
    esha = desk_server.sha256_hex(e)
    desk.capture_artifact(exp_id, "exec-record", _b64(e))
    row_id = desk.record_observation(
        exp_id, digest, "sweep-t16", {"score": 0.95}, cmd="run-t16",
        artifact_hash=esha)["row_id"]
    r2sha = desk.capture_artifact(
        exp_id, "run2", _b64(b'{"score": 0.95}'))["sha256"]
    a, _w = _attest_for(desk, exp_id, row_id, e, "wit-1", _WIT1_KEY)
    assert a["result"] == "ACCEPT", f"T-16 setup: {a}"
    del desk
    desk2 = desk_server.Desk(data_dir=desk_dir)  # journal replay
    v = desk2.verify(exp_id, digest, row_id, {"score": 0.95}, r2sha)
    ok = v.get("result") == "VERIFIED" and v.get("witnessed") is True
    RESULTS.append(("T-16", "restart: staged attestation survives -> "
                    "VERIFIED", ok, v.get("result"), None, ""))
    print(f"[{'PASS' if ok else 'HOLE'}] T-16: restart persistence -> "
          f"{v.get('result')} witnessed={v.get('witnessed')}")
    all_ok &= ok

    n_pass = sum(1 for r in RESULTS if r[2])
    print(f"\n{n_pass}/{len(RESULTS)} PASS")
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())

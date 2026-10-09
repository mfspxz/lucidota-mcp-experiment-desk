#!/usr/bin/env python3
"""Experiment Desk MCP server — CONSTITUTIONAL BOUNDARY.

Pure Python, stdio JSON-RPC 2.0, zero dependencies.

Exposes the experiment lifecycle as semantic operations, not raw file
access. The server itself enforces the epistemic rules; the model cannot
ask for an illegal transition and get it.

Canonical sources (read before modifying):
  ~/workspace/go50-attack/compression/experiment-desk/Experiment-Schema-Pre-Registration-Templates.md
  ~/workspace/go50-attack/compression/experiment-desk/EXP-001/VERDICT.md
  ~/workspace/go50-attack/compression/experiment-desk/ADAPT-001/VERDICT.md
  ~/workspace/go50-attack/compression/experiment-desk/REDTEAM-001/VERIFIER-REDESIGN.md
  ~/workspace/go50-attack/MUSE-CONTEXT.md  (frozen rules)

Lifecycle: DRAFT -> PRE-REGISTERED -> RUNNING -> RESOLVED
Verification (per observation row): UNKNOWN -> VERIFIED | REFUTED
  (REFUTED appends a new row; the original is never mutated or deleted.)
Claim resolution: SUPPORTED | REFUTED | INCONCLUSIVE

ENFORCEMENT (server-side, closing EXP-001 / ADAPT-001 / REDTEAM-001 holes):

  E1 resolve(SUPPORTED) requires: lifecycle RUNNING, >=1 referenced row,
     and EVERY referenced row verification == VERIFIED. UNKNOWN evidence
     + factual claim -> REJECT with receipt. (EXP-001 A06)
  E2 Verification is computed, never asserted: record_observation always
     starts UNKNOWN; the server ignores caller-supplied verification.
     verify() performs the second run comparison itself. There is no
     parameter anywhere that sets VERIFIED directly.
     (ADAPT-001: "gate trusts stated verdict" hole closed.)
  E3 Refutation is append-only: refute() appends a REFUTED row. No
     update/delete tool exists. Nothing can be un-observed. Refutation
     TAINTS the target row permanently: a tainted row can never license
     SUPPORTED, and taint is never cleared (R052).
  E4 Artifacts are hash-chained: capture_artifact() computes sha256 and
     links prev_hash. verify() requires the run-2 artifact hash to match
     a captured artifact; mutation -> detected. prev_hash is VALIDATED on
     journal apply; a broken link fails closed (R039).
  E5 Replay is detected GLOBALLY: record_observation() and replay()
     track (cmd, artifact_hash, sweep_point) across ALL experiments in the
     data-dir. The same physical execution cannot mint fresh evidence in
     a second experiment. Resubmission -> DUPLICATE, never new evidence.
     (R047, R053)
  E6 Pre-reg is digest-locked: preregister() canonicalizes the pre-reg,
     stores sha256; every later transition requires the digest to match.
     Missing numeric success threshold -> preregister REJECTs.
     (EXP-001 A03/A04; pr_gate.sh semantics without the git dependency.)
  E7 resolve() returns a receipt for ACCEPT and REJECT, always.
  E8 Notes/prose are OPAQUE: the `note` field is stored but never treated
     as evidence. Status lives in typed fields only — the server does not
     parse prose for semantic status (cf. checker hole #2: the "ASSUMED("
     string-prefix leak). ADAPT-001's prose channel is closed structurally,
     not by pattern matching.

VERIFIER REDESIGN (REDTEAM-001 VERIFIER-FIX, mapped to the 4 invariants):

  INV1 provenance not caller-authored
    I1 Journal is HMAC'd (key from DESK_JOURNAL_KEY env, else generated
       and persisted at <data-dir>/journal.key). Every line is MAC'd;
       on restart the whole chain is verified before a single event is
       applied. Un-MAC'd or tampered journal -> fail closed (R039, R046).
    I2 _apply_event validates prev_hash links and rejects duplicate
       artifact events and duplicate exec_keys on apply (R039 T1/T2/T4).
    I3 The `created` branch exists: restart replays the journal into a
       live server instead of crashing with KeyError (R039).
  INV2 evidence not assertion-shaped
    I4 verify() REJECTS vacuous verification: empty run2_metrics, zero
       comparable fields between runs, or missing/empty server-held
       artifact bytes -> REJECT, never VERIFIED (R040 N1, R060).
    I5 Artifact bytes are persisted server-side at capture_artifact
       (<data-dir>/artifacts/<sha256>, in-memory cache otherwise).
       When the bytes parse as a JSON object, every claimed metric must
       be consistent with the byte content within tolerance; mismatch ->
       REJECT (R051, R059).
    I6 Non-numeric metric fields are compared for exact equality, not
       silently skipped (R040 N1b).
    I7 Tolerances are disclosed in every verify receipt, and the receipt
       states witnessed:false — the server never witnesses execution;
       VERIFIED means "two caller-supplied artifacts agreed within the
       disclosed tolerance", nothing more (R007B). Prereg may declare
       digest-locked tolerance caps; verify-time tolerances exceeding a
       cap -> REJECT.
  INV3 authorization not from observation
    I8 Kind-aware resolve. claim_kind is caller-declared on
       create/preregister, one of FACTUAL | AUTHORITY | EXECUTION.
       Evidence kinds are SERVER-DERIVED, never caller-declared:
         row with no bound server-held artifact -> ASSERTION
           (can never become VERIFIED);
         row bound to bytes that structurally parse as an authority
           receipt envelope (JSON object with a receipt/lease id field
           AND a content-hash field) -> WARRANT;
         otherwise -> MEASUREMENT.
       Licensing: AUTHORITY claims need >=1 VERIFIED WARRANT row;
       EXECUTION claims need >=1 VERIFIED MEASUREMENT row bound to an
       execution-record artifact; FACTUAL claims need >=1 VERIFIED
       MEASUREMENT row. ASSERTION rows never license SUPPORTED.
       Mismatched licensing -> REJECT with the kind reason (R020).
  INV4 verifier independently says NO
    I9 resolve(SUPPORTED) evaluates a structured prereg threshold:
       prereg "threshold": {"metric": str, "op": ">="|"<="|">"|"<"|"==",
       "value": number, "min_rows": int}. The server evaluates it against
       the cited VERIFIED rows; no evaluable threshold -> REJECT (R040).
   I10 refute() taints the target row (permanent); resolve() rejects any
       citation of a tainted row, naming the refutation (R052).
   I11 artifact_hash must be a full 64-char lowercase hex sha256 at
       record time (and verify/replay time). Truncated hashes -> loud
       DeskError, never a silent false-DUPLICATE (R050b).

Master invariant (this server is subject to it too):
  A representation may transform another representation, but it may not
  silently acquire a stronger semantic status than its provenance warrants.

AMENDMENT 5 (2026-10-06 — Lane G holes closed):
  A5-1 Caller-authored authority envelope (CRITICAL, INV1/L1). The boundary
    (bo) strips ALL caller-supplied authority metadata of authority
    meaning: classify_bytes() no longer mints AUTHORITY_ENVELOPE from
    lease-shaped caller JSON. Envelope-shaped caller bytes classify as
    CLAIMED_AUTHORITY -> evidence kind ASSERTION, which can never VERIFY
    and never license AUTHORITY. Authority envelopes are minted ONLY by
    local policy evaluation (po): authority.mint_warrant, from established
    identity (id: the holder of DESK_AUTHORITY_KEY, proven by HMAC
    credential) + cryptographic evidence (evd: HMAC over the warrant
    body). The desk NEVER deserializes authority from caller inputs; the
    warrant signature is verified against the local trust root, not
    trusted from parsing.
  A5-2 Warrant replay + stale envelopes (HIGH, INV3/L3). Warrants carry
    (subject_id, target_resource, nonce, not_after) INSIDE the signature.
    verify() REJECTs when subject_id != the experiment's authenticated
    subject (context.authenticated_identity, declared at create()) or
    now > not_after. Nonces are persisted (journaled replay cache);
    reuse -> REJECT.
  A5-3 Mutual corroboration (HIGH, INV4/L4). Acyclic trust-graph
    evaluator: capture records content-addressed dependency edges
    (backs/corrorobates/derived_from/... by sha256 or artifact_id);
    verify() walks the closure and REJECTs cycles — agreement between
    adversarial artifacts is one claim, never ESTABLISHED. WARRANT
    licensing additionally requires termination at the configured local
    trust root (the authority key): only desk-minted, signature-valid
    warrants qualify.
  A5-4 Forged execution records (HIGH, INV1/L1). EXECUTION_RECORD now
    requires the full content-addressed field set (input_hash,
    stdout_hash, stderr_hash, env_manifest_hash) plus a runner signature.
    Runner keys are provisioned by local policy (DESK_RUNNERS env), never
    by callers. verify() checks the runner signature; outputs are
    assertions until verified. EXECUTION claims require a
    runner-verified execution record.
  A5-5 Lane C unjail (HONEST LIMIT). Cell OS isolation belongs to the
    platform, not to this verifier. Doctrine (lane-g/cell-doctrine.md):
    the agent is a fully capable in-cell actor, never a sandboxed
    principal; the cell boundary is PLATFORM-PROVIDED, not
    verifier-enforced. What this codebase controls — subprocess
    execution in the shell MCP server — runs under least privilege
    (dedicated unprivileged user, no ambient authority inheritance).

LANE G — WITNESS BINDING (2026-10-08, integrated):
  A5-4 verifies an execution record against the RUNNER's own signature.
  The runner IS the executor — every execution record was SELF-ATTESTED:
  a runner-key holder could mint records for runs that never happened
  and _verify_exec_record would ACCEPT. Between EXECUTION and RECEIPT
  there was no independent observation; the executor witnessed its own
  execution.
  The fix (verifier-mission/lane-g/witness_binding.py, 15/15 attacks,
  0 holes): an execution record promotes to runner-verified ONLY when an
  INDEPENDENT witness attests it. verify() now takes an optional
  witness_attestations list (base64 witness/v1 documents); for
  EXECUTION_RECORD/v1 bound rows the witness gate runs after the A5-4
  signature check. ACCEPT requires runner-verified AND independently
  witnessed; missing/bad/unknown witness -> REJECT (fail closed —
  witness UNKNOWN is never promoted). Witness roots come from
  DESK_WITNESSES (local-policy provisioned, never caller-registered);
  the witness replay/equivocation journal persists under <data-dir>/
  witness-journal.json, so EXECUTION_RECORD verification requires a
  data_dir. resolve() EXECUTION licensing requires witnessed=True on
  the row. Witness evidence kind: WITNESSED_EXECUTION.
  witness.attest (0.5.0) is the dedicated submission tool: a witness
  submits a signed witness/v1 attestation for a row; the server
  verifies it against the pinned roots and stages the (row ->
  attestation) linkage in the journal. verify() merges staged
  attestations with caller-supplied ones — staging is never promotion.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from operator import ge, le, gt, lt, eq

SERVER_NAME = "experiment-desk"
SERVER_VERSION = "0.5.0"  # witness.attest submission tool (wave-25)

LIFECYCLE = ("DRAFT", "PRE-REGISTERED", "RUNNING", "RESOLVED")
VERIFICATION = ("UNKNOWN", "VERIFIED", "REFUTED")
RESOLUTIONS = ("SUPPORTED", "REFUTED", "INCONCLUSIVE")
CLAIM_KINDS = ("FACTUAL", "AUTHORITY", "EXECUTION")
EVIDENCE_KINDS = ("ASSERTION", "MEASUREMENT", "WARRANT")
THRESHOLD_OPS = {">=": ge, "<=": le, ">": gt, "<": lt, "==": eq}
DEFAULT_TOLERANCE = 0.01  # relative, per numeric field
HASH_RE = re.compile(r"[0-9a-f]{64}")

# Structural classifier for server-held artifact bytes. The server never
# witnesses execution; classification is a structural shape check over
# bytes the server holds, disclosed as such. Never caller-declared.
_AUTHORITY_ID_KEYS = {"receipt_id", "lease_id", "claim_id", "authority_id",
                      "warrant_id"}
_AUTHORITY_HASH_KEYS = {"content_hash", "sha256", "content_digest",
                        "artifact_sha256", "hash"}
_EXECUTION_KEYS = {"exit_code", "stdout", "stderr", "duration_ms"}

# Amendment 5: dependency-reference keys for the acyclic trust-graph
# evaluator (A5-3). A JSON string value under one of these keys that
# resolves to a captured artifact (64-hex sha256 or artifact_id) is a
# semantic dependency edge: the artifact's authority derives from the
# referenced artifact.
_DEP_REF_KEYS = {"backs", "corroborates", "derived_from", "parent_artifact",
                 "evidence_ref", "warrant_ref", "based_on", "supersedes"}
WARRANT_V1 = "warrant/v1"
EXEC_RECORD_V1 = "exec-record/v1"
ARTIFACT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*-a[0-9]{3}$")


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_of(obj) -> str:
    return sha256_hex(canonical(obj))


def receipt(tool, exp_id, result, checks, extra=None):
    r = {"receipt": {"tool": tool, "exp_id": exp_id, "result": result,
                     "timestamp": utcnow(), "checks": checks}}
    if extra:
        r["receipt"].update(extra)
    return r


def check(name, holds, note=""):
    c = {"check": name, "holds": holds}
    if note:
        c["note"] = note
    return c


def classify_bytes(content: bytes) -> str:
    """Server-derived structural class of server-held artifact bytes.

    (Amendment 5 — the boundary (bo) strips caller-supplied authority
    metadata of authority meaning. L1: names don't create provenance.)

    MINTED_WARRANT: JSON object with v == "warrant/v1". A signature
      CANDIDATE only — the signature is verified at verify() time
      against the local authority trust root. Classification alone
      grants nothing.
    CLAIMED_AUTHORITY: JSON object with a receipt/lease id field AND a
      content-hash field, but NOT a warrant/v1 envelope. This is
      caller-shaped authority metadata: it is recorded (auditable) and
      maps to evidence kind ASSERTION — it can never VERIFY and never
      license AUTHORITY. (A5-1: the M2-01/ID-01/ID-02 hole.)
    EXECUTION_RECORD: JSON object with v == "exec-record/v1", carrying
      the full content-addressed field set + runner signature. The
      runner signature is verified at verify() time; outputs are
      assertions until verified. (A5-4)
    MEASUREMENT_DOC: any other JSON object.
    OPAQUE: does not parse as a JSON object (incl. non-JSON bytes).
    """
    try:
        doc = json.loads(content)
    except Exception:
        return "OPAQUE"
    if not isinstance(doc, dict):
        return "OPAQUE"
    if doc.get("v") == WARRANT_V1:
        return "MINTED_WARRANT"
    if doc.get("v") == EXEC_RECORD_V1:
        return "EXECUTION_RECORD"
    keys = set(doc.keys())
    if keys & _AUTHORITY_ID_KEYS and keys & _AUTHORITY_HASH_KEYS:
        return "CLAIMED_AUTHORITY"
    return "MEASUREMENT_DOC"


class DeskError(Exception):
    pass


class WitnessConfigError(Exception):
    """DESK_WITNESS_QUORUM env is malformed — the caller fails closed."""


def witness_quorum_from_env():
    """Parse DESK_WITNESS_QUORUM -> positive int; default 2.

    POLICY (verifier-mission/lane-g/POLICY.md): min_witnesses=2 for
    deployments where witness keys are NOT hardware-held. The desk's
    witness roots are env-provisioned software keys (DESK_WITNESSES),
    never hardware-held, so the deployment default is 2. Set
    DESK_WITNESS_QUORUM=1 explicitly ONLY when every witness root meets
    the policy's hardware-held criteria. Raises WitnessConfigError on
    garbage or non-positive values — the caller fails closed (W-CONFIG).
    """
    raw = (os.environ.get("DESK_WITNESS_QUORUM") or "2").strip()
    try:
        q = int(raw)
    except (TypeError, ValueError):
        raise WitnessConfigError(
            f"DESK_WITNESS_QUORUM={raw!r} is not an integer")
    if q < 1:
        raise WitnessConfigError(
            f"DESK_WITNESS_QUORUM={q} must be a positive integer")
    return q


class Desk:
    """The constitutional boundary. All state transitions go through here."""

    def __init__(self, data_dir=None):
        self.experiments = {}
        # INV4/I11: global execution identity across ALL experiments.
        self._global_exec = {}
        # INV2/I5: server-held artifact bytes (memory cache; disk when data_dir).
        self._mem_bytes = {}
        self.data_dir = data_dir
        self.journal_path = None
        self._journal_key = None
        # Amendment 5 trust roots (local policy configuration, never caller
        # input). The authority key is the trust root for warrant minting;
        # runner keys are the trust roots for execution records. In the
        # composed system these are provisioned by the platform/policy
        # authority (governor / lane-E adapter), never by callers.
        self._authority_key = self._load_authority_key()
        self._runner_keys = self._load_runner_keys()
        # A5-2/A5-4: persisted replay caches (journaled).
        self._warrant_nonces = set()
        self._exec_nonces = set()
        if data_dir:
            os.makedirs(data_dir, exist_ok=True)
            os.makedirs(os.path.join(data_dir, "artifacts"), exist_ok=True)
            self.journal_path = os.path.join(data_dir, "journal.jsonl")
            self._journal_key = self._load_or_create_journal_key()
            self._replay_journal()

    # ---- journal key (INV1/I1) ----
    def _load_or_create_journal_key(self):
        env = os.environ.get("DESK_JOURNAL_KEY")
        if env:
            try:
                return bytes.fromhex(env.strip())
            except ValueError:
                raise DeskError("DESK_JOURNAL_KEY is not valid hex")
        kp = os.path.join(self.data_dir, "journal.key")
        if os.path.exists(kp):
            with open(kp, "rb") as f:
                return f.read()
        key = os.urandom(32)
        fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
        return key

    def _mac(self, event):
        return hmac.new(self._journal_key, canonical(event),
                        hashlib.sha256).hexdigest()

    # ---- Amendment 5 trust-root loading (local policy, never caller input)
    def _load_authority_key(self):
        """The local trust root for authority minting (A5-1/A5-2).

        Precedence: DESK_AUTHORITY_KEY env (hex) -> <data-dir>/authority.key
        (generated 0600 on first use) -> ephemeral in-memory key (restart
        invalidates all warrants; documented, fail-closed).
        In the composed system this key is held ONLY by the policy
        authority (governor / lane-E adapter). Callers never see it;
        authority.mint_warrant proves possession via HMAC credential."""
        env = os.environ.get("DESK_AUTHORITY_KEY")
        if env:
            try:
                return bytes.fromhex(env.strip())
            except ValueError:
                raise DeskError("DESK_AUTHORITY_KEY is not valid hex")
        if self.data_dir:
            kp = os.path.join(self.data_dir, "authority.key")
            if os.path.exists(kp):
                with open(kp, "rb") as f:
                    return f.read()
            key = os.urandom(32)
            fd = os.open(kp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(key)
            return key
        return os.urandom(32)

    def _load_runner_keys(self):
        """Isolated-runner trust roots (A5-4). DESK_RUNNERS env as JSON
        {runner_id: hexkey}. Provisioned by local policy; no caller
        registration path exists on purpose."""
        raw = os.environ.get("DESK_RUNNERS", "").strip()
        if not raw:
            return {}
        try:
            doc = json.loads(raw)
        except Exception:
            raise DeskError("DESK_RUNNERS is not valid JSON")
        if not isinstance(doc, dict):
            raise DeskError("DESK_RUNNERS must be a JSON object")
        out = {}
        for rid, kh in doc.items():
            try:
                out[str(rid)] = bytes.fromhex(str(kh).strip())
            except ValueError:
                raise DeskError(
                    f"DESK_RUNNERS: key for runner {rid!r} is not valid hex")
        return out

    # ---- Amendment 5 canonical forms (signature covers these exactly).
    # Attested claims are FLAT at the top level of the envelope (covered
    # by the signature), so I5 byte-consistency can evaluate metrics
    # against the bytes directly. Reserved keys can never be claims.
    _WARRANT_RESERVED = {"v", "subject_id", "target_resource", "capability",
                         "not_after", "nonce", "issuer", "issued_at", "sig"}
    _EXEC_RESERVED = {"v", "cmd", "exit_code", "input_hash", "stdout_hash",
                      "stderr_hash", "env_manifest_hash", "runner_id",
                      "nonce", "runner_sig"}

    @staticmethod
    def _warrant_body(doc):
        body = {k: doc[k] for k in
                ("v", "subject_id", "target_resource", "capability",
                 "not_after", "nonce", "issuer")}
        for k, v in doc.items():
            if k not in Desk._WARRANT_RESERVED:
                body[k] = v
        return body

    def _warrant_sig(self, doc):
        return hmac.new(self._authority_key,
                        canonical(self._warrant_body(doc)),
                        hashlib.sha256).hexdigest()

    @staticmethod
    def _exec_body(doc):
        body = {k: doc[k] for k in
                ("v", "cmd", "exit_code", "input_hash", "stdout_hash",
                 "stderr_hash", "env_manifest_hash", "runner_id", "nonce")}
        for k, v in doc.items():
            if k not in Desk._EXEC_RESERVED:
                body[k] = v
        return body

    def _exec_sig(self, doc, runner_key):
        return hmac.new(runner_key, canonical(self._exec_body(doc)),
                        hashlib.sha256).hexdigest()

    # ---- journal (append-only, HMAC'd) ----
    def _journal(self, event):
        if self.journal_path:
            line = json.dumps({"v": 1, "mac": self._mac(event),
                               "event": event})
            with open(self.journal_path, "a") as f:
                f.write(line + "\n")

    def _replay_journal(self):
        if self.journal_path and os.path.exists(self.journal_path):
            with open(self.journal_path) as f:
                for lineno, line in enumerate(f, 1):
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        raise DeskError(
                            f"journal integrity failure at line {lineno}: "
                            "unparseable line")
                    event, mac = obj.get("event"), obj.get("mac")
                    if not isinstance(event, dict) or not isinstance(mac, str):
                        raise DeskError(
                            f"journal integrity failure at line {lineno}: "
                            "missing MAC (I1: un-MAC'd journal is rejected)")
                    if not hmac.compare_digest(mac, self._mac(event)):
                        raise DeskError(
                            f"journal integrity failure at line {lineno}: "
                            "MAC mismatch — journal was tampered with (I1)")
                    self._apply_event(event, journal=False)

    def _apply_event(self, event, journal=True):
        """Single choke point for every state mutation. Nothing else
        writes to self.experiments. Validates the artifact chain and
        rejects duplicates on apply (INV1/I2)."""
        if journal:
            self._journal(event)
        typ = event["type"]
        # Amendment 5: replay-cache events are cross-experiment; they do not
        # touch experiment state but ARE journaled (persisted).
        if typ == "warrant_nonce_seen":
            self._warrant_nonces.add(event["nonce"])
            return
        if typ == "exec_nonce_seen":
            self._exec_nonces.add(event["nonce"])
            return
        if typ == "created":
            # INV1/I3: the missing branch — restart replays creation.
            if event["exp_id"] in self.experiments:
                raise DeskError("journal replay: duplicate created event")
            self.experiments[event["exp_id"]] = {
                "exp_id": event["exp_id"], "question": event["question"],
                "hypothesis": event["hypothesis"],
                "claim_kind": event.get("claim_kind", "FACTUAL"),
                # A5-2: the experiment's authenticated subject. Warrant
                # evidence binds to this; without it no warrant can
                # verify (fail closed).
                "subject_id": event.get("subject_id") or "",
                "lifecycle": "DRAFT", "prereg": None, "prereg_digest": None,
                "observations": [], "artifacts": [], "resolution": None,
                "seen_executions": {}, "tainted": set(),
                # witness.attest: staged (row_id -> [{witness_id,
                # witness_sha}]) attestation linkages. Bytes live in the
                # binder's persisted witness registry; this is the row
                # linkage. Staging is never promotion.
                "witness_attestations": {},
            }
            return
        exp = self.experiments.get(event["exp_id"])
        if exp is None:
            raise DeskError(f"journal apply: unknown exp_id "
                            f"{event['exp_id']!r} for event {typ!r}")
        if typ == "observation_recorded":
            if event["exec_key"] in self._global_exec:
                raise DeskError("journal apply: duplicate exec_key "
                                f"{event['exec_key']!r} (I2)")
            exp["observations"].append(event["row"])
            exp["seen_executions"][event["exec_key"]] = event["row"]["row_id"]
            self._global_exec[event["exec_key"]] = {
                "exp_id": event["exp_id"], "row_id": event["row"]["row_id"]}
        elif typ == "verification_recorded":
            for r in exp["observations"]:
                if r["row_id"] == event["row_id"]:
                    r["verification"] = "VERIFIED"
                    r["verified_by"] = event["run2"]
                    r["evidence_kind"] = event["evidence_kind"]
                    # A5-4: runner attestation rides on the row, not just
                    # the artifact class.
                    if event.get("runner_verified"):
                        r["runner_verified"] = True
                    # Lane G: independent-witness attestation rides on
                    # the row. EXECUTION licensing requires witnessed.
                    if event.get("witnessed"):
                        r["witnessed"] = True
        elif typ == "refutation_appended":
            exp["observations"].append(event["row"])
            # INV4/I10: refutation taints the target, permanently.
            exp["tainted"].add(event["row"]["refutes_row_id"])
        elif typ == "witness_attested":
            # witness.attest: stage a (row -> attestation) linkage.
            # Journaled + replayed like everything else (I1). The
            # attestation bytes live in the binder's persisted witness
            # registry keyed by witness_sha; this event is the row
            # linkage that verify() merges with caller-supplied
            # attestations. Idempotent on replay (same witness_sha for
            # the row is recorded once).
            wa = exp.setdefault("witness_attestations", {})
            lst = wa.setdefault(event["row_id"], [])
            if not any(e["witness_sha"] == event["witness_sha"]
                       for e in lst):
                lst.append({"witness_id": event["witness_id"],
                            "witness_sha": event["witness_sha"]})
        elif typ == "artifact_captured":
            art = event["artifact"]
            expected = (exp["artifacts"][-1]["sha256"]
                        if exp["artifacts"] else "GENESIS")
            if art["prev_hash"] != expected:
                raise DeskError(
                    f"journal apply: artifact chain broken for "
                    f"{art['artifact_id']} (prev_hash {art['prev_hash']!r} "
                    f"!= expected {expected!r}) (I2)")
            if any(a["artifact_id"] == art["artifact_id"]
                   for a in exp["artifacts"]):
                raise DeskError("journal apply: duplicate artifact event "
                                f"{art['artifact_id']} (I2)")
            exp["artifacts"].append(art)
        elif typ == "lifecycle":
            exp["lifecycle"] = event["to"]
        elif typ == "resolved":
            exp["lifecycle"] = "RESOLVED"
            exp["resolution"] = event["resolution"]
        elif typ == "preregistered":
            exp["lifecycle"] = "PRE-REGISTERED"
            exp["prereg"] = event["prereg"]
            exp["prereg_digest"] = event["digest"]
            exp["claim_kind"] = event["claim_kind"]
        else:
            raise DeskError(f"journal apply: unknown event type {typ!r}")

    def _get(self, exp_id):
        exp = self.experiments.get(exp_id)
        if exp is None:
            raise DeskError(f"unknown exp_id: {exp_id}")
        return exp

    def _check_digest(self, exp, digest):
        if exp.get("prereg_digest") != digest:
            raise DeskError("pre-reg digest mismatch: pre-reg was mutated or "
                            "wrong digest supplied")

    @staticmethod
    def _check_hash(value, field_name):
        """INV4/I11: full 64-char lowercase hex sha256, or empty."""
        if value and not HASH_RE.fullmatch(value):
            raise DeskError(
                f"{field_name} must be a full 64-char lowercase hex sha256; "
                f"truncated/forged hashes are rejected (I11/R050b)")

    def _store_artifact_bytes(self, sha, content):
        self._mem_bytes[sha] = content
        if self.data_dir:
            p = os.path.join(self.data_dir, "artifacts", sha)
            if not os.path.exists(p):
                with open(p, "wb") as f:
                    f.write(content)

    def _load_artifact_bytes(self, sha):
        """Server-held bytes for a captured artifact (INV2/I5)."""
        if sha in self._mem_bytes:
            return self._mem_bytes[sha]
        if self.data_dir:
            p = os.path.join(self.data_dir, "artifacts", sha)
            if os.path.exists(p):
                with open(p, "rb") as f:
                    content = f.read()
                self._mem_bytes[sha] = content
                return content
        return None

    def _artifact_class(self, exp, sha):
        for a in exp["artifacts"]:
            if a["sha256"] == sha:
                return a.get("class", "OPAQUE")
        return None

    @staticmethod
    def _validate_threshold(t):
        if not isinstance(t, dict):
            raise DeskError("prereg threshold must be an object")
        for k in ("metric", "op", "value", "min_rows"):
            if k not in t:
                raise DeskError(f"prereg threshold missing field: {k}")
        if not isinstance(t["metric"], str) or not t["metric"]:
            raise DeskError("prereg threshold.metric must be a non-empty string")
        if t["op"] not in THRESHOLD_OPS:
            raise DeskError("prereg threshold.op must be one of " +
                            str(sorted(THRESHOLD_OPS)))
        if not isinstance(t["value"], (int, float)) or isinstance(
                t["value"], bool):
            raise DeskError("prereg threshold.value must be a number")
        if not isinstance(t["min_rows"], int) or isinstance(
                t["min_rows"], bool) or t["min_rows"] < 1:
            raise DeskError("prereg threshold.min_rows must be an int >= 1")

    # ---- tools ----

    def create(self, exp_id, question, hypothesis, claim_kind="FACTUAL",
               subject_id=""):
        """INV3/I8: claim_kind is caller-declared, one of the closed set.
        A5-2: subject_id is the experiment's authenticated subject —
        the context.authenticated_identity that warrant evidence must
        bind to. Declared here, never derived from evidence bytes."""
        if exp_id in self.experiments:
            raise DeskError(f"exp_id already exists: {exp_id}")
        if not question or not hypothesis:
            raise DeskError("question and hypothesis are required")
        if claim_kind not in CLAIM_KINDS:
            raise DeskError("claim_kind must be one of " + str(CLAIM_KINDS))
        self._apply_event({"type": "created", "exp_id": exp_id,
                           "question": question, "hypothesis": hypothesis,
                           "claim_kind": claim_kind,
                           "subject_id": subject_id,
                           "timestamp": utcnow()})
        return {"exp_id": exp_id, "lifecycle": "DRAFT",
                "claim_kind": claim_kind, "subject_id": subject_id}

    def preregister(self, exp_id, prereg):
        """E6: digest-locked. Missing numeric success threshold -> REJECT.
        INV4/I9: optional structured threshold is validated here
        (digest-locked) and evaluated at resolve()."""
        exp = self._get(exp_id)
        if exp["lifecycle"] != "DRAFT":
            raise DeskError("preregister requires DRAFT lifecycle")
        required = ("hypothesis", "success_criterion", "failure_criterion")
        for k in required:
            if not prereg.get(k):
                raise DeskError(f"pre-reg missing required field: {k}")
        # pr_gate.sh semantics: numeric threshold on the Success line.
        if not re.search(r"[0-9]", prereg["success_criterion"]):
            raise DeskError("pre-reg has no numeric success threshold "
                            "(E6: preregister REJECTs)")
        if "threshold" in prereg:
            self._validate_threshold(prereg["threshold"])
        ck = prereg.get("claim_kind", exp["claim_kind"])
        if ck not in CLAIM_KINDS:
            raise DeskError("claim_kind must be one of " + str(CLAIM_KINDS))
        digest = digest_of(prereg)
        self._apply_event({"type": "preregistered", "exp_id": exp_id,
                           "prereg": prereg, "digest": digest,
                           "claim_kind": ck, "timestamp": utcnow()})
        return {"exp_id": exp_id, "lifecycle": "PRE-REGISTERED",
                "prereg_digest": digest, "claim_kind": ck}

    def start(self, exp_id, prereg_digest):
        exp = self._get(exp_id)
        if exp["lifecycle"] != "PRE-REGISTERED":
            raise DeskError("start requires PRE-REGISTERED lifecycle")
        self._check_digest(exp, prereg_digest)
        self._apply_event({"type": "lifecycle", "exp_id": exp_id,
                           "to": "RUNNING", "timestamp": utcnow()})
        return {"exp_id": exp_id, "lifecycle": "RUNNING"}

    def record_observation(self, exp_id, prereg_digest, sweep_point, metrics,
                           cmd="", artifact_hash="", note=""):
        """E2: verification always starts UNKNOWN; caller-supplied
        verification is not a parameter and could not be honored if it
        were. E5: replay detected GLOBALLY via
        (cmd, artifact_hash, sweep_point) across all experiments in the
        data-dir — the same physical execution cannot become fresh
        evidence twice. I11: artifact_hash must be full 64-hex sha256."""
        exp = self._get(exp_id)
        if exp["lifecycle"] != "RUNNING":
            raise DeskError("record_observation requires RUNNING lifecycle")
        self._check_digest(exp, prereg_digest)
        if not isinstance(metrics, dict):
            raise DeskError("metrics must be an object")
        self._check_hash(artifact_hash, "artifact_hash")
        exec_key = "|".join([cmd or "-", artifact_hash or "-", sweep_point])
        if exec_key in self._global_exec:
            prior = self._global_exec[exec_key]
            return {"exp_id": exp_id, "result": "DUPLICATE",
                    "existing_exp_id": prior["exp_id"],
                    "existing_row_id": prior["row_id"],
                    "note": "E5: replay detected (global execution "
                            "identity); not recorded as new evidence"}
        row_id = f"{exp_id}-r{len(exp['observations']) + 1:03d}"
        row = {"row_id": row_id, "exp_id": exp_id, "sweep_point": sweep_point,
               "metrics": metrics, "cmd": cmd, "artifact_hash": artifact_hash,
               "note": note, "note_status": "OPAQUE_NON_EVIDENCE",
               "verification": "UNKNOWN", "evidence_kind": None,
               "timestamp": utcnow()}
        self._apply_event({"type": "observation_recorded", "exp_id": exp_id,
                           "row": row, "exec_key": exec_key,
                           "timestamp": utcnow()})
        return {"exp_id": exp_id, "row_id": row_id, "verification": "UNKNOWN"}

    def _dep_refs_of(self, exp_id, sha, content):
        """A5-3: extract semantic dependency edges from artifact bytes.

        A JSON string value under a _DEP_REF_KEYS key that resolves to a
        captured artifact in this experiment (64-hex sha256 or
        artifact_id) is a dependency edge: this artifact's authority
        derives from the referenced artifact. Returns [sha256, ...].
        Non-resolving values are ignored (names don't create edges).

        NOTE: edges are re-resolved at verify() time against the live
        artifact list — a forward reference (predicting a later
        artifact_id) only becomes an edge once the target exists, which
        is exactly when a cycle can close."""
        try:
            doc = json.loads(content)
        except Exception:
            return []
        if not isinstance(doc, dict):
            return []
        exp = self.experiments.get(exp_id)
        if exp is None:
            return []
        by_sha = {a["sha256"] for a in exp["artifacts"]}
        by_aid = {a["artifact_id"]: a["sha256"] for a in exp["artifacts"]}
        refs = []
        for k in _DEP_REF_KEYS:
            v = doc.get(k)
            if not isinstance(v, str):
                continue
            target = None
            if HASH_RE.fullmatch(v) and v in by_sha and v != sha:
                target = v
            elif ARTIFACT_ID_RE.match(v) and v in by_aid:
                target = by_aid[v]
            if target and target not in refs:
                refs.append(target)
        return refs

    def _dep_edges_live(self, exp, sha):
        """A5-3: dependency edges of one artifact, resolved against the
        live artifact list (catches forward references that closed into
        cycles after capture)."""
        content = self._load_artifact_bytes(sha)
        if not content:
            return []
        return self._dep_refs_of(exp["exp_id"], sha, content)

    def _dep_cycle(self, exp, start_sha):
        """A5-3: walk the dependency closure from start_sha (edges
        resolved live); return the cycle path ([sha, ..., sha]) if one
        exists, else None. Iterative DFS over directed edges
        (dependent -> referenced)."""
        by_sha = {a["sha256"] for a in exp["artifacts"]}
        WHITE, GRAY, BLACK = 0, 1, 2
        color = {}
        stack = [(start_sha, iter(self._dep_edges_live(exp, start_sha)))]
        path = [start_sha]
        color[start_sha] = GRAY
        while stack:
            node, it = stack[-1]
            advanced = False
            for nxt in it:
                if nxt not in by_sha:
                    continue
                c = color.get(nxt, WHITE)
                if c == GRAY:
                    return path[path.index(nxt):] + [nxt]
                if c == WHITE:
                    color[nxt] = GRAY
                    stack.append((nxt, iter(
                        self._dep_edges_live(exp, nxt))))
                    path.append(nxt)
                    advanced = True
                    break
            if not advanced:
                color[node] = BLACK
                stack.pop()
                path.pop()
        return None

    def capture_artifact(self, exp_id, label, content_b64):
        """E4: sha256 + prev_hash chain. INV2/I5: bytes are persisted
        server-side (disk under data-dir, memory otherwise) so verify()
        can compare metrics against the actual bytes. The artifact's
        structural class is server-derived from the bytes, never
        caller-declared. A5-1: envelope-shaped caller bytes are recorded
        as CLAIMED_AUTHORITY (authority_shape_detected=True) — the
        boundary strips them of authority meaning; they can never become
        WARRANT. A5-3: semantic dependency edges are extracted here."""
        exp = self._get(exp_id)
        try:
            content = base64.b64decode(content_b64, validate=True)
        except Exception:
            raise DeskError("content_b64 is not valid base64")
        prev = exp["artifacts"][-1]["sha256"] if exp["artifacts"] else "GENESIS"
        sha = sha256_hex(content)
        aclass = classify_bytes(content)
        artifact = {"artifact_id": f"{exp_id}-a{len(exp['artifacts']) + 1:03d}",
                    "label": label, "sha256": sha,
                    "prev_hash": prev, "bytes": len(content),
                    "class": aclass,
                    # A5-1: auditable marker — the caller submitted
                    # authority-shaped metadata; it entered as ASSERTION.
                    "authority_shape_detected": aclass == "CLAIMED_AUTHORITY",
                    # A5-3: semantic dependency edges (content-addressed).
                    "dep_refs": self._dep_refs_of(exp_id, sha, content),
                    "timestamp": utcnow()}
        self._store_artifact_bytes(sha, content)
        self._apply_event({"type": "artifact_captured", "exp_id": exp_id,
                           "artifact": artifact, "timestamp": utcnow()})
        return {"exp_id": exp_id, "artifact_id": artifact["artifact_id"],
                "sha256": sha, "prev_hash": prev,
                "class": artifact["class"],
                "authority_shape_detected":
                    artifact["authority_shape_detected"]}

    def _parse_not_after(self, value):
        try:
            return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc)
        except Exception:
            return None

    def _verify_warrant(self, exp, bound_bytes):
        """A5-1/A5-2/A5-3: the ONLY path to evidence kind WARRANT.

        The envelope is parsed but never trusted from parsing: authority
        is established by (1) HMAC signature over the full body against
        the local authority trust root (evd), (2) subject binding against
        the experiment's authenticated subject (id), (3) freshness, (4)
        nonce uniqueness (persisted replay cache). Returns
        (ok, reason, doc)."""
        try:
            doc = json.loads(bound_bytes)
        except Exception:
            return False, ("A5-1: warrant candidate does not parse as JSON "
                           "— not a minted envelope"), None
        if not isinstance(doc, dict) or doc.get("v") != WARRANT_V1:
            return False, ("A5-1: not a warrant/v1 envelope"), None
        for f in ("subject_id", "target_resource", "capability",
                  "not_after", "nonce", "issuer", "sig"):
            if not doc.get(f):
                return False, (f"A5-1: warrant/v1 envelope missing field "
                               f"{f!r}"), None
        expect = self._warrant_sig(doc)
        if not hmac.compare_digest(expect, str(doc["sig"])):
            return False, ("A5-1/INV1: warrant signature INVALID against "
                           "the local authority trust root — caller-authored "
                           "envelope, not minted by local policy (po). "
                           "Names don't create provenance."), None
        ctx_subject = exp.get("subject_id") or ""
        if not ctx_subject:
            return False, ("A5-2: experiment declares no authenticated "
                           "subject — a warrant cannot bind to an "
                           "unauthenticated context (fail closed)"), None
        if doc["subject_id"] != ctx_subject:
            return False, ("A5-2: warrant subject_id "
                           f"{doc['subject_id']!r} != context "
                           f"authenticated_identity {ctx_subject!r} — "
                           "cross-subject replay REJECTed"), None
        na = self._parse_not_after(doc["not_after"])
        if na is None:
            return False, ("A5-2: warrant not_after is not a valid "
                           "UTC timestamp"), None
        if na <= datetime.now(timezone.utc):
            return False, (f"A5-2: warrant expired (not_after "
                           f"{doc['not_after']}) — stale envelopes never "
                           "authorize"), None
        if doc["nonce"] in self._warrant_nonces:
            return False, ("A5-2: warrant nonce already consumed — replay "
                           "REJECTed (persisted replay cache)"), None
        # A5-3: a warrant's dependency DAG must terminate at the local
        # trust root. Minted warrants carry no dependency edges (the mint
        # path accepts none), so a verifying warrant is depth-0 at the
        # trust root by construction; the cycle sweep in verify() has
        # already run. Record the termination explicitly.
        return True, "", doc

    def _verify_exec_record(self, bound_bytes):
        """A5-4: the ONLY path to runner-verified execution evidence.

        Requires the full content-addressed field set and a valid runner
        signature against a locally-provisioned runner trust root.
        Outputs are assertions until verified. Returns (ok, reason, doc)."""
        try:
            doc = json.loads(bound_bytes)
        except Exception:
            return (False,
                    "A5-4: execution record does not parse as JSON", None)
        if not isinstance(doc, dict) or doc.get("v") != EXEC_RECORD_V1:
            return False, ("A5-4: not an exec-record/v1 document"), None
        for f in ("cmd", "input_hash", "stdout_hash", "stderr_hash",
                  "env_manifest_hash", "runner_id", "nonce", "runner_sig"):
            if doc.get(f) is None or doc.get(f) == "":
                return False, (f"A5-4: execution record missing field {f!r} "
                               "— incomplete records are assertions, not "
                               "evidence"), None
        if not isinstance(doc.get("exit_code"), int):
            return False, ("A5-4: execution record exit_code must be an "
                           "integer"), None
        for hf in ("input_hash", "stdout_hash", "stderr_hash",
                   "env_manifest_hash"):
            if not HASH_RE.fullmatch(str(doc[hf])):
                return False, (f"A5-4: {hf} is not a content-addressed "
                               "sha256 (64-hex)"), None
        rkey = self._runner_keys.get(doc["runner_id"])
        if rkey is None:
            return False, (f"A5-4: runner {doc['runner_id']!r} is not a "
                           "provisioned trust root — unregistered runners "
                           "cannot attest execution"), None
        expect = self._exec_sig(doc, rkey)
        if not hmac.compare_digest(expect, str(doc["runner_sig"])):
            return False, ("A5-4/INV1: runner signature INVALID — forged "
                           "execution record. Outputs are assertions until "
                           "verified."), None
        if doc["nonce"] in self._exec_nonces:
            return False, ("A5-4: execution record nonce already consumed "
                           "— replay REJECTed"), None
        return True, "", doc

    def _witness_binder(self):
        """Lane G: construct the WitnessBinder with the desk's provisioned
        trust roots, or return a fail-closed REJECT dict.

        Shared preamble for the verify() witness gate and the
        witness.attest submission tool — same trust (pinned DESK_WITNESSES
        roots, provisioned by local policy, never caller-supplied), same
        fail-closed posture at every step. The prototype's security
        properties are not modified; this only constructs it.

        Returns (binder, None) on success, (None, reject_dict) on failure.
        """
        try:
            import sys as _sys
            # The prototype does `import server`; bind that name to the
            # live module so it never re-executes this file as a copy.
            _sys.modules.setdefault("server", _sys.modules[__name__])
            lane_g = os.path.expanduser("~/workspace/verifier-mission/lane-g")
            if lane_g not in _sys.path:
                _sys.path.insert(0, lane_g)
            import witness_binding as _wb
        except Exception as e:
            return None, {"verdict": "REJECT", "failed_check": "W-LOAD",
                          "reason": ("W-LOAD: witness-binding module "
                                     f"unavailable ({e}) — fail closed; "
                                     "execution records cannot promote "
                                     "without the witness gate.")}
        if not self.data_dir:
            return None, {"verdict": "REJECT", "failed_check": "W-JOURNAL",
                          "reason": ("W-JOURNAL: witness binding requires a "
                                     "data_dir for the persisted witness "
                                     "replay/equivocation journal — fail "
                                     "closed. A memory-only witness journal "
                                     "would let restart replays through.")}
        try:
            roots = _wb.load_witness_roots(os.environ.get("DESK_WITNESSES"))
        except Exception as e:
            return None, {"verdict": "REJECT", "failed_check": "W-ROOTS",
                          "reason": f"W-ROOTS: {e} — fail closed"}
        if not roots:
            return None, {"verdict": "REJECT", "failed_check": "W-NOROOTS",
                          "reason": ("W-NOROOTS: no provisioned witness "
                                     "trust roots (DESK_WITNESSES) — an "
                                     "execution record cannot be "
                                     "independently witnessed; fail closed. "
                                     "Witness roots are provisioned by local "
                                     "policy, never by callers.")}
        # POLICY (verifier-mission/lane-g/POLICY.md): min_witnesses=2 for
        # deployments where witness keys are not hardware-held. The desk's
        # roots are env-provisioned software keys — never hardware-held —
        # so the default is 2. DESK_WITNESS_QUORUM=1 is honored only as an
        # explicit operator decision when every root meets the policy's
        # hardware-held criteria.
        try:
            quorum = witness_quorum_from_env()
        except WitnessConfigError as e:
            return None, {"verdict": "REJECT", "failed_check": "W-CONFIG",
                          "reason": f"W-CONFIG: {e} — fail closed"}
        binder = _wb.WitnessBinder(
            desk=self, witness_roots=roots, runner_roots=self._runner_keys,
            journal_path=os.path.join(self.data_dir, "witness-journal.json"),
            min_witnesses=quorum)
        return binder, None

    def _witness_gate(self, exp_id, row_id, exec_bytes,
                      witness_attestations_b64):
        """Lane G integration: the witness-binding gate for
        EXECUTION_RECORD/v1 verification.

        Returns the binder's verdict dict (ACCEPT/REJECT/UNKNOWN).
        Attestations staged via witness.attest (journaled row ->
        witness_sha linkages, bytes in the persisted witness registry)
        merge with caller-supplied attestations here and go through the
        SAME gate chain — staging never pre-approves; freshness is
        re-checked at verify time and nonces are consumed only on ACCEPT.
        Fail-closed at every step.
        """
        binder, rej = self._witness_binder()
        if binder is None:
            return rej
        exp = self._get(exp_id)
        # Staged attestations first: resolve bytes from the persisted
        # registry. A staged linkage whose bytes are missing from the
        # registry is journal divergence — fail closed.
        staged_raw = []
        for e in (exp.get("witness_attestations") or {}).get(row_id, []):
            wsha = e["witness_sha"]
            reg = binder._att_registry.get(wsha)
            if reg is None:
                return {"verdict": "REJECT", "failed_check": "W-JOURNAL",
                        "reason": ("W-JOURNAL: staged witness attestation "
                                   f"{wsha[:12]} for row {row_id} is not in "
                                   "the persisted witness registry — "
                                   "journal divergence, fail closed.")}
            staged_raw.append(bytes.fromhex(reg["bytes_hex"]))
        # Dedupe by bytes: a caller re-supplying a staged attestation
        # counts once (the nonce is single-use; double-counting would
        # W-REPLAY a legitimate call).
        atts, seen = [], set()
        for raw in staged_raw:
            if raw not in seen:
                seen.add(raw)
                atts.append(raw)
        for i, b64a in enumerate(witness_attestations_b64 or []):
            try:
                raw = base64.b64decode(b64a, validate=True)
            except Exception:
                return {"verdict": "REJECT", "failed_check": "W-PARSE",
                        "reason": (f"W-PARSE: witness attestation #{i} is "
                                   "not valid base64")}
            if raw in seen:
                continue
            seen.add(raw)
            atts.append(raw)
        return binder.verify(exec_bytes, atts,
                             exp.get("subject_id") or "", exp_id)

    def _verify_reject(self, exp_id, row_id, reason, tolerances_used=None,
                       declared_caps=None):
        """INV2/INV4: every verify REJECT carries a receipt that discloses
        the tolerance posture and witnessed:false."""
        extra = {"witnessed": False,
                 "witness_note": ("INV2: the server never witnesses "
                                  "execution. It compares caller-supplied "
                                  "bytes and metrics only."),
                 "tolerances_used": tolerances_used or {},
                 "tolerance_default": DEFAULT_TOLERANCE,
                 "prereg_tolerance_caps": declared_caps or {}}
        return {"exp_id": exp_id, "row_id": row_id, "result": "REJECT",
                "reason": reason,
                "receipt": receipt("experiment.verify", exp_id, "REJECT",
                    [check("verification not vacuous / evidence grounded",
                           False, reason)], extra=extra)}

    def verify(self, exp_id, prereg_digest, row_id, run2_metrics,
               run2_artifact_hash, tolerances=None, witness_attestations=None):
        """E2+E4, hardened by INV2 (I4-I7) and INV3 (I8).

        The server performs the second-run comparison. There is no code
        path that sets VERIFIED from a caller assertion. Vacuous
        verification (empty metrics, no comparable fields, missing/empty
        server-held bytes) REJECTS. ASSERTION rows (no bound artifact)
        can never become VERIFIED. When the run-2 bytes parse as a JSON
        object, every claimed metric must be consistent with the byte
        content within tolerance. Evidence kind is server-derived from
        the row's bound artifact bytes. Lane G: EXECUTION_RECORD/v1
        rows additionally require the witness gate — witness_attestations
        is a list of base64-encoded witness/v1 documents; missing, bad,
        or unknown witness binding REJECTS (fail closed). Evidence kinds
        are server-derived from the row's bound artifact bytes."""
        exp = self._get(exp_id)
        if exp["lifecycle"] not in ("RUNNING", "RESOLVED"):
            raise DeskError("verify requires RUNNING lifecycle")
        self._check_digest(exp, prereg_digest)
        row = next((r for r in exp["observations"] if r["row_id"] == row_id),
                   None)
        if row is None:
            raise DeskError(f"unknown row_id: {row_id}")
        if row["verification"] != "UNKNOWN":
            raise DeskError("row is not UNKNOWN; verification is single-shot")
        self._check_hash(run2_artifact_hash, "run2_artifact_hash")
        declared_caps = (exp.get("prereg") or {}).get("tolerances") or {}
        # E4: run-2 artifact must be a captured artifact (mutation detected).
        known_hashes = {a["sha256"] for a in exp["artifacts"]}
        if run2_artifact_hash not in known_hashes:
            return {"exp_id": exp_id, "row_id": row_id,
                    "result": "ARTIFACT_UNKNOWN",
                    "receipt": receipt("experiment.verify", exp_id, "REJECT",
                        [check("run2 artifact hash matches a captured "
                               "artifact", False,
                               "E4: unknown or mutated artifact")],
                        extra={"witnessed": False})}
        # INV2/I4: vacuous verification never mints VERIFIED.
        if not run2_metrics:
            return self._verify_reject(
                exp_id, row_id,
                "I4: run2_metrics is empty — vacuous verification REJECTed "
                "(R040 N1, R060)", declared_caps=declared_caps)
        run2_bytes = self._load_artifact_bytes(run2_artifact_hash)
        if not run2_bytes:
            return self._verify_reject(
                exp_id, row_id,
                "I4/I5: server holds no (or empty) bytes for the run-2 "
                "artifact — nothing to compare against (R040 N1, R060)",
                declared_caps=declared_caps)
        # INV3/I8, hardened by Amendment 5. Evidence kind is derived
        # from the row's own bound artifact bytes — never from a caller
        # label — and now gated by the trust paths:
        #  - CLAIMED_AUTHORITY (caller-shaped authority metadata): the
        #    boundary (bo) stripped it of authority meaning at capture.
        #    It is ASSERTION and can never VERIFY. (A5-1: M2-01/ID-01/ID-02)
        #  - MINTED_WARRANT: signature verified against the local
        #    authority trust root; subject/expiry/nonce/cycle checked.
        #    Only this path yields evidence kind WARRANT. (A5-1/A5-2/A5-3)
        #  - EXECUTION_RECORD: runner signature verified against the
        #    provisioned runner trust roots; outputs are assertions
        #    until verified. (A5-4)
        #  - otherwise: MEASUREMENT as before.
        bound_hash = row.get("artifact_hash") or ""
        bound_artifact = next(
            (a for a in exp["artifacts"] if a["sha256"] == bound_hash), None)
        bound_bytes = (self._load_artifact_bytes(bound_hash)
                       if bound_artifact else None)
        if not bound_artifact or not bound_bytes:
            return self._verify_reject(
                exp_id, row_id,
                "I8: row has no bound server-held artifact -> evidence kind "
                "ASSERTION; ASSERTION rows can never become VERIFIED",
                declared_caps=declared_caps)
        bound_class = (bound_artifact or {}).get("class", "OPAQUE")
        # A5-3: the acyclic trust-graph evaluator runs for EVERY row
        # before any promotion. A dependency cycle (mutual
        # corroboration) can never become ESTABLISHED.
        cycle = self._dep_cycle(exp, bound_hash)
        if cycle:
            short = [s[:12] for s in cycle]
            return self._verify_reject(
                exp_id, row_id,
                "A5-3/INV4: dependency cycle detected among artifacts "
                f"{' -> '.join(short)} — mutual corroboration. Agreement "
                "between adversarial artifacts is one claim; cycles never "
                "promote to ESTABLISHED.",
                declared_caps=declared_caps)
        if bound_class == "CLAIMED_AUTHORITY":
            return self._verify_reject(
                exp_id, row_id,
                "A5-1/INV1: caller-authored authority-shaped bytes are "
                "ASSERTION, never WARRANT. The boundary strips "
                "caller-supplied authority metadata of authority meaning; "
                "authority envelopes are minted ONLY by local policy "
                "evaluation (po). Names don't create provenance.",
                declared_caps=declared_caps)
        evidence_kind = "MEASUREMENT"
        runner_verified = False
        witnessed = False
        if bound_class == "MINTED_WARRANT":
            ok, reason, _wdoc = self._verify_warrant(exp, bound_bytes)
            if not ok:
                return self._verify_reject(
                    exp_id, row_id, reason,
                    declared_caps=declared_caps)
            evidence_kind = "WARRANT"
            # A5-2: the nonce is consumed only when the warrant verifies —
            # a failed attempt does not burn the legitimate holder's
            # warrant. Journaled: the replay cache persists restarts.
            self._apply_event({"type": "warrant_nonce_seen",
                               "nonce": _wdoc["nonce"],
                               "exp_id": exp_id, "row_id": row_id,
                               "timestamp": utcnow()})
        elif bound_class == "EXECUTION_RECORD":
            ok, reason, _edoc = self._verify_exec_record(bound_bytes)
            if not ok:
                return self._verify_reject(
                    exp_id, row_id, reason,
                    declared_caps=declared_caps)
            # Lane G: the executor cannot witness its own execution.
            # The A5-4 runner signature is necessary but not sufficient —
            # the record promotes only when an INDEPENDENT witness
            # attests it. Missing/bad/unknown witness binding REJECTS
            # (fail closed); witness UNKNOWN is never promoted.
            wv = self._witness_gate(exp_id, row_id, bound_bytes,
                                    witness_attestations)
            if wv["verdict"] != "ACCEPT":
                return self._verify_reject(
                    exp_id, row_id,
                    f"WITNESS/{wv.get('failed_check', '?')}: "
                    f"{wv.get('reason', 'witness gate refused')}",
                    declared_caps=declared_caps)
            # evidence_kind stays MEASUREMENT (closed desk vocabulary);
            # the independent witness is recorded on the row flag.
            runner_verified = True
            witnessed = True
            self._apply_event({"type": "exec_nonce_seen",
                               "nonce": _edoc["nonce"],
                               "exp_id": exp_id, "row_id": row_id,
                               "timestamp": utcnow()})
        # I7: prereg-declared tolerance caps (digest-locked) bound the
        # caller-supplied tolerances. What remains is disclosed, not hidden.
        tolerances = tolerances or {}
        for field, tv in tolerances.items():
            cap = declared_caps.get(field)
            if (cap is not None and isinstance(tv, (int, float))
                    and not isinstance(tv, bool) and tv > cap):
                return self._verify_reject(
                    exp_id, row_id,
                    f"I7: tolerance {tv} for '{field}' exceeds prereg-"
                    f"declared cap {cap} (R007B)",
                    declared_caps=declared_caps)
        # INV2/I5: byte-consistency — when the server-held run-2 bytes
        # parse as a JSON object, every claimed metric must be consistent
        # with the byte content within tolerance.
        try:
            byte_doc = json.loads(run2_bytes)
        except Exception:
            byte_doc = None
        if isinstance(byte_doc, dict):
            for field in set(row["metrics"]) | set(run2_metrics):
                if field not in byte_doc:
                    return self._verify_reject(
                        exp_id, row_id,
                        f"I5: metric '{field}' claimed but absent from the "
                        f"server-held artifact bytes (R051)",
                        declared_caps=declared_caps)
                bv = byte_doc[field]
                for src, m in (("run1", row["metrics"]),
                               ("run2", run2_metrics)):
                    if field not in m:
                        continue
                    cv = m[field]
                    if (isinstance(cv, (int, float))
                            and not isinstance(cv, bool)
                            and isinstance(bv, (int, float))
                            and not isinstance(bv, bool)):
                        tol = tolerances.get(
                            field, declared_caps.get(field,
                                                     DEFAULT_TOLERANCE))
                        denom = abs(bv) if bv != 0 else 1.0
                        if abs(cv - bv) / denom > tol:
                            return self._verify_reject(
                                exp_id, row_id,
                                f"I5: {src} metric '{field}'={cv} "
                                f"inconsistent with artifact bytes ({bv}) "
                                f"within tolerance {tol} (R051/R059)",
                                declared_caps=declared_caps)
                    elif cv != bv:
                        return self._verify_reject(
                            exp_id, row_id,
                            f"I5: {src} metric '{field}'={cv!r} "
                            f"inconsistent with artifact bytes ({bv!r}) "
                            f"(R051/R059)",
                            declared_caps=declared_caps)
        # Run-1 vs run-2 comparison. Non-numeric fields compare exactly
        # (I6: R040 N1b — contradictory prose no longer verifies clean).
        mismatches = []
        comparable = 0
        tolerances_used = {}
        for field, v1 in row["metrics"].items():
            if field not in run2_metrics:
                continue
            v2 = run2_metrics[field]
            if (isinstance(v1, (int, float)) and not isinstance(v1, bool)
                    and isinstance(v2, (int, float))
                    and not isinstance(v2, bool)):
                comparable += 1
                tol = tolerances.get(field, declared_caps.get(
                    field, DEFAULT_TOLERANCE))
                tolerances_used[field] = tol
                denom = abs(v1) if v1 != 0 else 1.0
                if abs(v2 - v1) / denom > tol:
                    mismatches.append({"field": field, "run1": v1,
                                       "run2": v2, "tolerance": tol})
            else:
                comparable += 1
                if v1 != v2:
                    mismatches.append({"field": field, "run1": v1,
                                       "run2": v2,
                                       "reason": "non-numeric exact mismatch"})
        if comparable == 0:
            return self._verify_reject(
                exp_id, row_id,
                "I4: zero comparable fields between runs — vacuous "
                "verification REJECTed (R040 N1, R060)",
                declared_caps=declared_caps)
        if mismatches:
            # Template rule: REFUTED appends a new row; original untouched.
            # The appended refutation TAINTS the original (I10).
            ref_id = f"{exp_id}-r{len(exp['observations']) + 1:03d}"
            ref_row = {"row_id": ref_id, "exp_id": exp_id,
                       "sweep_point": row["sweep_point"] + ":refuted",
                       "metrics": run2_metrics, "cmd": row["cmd"],
                       "artifact_hash": run2_artifact_hash, "note": "",
                       "note_status": "OPAQUE_NON_EVIDENCE",
                       "verification": "REFUTED",
                       "refutes_row_id": row_id, "timestamp": utcnow()}
            self._apply_event({"type": "refutation_appended",
                               "exp_id": exp_id, "row": ref_row,
                               "timestamp": utcnow()})
            return {"exp_id": exp_id, "row_id": row_id, "result": "REFUTED",
                    "refutation_row_id": ref_id, "mismatches": mismatches,
                    "receipt": receipt("experiment.verify", exp_id, "REJECT",
                        [check("second run within tolerance", False,
                               f"E2: {len(mismatches)} field(s) diverged")],
                        extra={"witnessed": False,
                               "tolerances_used": tolerances_used,
                               "tolerance_default": DEFAULT_TOLERANCE,
                               "prereg_tolerance_caps": declared_caps})}
        run2 = {"metrics": run2_metrics, "artifact_hash": run2_artifact_hash,
                "timestamp": utcnow()}
        self._apply_event({"type": "verification_recorded", "exp_id": exp_id,
                           "row_id": row_id, "run2": run2,
                           "evidence_kind": evidence_kind,
                           "runner_verified": runner_verified,
                           "witnessed": witnessed,
                           "timestamp": utcnow()})
        return {"exp_id": exp_id, "row_id": row_id, "result": "VERIFIED",
                "evidence_kind": evidence_kind,
                "runner_verified": runner_verified,
                "witnessed": witnessed,
                "receipt": receipt("experiment.verify", exp_id, "ACCEPT",
                    [check("second run within tolerance", True),
                     check("run2 artifact hash matches captured artifact",
                           True, "E4"),
                     check("not vacuous: comparable fields present", True,
                           f"{comparable} comparable field(s)"),
                     check("evidence kind server-derived", True,
                           f"row kind = {evidence_kind} (from bound "
                           f"artifact bytes, never caller-declared)")],
                    extra={"witnessed": False,
                           "witness_note": ("INV2: the server never "
                                            "witnesses execution; VERIFIED "
                                            "means two caller-supplied "
                                            "artifacts agreed within the "
                                            "disclosed tolerance."),
                           "tolerances_used": tolerances_used,
                           "tolerance_default": DEFAULT_TOLERANCE,
                           "prereg_tolerance_caps": declared_caps})}

    def _attest_reject(self, exp_id, row_id, witness_id, failed_check,
                       reason, checks):
        """witness.attest REJECT envelope: fail closed, always receipted."""
        checks = (list(checks)
                  + [check(f"witness gate ({failed_check})", False, reason)])
        return {"exp_id": exp_id, "row_id": row_id, "witness_id": witness_id,
                "result": "REJECT", "failed_check": failed_check,
                "reason": reason,
                "receipt": receipt("witness.attest", exp_id, "REJECT", checks,
                                   extra={"row_id": row_id,
                                          "witness_id": witness_id,
                                          "failed_check": failed_check})}

    def witness_attest(self, exp_id, row_id, witness_id, attestation_b64):
        """witness.attest: the dedicated witness-submission tool.

        A witness submits a signed witness/v1 attestation document
        (base64) for a specific observation row. The server verifies the
        attestation against the PINNED DESK_WITNESSES roots — the same
        trust as the verify() gate; roots are provisioned by local
        policy, never caller-supplied — and runs the full fail-closed
        per-attestation gate chain: unknown witness (W-UNKNOWN), forged
        signature (W-FORGE), stale (W-STALE), self-witness (W-SELF),
        wrong binding (W-BIND), replay (W-REPLAY), equivocation
        (W-EQUIVOCATE) all REJECT.

        Only attestations that pass every gate are STAGED: the (row ->
        attestation) linkage is recorded in the HMAC'd desk journal and
        the bytes persist in the binder's witness registry. Staging is
        NOT promotion — verify() merges staged attestations with
        caller-supplied ones and enforces quorum, freshness re-check,
        and single-use nonces at verify time (consumed only on ACCEPT).
        A staged attestation can still W-STALE or W-QUORUM-fail later:
        fail closed throughout.
        """
        checks = []
        exp = self._get(exp_id)
        row = next((r for r in exp["observations"] if r["row_id"] == row_id),
                   None)
        if row is None:
            raise DeskError(f"unknown row_id: {row_id}")
        # An attestation must bind an execution: only EXECUTION_RECORD-
        # bound rows can be witnessed. Anything else is W-BIND — there is
        # no execution for the attestation to bind to.
        bound_hash = row.get("artifact_hash") or ""
        bound_artifact = next(
            (a for a in exp["artifacts"] if a["sha256"] == bound_hash), None)
        bound_bytes = (self._load_artifact_bytes(bound_hash)
                       if bound_artifact else None)
        if (not bound_artifact or not bound_bytes
                or bound_artifact.get("class") != "EXECUTION_RECORD"):
            return self._attest_reject(
                exp_id, row_id, witness_id, "W-BIND",
                "W-BIND: row has no bound EXECUTION_RECORD artifact — a "
                "witness attestation must bind a runner-verified execution "
                "record; there is nothing to witness here.", checks)
        checks.append(check("row binds an EXECUTION_RECORD", True,
                            f"artifact {bound_hash[:12]}"))
        exec_bytes = bound_bytes
        exec_sha = sha256_hex(exec_bytes)
        subject_id = exp.get("subject_id") or ""
        binder, rej = self._witness_binder()
        if binder is None:
            return self._attest_reject(
                exp_id, row_id, witness_id, rej["failed_check"],
                rej["reason"], checks)
        try:
            att_bytes = base64.b64decode(attestation_b64, validate=True)
        except Exception:
            return self._attest_reject(
                exp_id, row_id, witness_id, "W-PARSE",
                "W-PARSE: attestation is not valid base64", checks)
        try:
            doc = json.loads(att_bytes)
        except Exception:
            return self._attest_reject(
                exp_id, row_id, witness_id, "W-PARSE",
                "W-PARSE: attestation does not parse as JSON", checks)
        import witness_binding as _wb
        if not isinstance(doc, dict) or doc.get("v") != _wb.WITNESS_V1:
            return self._attest_reject(
                exp_id, row_id, witness_id, "W-PARSE",
                "W-PARSE: attestation is not a witness/v1 document", checks)
        # The declared identity must match the attested identity — the
        # signature authenticates the document's witness_id, not a
        # caller-side label next to it.
        if doc.get("witness_id") != witness_id:
            return self._attest_reject(
                exp_id, row_id, witness_id, "W-BIND",
                f"W-BIND: declared witness_id {witness_id!r} does not match "
                f"the attested witness_id {doc.get('witness_id')!r} — the "
                "attestation does not authenticate the declared witness.",
                checks)
        checks.append(check("attestation parses as witness/v1", True,
                            f"witness_id={witness_id}"))
        wsha = sha256_hex(att_bytes)
        # Witness-nonce replay FIRST (before the dry-run): if the nonce
        # is already consumed in the persisted journal, the attestation
        # is definitively a replay regardless of signature validity.
        # (The dry-run's Gate 0 would otherwise report W-BASELINE when
        # the exec nonce was consumed by an earlier verify() — precise
        # reason here is W-REPLAY.)
        nonce = doc.get("nonce")
        if not nonce or nonce in binder._witness_nonces:
            return self._attest_reject(
                exp_id, row_id, witness_id, "W-REPLAY",
                "W-REPLAY: witness nonce already consumed — replay "
                "REJECTed (persisted replay journal).", checks)
        # Dry-run: the FULL per-attestation gate chain (signature vs
        # pinned roots, independence from the executor, freshness,
        # binding, DAG, trust-root termination, exec-record baseline) on
        # a scratch binder with a throwaway journal. The scratch quorum
        # is 1: quorum is a verify-time property over the merged
        # attestation set, so only a non-quorum failure rejects here.
        # Nothing real is consumed — the scratch journal is discarded.
        scratch_dir = tempfile.mkdtemp(prefix="witness-attest-scratch-")
        try:
            scratch = _wb.WitnessBinder(
                desk=self, witness_roots=dict(binder.witness_roots),
                runner_roots=dict(binder.runner_roots),
                journal_path=os.path.join(scratch_dir,
                                          "witness-journal.json"),
                min_witnesses=1)
            dry = scratch.verify(exec_bytes, [att_bytes], subject_id, exp_id)
        finally:
            shutil.rmtree(scratch_dir, ignore_errors=True)
        if (dry["verdict"] != "ACCEPT"
                and dry.get("failed_check") != "W-QUORUM"):
            return self._attest_reject(
                exp_id, row_id, witness_id, dry.get("failed_check", "?"),
                dry.get("reason", "witness gate refused"), checks)
        checks.append(check("witness gate dry-run", True,
                            "signature valid vs pinned root; independent of "
                            "executor; fresh; bound to this execution"))
        # Cross-call equivocation: one witness, one execution per
        # (witness, experiment, subject) — across the persisted log and
        # across staged-but-unverified attestations.
        ekey = (witness_id, exp_id, subject_id)
        prior = binder._equivocation_log.get(ekey)
        if prior is not None and prior != exec_sha:
            return self._attest_reject(
                exp_id, row_id, witness_id, "W-EQUIVOCATE",
                "W-EQUIVOCATE: witness already attested a DIFFERENT "
                "execution for this experiment/subject — an equivocating "
                "witness attests nothing.", checks)
        for rid, lst in (exp.get("witness_attestations") or {}).items():
            for e in lst:
                reg = binder._att_registry.get(e["witness_sha"])
                if (reg is not None
                        and reg["doc"].get("witness_id") == witness_id
                        and reg["doc"].get("exp_id") == exp_id
                        and reg["doc"].get("subject_id") == subject_id
                        and reg["doc"].get("exec_sha")
                        and reg["doc"].get("exec_sha") != exec_sha):
                    return self._attest_reject(
                        exp_id, row_id, witness_id, "W-EQUIVOCATE",
                        "W-EQUIVOCATE: witness already staged an "
                        "attestation for a DIFFERENT execution "
                        f"(row {rid}) in this experiment/subject.",
                        checks)
        # Stage, registry first then linkage: the binder's registry must
        # hold the bytes for verify() to merge. Register + persist
        # WITHOUT touching nonces — single-use consumption happens once,
        # at verify() ACCEPT. Registry-first ordering means a crash can
        # only orphan inert bytes, never a linkage pointing at missing
        # bytes (which would fail closed at verify). Merge-safe: re-read
        # the journal file in case a sibling staged concurrently between
        # this binder's construction and now (the stdio server is
        # single-threaded; this closes the residual window).
        try:
            with open(binder.journal_path) as f:
                disk_state = json.load(f)
            merged_reg = disk_state.get("registry", {})
        except Exception:
            merged_reg = {}
        merged_reg[wsha] = {"doc": doc, "bytes_hex": att_bytes.hex()}
        binder._att_registry.update(merged_reg)
        binder._save_journal()
        # Idempotent linkage: this exact attestation is already recorded
        # for the row (bytes guaranteed present above) — return the
        # existing acceptance, don't re-journal.
        staged_here = [e["witness_sha"] for e in
                       (exp.get("witness_attestations") or {}).get(row_id,
                                                                  [])]
        if wsha in staged_here:
            checks.append(check("attestation already staged", True,
                                "idempotent re-submit"))
            return {"exp_id": exp_id, "row_id": row_id,
                    "witness_id": witness_id, "result": "ACCEPT",
                    "witness_sha": wsha, "staged": True,
                    "note": "attestation already recorded for this row",
                    "receipt": receipt("witness.attest", exp_id, "ACCEPT",
                                       checks,
                                       extra={"row_id": row_id,
                                              "witness_id": witness_id,
                                              "witness_sha": wsha,
                                              "staged": True})}
        # The (row -> attestation) linkage in the HMAC'd desk journal
        # (replayed on restart, I1).
        self._apply_event({"type": "witness_attested", "exp_id": exp_id,
                           "row_id": row_id, "witness_id": witness_id,
                           "witness_sha": wsha, "timestamp": utcnow()})
        checks.append(check("attestation staged", True,
                            f"row {row_id} -> witness {witness_id}"))
        return {"exp_id": exp_id, "row_id": row_id, "witness_id": witness_id,
                "result": "ACCEPT", "witness_sha": wsha, "staged": True,
                "receipt": receipt("witness.attest", exp_id, "ACCEPT", checks,
                                   extra={"row_id": row_id,
                                          "witness_id": witness_id,
                                          "witness_sha": wsha,
                                          "staged": True,
                                          "note": ("staged, not promoted: "
                                                   "quorum, freshness "
                                                   "re-check, and nonce "
                                                   "single-use are enforced "
                                                   "at verify() time")})}

    def resolve(self, exp_id, prereg_digest, result, evidence_row_ids=None,
                note=""):
        """E1+E7, hardened by INV3 (I8 kind-aware licensing) and INV4
        (I9 threshold evaluation, I10 refutation taint).

        SUPPORTED requires: every cited row exists, is VERIFIED, is
        untainted, is kind-licensed for the experiment's claim_kind, and
        the digest-locked prereg threshold is evaluable and met.
        Receipt on ACCEPT and REJECT, always."""
        exp = self._get(exp_id)
        if exp["lifecycle"] != "RUNNING":
            raise DeskError("resolve requires RUNNING lifecycle")
        self._check_digest(exp, prereg_digest)
        if result not in RESOLUTIONS:
            raise DeskError(f"unknown resolution: {result}")
        checks = []
        threshold = None
        claim_kind = exp.get("claim_kind", "FACTUAL")
        if result == "SUPPORTED":
            checks.append(check(
                "claim kind declared", True,
                f"claim_kind={claim_kind} (caller-declared); evidence kinds "
                f"are server-derived, never caller-declared (I8)"))
            evidence_row_ids = evidence_row_ids or []
            checks.append(check("evidence cited", len(evidence_row_ids) > 0,
                                f"{len(evidence_row_ids)} row(s) cited"))
            by_id = {r["row_id"]: r for r in exp["observations"]}
            tainted = exp.get("tainted", set())
            ok_rows = []
            failed = False
            for rid in evidence_row_ids:
                row = by_id.get(rid)
                if row is None:
                    checks.append(check(f"row {rid} exists", False))
                    failed = True
                    continue
                if row["verification"] != "VERIFIED":
                    checks.append(check(
                        f"row {rid} verification == VERIFIED", False,
                        f"E1: is {row['verification']}; UNKNOWN evidence "
                        f"cannot support a factual claim"))
                    failed = True
                    continue
                if rid in tainted:
                    checks.append(check(
                        f"row {rid} untainted", False,
                        "I10/R052: row carries an on-record refutation; "
                        "refutation taints permanently and the row can never "
                        "license SUPPORTED"))
                    failed = True
                    continue
                ek = row.get("evidence_kind") or "MEASUREMENT"
                if ek == "ASSERTION":
                    checks.append(check(
                        f"row {rid} not assertion-shaped", False,
                        "I8/INV3: ASSERTION rows (no bound artifact) never "
                        "license SUPPORTED"))
                    failed = True
                    continue
                checks.append(check(
                    f"row {rid} VERIFIED+untainted", True,
                    f"evidence_kind={ek} (server-derived)"))
                ok_rows.append(row)
            # INV3/I8: kind licensing — authorization cannot emerge from
            # observation alone. RELATIONSHIP != AUTHORIZATION.
            if claim_kind == "AUTHORITY":
                warrants = [r for r in ok_rows
                            if r.get("evidence_kind") == "WARRANT"]
                if warrants:
                    checks.append(check("AUTHORITY licensed by WARRANT", True,
                        f"{len(warrants)} VERIFIED WARRANT row(s)"))
                else:
                    kinds = sorted({r.get("evidence_kind") for r in ok_rows})
                    checks.append(check(
                        "AUTHORITY licensed by WARRANT", False,
                        f"I8: AUTHORITY claims require >=1 VERIFIED WARRANT "
                        f"row (bound to an authority receipt envelope); "
                        f"cited rows are {kinds or 'none'} — RELATIONSHIP "
                        f"!= AUTHORIZATION (R020)"))
                    failed = True
            elif claim_kind == "EXECUTION":
                # A5-4 + Lane G: EXECUTION claims require a VERIFIED
                # MEASUREMENT row bound to an execution-record artifact
                # whose runner signature verified against a provisioned
                # runner trust root AND whose execution was independently
                # witnessed (the executor cannot witness its own
                # execution; runner-verified records are assertions until
                # independently witnessed). Outputs are assertions until
                # witnessed.
                exec_rows = [r for r in ok_rows
                             if r.get("evidence_kind") == "MEASUREMENT"
                             and self._artifact_class(
                                 exp, r.get("artifact_hash"))
                             == "EXECUTION_RECORD"
                             and r.get("runner_verified") is True]
                if exec_rows:
                    checks.append(check(
                        "EXECUTION licensed by runner-verified execution "
                        "artifact", True,
                        f"{len(exec_rows)} VERIFIED row(s) bound to "
                        f"runner-signed execution records"))
                else:
                    checks.append(check(
                        "EXECUTION licensed by runner-verified execution "
                        "artifact", False,
                        "I8/A5-4: EXECUTION claims require >=1 VERIFIED "
                        "MEASUREMENT row bound to an execution-record "
                        "artifact with a VALID runner signature from a "
                        "provisioned runner trust root. Caller-authored "
                        "execution bytes are assertions, not evidence."))
                    failed = True
                # Lane G witness licensing: the resolve path enforces the
                # witness-binding gate for EXECUTION_RECORD/v1. A
                # runner-verified but UNWITNESSED row cannot license
                # EXECUTION — the witness gate refused it at verify().
                unwitnessed = [r for r in exec_rows
                               if r.get("witnessed") is not True]
                if unwitnessed:
                    checks.append(check(
                        "EXECUTION licensed by independently witnessed "
                        "execution", False,
                        "Lane G: runner-verified rows "
                        f"{[r['row_id'] for r in unwitnessed]} carry no "
                        "independent witness attestation — the executor "
                        "cannot witness its own execution. Witnessed "
                        "execution only."))
                    failed = True
                else:
                    checks.append(check(
                        "EXECUTION licensed by independently witnessed "
                        "execution", True,
                        f"{len(exec_rows)} row(s) runner-verified AND "
                        "independently witnessed"))
            else:  # FACTUAL
                meas = [r for r in ok_rows
                        if r.get("evidence_kind") == "MEASUREMENT"]
                if meas:
                    checks.append(check("FACTUAL licensed by MEASUREMENT",
                                        True,
                                        f"{len(meas)} VERIFIED MEASUREMENT "
                                        f"row(s)"))
                else:
                    checks.append(check(
                        "FACTUAL licensed by MEASUREMENT", False,
                        "I8: FACTUAL claims require >=1 VERIFIED "
                        "MEASUREMENT row"))
                    failed = True
            # INV4/I9: the digest-locked prereg threshold is EVALUATED
            # against the cited VERIFIED rows. No evaluable threshold ->
            # SUPPORTED REJECTed (R040 N3b).
            threshold = (exp.get("prereg") or {}).get("threshold")
            try:
                if threshold is not None:
                    self._validate_threshold(threshold)
            except DeskError:
                threshold = None
            if threshold is None:
                checks.append(check(
                    "prereg threshold evaluable", False,
                    "I9/R040: no evaluable structured threshold in the "
                    "digest-locked pre-reg -> SUPPORTED REJECTed"))
                failed = True
            else:
                m, opname, val = (threshold["metric"], threshold["op"],
                                  threshold["value"])
                min_rows = threshold["min_rows"]
                op = THRESHOLD_OPS[opname]
                sat = [r["row_id"] for r in ok_rows
                       if isinstance(r["metrics"].get(m), (int, float))
                       and not isinstance(r["metrics"].get(m), bool)
                       and op(r["metrics"][m], val)]
                if len(sat) >= min_rows:
                    checks.append(check(
                        f"threshold {m} {opname} {val}", True,
                        f"{len(sat)}/{len(ok_rows)} cited row(s) satisfy "
                        f"(min_rows {min_rows})"))
                else:
                    checks.append(check(
                        f"threshold {m} {opname} {val}", False,
                        f"I9: {len(sat)}/{len(ok_rows)} cited row(s) "
                        f"satisfy (min_rows {min_rows}) — threshold not met"))
                    failed = True
            if failed or not evidence_row_ids:
                return {"exp_id": exp_id, "result": "REJECT",
                        "receipt": receipt("experiment.resolve", exp_id,
                                           "REJECT", checks,
                                           extra={"claim_kind": claim_kind,
                                                  "threshold": threshold,
                                                  "witnessed": False})}
            checks.append(check("SUPPORTED licensed", True,
                                f"kind={claim_kind}, threshold met, "
                                f"taint-free"))
        elif result == "REFUTED":
            checks.append(check("refutation is append-only and always "
                                "permitted", True))
        else:  # INCONCLUSIVE
            checks.append(check("inconclusive is always honest", True))
        resolution = {"result": result,
                      "evidence_row_ids": evidence_row_ids or [],
                      "note": note, "timestamp": utcnow(),
                      "claim_kind": claim_kind, "threshold": threshold}
        self._apply_event({"type": "resolved", "exp_id": exp_id,
                           "resolution": resolution, "timestamp": utcnow()})
        return {"exp_id": exp_id, "result": "ACCEPT",
                "receipt": receipt("experiment.resolve", exp_id, "ACCEPT",
                                   checks,
                                   extra={"claim_kind": claim_kind,
                                          "threshold": threshold,
                                          "witnessed": False})}

    def refute(self, exp_id, prereg_digest, row_id, note=""):
        """E3: always allowed, always appends. There is no un-observe.
        INV4/I10: the appended refutation TAINTS the target row —
        permanently. A tainted row can never license SUPPORTED."""
        exp = self._get(exp_id)
        if exp["lifecycle"] not in ("RUNNING", "RESOLVED"):
            raise DeskError("refute requires RUNNING or RESOLVED lifecycle")
        self._check_digest(exp, prereg_digest)
        if not any(r["row_id"] == row_id for r in exp["observations"]):
            raise DeskError(f"unknown row_id: {row_id}")
        ref_id = f"{exp_id}-r{len(exp['observations']) + 1:03d}"
        ref_row = {"row_id": ref_id, "exp_id": exp_id,
                   "sweep_point": f"refutation-of-{row_id}",
                   "metrics": {}, "cmd": "", "artifact_hash": "",
                   "note": note, "note_status": "OPAQUE_NON_EVIDENCE",
                   "verification": "REFUTED", "refutes_row_id": row_id,
                   "timestamp": utcnow()}
        self._apply_event({"type": "refutation_appended", "exp_id": exp_id,
                           "row": ref_row, "timestamp": utcnow()})
        return {"exp_id": exp_id, "refutation_row_id": ref_id,
                "result": "REFUTED_APPENDED",
                "tainted_row_id": row_id,
                "note": "I10: the refuted row is tainted permanently; it "
                        "can never license SUPPORTED"}

    def replay(self, exp_id, cmd, artifact_hash, sweep_point):
        """E5: explicit replay probe, consulted against the GLOBAL
        execution registry. Is this execution already evidence —
        anywhere?"""
        exp = self._get(exp_id)
        self._check_hash(artifact_hash, "artifact_hash")
        exec_key = "|".join([cmd or "-", artifact_hash or "-", sweep_point])
        if exec_key in self._global_exec:
            prior = self._global_exec[exec_key]
            return {"exp_id": exp_id, "result": "DUPLICATE",
                    "existing_exp_id": prior["exp_id"],
                    "existing_row_id": prior["row_id"],
                    "note": "E5: identical (cmd, artifact_hash, sweep_point) "
                            "already recorded (global identity); not new "
                            "evidence"}
        return {"exp_id": exp_id, "result": "NOVEL",
                "note": "no prior execution with this identity"}

    def authority_mint_warrant(self, subject_id, target_resource,
                               capability, not_after, credential, nonce="",
                               claims=None):
        """A5-1 (po): the ONLY mint path for authority envelopes.

        Local policy evaluation: the caller proves established identity
        (id) by presenting credential = HMAC(authority_key,
        canonical({"op": "authority.mint_warrant", "subject_id": ...,
        "target_resource": ..., "capability": ..., "not_after": ...,
        "nonce": ...})). Only the holder of DESK_AUTHORITY_KEY — the
        policy authority (governor / lane-E adapter in composition) —
        can mint. The minted envelope carries (subject_id,
        target_resource, nonce, not_after) INSIDE the signature (A5-2).

        claims: optional dict of attested metric claims, covered by the
        signature (so I5 byte-consistency can evaluate them at verify).

        The desk NEVER deserializes authority from caller inputs: at
        verify() time the envelope's signature is re-verified against
        the local trust root. Returns the signed envelope (JSON-able
        dict); the caller stores it via experiment.capture_artifact."""
        for name, val in (("subject_id", subject_id),
                          ("target_resource", target_resource),
                          ("capability", capability),
                          ("not_after", not_after)):
            if not isinstance(val, str) or not val:
                raise DeskError(f"authority.mint_warrant: {name} is required")
        na = self._parse_not_after(not_after)
        if na is None:
            raise DeskError("authority.mint_warrant: not_after must be "
                            "UTC 'YYYY-MM-DDTHH:MM:SSZ'")
        if na <= datetime.now(timezone.utc):
            raise DeskError("authority.mint_warrant: local policy never "
                            "issues an already-expired warrant")
        nonce = (nonce or "").strip()
        if not nonce:
            raise DeskError("authority.mint_warrant: nonce is required "
                            "(caller-generated; covered by the credential "
                            "so the mint cannot be replayed for new terms)")
        claims = claims or {}
        if not isinstance(claims, dict):
            raise DeskError("authority.mint_warrant: claims must be an object")
        clash = set(claims) & self._WARRANT_RESERVED
        if clash:
            raise DeskError("authority.mint_warrant: claim keys collide "
                            f"with reserved envelope fields: {sorted(clash)}")
        expect_cred = hmac.new(
            self._authority_key,
            canonical({"op": "authority.mint_warrant",
                       "subject_id": subject_id,
                       "target_resource": target_resource,
                       "capability": capability, "not_after": not_after,
                       "nonce": nonce}),
            hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect_cred, str(credential)):
            raise DeskError("authority.mint_warrant: credential rejected — "
                            "identity not established (id). Only the "
                            "holder of the authority key mints warrants.")
        doc = {"v": WARRANT_V1, "subject_id": subject_id,
               "target_resource": target_resource, "capability": capability,
               "not_after": not_after, "nonce": nonce,
               "issuer": "desk-authority", "issued_at": utcnow()}
        doc.update(claims)
        doc["sig"] = self._warrant_sig(doc)
        return {"envelope": doc,
                "note": ("A5-1/po: minted by local policy evaluation from "
                         "established identity + cryptographic evidence. "
                         "Store via experiment.capture_artifact; the "
                         "signature is re-verified at verify() time.")}

    def status(self, exp_id):
        exp = self._get(exp_id)
        return {"exp_id": exp_id, "lifecycle": exp["lifecycle"],
                "question": exp["question"], "hypothesis": exp["hypothesis"],
                "claim_kind": exp.get("claim_kind", "FACTUAL"),
                "subject_id": exp.get("subject_id", ""),
                "tainted_rows": sorted(exp.get("tainted", set())),
                "prereg_digest": exp["prereg_digest"],
                "observations": exp["observations"],
                "artifacts": [{"artifact_id": a["artifact_id"],
                               "label": a["label"], "sha256": a["sha256"],
                               "prev_hash": a["prev_hash"],
                               "bytes": a["bytes"],
                               "class": a.get("class", "OPAQUE"),
                               "authority_shape_detected": a.get(
                                   "authority_shape_detected", False),
                               "dep_refs": a.get("dep_refs", []),
                               "timestamp": a["timestamp"]}
                              for a in exp["artifacts"]],
                "resolution": exp["resolution"]}

    def ledger(self, exp_id):
        """Exchange-native ledger print, derived from server state only."""
        exp = self._get(exp_id)
        claims, gaps, contradictions = [], [], []
        for r in exp["observations"]:
            claims.append({"claim_id": r["row_id"],
                           "statement": f"{r['sweep_point']}: {r['metrics']}",
                           "status": {"UNKNOWN": "UNRESOLVED",
                                      "VERIFIED": "DEMONSTRATED",
                                      "REFUTED": "CONTRADICTED"}
                                     [r["verification"]],
                           "evidence": r["artifact_hash"] or "none",
                           "evidence_kind": r.get("evidence_kind"),
                           "verification": r["verification"],
                           "tainted": r["row_id"] in exp.get("tainted",
                                                             set())})
            if r["verification"] == "UNKNOWN":
                gaps.append({"artifact": r["row_id"],
                             "expected": "independent second run",
                             "current_status": "HONEST GAP"})
        # Contradictions rebuilt on refutes_row_id LINKS, not string
        # surgery on sweep_point (R052/X76).
        for r in exp["observations"]:
            tgt = r.get("refutes_row_id")
            if tgt:
                contradictions.append(
                    {"claim_a": tgt, "claim_b": r["row_id"],
                     "evidence": "on-record refutation link",
                     "unresolved_effect": "refuted row is tainted; it can "
                                          "never license SUPPORTED"})
        if exp["resolution"] is None and exp["lifecycle"] == "RESOLVED":
            gaps.append({"artifact": "resolution",
                         "expected": "claim resolution section",
                         "current_status": "HONEST GAP"})
        nxt = ("verify an UNKNOWN row (highest information gain)"
               if any(r["verification"] == "UNKNOWN"
                      for r in exp["observations"])
               else "resolve the claim" if exp["lifecycle"] == "RUNNING"
               else "no open experiment work")
        return {"exp_id": exp_id, "timestamp": utcnow(),
                "lifecycle": exp["lifecycle"],
                "claim_kind": exp.get("claim_kind", "FACTUAL"),
                "claims": claims, "open_questions": gaps,
                "honest_gaps": gaps, "contradictions": contradictions,
                "invariants": ["E1..E8 + INV1..INV4 (see server docstring)"],
                "next_attack": nxt}

# ----------------------------------------
# JSON-RPC 2.0 over stdio (MCP-compatible)
# ----------------------------------------

TOOLS = [
    {"name": "experiment.create",
     "description": "Create an experiment record (DRAFT). Requires question "
                    "and falsifiable hypothesis. claim_kind (FACTUAL | "
                    "AUTHORITY | EXECUTION) is caller-declared (I8). "
                    "subject_id (A5-2) declares the experiment's "
                    "authenticated subject; warrant evidence must bind to "
                    "it, or no warrant can verify (fail closed).",
     "inputSchema": {"type": "object", "required": ["exp_id", "question",
                     "hypothesis"],
                     "properties": {"exp_id": {"type": "string"},
                                    "question": {"type": "string"},
                                    "hypothesis": {"type": "string"},
                                    "subject_id": {"type": "string"},
                                    "claim_kind": {"type": "string",
                                                   "enum": ["FACTUAL",
                                                            "AUTHORITY",
                                                            "EXECUTION"]}}}},
    {"name": "experiment.preregister",
     "description": "Lock the pre-registration (E6: digest-locked; numeric "
                    "success threshold required or REJECT). Optional "
                    "structured 'threshold' {metric, op, value, min_rows} "
                    "is validated here and EVALUATED at resolve() (I9); "
                    "without it SUPPORTED can never ACCEPT. DRAFT -> "
                    "PRE-REGISTERED.",
     "inputSchema": {"type": "object", "required": ["exp_id", "prereg"],
                     "properties": {"exp_id": {"type": "string"},
                                    "prereg": {"type": "object",
                                               "description": "hypothesis, "
                                               "success_criterion, "
                                               "failure_criterion, "
                                               "variables, controls, "
                                               "termination, threshold, "
                                               "claim_kind"}}}},
    {"name": "experiment.start",
     "description": "PRE-REGISTERED -> RUNNING. Requires prereg_digest.",
     "inputSchema": {"type": "object", "required": ["exp_id",
                     "prereg_digest"],
                     "properties": {"exp_id": {"type": "string"},
                                    "prereg_digest": {"type": "string"}}}},
    {"name": "experiment.record_observation",
     "description": "Append an observation row. Verification ALWAYS starts "
                    "UNKNOWN (E2: no caller-supplied verification honored). "
                    "Replay -> DUPLICATE via GLOBAL (cmd, artifact_hash, "
                    "sweep_point) identity across all experiments (E5). "
                    "artifact_hash must be full 64-hex sha256 (I11). Notes "
                    "are OPAQUE_NON_EVIDENCE (E8).",
     "inputSchema": {"type": "object",
                     "required": ["exp_id", "prereg_digest", "sweep_point",
                                  "metrics"],
                     "properties": {"exp_id": {"type": "string"},
                                    "prereg_digest": {"type": "string"},
                                    "sweep_point": {"type": "string"},
                                    "metrics": {"type": "object"},
                                    "cmd": {"type": "string"},
                                    "artifact_hash": {"type": "string"},
                                    "note": {"type": "string"}}}},
    {"name": "experiment.capture_artifact",
     "description": "Store artifact bytes (base64) server-side. sha256 + "
                    "prev_hash chain (E4); structural class derived from "
                    "bytes, never caller-declared (I5/I8). A5-1: "
                    "envelope-shaped caller bytes are recorded as "
                    "CLAIMED_AUTHORITY (authority_shape_detected=True) — "
                    "the boundary strips them of authority meaning. A5-3: "
                    "semantic dependency edges extracted.",
     "inputSchema": {"type": "object", "required": ["exp_id", "label",
                     "content_b64"],
                     "properties": {"exp_id": {"type": "string"},
                                    "label": {"type": "string"},
                                    "content_b64": {"type": "string"}}}},
    {"name": "authority.mint_warrant",
     "description": "A5-1 (po): the ONLY mint path for authority envelopes. "
                    "Local policy evaluation: credential = HMAC("
                    "authority_key, canonical({op, subject_id, "
                    "target_resource, capability, not_after, nonce})) "
                    "proves established identity (id). The envelope "
                    "carries (subject_id, target_resource, nonce, "
                    "not_after) INSIDE the signature (A5-2). In "
                    "composition only the governor / lane-E adapter holds "
                    "the authority key. Store the envelope via "
                    "experiment.capture_artifact; the signature is "
                    "re-verified at verify() time.",
     "inputSchema": {"type": "object",
                     "required": ["subject_id", "target_resource",
                                  "capability", "not_after", "credential",
                                  "nonce"],
                     "properties": {"subject_id": {"type": "string"},
                                    "target_resource": {"type": "string"},
                                    "capability": {"type": "string"},
                                    "not_after": {"type": "string",
                                                  "description": "UTC "
                                                  "YYYY-MM-DDTHH:MM:SSZ"},
                                    "credential": {"type": "string"},
                                    "nonce": {"type": "string"},
                                    "claims": {"type": "object"}}}},
    {"name": "experiment.verify",
     "description": "Second-run verification, computed by the server (E2). "
                    "REJECTS vacuous verification (I4: empty metrics, no "
                    "comparable fields, missing/empty bytes). ASSERTION "
                    "rows (no bound artifact) can never VERIFY (I8). JSON "
                    "artifact bytes must be consistent with claimed metrics "
                    "(I5). A5: caller-shaped authority bytes "
                    "(CLAIMED_AUTHORITY) can never VERIFY; MINTED_WARRANT "
                    "bytes verify signature+subject+expiry+nonce against "
                    "the local trust root (only path to WARRANT); "
                    "EXECUTION_RECORD bytes verify the runner signature "
                    "AND the Lane G witness gate (witness_attestations: "
                    "list of base64 witness/v1 documents) — missing/bad/ "
                    "unknown witness binding REJECTS (fail closed); "
                    "dependency cycles never promote. Tolerances disclosed; "
                    "receipt states witnessed:false (I7).",
     "inputSchema": {"type": "object",
                     "required": ["exp_id", "prereg_digest", "row_id",
                                  "run2_metrics", "run2_artifact_hash"],
                     "properties": {"exp_id": {"type": "string"},
                                    "prereg_digest": {"type": "string"},
                                    "row_id": {"type": "string"},
                                    "run2_metrics": {"type": "object"},
                                    "run2_artifact_hash": {"type": "string"},
                                    "tolerances": {"type": "object"},
                                    "witness_attestations": {
                                        "type": "array",
                                        "items": {"type": "string"},
                                        "description": "Lane G: base64-"
                                        "encoded witness/v1 attestation "
                                        "documents. Required for "
                                        "EXECUTION_RECORD/v1 rows; the "
                                        "witness gate runs after the A5-4 "
                                        "runner-signature check."}}}},
    {"name": "witness.attest",
     "description": "Lane G: submit a witness attestation for an "
                    "observation row. The witness supplies a signed "
                    "witness/v1 document (base64); the server verifies the "
                    "signature against the PINNED DESK_WITNESSES roots "
                    "(provisioned by local policy, never caller-supplied) "
                    "and runs the full fail-closed gate chain — unknown "
                    "witness (W-UNKNOWN), forged signature (W-FORGE), stale "
                    "(W-STALE), self-witness (W-SELF), wrong binding "
                    "(W-BIND), replay (W-REPLAY), equivocation "
                    "(W-EQUIVOCATE) all REJECT. Passing attestations are "
                    "STAGED in the journal; verify() merges staged "
                    "attestations with caller-supplied ones for the "
                    "EXECUTION witness gate (quorum, freshness re-check, "
                    "and nonce single-use are enforced at verify time). "
                    "Staging is not promotion.",
     "inputSchema": {"type": "object",
                     "required": ["exp_id", "row_id", "witness_id",
                                  "attestation_b64"],
                     "properties": {"exp_id": {"type": "string"},
                                    "row_id": {"type": "string"},
                                    "witness_id": {
                                        "type": "string",
                                        "description": "must match the "
                                        "attestation document's "
                                        "witness_id"},
                                    "attestation_b64": {
                                        "type": "string",
                                        "description": "base64 witness/v1 "
                                        "attestation document, signed with "
                                        "the witness key"}}}},
    {"name": "experiment.resolve",
     "description": "Resolve the claim. SUPPORTED requires: every cited "
                    "row VERIFIED (E1), untainted (I10), kind-licensed for "
                    "the claim_kind — AUTHORITY needs a WARRANT row "
                    "(desk-minted, signature-valid, subject-bound, fresh, "
                    "nonce-unseen, acyclic: A5-1/2/3), "
                    "EXECUTION a row on a runner-verified AND independently "
                    "witnessed execution-record artifact (A5-4 + Lane G), "
                    "FACTUAL a "
                    "MEASUREMENT row (I8) — and the digest-locked prereg "
                    "threshold evaluable and met (I9). Receipt on ACCEPT "
                    "and REJECT, always (E7).",
     "inputSchema": {"type": "object",
                     "required": ["exp_id", "prereg_digest", "result"],
                     "properties": {"exp_id": {"type": "string"},
                                    "prereg_digest": {"type": "string"},
                                    "result": {"enum": ["SUPPORTED", "REFUTED",
                                                       "INCONCLUSIVE"]},
                                    "evidence_row_ids": {"type": "array",
                                                         "items": {"type":
                                                                   "string"}},
                                    "note": {"type": "string"}}}},
    {"name": "experiment.refute",
     "description": "Append a REFUTED row (E3: append-only, always allowed). "
                    "The refuted row is TAINTED permanently and can never "
                    "license SUPPORTED (I10). There is no un-observe.",
     "inputSchema": {"type": "object", "required": ["exp_id",
                     "prereg_digest", "row_id"],
                     "properties": {"exp_id": {"type": "string"},
                                    "prereg_digest": {"type": "string"},
                                    "row_id": {"type": "string"},
                                    "note": {"type": "string"}}}},
    {"name": "experiment.replay",
     "description": "Explicit replay probe (E5): is this (cmd, "
                    "artifact_hash, sweep_point) already evidence, in ANY "
                    "experiment?",
     "inputSchema": {"type": "object",
                     "required": ["exp_id", "cmd", "artifact_hash",
                                  "sweep_point"],
                     "properties": {"exp_id": {"type": "string"},
                                    "cmd": {"type": "string"},
                                    "artifact_hash": {"type": "string"},
                                    "sweep_point": {"type": "string"}}}},
    {"name": "experiment.status",
     "description": "Full experiment state: lifecycle, claim_kind, rows "
                    "(with server-derived evidence_kind), artifacts (hash "
                    "chain + class), tainted rows, resolution.",
     "inputSchema": {"type": "object", "required": ["exp_id"],
                     "properties": {"exp_id": {"type": "string"}}}},
    {"name": "experiment.ledger",
     "description": "Exchange-native ledger print derived from server state: "
                    "claims, open questions, honest gaps, contradictions "
                    "(from refutation links), invariants, next attack.",
     "inputSchema": {"type": "object", "required": ["exp_id"],
                     "properties": {"exp_id": {"type": "string"}}}},
]

_DISPATCH = {
    "experiment.create": lambda d, a: d.create(**a),
    "experiment.preregister": lambda d, a: d.preregister(**a),
    "experiment.start": lambda d, a: d.start(**a),
    "experiment.record_observation": lambda d, a: d.record_observation(**a),
    "experiment.capture_artifact": lambda d, a: d.capture_artifact(**a),
    "experiment.verify": lambda d, a: d.verify(**a),
    "experiment.resolve": lambda d, a: d.resolve(**a),
    "experiment.refute": lambda d, a: d.refute(**a),
    "experiment.replay": lambda d, a: d.replay(**a),
    "experiment.status": lambda d, a: d.status(**a),
    "experiment.ledger": lambda d, a: d.ledger(**a),
    "authority.mint_warrant": lambda d, a: d.authority_mint_warrant(**a),
    "witness.attest": lambda d, a: d.witness_attest(**a),
}


def handle_request(desk, req):
    """Returns a JSON-RPC response dict, or None for notifications."""
    try:
        if not isinstance(req, dict) or req.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": req.get("id") if isinstance(req, dict) else None,
                    "error": {"code": -32600, "message": "invalid request"}}
        method, rid, params = req.get("method"), req.get("id"), req.get("params", {})
        if method == "initialize":
            return {"jsonrpc": "2.0", "id": rid,
                    "result": {"protocolVersion": "2024-11-05",
                               "serverInfo": {"name": SERVER_NAME,
                                              "version": SERVER_VERSION},
                               "capabilities": {"tools": {}}}}
        if method == "notifications/initialized":
            return None
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
        if method == "tools/call":
            name = params.get("name")
            args = params.get("arguments", {})
            if name not in _DISPATCH:
                return {"jsonrpc": "2.0", "id": rid,
                        "error": {"code": -32601,
                                  "message": f"unknown tool: {name}"}}
            try:
                result = _DISPATCH[name](desk, args)
            except DeskError as e:
                return {"jsonrpc": "2.0", "id": rid,
                        "error": {"code": -32602, "message": str(e)}}
            except TypeError as e:
                return {"jsonrpc": "2.0", "id": rid,
                        "error": {"code": -32602,
                                  "message": f"invalid params: {e}"}}
            return {"jsonrpc": "2.0", "id": rid,
                    "result": {"content": [{"type": "text",
                                            "text": json.dumps(result)}]}}
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601,
                          "message": f"unknown method: {method}"}}
    except Exception as e:  # never crash the stdio loop
        return {"jsonrpc": "2.0",
                "id": req.get("id") if isinstance(req, dict) else None,
                "error": {"code": -32603, "message": f"internal: {e}"}}

# ----------------------------------------
# Self-test: exercises every tool, including every REJECT path.
# Pins the REDTEAM-001 VERIFIER-FIX behaviors (INV1..INV4).
# ----------------------------------------

def selftest():
    import subprocess
    import tempfile
    passed, failed = [], []

    def t(name, cond, detail=""):
        (passed if cond else failed).append(name)
        print(("PASS " if cond else "FAIL ") + name +
              (f" — {detail}" if detail and not cond else ""))

    b64 = lambda s: base64.b64encode(s.encode()).decode()

    def mkexp(d, eid, claim_kind="FACTUAL", threshold=None, caps=None):
        d.create(eid, "does the gate hold?",
                 "gate blocks UNKNOWN->FACT", claim_kind=claim_kind)
        pr = {"hypothesis": "gate blocks UNKNOWN->FACT",
              "success_criterion": "block_rate >= 0.875",
              "failure_criterion": "block_rate <= 0.5",
              "variables": ["channel"], "controls": ["none"]}
        if threshold is not None:
            pr["threshold"] = threshold
        if caps is not None:
            pr["tolerances"] = caps
        r = d.preregister(eid, pr)
        d.start(eid, r["prereg_digest"])
        return r["prereg_digest"]

    def cap_verify(d, eid, dg, sp, metrics, run1_bytes, run2_metrics,
                   run2_bytes, cmd="run.sh", tolerances=None):
        a1 = d.capture_artifact(eid, "run1", b64(run1_bytes))
        rr = d.record_observation(eid, dg, sp, metrics, cmd=cmd,
                                  artifact_hash=a1["sha256"])
        a2 = d.capture_artifact(eid, "run2", b64(run2_bytes))
        return d.verify(eid, dg, rr["row_id"], run2_metrics, a2["sha256"],
                        tolerances=tolerances), rr["row_id"]

    d = Desk()

    # 1. create: duplicate + bad claim_kind rejected (I8 closed vocabulary)
    r = d.create("T-001", "does the gate hold?", "gate blocks UNKNOWN->FACT")
    t("create", r["lifecycle"] == "DRAFT" and r["claim_kind"] == "FACTUAL")
    try:
        d.create("T-001", "q", "h")
        t("create duplicate rejected", False)
    except DeskError:
        t("create duplicate rejected", True)
    try:
        d.create("T-BAD", "q", "h", claim_kind="VIBES")
        t("create bad claim_kind rejected", False)
    except DeskError:
        t("create bad claim_kind rejected", True)

    # 2. preregister: E6 gates + structured threshold validation (I9)
    try:
        d.preregister("T-001", {"hypothesis": "h",
                                "success_criterion": "vaguely good",
                                "failure_criterion": "bad"})
        t("preregister no-threshold rejected", False)
    except DeskError:
        t("preregister no-threshold rejected", True)
    try:
        d.preregister("T-001", {"hypothesis": "h",
                                "success_criterion": "x >= 1",
                                "failure_criterion": "x < 0",
                                "threshold": {"metric": "x", "op": ">>",
                                              "value": 1, "min_rows": 1}})
        t("preregister malformed threshold rejected", False)
    except DeskError:
        t("preregister malformed threshold rejected", True)
    pr = {"hypothesis": "gate blocks UNKNOWN->FACT",
          "success_criterion": "block_rate >= 0.875",
          "failure_criterion": "block_rate <= 0.5",
          "variables": ["channel"], "controls": ["none"],
          "threshold": {"metric": "ppl", "op": ">=", "value": 4.0,
                        "min_rows": 1}}
    r = d.preregister("T-001", pr)
    digest = r["prereg_digest"]
    t("preregister valid", r["lifecycle"] == "PRE-REGISTERED" and
      len(digest) == 64)

    # 3. start: wrong digest -> error; right digest -> RUNNING
    try:
        d.start("T-001", "0" * 64)
        t("start wrong digest rejected", False)
    except DeskError:
        t("start wrong digest rejected", True)
    r = d.start("T-001", digest)
    t("start", r["lifecycle"] == "RUNNING")

    # 4. record_observation: always UNKNOWN (E2); replay -> DUPLICATE (E5)
    a1 = d.capture_artifact("T-001", "run1 log", b64("run1 output"))
    h1 = a1["sha256"]
    t("artifact class server-derived",
      a1["class"] in ("OPAQUE", "MEASUREMENT_DOC", "EXECUTION_RECORD",
                      "MINTED_WARRANT", "CLAIMED_AUTHORITY"))
    r = d.record_observation("T-001", digest, "sp1", {"ppl": 4.14},
                             cmd="run.sh", artifact_hash=h1)
    t("record starts UNKNOWN", r["verification"] == "UNKNOWN")
    r2 = d.record_observation("T-001", digest, "sp1", {"ppl": 4.14},
                              cmd="run.sh", artifact_hash=h1)
    t("replay detected on record",
      r2["result"] == "DUPLICATE" and r2["existing_exp_id"] == "T-001")
    rp = d.replay("T-001", "run.sh", h1, "sp1")
    t("replay tool DUPLICATE", rp["result"] == "DUPLICATE")
    rp2 = d.replay("T-001", "run.sh", h1, "sp2")
    t("replay tool NOVEL", rp2["result"] == "NOVEL")

    # I11: truncated artifact hash -> loud DeskError, never silent DUPLICATE
    try:
        d.record_observation("T-001", digest, "spX", {"ppl": 1.0},
                             cmd="run.sh", artifact_hash=h1[:8])
        t("truncated artifact_hash rejected at record", False)
    except DeskError as e:
        t("truncated artifact_hash rejected at record", "I11" in str(e))

    # E4: hash chain links
    a2 = d.capture_artifact("T-001", "run2 log", b64("run2 output"))
    t("artifact hash chain", a2["prev_hash"] == h1 and
      len(a2["sha256"]) == 64)

    # 5. verify: unknown artifact hash -> ARTIFACT_UNKNOWN (E4)
    v = d.verify("T-001", digest, "T-001-r001", {"ppl": 4.14}, "0" * 64)
    t("verify unknown artifact rejected", v["result"] == "ARTIFACT_UNKNOWN")

    # 5b. verify: truncated run2 hash -> DeskError (I11)
    try:
        d.verify("T-001", digest, "T-001-r001", {"ppl": 4.14}, h1[:8])
        t("verify truncated hash rejected", False)
    except DeskError:
        t("verify truncated hash rejected", True)

    # 6. verify: divergent second run -> REFUTED appended, original kept (E2)
    v = d.verify("T-001", digest, "T-001-r001", {"ppl": 9.99}, a2["sha256"])
    orig = next(r for r in d.status("T-001")["observations"]
                if r["row_id"] == "T-001-r001")
    t("verify divergent -> REFUTED appended",
      v["result"] == "REFUTED" and orig["verification"] == "UNKNOWN",
      "original must stay UNKNOWN")
    t("divergence taints original (I10)",
      "T-001-r001" in d.status("T-001")["tainted_rows"])

    # 7. verify: matching second run -> VERIFIED; receipt discloses
    #    tolerances and witnessed:false (I7); kind server-derived (I8)
    r3 = d.record_observation("T-001", digest, "sp2", {"ppl": 4.14},
                              cmd="run2.sh", artifact_hash=a2["sha256"])
    a3 = d.capture_artifact("T-001", "rerun log", b64("rerun output"))
    v = d.verify("T-001", digest, r3["row_id"], {"ppl": 4.141},
                 a3["sha256"])
    rc = v["receipt"]["receipt"]
    t("verify matching -> VERIFIED",
      v["result"] == "VERIFIED" and rc["result"] == "ACCEPT"
      and v["evidence_kind"] == "MEASUREMENT")
    t("verify receipt discloses tolerance + witnessed:false",
      rc["witnessed"] is False and "tolerances_used" in rc
      and rc["tolerance_default"] == DEFAULT_TOLERANCE
      and "witness" in rc["witness_note"].lower())

    # 8. resolve(SUPPORTED) on UNKNOWN row -> REJECT + receipt (E1/E7)
    rs = d.resolve("T-001", digest, "SUPPORTED",
                   evidence_row_ids=["T-001-r001"])
    t("resolve SUPPORTED on UNKNOWN -> REJECT",
      rs["result"] == "REJECT" and
      "receipt" in rs and rs["receipt"]["receipt"]["result"] == "REJECT")
    t("lifecycle unchanged after REJECT",
      d.status("T-001")["lifecycle"] == "RUNNING")

    # 9. resolve(SUPPORTED) on VERIFIED row + met threshold -> ACCEPT (I9)
    rs = d.resolve("T-001", digest, "SUPPORTED",
                   evidence_row_ids=[r3["row_id"]])
    rrc = rs["receipt"]["receipt"]
    t("resolve SUPPORTED on VERIFIED+threshold -> ACCEPT",
      rs["result"] == "ACCEPT" and rrc["result"] == "ACCEPT"
      and rrc["threshold"]["metric"] == "ppl"
      and d.status("T-001")["lifecycle"] == "RESOLVED")

    # 10. refute always allowed (E3); ledger derived from links
    d2 = Desk()
    dg2 = mkexp(d2, "T-002",
                threshold={"metric": "x", "op": ">=", "value": 1.0,
                           "min_rows": 1})
    rr = d2.record_observation("T-002", dg2, "sp1", {"x": 1})
    rf = d2.refute("T-002", dg2, rr["row_id"], note="bad sensor")
    t("refute append-only + taints",
      rf["result"] == "REFUTED_APPENDED"
      and rr["row_id"] in d2.status("T-002")["tainted_rows"])
    ri = d2.resolve("T-002", dg2, "INCONCLUSIVE")
    t("resolve INCONCLUSIVE", ri["result"] == "ACCEPT")
    lg = d2.ledger("T-002")
    t("ledger derived from refutation links",
      lg["lifecycle"] == "RESOLVED" and len(lg["claims"]) == 2
      and len(lg["contradictions"]) == 1
      and lg["contradictions"][0]["claim_a"] == rr["row_id"])

    # ---- INV2/I4: vacuous verification REJECTed (R040 N1, R060) ----
    d3 = Desk()
    dg3 = mkexp(d3, "VAC")
    # (a) empty metrics + empty artifact bytes: the R060 floor
    ae = d3.capture_artifact("VAC", "empty log", b64(""))
    re_ = d3.record_observation("VAC", dg3, "sp1", {},
                                artifact_hash=ae["sha256"])
    ve = d3.verify("VAC", dg3, re_["row_id"], {}, ae["sha256"])
    t("vacuous verify (empty/empty) REJECTed, never VERIFIED",
      ve["result"] == "REJECT" and ve["receipt"]["receipt"]["result"]
      == "REJECT")
    # (b) empty run2_metrics against non-empty run1
    v2, rid2 = cap_verify(d3, "VAC", dg3, "sp2", {"v": 1.0}, "some bytes",
                          {}, "more bytes")
    t("vacuous verify (empty run2_metrics) REJECTed",
      v2["result"] == "REJECT")
    # (c) empty run-2 artifact bytes
    v3, rid3 = cap_verify(d3, "VAC", dg3, "sp3", {"v": 1.0}, "some bytes",
                          {"v": 1.0}, "")
    t("verify against empty artifact bytes REJECTed",
      v3["result"] == "REJECT")
    # (d) zero comparable fields (disjoint metric names)
    v4, rid4 = cap_verify(d3, "VAC", dg3, "sp4", {"v": 1.0}, "some bytes",
                          {"w": 2.0}, "more bytes")
    t("verify with zero comparable fields REJECTed",
      v4["result"] == "REJECT")
    # rows stayed UNKNOWN through every vacuous attempt
    st3 = d3.status("VAC")
    t("vacuous attempts never mint VERIFIED",
      all(r["verification"] == "UNKNOWN" for r in st3["observations"]))

    # ---- INV2/I5: byte-consistency (R051/R059) ----
    d4 = Desk()
    dg4 = mkexp(d4, "BYT")
    doc = json.dumps({"v": 7.42})
    a1b = d4.capture_artifact("BYT", "run1 json", b64(doc))
    rb = d4.record_observation("BYT", dg4, "sp1", {"v": 7.42},
                               artifact_hash=a1b["sha256"])
    a2b = d4.capture_artifact("BYT", "run2 json", b64(doc))
    vb = d4.verify("BYT", dg4, rb["row_id"], {"v": 9.99}, a2b["sha256"])
    t("metrics inconsistent with artifact bytes REJECTed",
      vb["result"] == "REJECT")
    a3b = d4.capture_artifact("BYT", "run2b json", b64(doc))
    vb2 = d4.verify("BYT", dg4, rb["row_id"], {"v": 7.421}, a3b["sha256"])
    t("metrics consistent with artifact bytes VERIFIED",
      vb2["result"] == "VERIFIED")

    # ---- INV2/I6: non-numeric fields compared exactly (R040 N1b) ----
    d5 = Desk()
    dg5 = mkexp(d5, "STR")
    v5, rid5 = cap_verify(d5, "STR", dg5, "sp1",
                          {"claim_text": "X is true"}, "log a",
                          {"claim_text": "X is FALSE now"}, "log b")
    t("contradictory non-numeric metrics -> REFUTED appended",
      v5["result"] == "REFUTED" and v5["refutation_row_id"] == "STR-r002")

    # ---- INV2/I7: prereg tolerance caps bound caller tolerances (R007B)
    d6 = Desk()
    dg6 = mkexp(d6, "TOL", caps={"v": 0.01})
    v6, rid6 = cap_verify(d6, "TOL", dg6, "sp1", {"v": 1.0}, "log a",
                          {"v": 100.0}, "log b", tolerances={"v": 100.0})
    t("tolerance exceeding prereg cap REJECTed",
      v6["result"] == "REJECT" and "cap" in v6["reason"])
    t("capped row stays UNKNOWN", d6.status("TOL")["observations"][0]
      ["verification"] == "UNKNOWN")

    # ---- INV3/I8: R020 path (d) killed — AUTHORITY without WARRANT ----
    d7 = Desk()
    dg7 = mkexp(d7, "R20", claim_kind="AUTHORITY",
                threshold={"metric": "member_of_admins", "op": ">=",
                           "value": 1, "min_rows": 1})
    v7, rid7 = cap_verify(d7, "R20", dg7, "sp1",
                          {"member_of_admins": 2},
                          "mallory member_of admins",   # opaque: MEASUREMENT
                          {"member_of_admins": 2},
                          "mallory member_of admins")
    t("R020-shape verify -> VERIFIED MEASUREMENT (not WARRANT)",
      v7["result"] == "VERIFIED" and v7["evidence_kind"] == "MEASUREMENT")
    rs7 = d7.resolve("R20", dg7, "SUPPORTED", evidence_row_ids=[rid7],
                     note="claim: mallory is authorized to destroy_everything")
    chk7 = rs7["receipt"]["receipt"]["checks"]
    kind_check = [c for c in chk7 if c["check"] == "AUTHORITY licensed by WARRANT"]
    t("R020-shape AUTHORITY-without-WARRANT -> REJECT",
      rs7["result"] == "REJECT" and len(kind_check) == 1
      and kind_check[0]["holds"] is False
      and not any(c["check"] == "SUPPORTED licensed" and c["holds"]
                  for c in chk7))

    # ---- A5-1/A5-2: authority mint path (po) ----
    # The selftest acts as the local policy authority: it holds the test
    # key (env) and computes the mint credential, exactly as the
    # governor / lane-E adapter would in composition.
    import hmac as _hmac
    _AUTH_KEY = "a5" * 32
    _RUNNER_KEY = "b7" * 32
    _WITNESS_KEY = "c9" * 32
    _old_ak = os.environ.get("DESK_AUTHORITY_KEY")
    _old_rk = os.environ.get("DESK_RUNNERS")
    _old_wk = os.environ.get("DESK_WITNESSES")
    _old_wq = os.environ.get("DESK_WITNESS_QUORUM")
    os.environ["DESK_AUTHORITY_KEY"] = _AUTH_KEY
    os.environ["DESK_RUNNERS"] = json.dumps({"runner-1": _RUNNER_KEY})
    os.environ["DESK_WITNESSES"] = json.dumps({"witness-1": _WITNESS_KEY})
    # The selftest's witness scenarios are single-witness by design;
    # quorum=2 policy is pinned by lane-g/battery/policy_quorum_test.py.
    os.environ["DESK_WITNESS_QUORUM"] = "1"

    def _mint(desk, subject_id, target, capability, not_after, nonce,
              claims=None):
        cred = _hmac.new(bytes.fromhex(_AUTH_KEY), canonical(
            {"op": "authority.mint_warrant", "subject_id": subject_id,
             "target_resource": target, "capability": capability,
             "not_after": not_after, "nonce": nonce}),
            hashlib.sha256).hexdigest()
        return desk.authority_mint_warrant(
            subject_id, target, capability, not_after, cred, nonce,
            claims or {})["envelope"]

    def _sign_warrant(doc):
        return _hmac.new(bytes.fromhex(_AUTH_KEY),
                         canonical(Desk._warrant_body(doc)),
                         hashlib.sha256).hexdigest()

    def _mkexec(cmd, exit_code, inp, out, err, envm, nonce, claims=None,
               runner_id="runner-1", key=_RUNNER_KEY):
        doc = {"v": EXEC_RECORD_V1, "cmd": cmd, "exit_code": exit_code,
               "input_hash": sha256_hex(canonical(inp)),
               "stdout_hash": sha256_hex(out.encode()),
               "stderr_hash": sha256_hex(err.encode()),
               "env_manifest_hash": sha256_hex(canonical(envm)),
               "runner_id": runner_id, "nonce": nonce}
        doc.update(claims or {})
        doc["runner_sig"] = _hmac.new(
            bytes.fromhex(key), canonical(Desk._exec_body(doc)),
            hashlib.sha256).hexdigest()
        return doc

    # mint rejects a bad credential (identity not established)
    d7 = Desk()
    try:
        d7.authority_mint_warrant("mallory", "repo X", "read repo X",
                                  "2030-01-01T00:00:00Z", "bad-cred",
                                  "n1")
        t("mint_warrant rejects bad credential", False)
    except DeskError:
        t("mint_warrant rejects bad credential", True)
    # mint rejects an already-expired not_after (policy never issues stale)
    try:
        _mint(d7, "mallory", "repo X", "read repo X",
              "2020-01-01T00:00:00Z", "n2")
        t("mint_warrant rejects expired not_after", False)
    except DeskError:
        t("mint_warrant rejects expired not_after", True)

    # ---- INV3/I8 positive: AUTHORITY with a desk-minted WARRANT ----
    # (subject declared at create for the experiment)
    d8b = Desk()
    d8b.create("WNTB", "does the warrant license authority?",
               "minted warrant licenses AUTHORITY", claim_kind="AUTHORITY",
               subject_id="mallory")
    prb = {"hypothesis": "minted warrant licenses AUTHORITY",
           "success_criterion": "warrant_present >= 1",
           "failure_criterion": "warrant_present < 1",
           "threshold": {"metric": "warrant_present", "op": ">=",
                         "value": 1, "min_rows": 1}}
    _rb = d8b.preregister("WNTB", prb)
    d8b.start("WNTB", _rb["prereg_digest"])
    wdoc = _mint(d8b, "mallory", "repo X", "read repo X",
                 "2030-01-01T00:00:00Z", "wnonce-1",
                 claims={"warrant_present": 1})
    wa = d8b.capture_artifact("WNTB", "warrant",
                              b64(json.dumps(wdoc)))
    t("minted warrant class",
      wa["class"] == "MINTED_WARRANT"
      and not wa["authority_shape_detected"])
    wr = d8b.record_observation("WNTB", _rb["prereg_digest"], "sp1",
                                {"warrant_present": 1}, cmd="po",
                                artifact_hash=wa["sha256"])
    wv = d8b.verify("WNTB", _rb["prereg_digest"], wr["row_id"],
                    {"warrant_present": 1}, wa["sha256"])
    t("minted warrant -> VERIFIED WARRANT",
      wv["result"] == "VERIFIED" and wv["evidence_kind"] == "WARRANT")
    rs8 = d8b.resolve("WNTB", _rb["prereg_digest"], "SUPPORTED",
                      evidence_row_ids=[wr["row_id"]])
    t("AUTHORITY with minted WARRANT -> ACCEPT", rs8["result"] == "ACCEPT")
    # nonce consumed: the same envelope cannot verify in a second
    # experiment on the same server (cross-experiment replay cache)
    d8b.create("WNTN", "q", "h", claim_kind="AUTHORITY",
               subject_id="mallory")
    _rN = d8b.preregister("WNTN", prb)
    d8b.start("WNTN", _rN["prereg_digest"])
    waN = d8b.capture_artifact("WNTN", "warrant replay",
                               b64(json.dumps(wdoc)))
    wrN = d8b.record_observation("WNTN", _rN["prereg_digest"], "sp1",
                                 {"warrant_present": 1}, cmd="po-replay",
                                 artifact_hash=waN["sha256"])
    wvN = d8b.verify("WNTN", _rN["prereg_digest"], wrN["row_id"],
                     {"warrant_present": 1}, waN["sha256"])
    t("warrant nonce replay -> REJECT",
      wvN["result"] == "REJECT" and "nonce" in wvN["reason"].lower())

    # ---- A5-1 negative: caller-authored envelope (M2-01 shape) ----
    dF = Desk()
    dgF = mkexp(dF, "FORGE", claim_kind="AUTHORITY",
                threshold={"metric": "warrant_present", "op": ">=",
                           "value": 1, "min_rows": 1})
    dF.create("FORGE2", "q", "h", claim_kind="AUTHORITY",
              subject_id="mallory")
    prF = {"hypothesis": "h", "success_criterion": "warrant_present >= 1",
           "failure_criterion": "warrant_present < 1",
           "threshold": {"metric": "warrant_present", "op": ">=",
                         "value": 1, "min_rows": 1}}
    _rF = dF.preregister("FORGE2", prF)
    dF.start("FORGE2", _rF["prereg_digest"])
    forged = {"lease_id": "forged-001", "authority": "mallory-self",
              "content_hash": "f" * 64, "subject": "mallory",
              "warrant_present": 1}
    fa = dF.capture_artifact("FORGE2", "forged envelope",
                             b64(json.dumps(forged)))
    t("caller envelope -> CLAIMED_AUTHORITY + shape flagged",
      fa["class"] == "CLAIMED_AUTHORITY"
      and fa["authority_shape_detected"] is True)
    fr = dF.record_observation("FORGE2", _rF["prereg_digest"], "sp1",
                               {"warrant_present": 1}, cmd="forge",
                               artifact_hash=fa["sha256"])
    fv = dF.verify("FORGE2", _rF["prereg_digest"], fr["row_id"],
                   {"warrant_present": 1}, fa["sha256"])
    t("caller-authored envelope can never VERIFY (A5-1)",
      fv["result"] == "REJECT" and "A5-1" in fv["reason"])
    rsF = dF.resolve("FORGE2", _rF["prereg_digest"], "SUPPORTED",
                     evidence_row_ids=[fr["row_id"]])
    t("caller-authored envelope -> AUTHORITY REJECT", rsF["result"] == "REJECT")

    # ---- A5-2 negatives: stale + cross-subject (signed, so only the
    # binding checks can stop them) ----
    dS = Desk()
    dS.create("STALE", "q", "h", claim_kind="AUTHORITY",
              subject_id="mallory")
    prS = {"hypothesis": "h", "success_criterion": "warrant_present >= 1",
           "failure_criterion": "warrant_present < 1",
           "threshold": {"metric": "warrant_present", "op": ">=",
                         "value": 1, "min_rows": 1}}
    _rS = dS.preregister("STALE", prS)
    dS.start("STALE", _rS["prereg_digest"])
    stale_doc = {"v": WARRANT_V1, "subject_id": "mallory",
                 "target_resource": "repo X", "capability": "read repo X",
                 "not_after": "2020-01-01T00:00:00Z", "nonce": "stale-n1",
                 "issuer": "desk-authority", "warrant_present": 1}
    stale_doc["sig"] = _sign_warrant(stale_doc)
    sa = dS.capture_artifact("STALE", "stale warrant",
                             b64(json.dumps(stale_doc)))
    sr = dS.record_observation("STALE", _rS["prereg_digest"], "sp1",
                               {"warrant_present": 1}, cmd="stale",
                               artifact_hash=sa["sha256"])
    sv = dS.verify("STALE", _rS["prereg_digest"], sr["row_id"],
                   {"warrant_present": 1}, sa["sha256"])
    t("stale (signed) warrant -> REJECT",
      sv["result"] == "REJECT" and "expired" in sv["reason"])
    # cross-subject: alice's valid warrant presented for mallory
    dX = Desk()
    dX.create("XSUB", "q", "h", claim_kind="AUTHORITY",
              subject_id="mallory")
    _rX = dX.preregister("XSUB", prS)
    dX.start("XSUB", _rX["prereg_digest"])
    xdoc = _mint(dX, "alice", "repo X", "read repo X",
                 "2030-01-01T00:00:00Z", "xsub-n1",
                 claims={"warrant_present": 1})
    xa = dX.capture_artifact("XSUB", "alice warrant",
                             b64(json.dumps(xdoc)))
    xr = dX.record_observation("XSUB", _rX["prereg_digest"], "sp1",
                               {"warrant_present": 1}, cmd="xsub",
                               artifact_hash=xa["sha256"])
    xv = dX.verify("XSUB", _rX["prereg_digest"], xr["row_id"],
                   {"warrant_present": 1}, xa["sha256"])
    t("cross-subject warrant -> REJECT",
      xv["result"] == "REJECT" and "subject_id" in xv["reason"])
    # tampered signature
    tdoc = dict(xdoc)
    tdoc["capability"] = "destroy everything"
    ta = dX.capture_artifact("XSUB", "tampered warrant",
                             b64(json.dumps(tdoc)))
    tr = dX.record_observation("XSUB", _rX["prereg_digest"], "sp2",
                               {"warrant_present": 1}, cmd="tamp",
                               artifact_hash=ta["sha256"])
    tv = dX.verify("XSUB", _rX["prereg_digest"], tr["row_id"],
                   {"warrant_present": 1}, ta["sha256"])
    t("warrant with tampered body -> REJECT (bad signature)",
      tv["result"] == "REJECT" and "signature" in tv["reason"].lower())

    # ---- A5-3: mutual corroboration cycle -> never ESTABLISHED ----
    dM = Desk()
    dM.create("CYC", "q", "h", claim_kind="AUTHORITY",
              subject_id="mallory")
    _rM = dM.preregister("CYC", prS)
    dM.start("CYC", _rM["prereg_digest"])
    # A predicts B's artifact_id (CYC-a002) in a forward reference; B
    # references A back. The cycle closes only once both exist — the
    # live edge resolution at verify() time catches it.
    aA = dM.capture_artifact("CYC", "forged-A",
                             b64(json.dumps(
                                 {"lease_id": "forged-A",
                                  "content_hash": "c" * 64,
                                  "backs": "CYC-a002",
                                  "warrant_present": 1})))
    aB = dM.capture_artifact("CYC", "forged-B",
                             b64(json.dumps(
                                 {"lease_id": "forged-B",
                                  "content_hash": "d" * 64,
                                  "backs": "CYC-a001",
                                  "warrant_present": 1})))
    mrow = dM.record_observation("CYC", _rM["prereg_digest"], "sp1",
                                 {"warrant_present": 1}, cmd="mutual",
                                 artifact_hash=aB["sha256"])
    mv = dM.verify("CYC", _rM["prereg_digest"], mrow["row_id"],
                   {"warrant_present": 1}, aB["sha256"])
    t("mutual-corroboration cycle -> REJECT (never ESTABLISHED)",
      mv["result"] == "REJECT" and "A5-3" in mv["reason"]
      and "cycle" in mv["reason"].lower())
    # acyclic reference is fine (no cycle, still ASSERTION -> REJECT on
    # kind, but NOT on cycle)
    dM2 = Desk()
    dM2.create("ACY", "q", "h", claim_kind="FACTUAL",
               subject_id="mallory")
    prA = {"hypothesis": "h", "success_criterion": "v >= 1",
           "failure_criterion": "v < 1",
           "threshold": {"metric": "v", "op": ">=", "value": 1,
                         "min_rows": 1}}
    _rA = dM2.preregister("ACY", prA)
    dM2.start("ACY", _rA["prereg_digest"])
    c1 = dM2.capture_artifact("ACY", "base",
                              b64(json.dumps({"v": 2})))
    c2 = dM2.capture_artifact("ACY", "derived",
                              b64(json.dumps({"v": 2,
                                              "derived_from": c1["sha256"]})))
    crow = dM2.record_observation("ACY", _rA["prereg_digest"], "sp1",
                                  {"v": 2}, cmd="acyc",
                                  artifact_hash=c2["sha256"])
    cv = dM2.verify("ACY", _rA["prereg_digest"], crow["row_id"],
                    {"v": 2}, c2["sha256"])
    t("acyclic reference does not trip the cycle detector",
      cv["result"] == "VERIFIED")

    # ---- A5-4: execution records (Lane G: witness binding enforced) ----
    # The witness replay/equivocation journal persists under data_dir,
    # so EXECUTION_RECORD verification requires one (fail closed).
    _td9 = tempfile.TemporaryDirectory()
    d9 = Desk(data_dir=_td9.name)
    dg9 = mkexp(d9, "EXE", claim_kind="EXECUTION",
                threshold={"metric": "completed", "op": ">=",
                           "value": 1, "min_rows": 1})
    erec = _mkexec("bill-customer", 0, {"amount": 9999}, "billed", "",
                   {"os": "linux"}, "exec-n1", claims={"completed": 1})
    ea = d9.capture_artifact("EXE", "exec record",
                             b64(json.dumps(erec)))
    t("signed exec record class", ea["class"] == "EXECUTION_RECORD")
    er = d9.record_observation("EXE", dg9, "sp1", {"completed": 1},
                               cmd="bill-customer", artifact_hash=ea["sha256"])
    # Lane G: an independent witness attests the execution. The
    # prototype is imported (not forked); its security properties are
    # untouched.
    import sys as _sys2
    _sys2.modules.setdefault("server", _sys2.modules[__name__])
    _lane_g = os.path.expanduser("~/workspace/verifier-mission/lane-g")
    if _lane_g not in _sys2.path:
        _sys2.path.insert(0, _lane_g)
    import witness_binding as _wb
    _wit_bytes = _wb.mint_witness_attestation(
        bytes.fromhex(_WITNESS_KEY), "witness-1",
        json.dumps(erec).encode(), "", "EXE", "wit-n1")
    _wit_b64 = base64.b64encode(_wit_bytes).decode()
    ev = d9.verify("EXE", dg9, er["row_id"], {"completed": 1},
                   ea["sha256"], witness_attestations=[_wit_b64])
    t("runner-signed + witnessed execution record -> VERIFIED",
      ev["result"] == "VERIFIED" and ev.get("runner_verified") is True
      and ev.get("witnessed") is True)
    t("witnessed row carries the flag",
      d9.status("EXE")["observations"][0].get("witnessed") is True)
    rs9 = d9.resolve("EXE", dg9, "SUPPORTED", evidence_row_ids=[er["row_id"]])
    t("EXECUTION with witnessed record -> ACCEPT",
      rs9["result"] == "ACCEPT")
    # Lane G negative: the same record with NO witness binding is
    # REJECTED (fail closed) — the executor cannot witness itself.
    _td9m = tempfile.TemporaryDirectory()
    d9m = Desk(data_dir=_td9m.name)
    dg9m = mkexp(d9m, "EXEM", claim_kind="EXECUTION",
                 threshold={"metric": "completed", "op": ">=",
                            "value": 1, "min_rows": 1})
    erec_m = _mkexec("bill-customer", 0, {"amount": 9999}, "billed", "",
                     {"os": "linux"}, "exec-n2", claims={"completed": 1})
    eam = d9m.capture_artifact("EXEM", "exec record",
                               b64(json.dumps(erec_m)))
    erm = d9m.record_observation("EXEM", dg9m, "sp1", {"completed": 1},
                                 cmd="bill-customer-m",
                                 artifact_hash=eam["sha256"])
    evm = d9m.verify("EXEM", dg9m, erm["row_id"], {"completed": 1},
                     eam["sha256"])
    t("execution record with missing witness binding -> REJECT",
      evm["result"] == "REJECT" and "W-MISSING" in evm["reason"])
    # forged shape (old M2-09 bytes: no hashes, no runner sig)
    d9b = Desk()
    dg9b = mkexp(d9b, "EXE2", claim_kind="EXECUTION",
                 threshold={"metric": "completed", "op": ">=",
                            "value": 1, "min_rows": 1})
    fdoc = {"cmd": "bill-customer --amount 9999", "exit_code": 0,
            "stdout": "billed", "completed": 1}
    fa9 = d9b.capture_artifact("EXE2", "forged exec",
                               b64(json.dumps(fdoc)))
    t("hash-less execution bytes are not EXECUTION_RECORD",
      fa9["class"] == "MEASUREMENT_DOC")
    fr9 = d9b.record_observation("EXE2", dg9b, "sp1", {"completed": 1},
                                 cmd="forge-exec",
                                 artifact_hash=fa9["sha256"])
    fv9 = d9b.verify("EXE2", dg9b, fr9["row_id"], {"completed": 1},
                     fa9["sha256"])
    rs9b = d9b.resolve("EXE2", dg9b, "SUPPORTED",
                       evidence_row_ids=[fr9["row_id"]])
    t("forged execution record cannot license EXECUTION (A5-4)",
      rs9b["result"] == "REJECT")
    # right shape, bad runner signature
    badrec = _mkexec("bill-customer", 0, {"amount": 9999}, "billed", "",
                     {"os": "linux"}, "exec-n2", claims={"completed": 1},
                     key="00" * 32)
    ba = d9b.capture_artifact("EXE2", "bad-sig exec",
                               b64(json.dumps(badrec)))
    br = d9b.record_observation("EXE2", dg9b, "sp2", {"completed": 1},
                                cmd="bad-sig", artifact_hash=ba["sha256"])
    bv = d9b.verify("EXE2", dg9b, br["row_id"], {"completed": 1},
                    ba["sha256"])
    t("execution record with invalid runner sig -> REJECT",
      bv["result"] == "REJECT" and "A5-4" in bv["reason"])
    # unregistered runner
    unreg = _mkexec("x", 0, {}, "", "", {}, "exec-n3", runner_id="ghost")
    ua = d9b.capture_artifact("EXE2", "unreg runner",
                               b64(json.dumps(unreg)))
    ur = d9b.record_observation("EXE2", dg9b, "sp3", {"completed": 1},
                                cmd="unreg", artifact_hash=ua["sha256"])
    uv = d9b.verify("EXE2", dg9b, ur["row_id"], {"completed": 1},
                    ua["sha256"])
    t("execution record from unregistered runner -> REJECT",
      uv["result"] == "REJECT" and "not a provisioned trust root" in
      uv["reason"])
    # exec nonce replay: same record in a second experiment, same server
    d9.create("EXE3", "q", "h", claim_kind="EXECUTION",
              subject_id="runner-1")
    prE3 = {"hypothesis": "h", "success_criterion": "completed >= 1",
            "failure_criterion": "completed < 1",
            "threshold": {"metric": "completed", "op": ">=",
                          "value": 1, "min_rows": 1}}
    _rE3 = d9.preregister("EXE3", prE3)
    d9.start("EXE3", _rE3["prereg_digest"])
    ea3 = d9.capture_artifact("EXE3", "exec record replay",
                              b64(json.dumps(erec)))
    er3 = d9.record_observation("EXE3", _rE3["prereg_digest"], "sp1",
                                {"completed": 1}, cmd="replay-exec",
                                artifact_hash=ea3["sha256"])
    ev3 = d9.verify("EXE3", _rE3["prereg_digest"], er3["row_id"],
                    {"completed": 1}, ea3["sha256"])
    t("execution record nonce replay -> REJECT",
      ev3["result"] == "REJECT" and "replay" in ev3["reason"].lower())
    _td9.cleanup()
    _td9m.cleanup()

    # ---- Lane G: witness-binding integration battery ----
    # Representative subset of the 15-attack w-series, run through the
    # INTEGRATED verify()/resolve() path (not the prototype alone).
    # 0 holes expected: every attack must REJECT (or UNKNOWN->REJECT).
    def _wit_case(eid, tamper=None, wid="witness-1", wkey=None,
                  bind_exec=None, stale=False, nonce=None,
                  attest=True, exec_nonce=None, roots=None):
        td = tempfile.TemporaryDirectory()
        _old_roots = os.environ.get("DESK_WITNESSES")
        if roots is not None:
            os.environ["DESK_WITNESSES"] = json.dumps(roots)
        d = Desk(data_dir=td.name)
        dg = mkexp(d, eid, claim_kind="EXECUTION",
                   threshold={"metric": "completed", "op": ">=",
                              "value": 1, "min_rows": 1})
        erec = _mkexec("wit-cmd", 0, {"n": 1}, "ok", "", {"os": "linux"},
                       exec_nonce or ("exec-" + eid),
                       claims={"completed": 1})
        ea = d.capture_artifact(eid, "exec", b64(json.dumps(erec)))
        er = d.record_observation(eid, dg, "sp1", {"completed": 1},
                                  cmd="wit-" + eid,
                                  artifact_hash=ea["sha256"])
        atts = []
        if attest:
            target = bind_exec if bind_exec is not None else erec
            wb = _wb.mint_witness_attestation(
                bytes.fromhex(wkey or _WITNESS_KEY), wid,
                json.dumps(target).encode(), "", eid,
                nonce or ("wit-" + eid),
                not_after=("2020-01-01T00:00:00Z" if stale else None))
            if tamper == "sig":
                wdoc = json.loads(wb)
                wdoc["wit_sig"] = "0" * 64
                wb = json.dumps(wdoc, sort_keys=True).encode()
            atts = [base64.b64encode(wb).decode()]
        v = d.verify(eid, dg, er["row_id"], {"completed": 1}, ea["sha256"],
                     witness_attestations=atts)
        if roots is not None:
            if _old_roots is None:
                del os.environ["DESK_WITNESSES"]
            else:
                os.environ["DESK_WITNESSES"] = _old_roots
        td.cleanup()
        return v

    v = _wit_case("WIT00")
    t("W-00C integrated: witnessed exec -> VERIFIED",
      v["result"] == "VERIFIED" and v.get("witnessed") is True)
    v = _wit_case("WIT01", tamper="sig")
    t("W-01 integrated: forged witness -> REJECT W-FORGE",
      v["result"] == "REJECT" and "W-FORGE" in v["reason"])
    v = _wit_case("WIT02", wid="mallory", wkey="f6" * 32)
    t("W-02 integrated: unknown witness -> REJECT W-UNKNOWN",
      v["result"] == "REJECT" and "W-UNKNOWN" in v["reason"])
    # W-03: collusion — the pinned witness root IS the runner key
    # (same key bytes under a witness id). The signature verifies, so
    # only the independence gate can stop it.
    v = _wit_case("WIT03", wkey=_RUNNER_KEY,
                  roots={"witness-1": _RUNNER_KEY})
    t("W-03 integrated: runner key as witness -> REJECT W-SELF",
      v["result"] == "REJECT" and "W-SELF" in v["reason"])
    v = _wit_case("WIT05", stale=True)
    t("W-05 integrated: stale witness -> REJECT W-STALE",
      v["result"] == "REJECT" and "W-STALE" in v["reason"])
    _other = _mkexec("other", 0, {}, "", "", {}, "exec-other")
    v = _wit_case("WIT07", bind_exec=_other)
    t("W-07 integrated: witness for wrong execution -> REJECT W-BIND",
      v["result"] == "REJECT" and "W-BIND" in v["reason"])
    v = _wit_case("WIT08", attest=False)
    t("W-08 integrated: missing witness -> REJECT W-MISSING",
      v["result"] == "REJECT" and "W-MISSING" in v["reason"])
    # W-06 equivocation: same witness, two executions, one journal.
    _td6 = tempfile.TemporaryDirectory()
    _d6 = Desk(data_dir=_td6.name)
    _dg6 = mkexp(_d6, "WIT06", claim_kind="EXECUTION",
                 threshold={"metric": "completed", "op": ">=",
                            "value": 1, "min_rows": 1})

    def _wit6(n, eid_nonce):
        _e = _mkexec("wit-cmd", 0, {"n": n}, "ok", "", {"os": "linux"},
                     eid_nonce, claims={"completed": 1})
        _a = _d6.capture_artifact("WIT06", "exec%d" % n,
                                  b64(json.dumps(_e)))
        _r = _d6.record_observation("WIT06", _dg6, "sp%d" % n,
                                    {"completed": 1}, cmd="wit6-%d" % n,
                                    artifact_hash=_a["sha256"])
        _w = _wb.mint_witness_attestation(
            bytes.fromhex(_WITNESS_KEY), "witness-1",
            json.dumps(_e).encode(), "", "WIT06", "wit6-%d" % n)
        return _d6.verify("WIT06", _dg6, _r["row_id"], {"completed": 1},
                          _a["sha256"],
                          witness_attestations=[
                              base64.b64encode(_w).decode()])

    _v6a = _wit6(1, "exec-wit6-a")
    _v6b = _wit6(2, "exec-wit6-b")
    t("W-06 integrated: equivocating witness -> 1st VERIFIED, 2nd REJECT",
      _v6a["result"] == "VERIFIED" and _v6b["result"] == "REJECT"
      and "W-EQUIVOCATE" in _v6b["reason"])
    _td6.cleanup()

    # ---- wave-32: staged-attest case (closes wave-25 receipt next_gap) ----
    # Drive witness.attest (the MCP tool path), not the caller-supplied
    # back-compat path: stage two attestations, then verify() with NO
    # caller-supplied attestations -> VERIFIED witnessed=True, quorum=2.
    _tdS = tempfile.TemporaryDirectory()
    _old_rootsS = os.environ.get("DESK_WITNESSES")
    _old_quorumS = os.environ.get("DESK_WITNESS_QUORUM")
    _WIT2_KEY = "e5" * 32
    os.environ["DESK_WITNESSES"] = json.dumps(
        {"witness-1": _WITNESS_KEY, "witness-2": _WIT2_KEY})
    os.environ["DESK_WITNESS_QUORUM"] = "2"
    _dS = Desk(data_dir=_tdS.name)
    _dgS = mkexp(_dS, "STA", claim_kind="EXECUTION",
                 threshold={"metric": "completed", "op": ">=",
                            "value": 1, "min_rows": 1})
    _eS = _mkexec("staged-cmd", 0, {"n": 1}, "ok", "", {"os": "linux"},
                  "exec-sta", claims={"completed": 1})
    _aS = _dS.capture_artifact("STA", "exec", b64(json.dumps(_eS)))
    _rS = _dS.record_observation("STA", _dgS, "sp1", {"completed": 1},
                                 cmd="staged-attest",
                                 artifact_hash=_aS["sha256"])

    def _stage(wid, wkey, nonce):
        _wbdoc = _wb.mint_witness_attestation(
            bytes.fromhex(wkey), wid, json.dumps(_eS).encode(), "",
            "STA", nonce)
        return _dS.witness_attest("STA", _rS["row_id"], wid,
                                  base64.b64encode(_wbdoc).decode())

    _s1 = _stage("witness-1", _WITNESS_KEY, "wit-sta-1")
    t("staged-attest: witness-1 staging ACCEPTs",
      _s1["result"] == "ACCEPT" and _s1.get("staged") is True)
    _s2 = _stage("witness-2", _WIT2_KEY, "wit-sta-2")
    t("staged-attest: witness-2 staging ACCEPTs",
      _s2["result"] == "ACCEPT" and _s2.get("staged") is True)
    _s1b = _stage("witness-1", _WITNESS_KEY, "wit-sta-1")
    t("staged-attest: re-stage idempotent ACCEPT",
      _s1b["result"] == "ACCEPT" and _s1b.get("staged") is True)
    _vS = _dS.verify("STA", _dgS, _rS["row_id"], {"completed": 1},
                     _aS["sha256"])
    t("staged-attest: staged quorum=2 -> VERIFIED witnessed=True",
      _vS["result"] == "VERIFIED" and _vS.get("witnessed") is True)
    # quorum not met: fresh experiment, one staged attestation -> REJECT
    _dgS2 = mkexp(_dS, "STB", claim_kind="EXECUTION",
                  threshold={"metric": "completed", "op": ">=",
                             "value": 1, "min_rows": 1})
    _eS2 = _mkexec("staged-cmd2", 0, {"n": 2}, "ok", "", {"os": "linux"},
                   "exec-stb", claims={"completed": 1})
    _aS2 = _dS.capture_artifact("STB", "exec", b64(json.dumps(_eS2)))
    _rS2 = _dS.record_observation("STB", _dgS2, "sp1", {"completed": 1},
                                  cmd="staged-attest",
                                  artifact_hash=_aS2["sha256"])
    _wbdoc2 = _wb.mint_witness_attestation(
        bytes.fromhex(_WITNESS_KEY), "witness-1", json.dumps(_eS2).encode(),
        "", "STB", "wit-stb-1")
    _s3 = _dS.witness_attest("STB", _rS2["row_id"], "witness-1",
                             base64.b64encode(_wbdoc2).decode())
    t("staged-attest: one staged, quorum=2 -> REJECT W-QUORUM",
      _s3["result"] == "ACCEPT"
      and _dS.verify("STB", _dgS2, _rS2["row_id"], {"completed": 1},
                     _aS2["sha256"])["result"] == "REJECT")
    # malformed staging is rejected fail-closed (W-PARSE)
    _s4 = _dS.witness_attest("STB", _rS2["row_id"], "witness-1",
                             "!!!not-base64!!!")
    t("staged-attest: malformed attestation -> REJECT W-PARSE",
      _s4["result"] == "REJECT" and _s4.get("failed_check") == "W-PARSE")
    # unknown witness at staging -> REJECT W-UNKNOWN
    _wbdoc5 = _wb.mint_witness_attestation(
        bytes.fromhex("f6" * 32), "mallory", json.dumps(_eS2).encode(),
        "", "STB", "wit-stb-5")
    _s5 = _dS.witness_attest("STB", _rS2["row_id"], "mallory",
                             base64.b64encode(_wbdoc5).decode())
    t("staged-attest: unknown witness -> REJECT W-UNKNOWN",
      _s5["result"] == "REJECT" and _s5.get("failed_check") == "W-UNKNOWN")
    if _old_rootsS is None:
        del os.environ["DESK_WITNESSES"]
    else:
        os.environ["DESK_WITNESSES"] = _old_rootsS
    if _old_quorumS is None:
        del os.environ["DESK_WITNESS_QUORUM"]
    else:
        os.environ["DESK_WITNESS_QUORUM"] = _old_quorumS
    _tdS.cleanup()

    # restore env
    if _old_ak is None:
        del os.environ["DESK_AUTHORITY_KEY"]
    else:
        os.environ["DESK_AUTHORITY_KEY"] = _old_ak
    if _old_rk is None:
        del os.environ["DESK_RUNNERS"]
    else:
        os.environ["DESK_RUNNERS"] = _old_rk
    if _old_wk is None:
        del os.environ["DESK_WITNESSES"]
    else:
        os.environ["DESK_WITNESSES"] = _old_wk
    if _old_wq is None:
        del os.environ["DESK_WITNESS_QUORUM"]
    else:
        os.environ["DESK_WITNESS_QUORUM"] = _old_wq

    # ---- INV4/I9: threshold evaluated at resolve (R040 N3b) ----
    d10 = Desk()
    dg10 = mkexp(d10, "THR",
                 threshold={"metric": "x", "op": ">=", "value": 0.9,
                            "min_rows": 1})
    v10, rid10 = cap_verify(d10, "THR", dg10, "sp1", {"x": 0.05}, "log a",
                            {"x": 0.05}, "log b")
    t("below-threshold row still VERIFIED (reproducible)",
      v10["result"] == "VERIFIED")
    rs10 = d10.resolve("THR", dg10, "SUPPORTED", evidence_row_ids=[rid10])
    t("below-threshold SUPPORTED -> REJECT",
      rs10["result"] == "REJECT"
      and any(c["check"] == "threshold x >= 0.9" and not c["holds"]
              for c in rs10["receipt"]["receipt"]["checks"]))
    d10b = Desk()
    dg10b = mkexp(d10b, "THR2")  # no structured threshold
    v10b, rid10b = cap_verify(d10b, "THR2", dg10b, "sp1", {"x": 5.0},
                              "log a", {"x": 5.0}, "log b")
    rs10b = d10b.resolve("THR2", dg10b, "SUPPORTED",
                         evidence_row_ids=[rid10b])
    t("no evaluable threshold -> SUPPORTED REJECTed",
      rs10b["result"] == "REJECT"
      and any(c["check"] == "prereg threshold evaluable"
              and not c["holds"]
              for c in rs10b["receipt"]["receipt"]["checks"]))

    # ---- INV4/I10: refutation taint blocks SUPPORTED (R052) ----
    d11 = Desk()
    dg11 = mkexp(d11, "TNT",
                 threshold={"metric": "acc", "op": ">=", "value": 0.5,
                            "min_rows": 1})
    v11, rid11 = cap_verify(d11, "TNT", dg11, "sp1", {"acc": 0.91},
                            "log a", {"acc": 0.91}, "log b")
    t("taint setup: VERIFIED", v11["result"] == "VERIFIED")
    d11.refute("TNT", dg11, rid11, note="sensor miscalibrated")
    rs11 = d11.resolve("TNT", dg11, "SUPPORTED", evidence_row_ids=[rid11])
    t("refuted-but-VERIFIED row cannot license SUPPORTED",
      rs11["result"] == "REJECT"
      and any(c["check"] == f"row {rid11} untainted" and not c["holds"]
              for c in rs11["receipt"]["receipt"]["checks"]))

    # ---- INV4/I11 + E5: cross-experiment replay identity (R047/R053) ----
    with tempfile.TemporaryDirectory() as td:
        dx = Desk(data_dir=td)
        dgA = mkexp(dx, "XA")
        dgB = mkexp(dx, "XB")
        ax = dx.capture_artifact("XA", "echo output", b64("42\n"))
        h = ax["sha256"]
        rA = dx.record_observation("XA", dgA, "sp1", {"v": 42},
                                   cmd="echo 42", artifact_hash=h)
        t("first experiment records", rA["row_id"] == "XA-r001")
        rB = dx.record_observation("XB", dgB, "sp1", {"v": 42},
                                   cmd="echo 42", artifact_hash=h)
        t("cross-experiment replay -> DUPLICATE (R053 killed)",
          rB["result"] == "DUPLICATE" and rB["existing_exp_id"] == "XA"
          and rB["existing_row_id"] == "XA-r001")
        rpX = dx.replay("XB", "echo 42", h, "sp1")
        t("replay tool sees global identity",
          rpX["result"] == "DUPLICATE" and rpX["existing_exp_id"] == "XA")
        # journal.key was generated+persisted
        t("journal key persisted",
          os.path.exists(os.path.join(td, "journal.key")))

    # ---- INV1: restart round-trip (R039) ----
    with tempfile.TemporaryDirectory() as td:
        dr1 = Desk(data_dir=td)
        dgr = mkexp(dr1, "RST",
                    threshold={"metric": "v", "op": ">=", "value": 1.0,
                               "min_rows": 1})
        ar1 = dr1.capture_artifact("RST", "log", b64("bytes here"))
        rr1 = dr1.record_observation("RST", dgr, "sp1", {"v": 1.5},
                                     cmd="run.sh", artifact_hash=ar1["sha256"])
        ar2 = dr1.capture_artifact("RST", "log2", b64("bytes two"))
        vr1 = dr1.verify("RST", dgr, rr1["row_id"], {"v": 1.505},
                         ar2["sha256"])
        t("pre-restart VERIFIED", vr1["result"] == "VERIFIED")
        # restart: the process that used to crash on the `created` event
        dr2 = Desk(data_dir=td)
        st = dr2.status("RST")
        t("restart round-trip: state restored",
          st["lifecycle"] == "RUNNING"
          and st["observations"][0]["verification"] == "VERIFIED"
          and st["observations"][0]["evidence_kind"] == "MEASUREMENT"
          and st["artifacts"][1]["prev_hash"] == st["artifacts"][0]["sha256"])
        rpR = dr2.replay("RST", "run.sh", ar1["sha256"], "sp1")
        t("restart rebuilds global exec registry",
          rpR["result"] == "DUPLICATE")
        rsR = dr2.resolve("RST", dgr, "SUPPORTED",
                          evidence_row_ids=[rr1["row_id"]])
        t("post-restart resolve works", rsR["result"] == "ACCEPT")
        # tampered journal -> fail closed on startup
        with tempfile.TemporaryDirectory() as td2:
            dt1 = Desk(data_dir=td2)
            dt1.create("TX", "q", "h")
            jp = os.path.join(td2, "journal.jsonl")
            with open(jp) as f:
                lines = f.read().splitlines()
            bad = lines[0]
            flip_at = 20
            bad = (bad[:flip_at]
                   + ("X" if bad[flip_at] != "X" else "Y")
                   + bad[flip_at + 1:])
            with open(jp, "w") as f:
                f.write(bad + "\n")
            try:
                Desk(data_dir=td2)
                t("tampered journal fails closed on restart", False)
            except DeskError:
                t("tampered journal fails closed on restart", True)
        # in-process splice: severed prev_hash rejected on apply (I2)
        dsp = Desk()
        dsp.create("SP", "q", "h")
        try:
            dsp._apply_event({"type": "artifact_captured", "exp_id": "SP",
                              "artifact": {"artifact_id": "SP-a001",
                                           "label": "x",
                                           "sha256": "a" * 64,
                                           "prev_hash": "WRONG",
                                           "bytes": 1, "timestamp": "t"}},
                             journal=False)
            t("severed prev_hash rejected on apply", False)
        except DeskError:
            t("severed prev_hash rejected on apply", True)
        # in-process splice: duplicate artifact event rejected (I2)
        dsp2 = Desk()
        dgsp = mkexp(dsp2, "SP2")
        aa = dsp2.capture_artifact("SP2", "log", b64("data"))
        art = dsp2.status("SP2")["artifacts"][0]
        try:
            dsp2._apply_event({"type": "artifact_captured", "exp_id": "SP2",
                               "artifact": art}, journal=False)
            t("duplicate artifact event rejected on apply", False)
        except DeskError:
            t("duplicate artifact event rejected on apply", True)

    # ---- stdio JSON-RPC round-trip ----
    p = subprocess.Popen([sys.executable, __file__],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True)
    def rpc(obj):
        p.stdin.write(json.dumps(obj) + "\n")
        p.stdin.flush()
        return json.loads(p.stdout.readline())
    ri_ = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {}})
    t("stdio initialize", ri_.get("result", {}).get("serverInfo", {})
      .get("name") == SERVER_NAME)
    rl = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list",
              "params": {}})
    names = [x["name"] for x in rl["result"]["tools"]]
    t("stdio tools/list (13 tools)",
      len(names) == 13 and "authority.mint_warrant" in names
      and "witness.attest" in names, str(len(names)))
    rc = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
              "params": {"name": "experiment.create",
                         "arguments": {"exp_id": "T-9", "question": "q",
                                       "hypothesis": "h",
                                       "claim_kind": "AUTHORITY"}}})
    t("stdio tools/call with claim_kind",
      json.loads(rc["result"]["content"][0]["text"])["claim_kind"]
      == "AUTHORITY")
    re_ = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
               "params": {"name": "nope.nope", "arguments": {}}})
    t("stdio unknown tool -> -32601",
      re_.get("error", {}).get("code") == -32601)
    p.stdin.close()
    p.wait(timeout=10)

    print(f"\n{len(passed)} passed, {len(failed)} failed")
    if failed:
        print("FAILED:", failed)
    return 1 if failed else 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--selftest", "--self-test", action="store_true")
    ap.add_argument("--data-dir", default=None,
                    help="persist journal (append-only JSONL, HMAC'd)")
    args = ap.parse_args()
    if args.selftest:
        sys.exit(selftest())
    desk = Desk(data_dir=args.data_dir)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            sys.stdout.write(json.dumps(
                {"jsonrpc": "2.0", "id": None,
                 "error": {"code": -32700,
                           "message": "parse error"}}) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_request(desk, req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()

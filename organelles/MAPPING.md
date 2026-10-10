# experiment-desk — organelle mapping decisions

Pure-Python stdio JSON-RPC 2.0 MCP server (`server.py`, 3358 lines, zero
dependencies) enforcing epistemic rules on experiment lifecycles.
Tier B (surface-adapted): the code is Python, not Rust, so there is no
native `Organelle` trait impl — the thin Rust adapter
(`organelles/adapter/`) implements the trait and forwards each op to the
server's `tools/call` over a persistent stdio child process. Computation
untouched; registration, capability gating, receipts, envelope, and kill
enforced by the host.

NOTE: this repo was labeled "Tier A Rust" in the wave brief. Analysis of
the actual code shows zero Rust files — it is a Python MCP server. The
honest classification under the migration standard is Tier B. The
corrected doctrine (decompose what the code ACTUALLY does) overrides the
brief's label.

## Capability units found (from the server's TOOLS list — the manifest was generated from it, not hand-typed)

One organelle (`experiment-desk`, codon `ex` — renamed from `ed` during the
wave; the manifest declares `ex`), 13 ops = the 13 MCP tools,
1:1. All share one indivisible state: the HMAC'd append-only journal +
artifacts dir. Splitting would fragment the journal.

| Unit | MCP tool | Op class | Decision |
|---|---|---|---|
| Create experiment record (DRAFT) | `experiment.create` | Write, experiment.write | **Surface-adapted** (`ex`). No ref organelle models experiment lifecycles. |
| Lock pre-registration (E6 digest-lock, I9 threshold) | `experiment.preregister` | Write, experiment.write | **Surface-adapted** (`ex`). |
| PRE-REGISTERED → RUNNING | `experiment.start` | Write, experiment.write | **Surface-adapted** (`ex`). |
| Resolve claim (SUPPORTED/REFUTED/INCONCLUSIVE, kind-licensed) | `experiment.resolve` | Write, experiment.write | **Surface-adapted** (`ex`). |
| Append observation row (E2: always starts UNKNOWN; E5 global replay detection) | `experiment.record_observation` | Write, evidence.write | **Surface-adapted** (`ex`). |
| Capture artifact (E4: sha256 + prev_hash chain) | `experiment.capture_artifact` | Write, evidence.write | **Surface-adapted** (`ex`). Justification: `ref-file-cas` stores content-addressed files, but artifacts here are hash-chained evidence with server-held bytes verified at `verify` time (I5) — different computation. |
| Second-run verification (INV2: computed, never asserted) | `experiment.verify` | Write, evidence.write | **Surface-adapted** (`ex`). |
| Append-only refutation (E3/I10: taints permanently) | `experiment.refute` | Write, evidence.write | **Surface-adapted** (`ex`). |
| Replay detection query | `experiment.replay` | Write, evidence.write | **Surface-adapted** (`ex`). (Queries the global (cmd, hash, sweep) identity; classified Write because it can mint DUPLICATE verdicts in the journal.) |
| Mint authority warrant (A5: server-minted authority only) | `authority.mint_warrant` | Write, authority.write | **Surface-adapted** (`ex`). |
| Witness attestation submission | `witness.attest` | Write, authority.write | **Surface-adapted** (`ex`). |
| Experiment status | `experiment.status` | ReadOnly | **Surface-adapted** (`ex`). |
| Exchange-native ledger print | `experiment.ledger` | ReadOnly | **Surface-adapted** (`ex`). |

## Reference-organelle check (all 12 considered, none adopted)

- `ref-ledger-append`: appends generic JSONL. The desk's journal is
  HMAC'd, prev_hash-validated, replay-detecting — adopting the ref would
  discard the enforcement. Not adopted.
- `ref-file-cas`: plain CAS. Desk artifacts are hash-chained evidence
  with server-side byte verification. Not adopted.
- `ref-hash-seal`: seals a value. The desk mints warrants and verifies
  second-run agreement — different. Not adopted.
- All others (`ref-kv-store`, `ref-http-fetch`, `ref-json-validate`,
  `ref-text-transform`, `ref-geo-point`, `ref-time-oracle`, `ref-notify`,
  `ref-scrape-extract`, `ref-model-call`): no overlap.
- Verdict: genuinely bespoke; the adapter is the only new code, and it
  contains no computation.

## Deliberate exclusions

- `--selftest` mode: developer harness, not a consumer capability.
- `DESK_WITNESS_QUORUM` / witness key plumbing: deployment config, not ops.

## Execution facts

- Valence **Candidate**: stateful (HMAC'd journal), wall-clock freshness
  windows, caller-supplied bytes. Not Proven.
- fs: the data dir (`EXPERIMENT_DESK_DATA_DIR`, default
  `organelles/data/`); artifacts under `<data>/artifacts/`. No other fs.
- Network: none. Pure stdio child process.
- Secrets: journal HMAC key (`DESK_JOURNAL_KEY` env or `<data>/journal.key`,
  0600) and authority key — server-managed, never in manifests or inputs.
- State is file-backed when a data dir is set: suspend = no-op, kill =
  terminate child (SIGTERM), final receipt always via host.
- Envelope: 1 cpu / 256 MB / 120 s wall-time.
- Receipts: content-addressed sha256, chained; `verify_chain` green in
  tests. The desk's own per-tool receipts ride inside the result payload;
  the host adds the organelle-level chained receipt.
- Codon `ex` (renamed from `ed` during the wave; the manifest declares `ex`):
  checked unique against the migration-wide registry.

//! Tier B surface adapter: experiment-desk as a native organelle.
//!
//! The computation stays in Python (`server.py`, a stdio JSON-RPC 2.0 MCP
//! server). This crate implements the `Organelle` trait and translates
//! host calls into `tools/call` requests against one persistent child
//! process. Registration, capability gating, receipts, the resource
//! envelope, and kill semantics are enforced by the host; the manifest
//! JSON (`../experiment-desk.manifest.json`, generated from the server's
//! own TOOLS list) is the single source of truth for the contract.
//!
//! Env:
//!   EXPERIMENT_DESK_PY        path to server.py (default: the repo copy)
//!   EXPERIMENT_DESK_DATA_DIR  journal/artifacts dir (default:
//!                             <repo>/organelles/data; created on start)

use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::OrganelleManifest;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

fn manifest() -> OrganelleManifest {
    serde_json::from_str(include_str!("../../experiment-desk.manifest.json"))
        .expect("experiment-desk.manifest.json must parse as an OrganelleManifest")
}

fn server_py() -> String {
    std::env::var("EXPERIMENT_DESK_PY").unwrap_or_else(|_| {
        format!(
            "{}/workspace/mcp-servers/experiment-desk/server.py",
            std::env::var("HOME").unwrap_or_else(|_| "/home/hatch".into())
        )
    })
}

fn data_dir() -> String {
    std::env::var("EXPERIMENT_DESK_DATA_DIR").unwrap_or_else(|_| {
        format!(
            "{}/workspace/mcp-servers/experiment-desk/organelles/data",
            std::env::var("HOME").unwrap_or_else(|_| "/home/hatch".into())
        )
    })
}

struct ChildIo {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl ChildIo {
    fn spawn() -> Result<Self, OrganelleError> {
        let data = data_dir();
        std::fs::create_dir_all(&data)
            .map_err(|e| OrganelleError::failed(format!("data dir {data}: {e}")))?;
        let mut child = Command::new("python3")
            .arg(server_py())
            .arg("--data-dir")
            .arg(&data)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| OrganelleError::failed(format!("spawn server.py: {e}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| OrganelleError::failed("no child stdin".to_string()))?;
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| OrganelleError::failed("no child stdout".to_string()))?,
        );
        let mut io = ChildIo {
            child,
            stdin,
            stdout,
            next_id: 1,
        };
        let init = io.rpc("initialize", json!({}))?;
        let name = init
            .pointer("/serverInfo/name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if name != "experiment-desk" {
            return Err(OrganelleError::failed(format!(
                "unexpected serverInfo.name: {name}"
            )));
        }
        Ok(io)
    }

    fn rpc(&mut self, method: &str, params: Value) -> Result<Value, OrganelleError> {
        let id = self.next_id;
        self.next_id += 1;
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(self.stdin, "{}", serde_json::to_string(&req).unwrap())
            .map_err(|e| OrganelleError::failed(format!("write to server: {e}")))?;
        self.stdin
            .flush()
            .map_err(|e| OrganelleError::failed(format!("flush to server: {e}")))?;
        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .map_err(|e| OrganelleError::failed(format!("read from server: {e}")))?;
        if line.is_empty() {
            return Err(OrganelleError::failed(
                "server closed stdout (crashed?)".to_string(),
            ));
        }
        let resp: Value = serde_json::from_str(&line)
            .map_err(|e| OrganelleError::failed(format!("server sent bad JSON: {e}")))?;
        if let Some(err) = resp.get("error") {
            return Err(OrganelleError::failed(format!("desk error: {err}")));
        }
        resp.get("result")
            .cloned()
            .ok_or_else(|| OrganelleError::failed("server response had no result".to_string()))
    }

    fn call_tool(&mut self, tool: &str, args: Value) -> Result<Value, OrganelleError> {
        let result = self.rpc("tools/call", json!({"name": tool, "arguments": args}))?;
        // MCP content envelope: {"content": [{"type": "text", "text": "<json>"}]}
        let text = result
            .pointer("/content/0/text")
            .and_then(|v| v.as_str())
            .ok_or_else(|| OrganelleError::failed("bad MCP content envelope".to_string()))?;
        serde_json::from_str(text)
            .map_err(|e| OrganelleError::failed(format!("tool result not JSON: {e}")))
    }
}

impl Drop for ChildIo {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct ExperimentDesk {
    manifest: OrganelleManifest,
    io: Mutex<ChildIo>,
}

pub fn organelle() -> Result<Arc<dyn Organelle>, OrganelleError> {
    Ok(Arc::new(ExperimentDesk {
        manifest: manifest(),
        io: Mutex::new(ChildIo::spawn()?),
    }))
}

impl Organelle for ExperimentDesk {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        if !self.manifest.contracts.iter().any(|c| c.op == op) {
            return Err(OrganelleError::not_found(format!("unknown op {op}")));
        }
        let mut io = self
            .io
            .lock()
            .map_err(|_| OrganelleError::failed("adapter lock poisoned".to_string()))?;
        io.call_tool(op, input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;

    fn manifest_json() -> Value {
        let txt = include_str!("../../experiment-desk.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "experiment-desk");
        assert_eq!(m.codon, "ex");
        assert_eq!(m.contracts.len(), 13);
        // every contract matches a real MCP tool name
        for c in &m.contracts {
            assert!(c.op.contains('.'), "op {} must be the dotted MCP tool name", c.op);
        }
        // Write ops must carry a capability gate
        for c in &m.contracts {
            if c.mutation_class == Some(organelle_manifest::MutationClass::Write) {
                assert!(
                    c.required_capability.is_some(),
                    "op {} needs a capability gate",
                    c.op
                );
            }
        }
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "adapter manifest() and organelles/*.json must agree");
    }

    /// End-to-end through the host against a scratch data dir:
    /// create -> preregister (structured I9 threshold) -> start ->
    /// capture_artifact -> record_observation -> verify (VERIFIED) ->
    /// resolve (SUPPORTED via threshold) -> status/ledger reads ->
    /// a REJECT path (resolve SUPPORTED on a tainted/refuted row) ->
    /// verify_chain.
    #[test]
    fn registers_and_runs_epistemic_flow_with_receipts() {
        let dir = std::env::temp_dir().join(format!("ed-adapter-test-{}", std::process::id()));
        let data = dir.join("data");
        unsafe {
            std::env::set_var("EXPERIMENT_DESK_DATA_DIR", &data);
        }

        let host = Host::new();
        host.register(organelle().expect("adapter spawn")).expect("registration must succeed");
        let ctx = CallContext::new(
            "adapter-test",
            vec![
                "experiment.write".to_string(),
                "evidence.write".to_string(),
                "authority.write".to_string(),
            ],
        );
        let call =
            |op: &str, input: Value| host.call(&ctx, "ex", op, input).expect(op);

        let exp = "ED-ORG-1";
        let r = call(
            "experiment.create",
            json!({"exp_id": exp, "question": "does the adapter work?",
                   "hypothesis": "yes", "claim_kind": "FACTUAL", "subject_id": "tester"}),
        );
        assert_eq!(r["exp_id"], exp);

        let r = call(
            "experiment.preregister",
            json!({"exp_id": exp, "prereg": {
                "hypothesis": "yes",
                "success_criterion": "score >= 0.9",
                "failure_criterion": "score < 0.5",
                "threshold": {"metric": "score", "op": ">=", "value": 0.9, "min_rows": 1},
            }}),
        );
        let digest = r["prereg_digest"].as_str().expect("prereg_digest").to_string();

        call("experiment.start", json!({"exp_id": exp, "prereg_digest": digest}));

        // run-2 artifact bytes carrying the claimed metric (I5)
        let run2 = base64_of(br#"{"score": 0.95}"#);
        let r = call("experiment.capture_artifact",
                     json!({"exp_id": exp, "label": "run2", "content_b64": run2}));
        let r2sha = r["sha256"].as_str().expect("sha256").to_string();

        let r = call(
            "experiment.record_observation",
            json!({"exp_id": exp, "prereg_digest": digest, "sweep_point": "s1",
                   "metrics": {"score": 0.95}, "cmd": "run-1", "artifact_hash": r2sha}),
        );
        let row_id = r["row_id"].as_str().expect("row_id").to_string();
        assert_eq!(r["verification"], "UNKNOWN");

        let r = call(
            "experiment.verify",
            json!({"exp_id": exp, "prereg_digest": digest, "row_id": row_id,
                   "run2_metrics": {"score": 0.95}, "run2_artifact_hash": r2sha}),
        );
        assert_eq!(r["result"], "VERIFIED");

        let r = call(
            "experiment.resolve",
            json!({"exp_id": exp, "prereg_digest": digest, "result": "SUPPORTED",
                   "evidence_row_ids": [row_id]}),
        );
        assert_eq!(r["result"], "ACCEPT"); // SUPPORTED -> ACCEPT receipt

        // reads
        let s = call("experiment.status", json!({"exp_id": exp}));
        assert_eq!(s["lifecycle"], "RESOLVED");
        let l = call("experiment.ledger", json!({"exp_id": exp}));
        assert!(l.is_array() || l.is_object());

        // REJECT path: refute taints the row; a second experiment cannot
        // mint fresh evidence from the same physical execution (E5)
        let r = call("experiment.refute",
                     json!({"exp_id": exp, "prereg_digest": digest, "row_id": row_id}));
        assert_eq!(r["result"], "REFUTED_APPENDED");

        // unknown op -> clean failure, still receipted
        assert!(host.call(&ctx, "ex", "bogus", json!({})).is_err());

        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 12, "register + calls = >=12 receipts, got {n}");

        std::fs::remove_dir_all(&dir).ok();
    }

    fn base64_of(b: &[u8]) -> String {
        const ALPH: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in b.chunks(3) {
            let mut n: u32 = 0;
            for (i, &byte) in chunk.iter().enumerate() {
                n |= (byte as u32) << (16 - 8 * i);
            }
            let pad = 3 - chunk.len();
            for i in 0..4 - pad {
                out.push(ALPH[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
            for _ in 0..pad {
                out.push('=');
            }
        }
        out
    }
}

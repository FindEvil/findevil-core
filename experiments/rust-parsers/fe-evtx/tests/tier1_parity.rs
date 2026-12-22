//! Compare Rust bulk enrichment to Python ``EVTXParser`` oracle on tier1 fixtures.

use fe_evtx::bulk_stream::{
    document_from_raw_event, parse_ingest_iso, BulkStreamOptions, DEFAULT_SEARCH_BLOB_MAX_BYTES,
};
use serde_json::Value;
use std::io::Write;
use std::process::{Command, Stdio};

const PARITY_INGEST: &str = "2024-01-02T03:04:05+00:00";

fn opts() -> BulkStreamOptions {
    BulkStreamOptions {
        case_name: "contoso".into(),
        system_name: "WS-01".into(),
        search_blob_max_bytes: DEFAULT_SEARCH_BLOB_MAX_BYTES,
        parity_ingest_time: parse_ingest_iso(PARITY_INGEST),
    }
}

fn tier1_fixtures_json() -> Value {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("repo root");
    let script = format!(
        r#"
import importlib.util, json, types, sys
from pathlib import Path
repo = Path({repo:?})
sys.path.insert(0, str(repo / "backend"))
from processor.parsers.evtx import tier1_fixtures as fx
pairs = [
    ("tier1_4624_network", fx.raw_4624_network()),
    ("tier1_4625", fx.raw_4625()),
    ("tier1_7045", fx.raw_7045()),
    ("tier1_powershell_4104", fx.raw_powershell_4104_userid()),
]
print(json.dumps(pairs))
"#,
        repo = repo
    );
    let out = Command::new("python3")
        .arg("-c")
        .arg(script)
        .output()
        .expect("tier1 fixtures");
    assert!(
        out.status.success(),
        "fixtures: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("fixtures json")
}

fn python_action_for_raw(raw: &Value) -> (String, Value) {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("repo root");
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(
            r#"
import json, os, sys
from datetime import datetime
from pathlib import Path
repo = Path(sys.argv[1])
os.environ["FE_EVTX_PARITY_INGEST_TIME"] = sys.argv[2]
sys.path.insert(0, str(repo / "backend"))
from processor.parsers.evtx.evtx import (
    _apply_index_timestamps,
    _ingest_now_for_actions,
    _sanitize_ocsf_for_index,
)
from processor.parsers.evtx.evtx_ocsf import compute_evtx_document_id, evtx_to_ocsf
from processor.parsers.search_blob import attach_search_blob
raw = json.loads(sys.stdin.read())
ocsf = evtx_to_ocsf(raw)
ocsf = _sanitize_ocsf_for_index(ocsf)
ocsf["case_name"] = "contoso"
ocsf["system_name"] = "WS-01"
ocsf["type"] = "evtx"
_apply_index_timestamps(ocsf, _ingest_now_for_actions())
doc_id = compute_evtx_document_id(ocsf, "contoso", "WS-01", raw)
attach_search_blob(ocsf)
print(json.dumps([doc_id, ocsf], ensure_ascii=False, separators=(",", ":")))
"#,
        )
        .arg(repo)
        .arg(PARITY_INGEST)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python oracle");
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{}", serde_json::to_string(raw).unwrap()).unwrap();
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "oracle stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    let id = parsed[0].as_str().unwrap().to_string();
    (id, parsed[1].clone())
}

#[test]
fn tier1_document_matches_python_oracle() {
    let pairs = tier1_fixtures_json();
    let pairs = pairs.as_array().expect("array");
    for pair in pairs {
        let name = pair[0].as_str().unwrap();
        let raw = &pair[1];
        let (py_id, py_source) = python_action_for_raw(raw);
        let (rs_id, rs_source) = document_from_raw_event(raw, &opts());
        assert_eq!(rs_id, py_id, "{name} _id");
        assert_eq!(Value::Object(rs_source), py_source, "{name} _source");
    }
}

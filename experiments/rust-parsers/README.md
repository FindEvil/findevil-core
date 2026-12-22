# Rust parser experiment

Clean-room readers for Windows event logs (EVTX) and NTFS `$MFT`, plus a harness that compares them with the open-source `evtx` 0.8.4 and `mft` 0.6.1 crates. This tree does not replace anything in the rest of the repository.

Build (Rust 1.88, selected by `rust-toolchain.toml`):

```bash
cd experiments/rust-parsers
cargo build --release --bins --examples
bash scripts/fetch-samples.sh
cargo run --release --example compare -- data
```

`fe-evtx` and `fe-mft` print one JSON object per record. `--bench` prints timing instead of JSON. The open-source crates are dev-dependencies of `fe-compare` only.

The full write-up is [REPORT.md](REPORT.md).

A separate comparison-only Prefetch spike (`frnsc-prefetch` vs libscca) lives in [`prefetch-spike/`](prefetch-spike/) (own workspace; see [`docs/parsers/prefetch-frnsc-eval.md`](../../docs/parsers/prefetch-frnsc-eval.md)).

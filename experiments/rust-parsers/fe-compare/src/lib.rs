//! Shared helpers for the comparison harness.
//! The open-source crates are linked only by the `compare` example.

#![forbid(unsafe_code)]

pub fn normalize_path(path: &str) -> String {
    path.replace('/', "\\")
}

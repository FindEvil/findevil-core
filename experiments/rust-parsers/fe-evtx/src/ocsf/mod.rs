//! EVTX → OCSF mapping (native Rust port of ``evtx_ocsf``).

#![allow(dead_code)] // parity constants / helpers retained from Python module

mod base;
mod baseline;
mod constants;
mod converters;
mod event_data;
mod identity;
mod mapping;
mod sigma;
mod system;
mod util;

mod document_id;

pub use document_id::{compute_evtx_document_id, compute_evtx_document_id_map, evtx_fingerprint};
pub use event_data::get_event_data_index_names;
pub use mapping::evtx_to_ocsf;
pub use system::extract_6011_hostname_change;

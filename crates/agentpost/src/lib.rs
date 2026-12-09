//! `agentpost` — pure-Rust, zero-unsafe local-first multi-agent messaging,
//! threaded conversations, and component-boundary TTL advisory file leases,
//! accessible via both a stdio JSON-RPC 2.0 MCP server and a standalone CLI.

#![forbid(unsafe_code)]

pub mod leases;
pub mod mcp_server;
pub mod store;

pub use leases::{
    DEFAULT_LEASE_TTL_SECS, Lease, LeaseConflict, LeaseError, canonical_paths_overlap,
    canonicalize_lease_path, paths_overlap,
};
pub use mcp_server::{AgentPostMcp, run_mcp_stdio};
pub use store::{
    AckResult, AgentRecord, DEFAULT_STORE_DIR, DoctorReport, GcReport, Importance, LeaseList,
    Message, Store, StoreError,
};

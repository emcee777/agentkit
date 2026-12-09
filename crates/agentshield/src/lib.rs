//! AgentShield: Sub-millisecond, AST-based destructive command and file safety firewall
//! for AI coding agents.
//!
//! Pure Rust, zero C FFI, `#![forbid(unsafe_code)]`, strictly linear-time O(n) shell parsing.

#![forbid(unsafe_code)]

pub mod analyzers;
pub mod approval;
pub mod audit;
pub mod corpus;
pub mod engine;
pub mod install;
pub mod policy;
pub mod protocol;
pub mod scan;
pub mod shell;
pub mod types;

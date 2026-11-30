//! agent-auditor: security auditor for AI agent configs and MCP servers.
//!
//! Stage S1: static scanner. See `SPEC.md`.

pub mod detect;
pub mod model;
pub mod output;
pub mod rules;
pub mod sarif;
pub mod scan;

//! agent-auditor: security auditor for AI agent configs and MCP servers.
//!
//! Stage S1: static scanner; stage S2: Cedar-subset policy engine; stage S3: attack probes
//! and trust score; stage S4: Docker-free sandbox (Windows Job Object); stage S5: trust badge
//! and report registry for the static panel. See `SPEC.md`.

pub mod attack;
pub mod badge;
pub mod detect;
pub mod known_packages;
pub mod model;
pub mod output;
pub mod policy;
pub mod registry;
pub mod rules;
pub mod sandbox;
pub mod sarif;
pub mod scan;

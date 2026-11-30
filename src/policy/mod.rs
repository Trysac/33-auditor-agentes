//! Stage S2: a Cedar-subset policy engine (ADR 0006).
//!
//! Default deny; a satisfied `forbid` overrides any `permit`; a policy whose
//! condition errors is skipped and its error reported.

mod eval;
mod lexer;
mod parser;
mod request;
mod value;

pub use request::Request;
pub(crate) use value::{Uid, Val};

use serde::Serialize;
use std::fmt;

/// Largest policy source accepted, in bytes.
pub const MAX_POLICY_BYTES: usize = 1024 * 1024;
/// Deepest expression nesting accepted.
pub const MAX_DEPTH: usize = 64;

/// A parse error at a 1-based line and column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    pub line: usize,
    pub col: usize,
    pub message: String,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: error: {}", self.line, self.col, self.message)
    }
}

impl std::error::Error for PolicyError {}

/// The parsed policies of one file, in file order.
#[derive(Debug, Clone)]
pub struct PolicySet {
    policies: Vec<parser::Policy>,
}

/// Parses a policy file; every error found (one per broken policy) is returned.
pub fn parse(src: &str) -> Result<PolicySet, Vec<PolicyError>> {
    parser::parse(src).map(|policies| PolicySet { policies })
}

impl PolicySet {
    pub fn len(&self) -> usize {
        self.policies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.policies.is_empty()
    }

    /// Policy ids in file order: `@id("...")`, else `policy<N>`.
    pub fn ids(&self) -> Vec<&str> {
        self.policies.iter().map(|p| p.id.as_str()).collect()
    }

    pub fn authorize(&self, req: &Request) -> Response {
        eval::authorize(&self.policies, req)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Deny,
}

/// The decision, the ids of the policies that decided it, and `"<id>: <message>"` errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Response {
    pub decision: Decision,
    pub reasons: Vec<String>,
    pub errors: Vec<String>,
}

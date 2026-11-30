//! Walker, input-kind detection and rule dispatch.

use crate::model::{Finding, Report};
use std::fmt;
use std::path::{Path, PathBuf};

/// Files larger than this are skipped.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Why a scan could not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanError {
    /// A requested path does not exist.
    NotFound(PathBuf),
    /// A requested path exists but cannot be read.
    Unreadable(PathBuf, String),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = f;
        todo!("T2")
    }
}

impl std::error::Error for ScanError {}

/// Scans files and directories; paths in findings are relative to each given root.
pub fn scan_paths(paths: &[PathBuf]) -> Result<Report, ScanError> {
    let _ = paths;
    todo!("T2")
}

/// Scans one file's text as if it lived at `path` (relative, `/` separated).
pub fn scan_text(path: &str, text: &str) -> Vec<Finding> {
    let _ = (path, text);
    todo!("T2")
}

/// Whether `path` would be visited by the walker as a K1-K4 candidate.
pub fn is_candidate(path: &Path) -> bool {
    let _ = path;
    todo!("T2")
}

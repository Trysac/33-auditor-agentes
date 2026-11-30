//! Rule catalog (AA000-AA010).

use crate::model::Level;
use serde::Serialize;

/// Static description of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Rule {
    pub id: &'static str,
    pub name: &'static str,
    pub level: Level,
    pub description: &'static str,
}

/// Every rule, ordered by id.
pub fn catalog() -> &'static [Rule] {
    todo!("T3")
}

/// Index of a rule id in [`catalog`].
pub fn index_of(id: &str) -> Option<usize> {
    let _ = id;
    todo!("T3")
}

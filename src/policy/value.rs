//! Runtime values and entity uids.

use std::collections::BTreeMap;
use std::fmt;

/// Entity uid `Type::"id"`; the type may be namespaced (`A::B`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Uid {
    pub(crate) ty: String,
    pub(crate) id: String,
}

impl Uid {
    pub(crate) fn new(ty: impl Into<String>, id: impl Into<String>) -> Uid {
        Uid {
            ty: ty.into(),
            id: id.into(),
        }
    }

    /// Parses `Type::"id"` (JSON-string escapes `\"` and `\\` inside the id).
    pub(crate) fn parse(s: &str) -> Result<Uid, String> {
        let bad = || format!("invalid entity uid '{s}': expected Type::\"id\"");
        let (ty, rest) = s.split_once("::\"").ok_or_else(bad)?;
        let inner = rest.strip_suffix('"').ok_or_else(bad)?;
        if !valid_type(ty) {
            return Err(bad());
        }
        let mut id = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next() {
                    Some(e @ ('"' | '\\')) => id.push(e),
                    _ => return Err(bad()),
                },
                '"' => return Err(bad()),
                c => id.push(c),
            }
        }
        Ok(Uid::new(ty, id))
    }
}

/// `A` or `A::B::C`, each segment an identifier.
pub(crate) fn valid_type(ty: &str) -> bool {
    ty.split("::").all(|seg| {
        let mut c = seg.chars();
        c.next()
            .is_some_and(|f| f.is_ascii_alphabetic() || f == '_')
            && c.all(|r| r.is_ascii_alphanumeric() || r == '_')
    })
}

impl fmt::Display for Uid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id = self.id.replace('\\', "\\\\").replace('"', "\\\"");
        write!(f, "{}::\"{id}\"", self.ty)
    }
}

/// A Cedar value.
#[derive(Debug, Clone)]
pub enum Val {
    Bool(bool),
    Long(i64),
    Str(String),
    Entity(Uid),
    Set(Vec<Val>),
    Record(BTreeMap<String, Val>),
}

impl Val {
    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            Val::Bool(_) => "bool",
            Val::Long(_) => "long",
            Val::Str(_) => "string",
            Val::Entity(_) => "entity",
            Val::Set(_) => "set",
            Val::Record(_) => "record",
        }
    }

    pub(crate) fn str_set<'a>(items: impl IntoIterator<Item = &'a str>) -> Val {
        Val::Set(items.into_iter().map(|s| Val::Str(s.to_string())).collect())
    }
}

/// Structural equality; sets ignore order and duplicates; different types are unequal.
impl PartialEq for Val {
    fn eq(&self, other: &Val) -> bool {
        match (self, other) {
            (Val::Bool(a), Val::Bool(b)) => a == b,
            (Val::Long(a), Val::Long(b)) => a == b,
            (Val::Str(a), Val::Str(b)) => a == b,
            (Val::Entity(a), Val::Entity(b)) => a == b,
            (Val::Set(a), Val::Set(b)) => {
                a.iter().all(|x| b.contains(x)) && b.iter().all(|y| a.contains(y))
            }
            (Val::Record(a), Val::Record(b)) => {
                a.len() == b.len() && a.iter().all(|(k, v)| b.get(k) == Some(v))
            }
            _ => false,
        }
    }
}

/// Attributes and parents of one entity.
#[derive(Debug, Clone, Default)]
pub(crate) struct Entity {
    pub(crate) attrs: BTreeMap<String, Val>,
    pub(crate) parents: Vec<Uid>,
}

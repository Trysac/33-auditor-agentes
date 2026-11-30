//! Authorization requests and their JSON form.

use super::value::{Entity, Uid, Val, valid_type};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};

/// One authorization request: principal, action, resource, context and the entity store.
#[derive(Debug, Clone)]
pub struct Request {
    pub(crate) principal: Uid,
    pub(crate) action: Uid,
    pub(crate) resource: Uid,
    pub(crate) context: BTreeMap<String, Val>,
    pub(crate) entities: HashMap<Uid, Entity>,
}

impl Request {
    pub(crate) fn new(
        principal: Uid,
        action: Uid,
        resource: Uid,
        context: BTreeMap<String, Val>,
    ) -> Request {
        Request {
            principal,
            action,
            resource,
            context,
            entities: HashMap::new(),
        }
    }

    pub(crate) fn add_entity(&mut self, uid: Uid, attrs: BTreeMap<String, Val>) {
        self.entities.insert(
            uid,
            Entity {
                attrs,
                parents: Vec::new(),
            },
        );
    }

    /// Parses `{"principal", "action", "resource", "context"?, "entities"?}`.
    ///
    /// Uids are `"Type::\"id\""` strings or `{"type", "id"}` objects; unknown keys are ignored.
    pub fn from_json(v: &Value) -> Result<Request, String> {
        let obj = v.as_object().ok_or("request must be a JSON object")?;
        let field = |name: &str| -> Result<Uid, String> {
            let value = obj
                .get(name)
                .ok_or_else(|| format!("request is missing `{name}`"))?;
            uid(value).map_err(|e| format!("`{name}`: {e}"))
        };
        let mut req = Request::new(
            field("principal")?,
            field("action")?,
            field("resource")?,
            BTreeMap::new(),
        );
        match obj.get("context") {
            None | Some(Value::Null) => {}
            Some(Value::Object(m)) => {
                req.context = record(m).map_err(|e| format!("context: {e}"))?
            }
            Some(_) => return Err("`context` must be a JSON object".into()),
        }
        match obj.get("entities") {
            None | Some(Value::Null) => {}
            Some(Value::Array(list)) => {
                for (i, e) in list.iter().enumerate() {
                    let (u, ent) = entity(e).map_err(|m| format!("entities[{i}]: {m}"))?;
                    req.entities.insert(u, ent);
                }
            }
            Some(_) => return Err("`entities` must be a JSON array".into()),
        }
        Ok(req)
    }
}

fn uid(v: &Value) -> Result<Uid, String> {
    match v {
        Value::String(s) => Uid::parse(s),
        Value::Object(m) => {
            if let Some(inner) = m.get("__entity") {
                return uid(inner);
            }
            match (m.get("type"), m.get("id")) {
                (Some(Value::String(ty)), Some(Value::String(id))) if valid_type(ty) => {
                    Ok(Uid::new(ty.as_str(), id.as_str()))
                }
                _ => Err("expected an entity uid {\"type\": ..., \"id\": ...}".into()),
            }
        }
        _ => Err("expected an entity uid like \"Type::\\\"id\\\"\"".into()),
    }
}

fn entity(v: &Value) -> Result<(Uid, Entity), String> {
    let obj = v.as_object().ok_or("entity must be a JSON object")?;
    let u = uid(obj.get("uid").ok_or("entity is missing `uid`")?)?;
    let attrs = match obj.get("attrs") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(Value::Object(m)) => record(m)?,
        Some(_) => return Err("`attrs` must be a JSON object".into()),
    };
    let parents = match obj.get("parents") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => list.iter().map(uid).collect::<Result<_, _>>()?,
        Some(_) => return Err("`parents` must be a JSON array".into()),
    };
    Ok((u, Entity { attrs, parents }))
}

fn record(m: &Map<String, Value>) -> Result<BTreeMap<String, Val>, String> {
    m.iter()
        .map(|(k, v)| value(v).map(|v| (k.clone(), v)))
        .collect()
}

fn value(v: &Value) -> Result<Val, String> {
    Ok(match v {
        Value::Bool(b) => Val::Bool(*b),
        Value::Number(n) => Val::Long(
            n.as_i64()
                .ok_or_else(|| format!("number {n} is not a 64-bit integer"))?,
        ),
        Value::String(s) => Val::Str(s.clone()),
        Value::Array(items) => Val::Set(items.iter().map(value).collect::<Result<_, _>>()?),
        Value::Object(m) if m.contains_key("__entity") => Val::Entity(uid(v)?),
        Value::Object(m) => Val::Record(record(m)?),
        Value::Null => return Err("null is not a policy value".into()),
    })
}

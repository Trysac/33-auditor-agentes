//! Evaluation: scope match, conditions with skip-on-error, forbid-overrides-permit.

use super::parser::{Effect, Expr, Method, Op, Pat, Policy, Scope, Var};
use super::request::Request;
use super::value::{Uid, Val};
use super::{Decision, Response};
use std::collections::HashSet;

pub(super) fn authorize(policies: &[Policy], req: &Request) -> Response {
    let mut permits = Vec::new();
    let mut forbids = Vec::new();
    let mut errors = Vec::new();
    for p in policies {
        if !scope_matches(p, req) {
            continue;
        }
        match conditions_hold(p, req) {
            Ok(true) => match p.effect {
                Effect::Permit => permits.push(p.id.clone()),
                Effect::Forbid => forbids.push(p.id.clone()),
            },
            Ok(false) => {}
            Err(e) => errors.push(format!("{}: {e}", p.id)),
        }
    }
    let (decision, reasons) = if !forbids.is_empty() {
        (Decision::Deny, forbids)
    } else if !permits.is_empty() {
        (Decision::Allow, permits)
    } else {
        (Decision::Deny, Vec::new())
    };
    Response {
        decision,
        reasons,
        errors,
    }
}

fn scope_matches(p: &Policy, req: &Request) -> bool {
    let one = |scope: &Scope, uid: &Uid| match scope {
        Scope::Any => true,
        Scope::Eq(want) => uid == want,
        Scope::In(list) => list.iter().any(|anc| descends(req, uid, anc)),
    };
    one(&p.principal, &req.principal)
        && one(&p.action, &req.action)
        && one(&p.resource, &req.resource)
}

fn conditions_hold(p: &Policy, req: &Request) -> Result<bool, String> {
    for (when, expr) in &p.conditions {
        let v = boolean(eval(expr, req)?)?;
        if v != *when {
            return Ok(false);
        }
    }
    Ok(true)
}

/// `a in b`: equal, or `b` is reachable through parents (cycles terminate).
fn descends(req: &Request, a: &Uid, b: &Uid) -> bool {
    if a == b {
        return true;
    }
    let mut seen = HashSet::new();
    let mut queue = vec![a.clone()];
    while let Some(cur) = queue.pop() {
        if !seen.insert(cur.clone()) {
            continue;
        }
        if let Some(e) = req.entities.get(&cur) {
            for parent in &e.parents {
                if parent == b {
                    return true;
                }
                queue.push(parent.clone());
            }
        }
    }
    false
}

fn type_error(want: &str, got: &Val) -> String {
    format!("type error: expected {want}, found {}", got.type_name())
}

fn boolean(v: Val) -> Result<bool, String> {
    match v {
        Val::Bool(b) => Ok(b),
        other => Err(type_error("bool", &other)),
    }
}

fn long(v: Val) -> Result<i64, String> {
    match v {
        Val::Long(n) => Ok(n),
        other => Err(type_error("long", &other)),
    }
}

fn set(v: Val) -> Result<Vec<Val>, String> {
    match v {
        Val::Set(items) => Ok(items),
        other => Err(type_error("set", &other)),
    }
}

fn entity(v: Val) -> Result<Uid, String> {
    match v {
        Val::Entity(u) => Ok(u),
        other => Err(type_error("entity", &other)),
    }
}

fn eval(e: &Expr, req: &Request) -> Result<Val, String> {
    Ok(match e {
        Expr::Lit(v) => v.clone(),
        Expr::Var(var) => match var {
            Var::Principal => Val::Entity(req.principal.clone()),
            Var::Action => Val::Entity(req.action.clone()),
            Var::Resource => Val::Entity(req.resource.clone()),
            Var::Context => Val::Record(req.context.clone()),
        },
        Expr::Set(items) => Val::Set(
            items
                .iter()
                .map(|i| eval(i, req))
                .collect::<Result<_, _>>()?,
        ),
        Expr::Not(x) => Val::Bool(!boolean(eval(x, req)?)?),
        Expr::Neg(x) => Val::Long(
            long(eval(x, req)?)?
                .checked_neg()
                .ok_or("integer overflow in negation")?,
        ),
        Expr::And(all) => {
            for x in all {
                if !boolean(eval(x, req)?)? {
                    return Ok(Val::Bool(false));
                }
            }
            Val::Bool(true)
        }
        Expr::Or(all) => {
            for x in all {
                if boolean(eval(x, req)?)? {
                    return Ok(Val::Bool(true));
                }
            }
            Val::Bool(false)
        }
        Expr::If(c, a, b) => {
            if boolean(eval(c, req)?)? {
                eval(a, req)?
            } else {
                eval(b, req)?
            }
        }
        Expr::Cmp(op, a, b) => {
            let (a, b) = (eval(a, req)?, eval(b, req)?);
            Val::Bool(match op {
                Op::Eq => a == b,
                Op::Ne => a != b,
                Op::Lt => long(a)? < long(b)?,
                Op::Le => long(a)? <= long(b)?,
                Op::Gt => long(a)? > long(b)?,
                Op::Ge => long(a)? >= long(b)?,
                Op::In => {
                    let a = entity(a)?;
                    match b {
                        Val::Entity(b) => descends(req, &a, &b),
                        Val::Set(items) => {
                            let mut hit = false;
                            for item in items {
                                hit |= descends(req, &a, &entity(item)?);
                            }
                            hit
                        }
                        other => return Err(type_error("entity or set", &other)),
                    }
                }
            })
        }
        Expr::Has(x, attr) => Val::Bool(match eval(x, req)? {
            Val::Record(r) => r.contains_key(attr),
            Val::Entity(u) => req
                .entities
                .get(&u)
                .is_some_and(|e| e.attrs.contains_key(attr)),
            other => return Err(type_error("entity or record", &other)),
        }),
        Expr::Like(x, pat) => match eval(x, req)? {
            Val::Str(s) => Val::Bool(glob(pat, &s.chars().collect::<Vec<_>>())),
            other => return Err(type_error("string", &other)),
        },
        Expr::Attr(x, attr) => match eval(x, req)? {
            Val::Record(mut r) => r
                .remove(attr)
                .ok_or_else(|| format!("record does not have attribute `{attr}`"))?,
            Val::Entity(u) => {
                let ent = req
                    .entities
                    .get(&u)
                    .ok_or_else(|| format!("entity {u} does not exist"))?;
                ent.attrs
                    .get(attr)
                    .cloned()
                    .ok_or_else(|| format!("entity {u} does not have attribute `{attr}`"))?
            }
            other => return Err(type_error("entity or record", &other)),
        },
        Expr::Call(x, method, arg) => {
            let items = set(eval(x, req)?)?;
            let arg = eval(arg, req)?;
            Val::Bool(match method {
                Method::Contains => items.contains(&arg),
                Method::ContainsAll => set(arg)?.iter().all(|v| items.contains(v)),
                Method::ContainsAny => set(arg)?.iter().any(|v| items.contains(v)),
            })
        }
    })
}

/// Glob match where `Star` matches any run of characters, including none.
fn glob(pat: &[Pat], s: &[char]) -> bool {
    let (mut p, mut i) = (0, 0);
    let mut back: Option<(usize, usize)> = None;
    while i < s.len() {
        match pat.get(p) {
            Some(Pat::Star) => {
                back = Some((p, i));
                p += 1;
            }
            Some(Pat::Char(c)) if *c == s[i] => {
                p += 1;
                i += 1;
            }
            _ => match back {
                Some((bp, bi)) => {
                    p = bp + 1;
                    i = bi + 1;
                    back = Some((bp, bi + 1));
                }
                None => return false,
            },
        }
    }
    pat[p..].iter().all(|x| matches!(x, Pat::Star))
}

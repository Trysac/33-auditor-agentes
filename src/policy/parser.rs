//! Recursive-descent parser for the Cedar subset, with per-policy error recovery.

use super::lexer::{Tok, Token, lex};
use super::value::{Uid, Val};
use super::{MAX_DEPTH, MAX_POLICY_BYTES, PolicyError};
use std::collections::HashSet;

const IS_MSG: &str = "the `is` operator is not supported";
const TEMPLATE_MSG: &str = "templates (`?principal`, `?resource`) are not supported";
const ARITH_MSG: &str = "arithmetic (`+`, `-`, `*`) is not supported";
const RECORD_MSG: &str = "record literals (`{ ... }`) are not supported";
const TAGS_MSG: &str = "entity tags (`getTag`, `hasTag`) are not supported";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Effect {
    Permit,
    Forbid,
}

#[derive(Debug, Clone)]
pub(super) enum Scope {
    Any,
    Eq(Uid),
    /// `in E` (one element) or `action in [E, ...]`.
    In(Vec<Uid>),
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Var {
    Principal,
    Action,
    Resource,
    Context,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Method {
    Contains,
    ContainsAll,
    ContainsAny,
}

#[derive(Debug, Clone)]
pub(super) enum Pat {
    Char(char),
    Star,
}

#[derive(Debug, Clone)]
pub(super) enum Expr {
    Lit(Val),
    Var(Var),
    Set(Vec<Expr>),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    If(Box<Expr>, Box<Expr>, Box<Expr>),
    Cmp(Op, Box<Expr>, Box<Expr>),
    Has(Box<Expr>, String),
    Like(Box<Expr>, Vec<Pat>),
    Attr(Box<Expr>, String),
    Call(Box<Expr>, Method, Box<Expr>),
}

#[derive(Debug, Clone)]
pub(super) struct Policy {
    pub(super) id: String,
    pub(super) effect: Effect,
    pub(super) principal: Scope,
    pub(super) action: Scope,
    pub(super) resource: Scope,
    /// `(is_when, expr)`: `when` must be true, `unless` must be false.
    pub(super) conditions: Vec<(bool, Expr)>,
}

type PResult<T> = Result<T, PolicyError>;

pub(super) fn parse(src: &str) -> Result<Vec<Policy>, Vec<PolicyError>> {
    if src.len() > MAX_POLICY_BYTES {
        return Err(vec![PolicyError {
            line: 1,
            col: 1,
            message: "policy file is larger than 1 MiB".into(),
        }]);
    }
    let mut p = Parser {
        toks: lex(src),
        pos: 0,
        depth: 0,
    };
    let mut policies = Vec::new();
    let mut errors = Vec::new();
    let mut ids = HashSet::new();
    let mut index = 0;
    while p.peek().tok != Tok::Eof {
        match p.policy(index) {
            Ok((policy, at)) => {
                if !ids.insert(policy.id.clone()) {
                    errors.push(PolicyError {
                        line: at.0,
                        col: at.1,
                        message: format!("duplicate policy id `{}`", policy.id),
                    });
                }
                policies.push(policy);
            }
            Err(e) => {
                errors.push(e);
                p.recover();
            }
        }
        index += 1;
    }
    if errors.is_empty() {
        Ok(policies)
    } else {
        Err(errors)
    }
}

/// Decodes a raw string body; `*` is a wildcard and `\*` a literal star only when `like`.
pub(super) fn unescape(raw: &str, like: bool) -> Result<Vec<Pat>, String> {
    let mut out = Vec::new();
    let mut it = raw.chars();
    while let Some(c) = it.next() {
        if c == '*' && like {
            out.push(Pat::Star);
            continue;
        }
        if c != '\\' {
            out.push(Pat::Char(c));
            continue;
        }
        let ch = match it.next() {
            Some('n') => '\n',
            Some('r') => '\r',
            Some('t') => '\t',
            Some('0') => '\0',
            Some(e @ ('\\' | '"' | '\'')) => e,
            Some('*') if like => '*',
            Some('*') => return Err("`\\*` is only valid in a `like` pattern".into()),
            Some('u') => {
                let rest: String = it.by_ref().take_while(|c| *c != '}').collect();
                rest.strip_prefix('{')
                    .and_then(|h| u32::from_str_radix(h, 16).ok())
                    .and_then(char::from_u32)
                    .ok_or_else(|| format!("invalid unicode escape `\\u{rest}}}`"))?
            }
            Some(other) => return Err(format!("invalid escape `\\{other}`")),
            None => return Err("string ends with `\\`".into()),
        };
        out.push(Pat::Char(ch));
    }
    Ok(out)
}

fn unescape_str(raw: &str) -> Result<String, String> {
    Ok(unescape(raw, false)?
        .into_iter()
        .map(|p| match p {
            Pat::Char(c) => c,
            Pat::Star => '*',
        })
        .collect())
}

struct Parser {
    toks: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> &Token {
        &self.toks[self.pos.min(self.toks.len() - 1)]
    }

    fn peek2(&self) -> &Token {
        &self.toks[(self.pos + 1).min(self.toks.len() - 1)]
    }

    fn bump(&mut self) -> Token {
        let t = self.peek().clone();
        if t.tok != Tok::Eof {
            self.pos += 1;
        }
        t
    }

    fn is_punct(&self, p: &str) -> bool {
        matches!(&self.peek().tok, Tok::Punct(q) if *q == p)
    }

    fn is_ident(&self, s: &str) -> bool {
        matches!(&self.peek().tok, Tok::Ident(i) if i == s)
    }

    fn at(t: &Token, message: impl Into<String>) -> PolicyError {
        PolicyError {
            line: t.line,
            col: t.col,
            message: message.into(),
        }
    }

    fn unexpected(&self, expected: &str) -> PolicyError {
        let t = self.peek();
        let message = match &t.tok {
            Tok::Bad(m) => m.clone(),
            Tok::Punct("?") => TEMPLATE_MSG.into(),
            Tok::Ident(i) if i == "is" => IS_MSG.into(),
            Tok::Eof => format!("{expected}, found end of input"),
            Tok::Ident(i) => format!("{expected}, found `{i}`"),
            Tok::Int(n) => format!("{expected}, found `{n}`"),
            Tok::Str(_) => format!("{expected}, found a string"),
            Tok::Punct(p) => format!("{expected}, found `{p}`"),
        };
        Self::at(t, message)
    }

    fn expect_punct(&mut self, p: &str) -> PResult<Token> {
        if self.is_punct(p) {
            Ok(self.bump())
        } else {
            Err(self.unexpected(&format!("expected `{p}`")))
        }
    }

    fn expect_keyword(&mut self, k: &str) -> PResult<()> {
        if self.is_ident(k) {
            self.bump();
            Ok(())
        } else {
            Err(self.unexpected(&format!("expected `{k}`")))
        }
    }

    fn ident(&mut self, what: &str) -> PResult<(String, Token)> {
        match &self.peek().tok {
            Tok::Ident(i) => {
                let i = i.clone();
                Ok((i, self.bump()))
            }
            _ => Err(self.unexpected(&format!("expected {what}"))),
        }
    }

    fn string(&mut self, what: &str) -> PResult<(String, Token)> {
        match &self.peek().tok {
            Tok::Str(raw) => {
                let raw = raw.clone();
                let t = self.bump();
                Ok((raw, t))
            }
            _ => Err(self.unexpected(&format!("expected {what}"))),
        }
    }

    fn decoded(&mut self, what: &str) -> PResult<String> {
        let (raw, t) = self.string(what)?;
        unescape_str(&raw).map_err(|m| Self::at(&t, m))
    }

    /// Skips past the next `;` after an error.
    fn recover(&mut self) {
        self.depth = 0;
        loop {
            let t = self.bump();
            if t.tok == Tok::Eof || t.tok == Tok::Punct(";") {
                return;
            }
        }
    }

    fn enter(&mut self) -> PResult<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            Err(Self::at(
                self.peek(),
                format!("nesting deeper than {MAX_DEPTH} levels is not supported"),
            ))
        } else {
            Ok(())
        }
    }

    /// One policy and the position of its id (for duplicate reports).
    fn policy(&mut self, index: usize) -> PResult<(Policy, (usize, usize))> {
        let start = self.peek().clone();
        let mut seen = HashSet::new();
        let mut id = None;
        while self.is_punct("@") {
            self.bump();
            let (name, name_tok) = self.ident("an annotation name")?;
            let mut value = None;
            if self.is_punct("(") {
                self.bump();
                let (raw, t) = self.string("an annotation string")?;
                value = Some((unescape_str(&raw).map_err(|m| Self::at(&t, m))?, t));
                self.expect_punct(")")?;
            }
            if !seen.insert(name.clone()) {
                return Err(Self::at(
                    &name_tok,
                    format!("duplicate annotation `@{name}`"),
                ));
            }
            if name == "id" {
                let (v, t) =
                    value.ok_or_else(|| Self::at(&name_tok, "`@id` needs a string value"))?;
                id = Some((v, (t.line, t.col)));
            }
        }
        let effect = if self.is_ident("permit") {
            Effect::Permit
        } else if self.is_ident("forbid") {
            Effect::Forbid
        } else {
            return Err(self.unexpected("expected `permit` or `forbid`"));
        };
        self.bump();
        self.expect_punct("(")?;
        self.expect_keyword("principal")?;
        let principal = self.scope(false)?;
        self.expect_punct(",")?;
        self.expect_keyword("action")?;
        let action = self.scope(true)?;
        self.expect_punct(",")?;
        self.expect_keyword("resource")?;
        let resource = self.scope(false)?;
        self.expect_punct(")")?;
        let mut conditions = Vec::new();
        loop {
            let when = if self.is_ident("when") {
                true
            } else if self.is_ident("unless") {
                false
            } else {
                break;
            };
            self.bump();
            self.expect_punct("{")?;
            let e = self.expr()?;
            self.expect_punct("}")?;
            conditions.push((when, e));
        }
        if !self.is_punct(";") {
            return Err(self.unexpected("expected `when`, `unless` or `;`"));
        }
        self.bump();
        let (id, at) = id.unwrap_or_else(|| (format!("policy{index}"), (start.line, start.col)));
        Ok((
            Policy {
                id,
                effect,
                principal,
                action,
                resource,
                conditions,
            },
            at,
        ))
    }

    fn scope(&mut self, action: bool) -> PResult<Scope> {
        if self.is_punct("==") {
            self.bump();
            Ok(Scope::Eq(self.entity()?))
        } else if self.is_ident("in") {
            self.bump();
            if action && self.is_punct("[") {
                self.bump();
                let mut list = Vec::new();
                while !self.is_punct("]") {
                    list.push(self.entity()?);
                    if !self.is_punct(",") {
                        break;
                    }
                    self.bump();
                }
                self.expect_punct("]")?;
                Ok(Scope::In(list))
            } else {
                Ok(Scope::In(vec![self.entity()?]))
            }
        } else if self.is_ident("is") {
            Err(Self::at(self.peek(), IS_MSG))
        } else {
            Ok(Scope::Any)
        }
    }

    /// `A::B::"id"`.
    fn entity(&mut self) -> PResult<Uid> {
        if !matches!(self.peek().tok, Tok::Ident(_)) {
            return Err(self.unexpected("expected an entity like `Type::\"id\"`"));
        }
        let mut path = Vec::new();
        loop {
            let (name, _) = self.ident("a type name")?;
            path.push(name);
            self.expect_punct("::")?;
            if matches!(self.peek().tok, Tok::Str(_)) {
                let id = self.decoded("an entity id")?;
                return Ok(Uid::new(path.join("::"), id));
            }
        }
    }

    fn expr(&mut self) -> PResult<Expr> {
        self.enter()?;
        let e = if self.is_ident("if") {
            self.bump();
            let c = self.expr()?;
            self.expect_keyword("then")?;
            let a = self.expr()?;
            self.expect_keyword("else")?;
            let b = self.expr()?;
            Expr::If(Box::new(c), Box::new(a), Box::new(b))
        } else {
            self.or()?
        };
        self.depth -= 1;
        Ok(e)
    }

    fn or(&mut self) -> PResult<Expr> {
        let first = self.and()?;
        if !self.is_punct("||") {
            return Ok(first);
        }
        let mut all = vec![first];
        while self.is_punct("||") {
            self.bump();
            all.push(self.and()?);
        }
        Ok(Expr::Or(all))
    }

    fn and(&mut self) -> PResult<Expr> {
        let first = self.relation()?;
        if !self.is_punct("&&") {
            return Ok(first);
        }
        let mut all = vec![first];
        while self.is_punct("&&") {
            self.bump();
            all.push(self.relation()?);
        }
        Ok(Expr::And(all))
    }

    fn no_arith(&self) -> PResult<()> {
        if self.is_punct("+") || self.is_punct("-") || self.is_punct("*") {
            Err(Self::at(self.peek(), ARITH_MSG))
        } else {
            Ok(())
        }
    }

    fn operand(&mut self) -> PResult<Expr> {
        let e = self.unary()?;
        self.no_arith()?;
        Ok(e)
    }

    fn relation(&mut self) -> PResult<Expr> {
        let lhs = self.operand()?;
        let op = match &self.peek().tok {
            Tok::Punct("==") => Op::Eq,
            Tok::Punct("!=") => Op::Ne,
            Tok::Punct("<") => Op::Lt,
            Tok::Punct("<=") => Op::Le,
            Tok::Punct(">") => Op::Gt,
            Tok::Punct(">=") => Op::Ge,
            Tok::Ident(i) if i == "in" => Op::In,
            Tok::Ident(i) if i == "is" => return Err(Self::at(self.peek(), IS_MSG)),
            Tok::Ident(i) if i == "has" => {
                self.bump();
                let attr = if matches!(self.peek().tok, Tok::Str(_)) {
                    self.decoded("an attribute name")?
                } else {
                    self.ident("an attribute name")?.0
                };
                return Ok(Expr::Has(Box::new(lhs), attr));
            }
            Tok::Ident(i) if i == "like" => {
                self.bump();
                let (raw, t) = self.string("a pattern string")?;
                let pat = unescape(&raw, true).map_err(|m| Self::at(&t, m))?;
                return Ok(Expr::Like(Box::new(lhs), pat));
            }
            _ => return Ok(lhs),
        };
        self.bump();
        let rhs = self.operand()?;
        Ok(Expr::Cmp(op, Box::new(lhs), Box::new(rhs)))
    }

    fn unary(&mut self) -> PResult<Expr> {
        if self.is_punct("!") {
            self.bump();
            self.enter()?;
            let e = self.unary()?;
            self.depth -= 1;
            return Ok(Expr::Not(Box::new(e)));
        }
        if self.is_punct("-") {
            self.bump();
            if let Tok::Int(digits) = &self.peek().tok {
                let digits = digits.clone();
                let t = self.bump();
                let n = format!("-{digits}")
                    .parse::<i64>()
                    .map_err(|_| Self::at(&t, "integer literal is out of range"))?;
                return Ok(Expr::Lit(Val::Long(n)));
            }
            self.enter()?;
            let e = self.unary()?;
            self.depth -= 1;
            return Ok(Expr::Neg(Box::new(e)));
        }
        self.member()
    }

    fn member(&mut self) -> PResult<Expr> {
        let mut e = self.primary()?;
        let mut levels = 0;
        loop {
            if self.is_punct(".") {
                self.bump();
                let (name, name_tok) = self.ident("an attribute or method name")?;
                if self.is_punct("(") {
                    let method = match name.as_str() {
                        "contains" => Method::Contains,
                        "containsAll" => Method::ContainsAll,
                        "containsAny" => Method::ContainsAny,
                        "getTag" | "hasTag" => return Err(Self::at(&name_tok, TAGS_MSG)),
                        _ => {
                            return Err(Self::at(
                                &name_tok,
                                format!("extension method `{name}` is not supported"),
                            ));
                        }
                    };
                    self.bump();
                    let arg = self.expr()?;
                    self.expect_punct(")")?;
                    e = Expr::Call(Box::new(e), method, Box::new(arg));
                } else {
                    e = Expr::Attr(Box::new(e), name);
                }
            } else if self.is_punct("[") {
                self.bump();
                let name = self.decoded("an attribute name string")?;
                self.expect_punct("]")?;
                e = Expr::Attr(Box::new(e), name);
            } else {
                break;
            }
            levels += 1;
            self.enter()?;
        }
        self.depth -= levels;
        Ok(e)
    }

    fn primary(&mut self) -> PResult<Expr> {
        let t = self.peek().clone();
        match &t.tok {
            Tok::Ident(i) => match i.as_str() {
                "true" | "false" => {
                    self.bump();
                    Ok(Expr::Lit(Val::Bool(i == "true")))
                }
                "principal" | "action" | "resource" | "context" => {
                    self.bump();
                    Ok(Expr::Var(match i.as_str() {
                        "principal" => Var::Principal,
                        "action" => Var::Action,
                        "resource" => Var::Resource,
                        _ => Var::Context,
                    }))
                }
                "if" => self.expr(),
                _ => match &self.peek2().tok {
                    Tok::Punct("::") => Ok(Expr::Lit(Val::Entity(self.entity()?))),
                    Tok::Punct("(") => Err(Self::at(
                        &t,
                        format!("extension function `{i}` is not supported"),
                    )),
                    _ => Err(Self::at(&t, format!("unknown identifier `{i}`"))),
                },
            },
            Tok::Int(digits) => {
                self.bump();
                digits
                    .parse::<i64>()
                    .map(|n| Expr::Lit(Val::Long(n)))
                    .map_err(|_| Self::at(&t, "integer literal is out of range"))
            }
            Tok::Str(_) => Ok(Expr::Lit(Val::Str(self.decoded("a string")?))),
            Tok::Punct("(") => {
                self.bump();
                let e = self.expr()?;
                self.expect_punct(")")?;
                Ok(e)
            }
            Tok::Punct("[") => {
                self.bump();
                let mut items = Vec::new();
                while !self.is_punct("]") {
                    items.push(self.expr()?);
                    if !self.is_punct(",") {
                        break;
                    }
                    self.bump();
                }
                self.expect_punct("]")?;
                Ok(Expr::Set(items))
            }
            Tok::Punct("{") => Err(Self::at(&t, RECORD_MSG)),
            _ => Err(self.unexpected("expected an expression")),
        }
    }
}

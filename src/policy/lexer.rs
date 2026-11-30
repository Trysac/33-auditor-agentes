//! Tokens with 1-based line and column.

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Tok {
    Ident(String),
    /// Decimal digits, range-checked by the parser.
    Int(String),
    /// Raw string body, escapes not yet decoded (`like` decodes `\*` differently).
    Str(String),
    Punct(&'static str),
    /// A lexing error, reported by the parser when reached.
    Bad(String),
    Eof,
}

#[derive(Debug, Clone)]
pub(super) struct Token {
    pub(super) tok: Tok,
    pub(super) line: usize,
    pub(super) col: usize,
}

const TWO: &[&str] = &["::", "==", "!=", "<=", ">=", "&&", "||"];
const ONE: &[&str] = &[
    "(", ")", "[", "]", "{", "}", ",", ";", ".", "<", ">", "!", "-", "+", "*", "@", "?",
];

pub(super) fn lex(src: &str) -> Vec<Token> {
    let chars: Vec<char> = src.chars().collect();
    let (mut i, mut line, mut col) = (0, 1, 1);
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        let (sl, sc) = (line, col);
        let mut push = |tok| {
            out.push(Token {
                tok,
                line: sl,
                col: sc,
            })
        };
        if c == '\n' {
            i += 1;
            line += 1;
            col = 1;
        } else if c.is_whitespace() {
            i += 1;
            col += 1;
        } else if c == '/' && chars.get(i + 1) == Some(&'/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
                col += 1;
            }
        } else if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
                col += 1;
            }
            push(Tok::Ident(chars[start..i].iter().collect()));
        } else if c.is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
                col += 1;
            }
            push(Tok::Int(chars[start..i].iter().collect()));
        } else if c == '"' {
            i += 1;
            col += 1;
            let mut raw = String::new();
            let mut closed = false;
            while i < chars.len() {
                let d = chars[i];
                i += 1;
                if d == '"' {
                    col += 1;
                    closed = true;
                    break;
                }
                raw.push(d);
                step(d, &mut line, &mut col);
                if d == '\\' && i < chars.len() {
                    let e = chars[i];
                    i += 1;
                    raw.push(e);
                    step(e, &mut line, &mut col);
                }
            }
            push(if closed {
                Tok::Str(raw)
            } else {
                Tok::Bad("unterminated string".into())
            });
        } else {
            let two: String = chars[i..chars.len().min(i + 2)].iter().collect();
            if let Some(p) = TWO.iter().find(|p| **p == two) {
                push(Tok::Punct(p));
                i += 2;
                col += 2;
            } else if let Some(p) = ONE.iter().find(|p| p.starts_with(c)) {
                push(Tok::Punct(p));
                i += 1;
                col += 1;
            } else {
                push(Tok::Bad(format!("unexpected character `{c}`")));
                i += 1;
                col += 1;
            }
        }
    }
    out.push(Token {
        tok: Tok::Eof,
        line,
        col,
    });
    out
}

fn step(c: char, line: &mut usize, col: &mut usize) {
    if c == '\n' {
        *line += 1;
        *col = 1;
    } else {
        *col += 1;
    }
}

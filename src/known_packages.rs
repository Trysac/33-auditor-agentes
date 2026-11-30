//! Known MCP server package names for the AA013 typosquat check (SPEC S3 A5).
//!
//! Sources, checked 2026-11-30:
//! - Reference servers listed on <https://modelcontextprotocol.io/examples> (npm
//!   `@modelcontextprotocol/server-*`, PyPI `mcp-server-*`).
//! - Archived reference servers whose packages are still published on npm or PyPI.
//! - Two widely installed vendor servers (`@playwright/mcp`, `@upstash/context7-mcp`).
//!
//! Names are lower-case and carry no version. The list is built in: no registry lookup.

/// Known package names, lower-case, without a version.
pub const KNOWN: &[&str] = &[
    // Reference servers (modelcontextprotocol.io/examples).
    "@modelcontextprotocol/server-everything",
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-sequential-thinking",
    "mcp-server-fetch",
    "mcp-server-git",
    "mcp-server-time",
    // Archived reference servers still on npm.
    "@modelcontextprotocol/server-github",
    "@modelcontextprotocol/server-gitlab",
    "@modelcontextprotocol/server-slack",
    "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-puppeteer",
    "@modelcontextprotocol/server-brave-search",
    "@modelcontextprotocol/server-google-maps",
    "@modelcontextprotocol/server-redis",
    "@modelcontextprotocol/server-gdrive",
    // Archived reference servers still on PyPI.
    "mcp-server-sqlite",
    "mcp-server-sentry",
    // Widely installed vendor servers.
    "@playwright/mcp",
    "@upstash/context7-mcp",
];

/// Package name without its version, lower-case; `None` for local paths and URLs.
pub fn normalize(pkg: &str, python: bool) -> Option<String> {
    let local = [".", "/", "\\", "~", "file:", "git+"]
        .iter()
        .any(|p| pkg.starts_with(p))
        || pkg.contains("://");
    if local {
        return None;
    }
    let name = if python {
        pkg.split(['=', '<', '>', '!', '~', '[', ';', ' '])
            .next()
            .unwrap_or(pkg)
    } else {
        match pkg.char_indices().skip(1).find(|&(_, c)| c == '@') {
            Some((i, _)) => &pkg[..i],
            None => pkg,
        }
    };
    let name = name.trim().to_lowercase();
    (!name.is_empty()).then_some(name)
}

/// The known name `pkg` imitates: not itself known, at least 6 characters, and within
/// Damerau-Levenshtein distance 1 (length 6-11) or 2 (length 12 or more) of a known name.
pub fn lookalike(name: &str) -> Option<&'static str> {
    let len = name.chars().count();
    if len < 6 || KNOWN.contains(&name) {
        return None;
    }
    let max = if len >= 12 { 2 } else { 1 };
    KNOWN
        .iter()
        .map(|k| (distance(name, k, max), *k))
        .filter(|(d, _)| *d <= max)
        .min_by_key(|(d, _)| *d)
        .map(|(_, k)| k)
}

/// Optimal-string-alignment distance, or `max + 1` when the lengths alone exceed `max`.
fn distance(a: &str, b: &str, max: usize) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len().abs_diff(b.len()) > max {
        return max + 1;
    }
    let w = b.len() + 1;
    let mut d = vec![0usize; (a.len() + 1) * w];
    for i in 0..=a.len() {
        d[i * w] = i;
    }
    for (j, cell) in d.iter_mut().enumerate().take(w) {
        *cell = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut v = (d[(i - 1) * w + j] + 1)
                .min(d[i * w + j - 1] + 1)
                .min(d[(i - 1) * w + j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                v = v.min(d[(i - 2) * w + j - 2] + 1);
            }
            d[i * w + j] = v;
        }
    }
    d[a.len() * w + b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distances() {
        assert_eq!(distance("abcd", "abdc", 2), 1);
        assert_eq!(distance("kitten", "sitting", 3), 3);
        assert_eq!(distance("a", "abcd", 1), 2);
    }

    #[test]
    fn normalizes() {
        assert_eq!(normalize("@x/Y@1.2", false).as_deref(), Some("@x/y"));
        assert_eq!(normalize("Pkg==1.0", true).as_deref(), Some("pkg"));
        assert_eq!(normalize("./local", false), None);
    }

    #[test]
    fn known_list_is_lowercase_and_unique() {
        let mut v = KNOWN.to_vec();
        assert!(v.iter().all(|k| k.to_lowercase() == *k));
        v.sort();
        v.dedup();
        assert_eq!(v.len(), KNOWN.len());
    }
}

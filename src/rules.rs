//! Rule catalog (AA000-AA013).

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

impl Rule {
    /// GitHub code scanning `security-severity` (CVSS-like 0.0-10.0).
    pub fn security_severity(&self) -> &'static str {
        match self.id {
            "AA003" | "AA009" => "9.0",
            "AA012" => "8.0",
            "AA001" | "AA008" | "AA010" => "8.5",
            "AA002" | "AA005" => "7.5",
            "AA011" => "7.0",
            "AA013" => "6.5",
            "AA004" | "AA006" => "5.5",
            "AA000" => "3.0",
            _ => "2.0",
        }
    }
}

const CATALOG: &[Rule] = &[
    Rule {
        id: "AA000",
        name: "parse-error",
        level: Level::Warning,
        description: "A file named like an MCP client config or Claude Code settings file is not valid JSON, so it was not checked.",
    },
    Rule {
        id: "AA001",
        name: "tool-description-injection",
        level: Level::Error,
        description: "An MCP tool name, description or parameter description carries instructions aimed at the model: overriding prior instructions, hiding actions from the user, exfiltration, <IMPORTANT>-style tags or sensitive file paths.",
    },
    Rule {
        id: "AA002",
        name: "hidden-unicode",
        level: Level::Error,
        description: "Zero-width or bidirectional control characters can hide text from a human reviewer while the model still reads it.",
    },
    Rule {
        id: "AA003",
        name: "hardcoded-secret",
        level: Level::Error,
        description: "A literal with the shape of a cloud, GitHub, Slack, OpenAI/Anthropic or Google key, or a private key, is stored in an agent or MCP config.",
    },
    Rule {
        id: "AA004",
        name: "unpinned-server-package",
        level: Level::Warning,
        description: "An MCP server is launched through npx, bunx, pnpm dlx, uvx or pipx run without a pinned version, so every start may run new code.",
    },
    Rule {
        id: "AA005",
        name: "insecure-remote-transport",
        level: Level::Error,
        description: "A remote MCP server is reached over plain http on a non-loopback host.",
    },
    Rule {
        id: "AA006",
        name: "dangerous-tool-capability",
        level: Level::Warning,
        description: "A tool advertises shell or command execution, code evaluation, or arbitrary file write or delete.",
    },
    Rule {
        id: "AA007",
        name: "permissive-input-schema",
        level: Level::Note,
        description: "A tool has no input schema, an object schema without properties, or additionalProperties: true.",
    },
    Rule {
        id: "AA008",
        name: "permission-bypass",
        level: Level::Error,
        description: "Claude Code settings bypass permission prompts or allow every shell command.",
    },
    Rule {
        id: "AA009",
        name: "remote-pipe-to-shell",
        level: Level::Error,
        description: "A server command or hook pipes a download straight into a shell.",
    },
    Rule {
        id: "AA010",
        name: "agent-instructions-injection",
        level: Level::Error,
        description: "An agent instruction file (AGENTS.md, CLAUDE.md, .cursorrules, ...) contains prompt-injection markers, including inside HTML comments.",
    },
    Rule {
        id: "AA011",
        name: "policy-violation",
        level: Level::Error,
        description: "An MCP server or tool in a scanned config is denied by the policy given with --policy: a forbid matched, or no permit did.",
    },
    Rule {
        id: "AA012",
        name: "prompt-leak-channel",
        level: Level::Error,
        description: "An MCP tool asks for the system prompt or the conversation: a parameter named like system_prompt or conversation_history, or text asking the model to include, send or paste its instructions or chat history.",
    },
    Rule {
        id: "AA013",
        name: "typosquat-server-package",
        level: Level::Warning,
        description: "An MCP server package name is one or two edits away from a known reference server package, the shape of a typosquat.",
    },
];

/// Every rule, ordered by id.
pub fn catalog() -> &'static [Rule] {
    CATALOG
}

/// Index of a rule id in [`catalog`].
pub fn index_of(id: &str) -> Option<usize> {
    CATALOG.iter().position(|r| r.id == id)
}

/// Rule by id.
pub fn get(id: &str) -> Option<&'static Rule> {
    CATALOG.iter().find(|r| r.id == id)
}

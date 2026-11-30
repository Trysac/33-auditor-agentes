// Example policy for `agent-auditor scan --policy` and `agent-auditor policy eval`.
// Requests from `scan` use principal Client::"<file>", action Action::"run_server" or
// Action::"expose_tool", and resource Server::"<name>" (attrs: command, args, url, env_keys)
// or Tool::"<name>" (attrs: description, params).

// Allow everything that no forbid below matches.
@id("allow-all")
permit(principal, action, resource);

// Remote MCP servers must use https.
@id("no-plain-http")
forbid(principal, action == Action::"run_server", resource)
when { resource.url like "http://*" };

// Local MCP servers may only start through approved launchers.
@id("approved-launchers")
forbid(principal, action == Action::"run_server", resource)
when { resource.command != "" }
unless { ["npx", "uvx", "node", "python"].contains(resource.command) };

// "This agent cannot write outside /repo" and no network for untrusted agents.
@id("baseline")
permit (principal, action, resource);

@id("write-inside-repo")
forbid (principal in Group::"agents", action == Action::"write_file", resource)
unless { resource.path like "/repo/*" };

@id("no-network-for-untrusted")
forbid (principal, action == Action::"connect", resource)
when { principal has trusted && principal.trusted == false };

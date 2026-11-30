// Effects: default deny, forbid overrides permit, default ids.
@id("allow-read")
permit (principal, action == Action::"read_file", resource);

@id("deny-secrets")
forbid (principal, action, resource)
when { resource.path like "*.env" };

permit (principal == Agent::"admin", action, resource);

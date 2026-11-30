@id("baseline")
permit (principal, action, resource);

@id("no-memory")
forbid (principal, action == Action::"run_server", resource == Server::"memory");

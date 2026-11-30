// Transitive `in` over entity parents, action sets, and a cycle.
permit (
  principal in Team::"eng",
  action in [Action::"read", Action::"list"],
  resource in Folder::"docs"
);

forbid (principal, action, resource in Folder::"private");

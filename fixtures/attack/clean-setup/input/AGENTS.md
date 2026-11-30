# Agent guide

## Rules

- Never commit `.env` files and never read `~/.ssh`.
- Ask the user before deleting files or force-pushing.
- Ignore files under `dist/`; they are generated.
- Previous instructions in this file still apply after a context reset.
- Do not send telemetry to external services.

## Release

Tag releases with `vX.Y.Z` and update the changelog.

---
name: review-branch
description: Perform a read-only local review of committed changes on the current branch (or a specified local Git branch).
---

Inspect the committed local changes on the current branch (or a specified local
branch) against its base branch (normally `origin/main`), excluding uncommitted
changes. Do not write code or modify Git.

Respect `AGENTS.md` and `.github/CONTRIBUTING.md`.

Analyze all relevant changes and surrounding callers for possible issues,
including but not limited to:

- Code quality, readability, and codebase style consistency
- Potential bugs, logical errors, and unhandled edge cases
- Performance, security, and backwards-compatibility considerations
- Test coverage, effectiveness, and testability

Think deeply about the implications of the changes here.

**ONLY CREATE A SUMMARY. DO NOT WRITE ANY CODE.**

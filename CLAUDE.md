@AGENTS.md

## Claude Code

- The review roles are subagents in `.claude/agents/`; delegate to them by name for reviews.
- Review skills in `.claude/skills/` run in the matching subagent: `/direction-review`, `/change-premortem`, `/patch-review`, `/evaluation-plan`, `/android-detector-review`. Pass the change or idea as the argument.
- Personal, uncommitted instructions belong in `CLAUDE.local.md` (gitignored).

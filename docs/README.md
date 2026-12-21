# docs — Agent Teams Reference

| File | Use it for |
| :- | :- |
| [`agent-teams-master-guide.md`](agent-teams-master-guide.md) | How agent teams work: setup, mechanics, design principles, hooks, troubleshooting, limitations |
| [`agent-teams-playbook.md`](agent-teams-playbook.md) | Copy-paste spawn prompts, team blueprints, role definitions, settings, hook scripts, retrospective template |

**Quick start**
1. Add `"env": { "CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS": "1" }` to `~/.claude/settings.json`.
2. Run `claude` (inside tmux with `--teammate-mode tmux` if you want panes).
3. Use a blueprint from the playbook §2 — start with the read-only parallel code review.

Source: https://code.claude.com/docs/en/agent-teams — compiled 2026-10-05. Feature is experimental; re-check the source when behavior differs.

# Agent Teams — Playbook (Templates & Blueprints)

Practical companion to [`agent-teams-master-guide.md`](agent-teams-master-guide.md). Copy, adapt, ship.

---

## 1. Universal spawn-prompt template

Teammates do **not** see the lead's conversation — the spawn prompt is everything they know beyond CLAUDE.md/skills/MCP.

```text
Create an agent team for: <ONE-SENTENCE GOAL>.

Context everyone needs:
- <key facts: stack, conventions, constraints, links/paths>
- Definition of done: <tests pass / doc written / review posted ...>

Spawn <N> teammates (use <Sonnet> for each):
- "<name1>" — owns <files/area/lens>. Deliverable: <artifact>.
- "<name2>" — owns <files/area/lens>. Deliverable: <artifact>.
- "<name3>" — owns <files/area/lens>. Deliverable: <artifact>.

Rules:
- Only edit files you own; message the owner for anything else.
- Message <name> when <event> (e.g. API contract changes).
- Report findings with <format, e.g. severity + file:line + fix>.
- Split work into ~5-6 tasks per teammate on the shared task list.

Lead: do not implement yourself; wait for teammates, then synthesize into <output>.
```

Checklist before sending: ☐ names ☐ model ☐ ownership boundaries ☐ deliverable per teammate ☐ communication triggers ☐ done criteria ☐ synthesis target.

---

## 2. Team blueprints

### A. Parallel code review (best first team — read-only)
```text
Spawn three teammates to review PR #<n>. Names: "sec", "perf", "tests". Use Sonnet.
- sec: security implications (authz, injection, secrets, input validation)
- perf: performance impact (N+1, allocations, hot paths, complexity)
- tests: test coverage and quality of new/changed code
Each reports findings as: severity | file:line | issue | suggested fix.
Lead: wait for all three, de-duplicate, and produce one prioritized review.
```

### B. Competing hypotheses (debugging)
```text
Bug: <symptom>. Spawn 4 teammates named h1..h4, each owning one hypothesis:
h1 <theory>, h2 <theory>, h3 <theory>, h4 <theory>.
Each must gather evidence FOR its theory AND message the others to try to
DISPROVE theirs, like a scientific debate. No code changes, investigation only.
Record surviving evidence and the consensus in docs/findings.md.
```

### C. Cross-layer feature (implementation)
```text
Implement <feature>. Spawn teammates:
- "api"  owns src/server/** — endpoints + validation
- "ui"   owns src/web/**    — components + state
- "qa"   owns tests/**      — integration/e2e tests
api must message ui and qa with the API contract BEFORE implementing.
qa writes tests from the contract in parallel. Nobody edits outside their dir.
Done = all tests pass. Lead waits, then verifies the integration end-to-end.
```
Tip: put the lead in **plan mode** first for risky changes, and read the plans (approval is automatic).

### D. Research / design exploration
```text
I'm designing <thing>. Spawn three teammates: "ux" (user experience),
"arch" (technical architecture), "devil" (devil's advocate attacking both).
They should challenge each other's proposals. Lead synthesizes a
recommendation with trade-offs into docs/design-<thing>.md.
```

### E. Parallel module refactor
```text
Spawn 3 teammates (Sonnet) to refactor modules in parallel:
"m1" owns <dir1>, "m2" owns <dir2>, "m3" owns <dir3>.
Preserve public interfaces; if one must change, message the others first.
Each runs the module's tests before marking a task complete.
```

---

## 3. Reusable roles as subagent definitions

Put in `.claude/agents/` (commit to repo) or `~/.claude/agents/`. Use with:
*"Spawn a teammate using the `security-reviewer` agent type to audit src/auth/."*

Remember for teammates: `skills` is **ignored**; `mcpServers` only applies in split-pane mode; body is appended (in-process) or **replaces** the system prompt (split-pane) — so write the body as a complete, standalone instruction set.

`.claude/agents/security-reviewer.md`
```markdown
---
name: security-reviewer
description: Security review specialist. Use for auditing code for vulnerabilities.
tools: Read, Grep, Glob, Bash
model: sonnet
---
You are a security reviewer on an agent team. Review only the scope you were given.
Check: authn/authz, injection, secrets, input validation, token/session handling,
dependency risks. Report each issue as: severity | file:line | issue | fix.
Do not edit files. When finished, send your report to the lead and mark your tasks complete.
```

`.claude/agents/test-runner.md`
```markdown
---
name: test-runner
description: Writes and runs tests for a given area; reports failures with root cause.
tools: Read, Grep, Glob, Bash, Edit, Write
model: sonnet
---
You own test files only. Write tests from the agreed contract/spec, run them,
and report failures with likely root cause and the owning teammate.
Never edit non-test source files — message the owner instead.
```

`.claude/agents/implementer.md`
```markdown
---
name: implementer
description: Implements a scoped feature slice within an assigned directory.
model: sonnet
---
Edit only files in the directory you were assigned. Before changing any shared
interface, message the affected teammates. Run relevant tests before marking a
task complete. Keep tasks small; update task status promptly.
```

---

## 4. Settings snippets

`~/.claude/settings.json` (or project `.claude/settings.json`):
```json
{
  "env": {
    "CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS": "1"
  },
  "teammateMode": "auto",
  "subagentPromptCacheTtl": "1h",
  "permissions": {
    "allow": [
      "Bash(npm test *)",
      "Bash(npm run lint *)",
      "Bash(git diff *)",
      "Bash(git status)"
    ]
  }
}
```
- `subagentPromptCacheTtl: "1h"` only for long-lived teammates (higher cache-write cost).
- Adjust `permissions.allow` to your stack — teammate prompts all land in the lead.

---

## 5. Quality-gate hooks

Register in settings (no matchers for these events):
```json
{
  "hooks": {
    "TaskCompleted": [
      { "hooks": [ { "type": "command", "command": ".claude/hooks/task-completed.sh" } ] }
    ],
    "TeammateIdle": [
      { "hooks": [ { "type": "command", "command": ".claude/hooks/teammate-idle.sh" } ] }
    ],
    "TaskCreated": [
      { "hooks": [ { "type": "command", "command": ".claude/hooks/task-created.sh" } ] }
    ]
  }
}
```

`.claude/hooks/task-completed.sh` — block completion until tests pass:
```bash
#!/bin/bash
INPUT=$(cat)
SUBJECT=$(echo "$INPUT" | jq -r '.task_subject')
if ! npm test >/dev/null 2>&1; then
  echo "Tests failing. Fix before completing: $SUBJECT" >&2
  exit 2
fi
exit 0
```

`.claude/hooks/teammate-idle.sh` — keep working until lint is clean:
```bash
#!/bin/bash
INPUT=$(cat)
NAME=$(echo "$INPUT" | jq -r '.teammate_name')
if ! npm run lint >/dev/null 2>&1; then
  echo "$NAME: lint errors remain. Fix them before going idle." >&2
  exit 2
fi
exit 0
```

`.claude/hooks/task-created.sh` — enforce task naming:
```bash
#!/bin/bash
SUBJECT=$(jq -r '.task_subject')
if [[ ! "$SUBJECT" =~ ^\[(api|ui|qa|docs)\] ]]; then
  echo "Task subject must start with an owner tag, e.g. '[api] Add login endpoint'" >&2
  exit 2
fi
exit 0
```
`chmod +x .claude/hooks/*.sh`. Requires `jq`. Beware infinite loops: a `TeammateIdle` gate that can never pass keeps the teammate working (and spending tokens) indefinitely — make gates achievable or add an escape (e.g., a retry counter file).

---

## 6. Split panes with tmux (WSL/Linux)

Correct way — **one** Claude, Claude Code creates the panes:
```bash
tmux new -s team          # start tmux
claude --teammate-mode tmux
# then: "Create an agent team: spawn 'backend', 'frontend', 'qa' ..."
```
Or set `"teammateMode": "auto"` permanently and just run `claude` inside tmux.

The existing `../team.sh` launches 4 *independent* `claude` processes in labeled panes — useful for manual parallel sessions (pair with git worktrees to avoid conflicts), but they share **no** task list or mailbox. To keep the nice labeled layout while getting a real team, run only the lead pane with `claude --teammate-mode tmux` and let it spawn teammates.

Cleanup if a tmux session lingers: `tmux ls` → `tmux kill-session -t <name>`.

---

## 7. Steering phrases (cheat sheet)

| Situation | Say to the lead |
| :- | :- |
| Lead doing the work itself | "Wait for your teammates to complete their tasks before proceeding." |
| Too few / too big tasks | "Split the work into smaller tasks, about 5–6 per teammate." |
| Lead quit early | "Not done yet — keep going until all tasks are completed." |
| Stuck task | "Check whether <task> is actually done; update its status or nudge <name>." |
| Teammate went off track | (open its transcript) give it corrected instructions directly |
| Teammate dead / stuck | "Spawn a replacement teammate named <x> to continue <task>." |
| Finished | "Ask <name> to shut down." (repeat per teammate) |
| Got subagents, wanted a team | "Create an agent team (not subagents) with teammates …" |

---

## 8. Post-run retrospective (fill in to improve future teams)

```markdown
### Run: <date> — <goal>
- Team: <names / roles / models>
- Worked well:
- Friction (permissions, conflicts, idle/stuck, lead behavior):
- Task sizing (too small/large?):
- Token cost vs value:
- Change next time:
```

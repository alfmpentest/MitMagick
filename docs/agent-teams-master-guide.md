# Agent Teams — Master Reference Guide

> Source: https://code.claude.com/docs/en/agent-teams (plus the linked `sub-agents`, `hooks`, and `costs` pages).
> Compiled 2026-10-05. Agent teams are **experimental**, so check the source page for changes before relying on version-specific details.

Companion files:
- [`agent-teams-playbook.md`](agent-teams-playbook.md): ready-to-use spawn prompts, team blueprints, agent definitions, and hook scripts.
- [`README.md`](README.md): index of this folder.

---

## 1. What an agent team is

An agent team is a set of Claude Code sessions working together:

| Component | Role |
| :- | :- |
| **Team lead** | The main session. It spawns teammates, creates tasks, coordinates the work, and combines the results. It stays the lead for the whole session. |
| **Teammates** | Separate, fully independent Claude Code instances. Each has its own context window. |
| **Task list** | A shared list of work items with states `pending` → `in progress` → `completed`, plus dependencies. |
| **Mailbox** | Messaging between agents. Messages are delivered automatically, so nobody needs to poll. |

Key facts:
- Teammates **talk to each other directly** by name. You can also talk to any teammate directly without going through the lead.
- A teammate loads the same project context as a normal session (CLAUDE.md, MCP servers, skills) **plus the lead's spawn prompt**. It does **not** get the lead's conversation history.
- When a teammate finishes, it automatically notifies the lead and includes its final answer. If its turn ends on an API error, it reports the failure and the error text.
- To reach everyone, the lead sends one message per teammate. There is no broadcast.

### Teams vs. subagents vs. other options

| | Subagents | Agent teams |
| :- | :- | :- |
| Context | Own window; result returns to the caller | Own window; fully independent |
| Communication | Return a result to the caller (subagents with a name can be messaged) | Teammates message each other directly |
| Coordination | The main agent manages everything | Teammates coordinate themselves through the shared task list and messages |
| Best for | Focused tasks where only the result matters | Work that needs discussion, challenge, and collaboration |
| Token cost | Lower | Higher: each teammate is a full Claude instance |

Lighter alternatives to check first:
- **Subagents**: quick, focused workers that report back.
- **Cross-session messaging**: passes findings between sessions you run yourself.
- **Git worktrees**: run several parallel sessions by hand, with no automatic coordination.

---

## 2. Decision: should this be a team?

Use a team when **parallel exploration adds real value** and **teammates can work independently**:

- ✅ **Research and review**: look at different aspects at once, then share and challenge findings.
- ✅ **New modules or features**: each teammate owns a separate piece.
- ✅ **Debugging with competing hypotheses**: test theories in parallel and try to disprove each other.
- ✅ **Cross-layer changes**: frontend, backend, and tests each have their own owner.

Avoid a team for:
- ❌ Sequential tasks or work with many dependencies
- ❌ Several agents editing the **same files**
- ❌ Routine tasks, where a single session is cheaper

Quick test: *"Would these workers benefit from talking to each other while they work?"* If not, use subagents. *"Can each one work without waiting on the others?"* If not, use a single session.

---

## 3. Setup

### Enable (required)

```json
// ~/.claude/settings.json  (or the project .claude/settings.json)
{
  "env": {
    "CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS": "1"
  }
}
```

You can also `export CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS=1` in your shell.

- Teams need an **interactive** session. With `-p` (headless) and in Agent SDK sessions, Claude never spawns teammates.
- **Side effect:** while teams are enabled, any subagent that Claude *names* launches as a teammate. Forks and calls that pass `isolation` on the call are the exceptions. Claude names subagents on its own, so teams can form even when you didn't ask for one. To turn this off, set the variable to `"0"`. The change applies right away and no restart is needed. Project, local, `--settings`, and managed settings take precedence over user settings.

### Display mode (`teammateMode`)

| Value | Behavior |
| :- | :- |
| `"in-process"` (default) | All teammates run inside your terminal and work in any terminal. |
| `"auto"` | Uses split panes when you're already inside tmux or in iTerm2 with `it2`; otherwise falls back to in-process. |
| `"tmux"` | Split panes; detects tmux or iTerm2 automatically. |
| `"iterm2"` | iTerm2 native panes. Needs the [`it2` CLI](https://github.com/mkusaka/it2) and *Settings → General → Magic → Enable Python API*. |

```json
{ "teammateMode": "auto" }
```

For a single session: `claude --teammate-mode auto` (an experimental flag that isn't listed in `--help`).

Split panes **don't work** in the VS Code integrated terminal, Windows Terminal, or Ghostty. On WSL, run Claude **inside tmux** (`tmux new -s work`, then `claude`) with `teammateMode` set to `"auto"` or `"tmux"`, and the lead creates the panes itself.

> **Note on `team.sh` in this repo:** that script opens 4 tmux panes and runs a separate, **independent** `claude` in each one. Those are 4 unrelated sessions with no shared task list or mailbox, so they don't form an agent team. To get a real team in panes, start **one** `claude` inside tmux with `teammateMode: "tmux"` and ask it to spawn the teammates (for example backend, frontend, and QA). Claude Code creates and manages the panes. See playbook §6.

### In-process controls

| Key | Action |
| :- | :- |
| ↑ / ↓ | Select a teammate in the agent panel (below the prompt) |
| Enter | Open its transcript and message it |
| Esc | Clear the selection. While viewing a teammate, Esc interrupts its current turn. |
| `x` | Stop the selected teammate |
| Ctrl+T | Toggle the task list |

While you're viewing a teammate, plain text and skills go to **that teammate**. Built-in commands go to the **lead**: `/compact`, `/clear`, and `/rewind` ask for confirmation first, and `/model` and `/fast` are blocked. A teammate's model and fast mode are fixed when it spawns.

Panel behavior: once every agent is idle, idle rows hide after 30 seconds. Hidden teammates are still running and you can still message them. When more than 3 teammates are idle, the extra rows collapse into an `N idle agents` row; press Enter to expand it.

### Reduce friction before spawning

- **Pre-approve common permissions** (test runner, linter, build) in `permissions.allow`. All teammate permission prompts bubble up to the lead.
- Install tmux or `it2` if you want panes.

---

## 4. How the mechanics work (what you need to design around)

### Spawning
- Claude spawns a teammate by calling the Agent tool with a `name`. Claude Code doesn't ask you to confirm.
- **Give names in your prompt** ("call them `api`, `ui`, `qa`") so you can refer to them predictably later.
- **One team per session.** No nested teams: teammates can't spawn teammates. The lead can't be changed.
- An in-process teammate's own subagents run **in the foreground** only. `background: true` definitions error out, and `run_in_background` either fails or runs in the foreground.

### Model selection (first rule that applies wins)
1. The model named in the spawn prompt for that teammate
2. The `model` from the subagent definition, if one was used (`inherit` means the lead's model)
3. `CLAUDE_CODE_SUBAGENT_MODEL`, if it's set to something other than `inherit`
4. The lead's current model

`CLAUDE_CODE_SUBAGENT_MODEL_FORCE=1` skips rules 1 and 2. `teammateDefaultModel` was **removed** in v2.1.234, so name the model in the prompt instead. Models blocked by `availableModels` fall back to a permitted model or to the lead's model. Teammates inherit the lead's **effort** level.

### Permissions
- Teammates start in the lead's permission mode, **except `dontAsk`**, which they don't inherit. `--dangerously-skip-permissions` passes down to all teammates.
- You can't set per-teammate modes at spawn time; you can change them afterwards.
- Permission prompts show up **in the lead session**.
- **Plan approval is automatic:** if the lead is in plan mode when it spawns a teammate, the teammate works read-only until its plan is ready. The lead session then approves the plan **automatically, without reviewing it**. Edits after that still go through normal permission prompts.
- Messages between agents are marked as coming from another Claude session, not from you. A teammate can't approve or consent on your behalf, and can't pass a denied action to another teammate to get around it. In auto mode, the classifier checks every message between agents and blocks unsafe ones.

### Task list
- The lead creates tasks. Either the **lead assigns** them, or teammates **self-claim** the next unassigned, unblocked task.
- Claiming uses file locks, so there are no race conditions. Completing a task automatically unblocks the tasks that depend on it.
- Agents without the Task tools coordinate through messages instead.

### Storage
| Item | Path | Lifetime |
| :- | :- | :- |
| Team config | `~/.claude/teams/{team}/config.json` | Deleted when the session ends. **Never edit by hand or write in advance**, because it's overwritten at runtime. |
| Mailboxes | `~/.claude/teams/{team}/inboxes/{agent}.json` | Same as above |
| Task list | `~/.claude/tasks/{team}/` | Kept (survives resume); cleaned up by `cleanupPeriodDays` |

- The team name is `session-<first 8 chars of the session ID>`.
- `config.json` has a `members` array (name, agent ID, agent type; the lead is `team-lead`). Teammates can read it to find each other.
- There is **no project-level team config**. A file like `.claude/teams/teams.json` in the repo is ignored. Reusable roles go in **subagent definitions**.

### Subagent definitions as teammate roles

Define a role once in `.claude/agents/<name>.md` (project) or `~/.claude/agents/` (user), then: *"Spawn a teammate using the `security-reviewer` agent type to …"*.

| Definition field | How it applies to a teammate |
| :- | :- |
| `tools` | Limits the teammate's tools. In-process teammates also always get `SendMessage` and the Task tools. |
| `model` | Used when the spawn prompt doesn't name a model |
| `disallowedTools` | In-process only. It can't remove `SendMessage` or the Task tools. |
| `effort` | In-process only |
| Body | In-process: **appended** to the default system prompt. Split-pane: **replaces** the default system prompt. |
| `skills` | **Not applied.** Teammates load skills from project and user settings. |
| `mcpServers` | Split-pane only. In-process teammates use project and user MCP servers. |

If an in-process teammate has stopped and gets a message, Claude Code restarts it with its saved conversation. Definitions from `.claude/agents/` are re-applied **only if that folder is trusted**.

### Token cost and caching
- Cost grows **linearly** with the number of active teammates and how long each one runs.
- In-process teammates use a **5-minute** prompt cache by default. Set `"subagentPromptCacheTtl": "1h"` for long-running teammates; 1-hour cache writes cost more.
- Cost tips: use **Sonnet for teammates**, keep teams small, keep spawn prompts focused, and **shut teammates down** when they're done.

---

## 5. Design principles for effective teams

1. **Partition by ownership, not by step.** Give each teammate a separate set of files, a layer, or a point of view. Two teammates editing the same file overwrite each other.
2. **Give each teammate a distinct point of view.** For review and research, give each one a different focus (security, performance, tests) so they don't cover the same ground.
3. **Make disagreement part of the design.** For unclear problems, ask teammates to *try to disprove each other's* theories. Investigating one theory at a time biases you toward the first theory you look at.
4. **Size the team: start with 3–5 teammates.** Three focused teammates usually beat five scattered ones. For 15 independent tasks, 3 teammates is a good start.
5. **Size the tasks: aim for 5–6 tasks per teammate.** Each task should be a self-contained unit with a clear result (a function, a test file, a review). Tasks that are too small cost more in coordination than they save; tasks that are too large run too long without check-ins.
6. **Write complete spawn prompts.** Teammates don't see the lead's conversation. Include the goal, scope and paths, constraints, relevant facts (such as "JWT in httpOnly cookies"), the expected output format, and **who to message when finished**.
7. **Name everything.** Name teammates in the prompt, and keep role definitions in `.claude/agents/`.
8. **Define "done" and enforce it with hooks** (§6).
9. **Pick the model per role.** Use Sonnet for most teammates and reserve stronger models for the lead or for hard reasoning roles.
10. **Plan risky work first.** Put the lead in plan mode before spawning teammates for architectural or risky changes. Plan approval is automatic, so if you want a human gate, **read the plans yourself**.
11. **Start with read-only work.** For a new kind of team, begin with review, research, or investigation before running implementation in parallel.
12. **Monitor and steer.** Check in, redirect, and combine results as they arrive. Teams left alone too long waste effort.

---

## 6. Quality gates with hooks

| Hook | Fires when | Exit 2 means | Other control |
| :- | :- | :- | :- |
| `TeammateIdle` | A teammate is about to go idle | stderr is sent to the teammate, which **keeps working** | `{"continue": false, "stopReason": "…"}` stops the teammate |
| `TaskCreated` | A task is being created with `TaskCreate` | Creation is **blocked**, the task is deleted, and stderr is returned as an error | `{"decision":"block","reason":"…"}`; `continue:false` is ignored |
| `TaskCompleted` | A task is being marked complete, or a teammate ends its turn with tasks still in progress | Completion is **blocked** and stderr is sent back to the model | `continue:false` stops the teammate only if the event came from the end of its turn |

- None of these hooks support matchers; they fire every time.
- Input includes `teammate_name`, plus `task_id`, `task_subject`, and `task_description` for task events. `team_name` is deprecated.
- Typical gates: tests or lint pass before `TaskCompleted`; build output exists before `TeammateIdle`; task subjects follow a naming rule before `TaskCreated`.

Ready-made scripts are in the playbook, §5.

---

## 7. Operating a team (lifecycle)

1. **Enable** the flag, choose a display mode, and pre-approve common permissions.
2. **Optional:** put the lead in plan mode for risky work.
3. **Spawn** with a prompt that gives roles, names, model, ownership boundaries, deliverables, and a communication pattern.
4. **Check the task breakdown** (Ctrl+T). If there are too few tasks, ask the lead to split the work into smaller pieces.
5. **Monitor:** open transcripts, redirect teammates, and answer permission prompts in the lead.
6. **Keep the lead from doing the work:** *"Wait for your teammates to complete their tasks before proceeding."*
7. **Combine:** the lead merges results, whether a findings doc, a review summary, or integrated code.
8. **Shut down:** *"Ask the `<name>` teammate to shut down."* The teammate can accept or refuse with a reason. Shutdown waits for the current tool call to finish.
9. **Cleanup** happens automatically when the session ends. Orphaned tmux sessions are the exception: `tmux ls`, then `tmux kill-session -t <name>`.

---

## 8. Troubleshooting

| Symptom | Fix |
| :- | :- |
| No teammates appear | Look in the agent panel (↑/↓). Hidden idle rows are still alive; message them by name. The task may be too simple for a team. For panes, check `which tmux` or `it2` and the Python API setting. |
| Claude used subagents instead of a team | The panel looks the same for both. Ask again and **explicitly request an agent team**. |
| Teams form when you didn't want them | Set `CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS` to `"0"` (it applies immediately). Check project, local, and managed settings, which take precedence. |
| Too many permission prompts | Pre-approve operations in `permissions.allow` before spawning. |
| A teammate stopped after an error | Open its transcript and either give it new instructions or spawn a replacement. A message also makes a teammate retry a failed API call right away. |
| The lead stopped before the work was done | Tell it to keep going. |
| A task is stuck in progress and blocking others | Check whether the work is actually done, then update the status or have the lead nudge the teammate. |
| The lead messages teammates that no longer exist (after `/resume` or `/rewind`) | In-process teammates aren't restored. Tell the lead to spawn new ones. |
| Errors writing to the mailbox | Disk full or directory not writable. See the `errors#failed-to-write-to-a-teammate-inbox` docs page. |
| Teammate restarted without its role | The `.claude/agents/` folder isn't trusted. Trust that exact folder; trusting a parent folder isn't enough. |

---

## 9. Limitations checklist

- [ ] Experimental and off by default
- [ ] `/resume` and `/rewind` don't restore in-process teammates
- [ ] Task status can lag and block dependent tasks
- [ ] Shutdown can be slow
- [ ] One team per session; you can't share a team across sessions
- [ ] No nested teams, and you can't change the lead
- [ ] No background subagents from in-process teammates
- [ ] Permission mode can't be set per teammate at spawn time
- [ ] Split panes need tmux or iTerm2 (not VS Code terminal, Windows Terminal, or Ghostty)
- [ ] Interactive sessions only (no `-p` or SDK)
- [ ] Plan approvals are granted automatically, so review plans yourself if they matter

---

## 10. Version notes (from the source docs)

| Version | Change |
| :- | :- |
| v2.1.186 | Split-pane teammates inherit the lead's effort level |
| v2.1.207 | A malformed mailbox entry is dropped instead of blocking delivery |
| v2.1.234 | `teammateDefaultModel` removed |
| v2.1.251 | Model order changed: the spawn prompt and the definition now come before `CLAUDE_CODE_SUBAGENT_MODEL` |
| v2.1.257 | `CLAUDE_CODE_SUBAGENT_MODEL_FORCE=1` |
| v2.1.281 | Split-pane teammates respect `--setting-sources` |

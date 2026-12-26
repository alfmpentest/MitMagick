# MitMagick — rules for Claude

## Git: publishing workflow

All work happens in the working tree **without any git action** until the user
says it is ready to publish. Never commit, branch, push or merge before that.

### 1. Code
Make every edit the user asks for. No branch, no commit, no push.

### 2. Ask for the publish details (questionnaire)
When the user says the work is ready to publish, first collect everything you
need with the **AskUserQuestion** tool (the questionnaire the user answers with
the arrow keys and Enter). Never ask these in plain text. Ask at least:

- **Version number**: offer the next patch / minor / major after the latest
  `vX.Y.Z` in `git log` (e.g. `v1.0.1`, `v1.1.0`, `v2.0.0`), recommended one
  first; the user can type another through "Other".
- **Commit message content**: new features only / fixes only / both.
- Anything else the publish needs that you cannot work out yourself.

Then show the commit message you will use and go on.

### 3. Create the branch
Create ONE new branch for the whole publish, named with an **increasing number
only**: `1`, `2`, `3`, …. The next number is 1 + the highest number already used,
found in:

- local and remote branch names (`git branch -a`), and
- merge commits on `main` (`git log main --merges --oneline`, "Merge branch 'N'").

Before committing, update the version in the code:

- Set `APP_VERSION` in `mitmagick/dialogs.py` to the chosen version (no `v`).
- Add the version to `CHANGELOG` in the same file: one line per new feature /
  fix, the same items as the commit message.
- Run `tests/test_version.py`, `tests/test_changelog_tab.py` and
  `tests/test_about_tab.py`, and update any test that pins the old version
  number (`test_about_tab.py` has a `VERSION = 'vX.Y.Z'` constant near the top).

Create it from `main` with all the pending edits (including the version
update), then commit them there.

### 4. Commit message
Format: `vX.Y.Z: <summary>`, then one line per item, nothing else:

```
v1.1.0: <one-line summary>

Features:
- <new feature>

Fixes:
- <fix>
```

- Include only the sections the user picked (features, fixes or both).
- List only what is **new** in this publish: no refactors, tests, docs, file
  lists or process notes, and **no Co-Authored-By or other trailer lines**.

### 5. Push, merge, clean up
1. Push the branch: `git push -u origin <N>`.
2. Merge it into `main`: `git checkout main`, `git pull`, then
   `git merge --no-ff <N>` (the merge commit records the branch number).
3. If the merge has conflicts, resolve them, run the tests that cover the
   conflicted files, and finish the merge. If a conflict cannot be resolved
   safely, stop and ask the user.
4. Push `main`: `git push origin main`.
5. Only after the merge and push succeed, delete the branch locally and on
   the remote: `git branch -d <N>`, `git push origin --delete <N>`.

Report the version, the branch number, and the merge result to the user.

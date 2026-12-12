# Releasing v0.1.0 and v0.1.1

Prepared in TASK-032 and ordered in TASK-033 (Phase 4, criteria P4-C1, P4-C2, P4-C3 of
[`ROADMAP.md`](ROADMAP.md)). Every step here is **owner-run**: agents never push, tag,
change repository settings or run Docker. Do them in order. There is no further task:
record each result in the GitHub release's notes (section 3, step 3; edit the release to
add the later steps).

The gate procedure of Phase 3R (smoke, gitleaks, `.mailmap`, the private repository, the
push from Windows PowerShell) is in [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md); this
page adds what the release itself needs.

Already done before this checklist: the real-model run (P4-B3, P4-B2) on `1449cf4`,
owner-run on 2026-12-12 following [`DEMO.md`](DEMO.md), "Real-model run (TASK-032)",
R1–R6. Its `~/p4-b3-run.jsonl` is recorded unchanged in
[`evidence/2026-12-12_P4-B3_real_model_run.jsonl`](evidence/2026-12-12_P4-B3_real_model_run.jsonl),
with the note [`evidence/2026-12-12_P4-B3_real_model_run.md`](evidence/2026-12-12_P4-B3_real_model_run.md).
The key was removed from `.env.demo` and revoked in the Console.

## 1. Branch protection for `main` (P4-C2)

**Done** (owner, 2026-12-12; post-release review PR-02). The repository was made public
on 2026-12-12, and two GitHub rulesets are active:

- **`main`** (ruleset id 29362853), target the default branch: **Restrict deletions**,
  **Require linear history**, **Block force pushes**, **Require status checks to pass**
  with the four CI jobs (`make verify (unit, ruff, mypy)`, `integration suite (docker
  compose, PostgreSQL)`, `two-process smoke (gateway -> executor over TCP)`, `secret
  scan (gitleaks, full history)`); bypass list empty.
- **`release-tags`**, target the tags `v*`: restrict updates, restrict deletions, block
  force pushes.

The first protected push accepted: `9ab7f6b..6bd32f6`, after CI run #30 was green on
`6bd32f6` (pushed first to the branch `ci-check`).

**The owner's push flow is now two steps** (from Windows PowerShell, no tokens in WSL):

```powershell
git push origin HEAD:refs/heads/ci-check
# wait for CI on that commit: all four checks green
git push origin main
```

A push to `main` of a commit whose checks have not passed is refused by design.

How the protection was set up, kept for reference. GitHub offers branch protection on a
**private** repository only on paid plans (Pro, Team, Enterprise); on a public
repository it is free. This repository was private on a free plan, so P4-C2 came after
it was made public (section 3, steps 5 and 6); until then the "Alternative control"
below applied.

In the browser, on the repository: **Settings → Branches → Add classic branch protection
rule** (or **Add rule** under "Branch protection rules"):

1. **Branch name pattern:** `main`.
2. Check **Require status checks to pass before merging**, and **Require branches to be up
   to date before merging**. In the search box, add the four CI checks, by job name
   exactly as `.github/workflows/ci.yml` names them (a check appears in the search only
   after it has run once on the repository):
   - `make verify (unit, ruff, mypy)`
   - `integration suite (docker compose, PostgreSQL)`
   - `two-process smoke (gateway -> executor over TCP)`
   - `secret scan (gitleaks, full history)`
3. Check **Require linear history**.
4. Check **Do not allow bypassing the above settings** (administrators included).
5. Under "Rules applied to everyone including administrators", leave
   **Allow force pushes** and **Allow deletions** unchecked.
6. Leave every other option as it is (no "Require a pull request before merging": the
   owner works alone and pushes from PowerShell). **Create**.

Or, the same as a **ruleset**: **Settings → Rules → Rulesets → New ruleset → New branch
ruleset** → name `main` → **Enforcement status: Active** → bypass list empty → **Target
branches → Add target → Include default branch** → check **Restrict deletions**,
**Require linear history**, **Require status checks to pass** (add the four checks
above; check "Require branches to be up to date before merging") and **Block force
pushes** → **Create**. Use one of the two, not both.

With required status checks, GitHub refuses a direct push to `main` of a commit whose
checks have not passed. The flow becomes: push the commit to a branch first (CI runs on
every push), wait for the four checks to be green, then push the same commit to `main`
(a fast-forward):

```powershell
git push origin HEAD:refs/heads/release-candidate
# wait for CI on that commit: all four checks green
git push origin HEAD:main
```

Record (in the release notes): the text of the rule's summary, the date, and the first
push that the rule accepted.

**Alternative control** (historical: it applied until 2026-12-12), while the repository
was private on a plan without branch protection (P4-C2: "otherwise, document the owner's alternative control"): the owner
pushes to `main` only from PowerShell, never uses `--force`, never deletes `main`, tags
only a commit whose four checks are green, and records each push's CI run id in the
release notes. Making the repository public (section 3, step 5) makes real branch
protection available; set it up then (step 6).

## 2. Actions pinned to full commit SHAs (P4-C3; TASK-033)

Every `uses:` in `.github/workflows/` is `owner/repo@<40 hex>  # vX.Y.Z`
(`tests/unit/test_ci_workflow.py` checks the form and the exact SHAs). The owner looked
them up on 2026-12-12 with these read-only commands, on the host:

```sh
git ls-remote https://github.com/actions/checkout 'refs/tags/v4*'
git ls-remote https://github.com/actions/setup-python 'refs/tags/v5*'
git ls-remote https://github.com/astral-sh/setup-uv 'refs/tags/v6*'
git ls-remote https://github.com/actions/upload-artifact 'refs/tags/v4*'
```

Each prints `<sha>\trefs/tags/<tag>` lines. The pin is the **highest full version** tag
(`v4.4.0`, not the moving `v4`). For an annotated tag there are two lines, the tag object
and `refs/tags/<tag>^{}`, and the commit to pin is the one on the `^{}` line. All four
tags were lightweight (no `^{}` line):

| Action | Tag | Commit SHA |
|---|---|---|
| `actions/checkout` | `v4.4.0` | `11d5960a326750d5838078e36cf38b85af677262` |
| `actions/setup-python` | `v5.6.0` | `a26af69be951a213d495a4c3e4e4022e16d87065` |
| `astral-sh/setup-uv` | `v6.8.0` | `d0cc045d04ccac9d8b7881df0226f9e82c39688e` |
| `actions/upload-artifact` | `v4.6.2` | `ea165f8d65b6e75b540449e92b4886f43607fa02` |

The SHAs were transcribed from the owner's screen. A wrong character fails CI with
"action not found", so **CI green on the TASK-033 commit is the check** (section 3,
step 1).

### Reviewing Dependabot's pull requests

`.github/dependabot.yml` (github-actions and uv, weekly) is unchanged. For a SHA-pinned
action, Dependabot proposes the new release's commit:
it updates the SHA and the `# vX.Y.Z` comment together. The owner reviews its pull requests **one at a time**,
never batched:

1. Take the oldest open Dependabot PR. Leave the others alone.
2. Wait for **CI green** on it: all four checks.
3. Read the **release notes** of the update (linked in the PR body): for an action, every
   version between the pinned one and the new one, with attention to a new major (a new
   Node runtime, changed inputs); for `uv.lock`, the package's changelog. For an action,
   check that the new SHA is the one `git ls-remote` shows for the new tag (above).
4. **Merge** it (rebase or squash, keeping the history linear), then let Dependabot
   rebase the next PR on the new `main` before taking it.

If CI fails or the notes show a breaking change, close the PR with a comment, or leave
it open and record why. A `test_ci_workflow.py` failure on a Dependabot PR is expected
when it changes a pin: the test's `EXPECTED_PINS` must be updated in the same PR (a
commit on the PR branch), with the SHA checked as in step 3.

### Pull requests superseded by the pins

The Dependabot PRs opened before TASK-033 (#1–#4, the Node.js 20 deprecation updates of
the actions, `docs/STATUS.md`) were written against the major-tag lines. The pins
conflict with them or supersede them. They are handled in section 3, step 7, not before
the release.

## 3. The v0.1.0 checklist

A private repository on a free plan: commit and check first, tag and release while
private, check the published identity, then make the repository public and protect
`main`.

1. **Commit, gitleaks, push, CI green on that SHA (P4-C1).**
   - Commit TASK-033 (this commit becomes the tag target). It records the real-model run
     evidence (`p4-b3-run.jsonl` unchanged plus its note), the SHA pins and their test,
     the license metadata, the dated CHANGELOG and the bookkeeping.
   - On the host, gitleaks in `gitleaks git` mode with `.gitleaks.toml`, exactly as in
     [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md) §3, on that commit's full history:
     `no leaks found`, `exit=0`.
   - The owner build check, on the same commit: `ag-check test 033` (an image build with
     `--no-editable`, then the integration suite).
   - Push from Windows PowerShell (no tokens in WSL): `git push origin main`.
   - **CI green** on that SHA: all four jobs. Record the run id. If any job fails with
     "action not found", a pinned SHA was mistyped. Correct it from `git ls-remote` in a
     new commit, and repeat this step on the new commit: it becomes the tag target. Never
     tag a commit whose CI is not green.

   P4-C1 is then closed by the owner (CI green on the publishable SHA plus the gitleaks
   result). It is recorded in the release notes (step 3), with no further task.
2. **The annotated tag `v0.1.0`** on that SHA, on Linux (WSL):

   ```sh
   git status --porcelain              # must print nothing
   git log -1 --format='%H %s'         # the commit of step 1
   git tag -a v0.1.0 -m "AgentGuard v0.1.0"
   git show --no-patch v0.1.0
   ```

   then pushed from Windows PowerShell (no tokens in WSL):

   ```powershell
   git push origin v0.1.0
   ```

3. **The GitHub release** from the tag: on the repository, **Releases → Draft a new
   release** → tag `v0.1.0` → title `v0.1.0` → the text of the `0.1.0 (2026-12-12)` entry
   of [`CHANGELOG.md`](../CHANGELOG.md) → **Publish release**. No binaries attached. Add
   a short "Release record" at the end of the notes: the tagged SHA, the CI run id, the
   gitleaks result (version, commits scanned, `no leaks found`) and `ag-check test 033`'s
   count (P4-C1). Edit the release later to add steps 4–7.
4. **Every author, committer and tagger email is a `noreply` address**, before going
   public. A public repository publishes the raw commits, so `.mailmap` cannot hide an
   address. Read-only:

   ```sh
   git log --format='%ae %ce' | sort -u
   git for-each-ref --format='%(taggeremail)' refs/tags/v0.1.0
   git check-mailmap "Miquel Moreno <TU_ID+TU_USUARIO@users.noreply.github.com>"
   ```

   Every address printed must end in `@users.noreply.github.com`. Check the same of
   `.mailmap`: it is public too, so any address in it is published. If anything shows a
   personal address, **stop** here: the repository stays private. Changing `.mailmap`
   cannot remove an address from the commits; a history rewrite (which also moves the
   tag) is a separate, explicit decision. The check is read-only, so running it before
   step 2 as well costs nothing.
5. **Make the repository public.** First:
   - **Visibility check:** Settings → General shows the repository private, and no fork,
     collaborator, deploy key or secret was added.
   - **Private vulnerability reporting** on: Settings → Code security → Private
     vulnerability reporting → Enable ([`SECURITY.md`](../SECURITY.md) points there).

   Then Settings → General → Danger Zone → **Change visibility → Make public**.
6. **Branch protection or a ruleset on `main` (P4-C2)**, now free on the public
   repository: exactly the steps of section 1. Record the rule's summary, the date and
   the first push it accepted in the release notes. P4-C2 is then closed by the owner.
7. **Close or rebase the superseded Dependabot PRs** (section 2). For each PR opened
   before TASK-033, one at a time:
   - if it updates an action to a version the pins already reach or pass, close it with
     the comment "superseded by the SHA pins of TASK-033";
   - if it proposes a newer version than the pin, comment `@dependabot rebase`.
     Dependabot regenerates it against the pinned line (SHA and comment), and it is then
     reviewed like any other (section 2).

   PRs for `uv` are not affected by the pins: review them as in section 2.

### The v0.1.1 checklist (TASK-035)

v0.1.1 carries the corrections of the post-release review (PR-01, PR-03 to PR-06,
PR-08; `CHANGELOG.md` "0.1.1"). Owner-run, in this order:

1. Before the commit: `uv lock --check --offline` passes (the project's own version line
   of `uv.lock` is `0.1.1`; if not, `uv lock`, which changes only that line) and
   `make verify`; the
   integration suite (`make verify-integration`, it includes the new test I5) and
   `bash scripts/regression-proof --old 6bd32f6 --file
   tests/regressions/test_post_release_reproductions.py` (every test FAIL@`6bd32f6`,
   PASS@HEAD).
2. Commit TASK-035; the CHANGELOG heading becomes `0.1.1 (<date>)` in the same commit or
   in the release commit (and `tests/unit/test_release_files.py` with it).
3. gitleaks on the host in `gitleaks git` mode with `.gitleaks.toml`, on the full
   history: `no leaks found`, `exit=0`.
4. The two-step push (section 1): `git push origin HEAD:refs/heads/ci-check`, CI green on
   that SHA (all four jobs; record the run id), then `git push origin main`.
5. The annotated tag on that SHA, `git tag -a v0.1.1 -m "AgentGuard v0.1.1"`, pushed with
   `git push origin v0.1.1` (the `release-tags` ruleset protects it once pushed).
6. The GitHub release from the tag, with release notes in English and in Spanish (the
   `0.1.1` entry of `CHANGELOG.md` and its translation), and the release record: the
   tagged SHA, the CI run id, the gitleaks result.

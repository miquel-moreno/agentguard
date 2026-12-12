# Releasing v0.1.0

Prepared in TASK-032 (Phase 4, criteria P4-C1, P4-C2, P4-C3 of
[`ROADMAP.md`](ROADMAP.md)). Every step here is **owner-run**: agents never push, tag,
change repository settings or run Docker. Do them in order; record each result in the
TASK-033 report and, for gates, in [`evidence/`](evidence/).

The gate procedure of Phase 3R (smoke, gitleaks, `.mailmap`, the private repository, the
push from Windows PowerShell) is in [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md); this
page adds what the release itself needs.

## 1. Branch protection for `main` (P4-C2)

GitHub offers branch protection on a **private** repository only on paid plans (Pro,
Team, Enterprise); on a public repository it is free. If the plan does not allow it, see
"Alternative control" below.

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

With required status checks, GitHub refuses a direct push to `main` of a commit whose
checks have not passed. The flow becomes: push the commit to a branch first (CI runs on
every push), wait for the four checks to be green, then push the same commit to `main`
(a fast-forward):

```powershell
git push origin HEAD:refs/heads/release-candidate
# wait for CI on that commit: all four checks green
git push origin HEAD:main
```

Record (TASK-033): a screenshot or the text of the rule's summary, the date, and the
first push that the rule accepted.

**Alternative control**, if the plan does not allow branch protection on a private
repository (P4-C2: "otherwise, document the owner's alternative control"): the owner
pushes to `main` only a commit whose four checks are green on a branch (the flow above,
by discipline), never uses `--force`, never deletes `main`, and records each push's CI
run id in the task report. Making the repository public (section 3, step 8) makes real
branch protection available; set it up then.

## 2. Pin the actions to full commit SHAs (P4-C3; deferred to TASK-033)

The workflow still uses major tags (`@v4`, `@v5`, `@v6`): the sandbox of TASK-032 had no
network to GitHub, so the SHAs could not be looked up and verified there. TASK-033 pins
them, with a unit test that every `uses:` is `owner/repo@<40 hex>  # vX.Y.Z`. The lookup
is read-only; run it on the host:

```sh
git ls-remote https://github.com/actions/checkout 'refs/tags/v4*'
git ls-remote https://github.com/actions/setup-python 'refs/tags/v5*'
git ls-remote https://github.com/astral-sh/setup-uv 'refs/tags/v6*'
git ls-remote https://github.com/actions/upload-artifact 'refs/tags/v4*'
```

Each prints `<sha>\trefs/tags/<tag>` lines. Take the **highest full version** tag
(`v4.2.2`, not the moving `v4`). For an annotated tag there are two lines: the tag object
and `refs/tags/<tag>^{}`; the commit to pin is the one on the `^{}` line. Cross-check
each SHA on the action's GitHub release page (the release must list the same commit), and
record the table (action, version, SHA) in the TASK-033 report. Dependabot
(`.github/dependabot.yml`, github-actions and uv, weekly) keeps proposing updates; review
them **one update at a time**, never batched.

## 3. The v0.1.0 checklist

1. **Real-model run evidence (P4-B3).** [`DEMO.md`](DEMO.md), "Real-model run (TASK-032)",
   steps R1-R6: `~/p4-b3-run.jsonl` with exit 0 (or 4 with every TIMEOUT explained),
   recorded in `docs/evidence/` (the JSONL unchanged plus a note), the key removed from
   `.env.demo` and revoked in the Console.
2. **TASK-033 committed**: the evidence, the SHA pins and their test (section 2), the
   ROADMAP and STATUS updates, the TASK-032 commit recorded.
3. **CI green** on that commit: all four jobs (record the run id).
4. **gitleaks on the full history**, on the host, `gitleaks git` mode with
   `.gitleaks.toml` exactly as in [`RELEASE_CHECKLIST.md`](RELEASE_CHECKLIST.md) §3:
   `no leaks found`, `exit=0`, on the commit to be tagged (P4-C1 with step 3).
5. **Branch protection** (section 1), or the recorded alternative control.
6. **The tag**, annotated, on Linux (WSL), on the commit of steps 3-4:

   ```sh
   git status --porcelain              # must print nothing
   git log -1 --format='%H %s'         # the commit of steps 3-4
   git tag -a v0.1.0 -m "AgentGuard v0.1.0"
   git show --no-patch v0.1.0
   ```

   then pushed from Windows PowerShell (no tokens in WSL):

   ```powershell
   git push origin v0.1.0
   ```

7. **The GitHub release**: on the repository, **Releases → Draft a new release** → tag
   `v0.1.0` → title `v0.1.0` → the text of the `0.1.0` entry of
   [`CHANGELOG.md`](../CHANGELOG.md) (change its heading to `0.1.0 (YYYY-MM-DD)` in the
   TASK-033 commit first) → **Publish release**. No binaries attached.
8. **Optional: make the repository public.** Only after all of:
   - **Visibility check**: Settings → General shows the repository private, and no fork,
     collaborator, deploy key or secret was added.
   - **gitleaks again** on the exact history to be published (step 4); exit 0.
   - **The email in the history**: `.mailmap` and every commit author must show only a
     GitHub `users.noreply.github.com` address, never a personal one, because a public
     repository publishes both:

     ```sh
     git log --format='%aE%n%cE' | sort -u
     git check-mailmap "Miquel Moreno <TU_ID+TU_USUARIO@users.noreply.github.com>"
     ```

     If either prints a personal address, **stop**: changing `.mailmap` hides it from
     `git log` but the file itself is public, and the commits keep their own author;
     decide on that first (it may need a history rewrite, a separate explicit decision).
   - **Private vulnerability reporting** on: Settings → Code security → Private
     vulnerability reporting → Enable ([`SECURITY.md`](../SECURITY.md) points there).

   Then Settings → General → Danger Zone → **Change visibility → Make public**, and set
   up branch protection (section 1) if the plan did not allow it before.

# Release checklist — gate C8 (owner steps)

Updated: 2026-12-09 (TASK-021; external audit 2026-12-08, §8 gate C8 and "Evidencias que
debe entregar el Tech Lead"; TASK-023: the second external review's proofs, section 9).

**sudo and redirected output.** sudo's `use_pty` stops a job whose output is redirected
(`> file`, `| tee`): it hangs instead of running. Never redirect a command that calls
`sudo docker`. Either run it directly in the terminal (the scripts' `--evidence FILE`
writes the lines for you), or capture the whole terminal session with `script`, which
gives the command a real terminal and keeps its exit code (`-e`):

```sh
script -q -e -c "COMMAND" FILE
```

Gate C8 needs evidence that only the owner can produce: a run on the host, a private
GitHub repository, a push and a green CI run. Every step below is **owner-run** (agents
never run Docker, push or change git configuration). Do them in order, on the commit that
contains TASK-021; each step says what to record, and step 8 collects it in
`docs/evidence/`.

Placeholders (replace the whole word, keep everything around it): `OWNER_EMAIL` is the
email of your GitHub account (or its `ID+USER@users.noreply.github.com` address),
`GITHUB_USER` your GitHub user name, `REPO_URL` the private repository's HTTPS URL
(`https://github.com/GITHUB_USER/agentguard.git`). The WSL distribution is `Ubuntu`.

## 0. Before you start

Review the TASK-021 diff, delete `tests/compose_yaml.py` (unused since TASK-021; the
agent could not delete it), then run the usual checks and commit TASK-021:

```sh
git rm tests/compose_yaml.py
uv sync --frozen
make verify
make verify-integration
git status --short --untracked-files=all
```

`git status` must show only the TASK-021 changes, and `git ls-files | grep -E '(^|/)\.env'`
must print `.env.example` only (never `.env`, `.env.local` or `.env.demo`).

## 1. Regression proof against `82b59b1`

From a clean checkout of the TASK-021 commit, on the host (it creates and removes a
temporary git worktree; it needs uv and PyPI or a warm uv cache):

```sh
bash scripts/regression-proof
```

Expected: three lines, each `FAIL@82b59b1  PASS@HEAD`, then
`regression-proof: PASS (3 tests fail on 82b59b1 and pass on HEAD)`, exit 0. Record: the
summary lines, the two commit SHAs it prints, the exit code.

## 2. Two-process smoke

It runs `down -v` first and last on the `agentguard` Compose project: **the development
database volume (and a demo one) is deleted**. Nothing else needs to be running.

```sh
python3 scripts/smoke --docker "sudo docker" --evidence /tmp/agentguard-smoke.jsonl
echo "exit=$?"
```

Expected: one `"result":"PASS"` line per step, a final
`{"step":"summary","result":"PASS",…,"exit_code":0,…}` and `exit=0`. The lines hold no key,
token or password. Record: the contents of `/tmp/agentguard-smoke.jsonl` and the exit code.

sudo note (see the top of this file): run the smoke directly in the terminal, never with
`> file` or `| tee`. To keep the full terminal output as well, use
`script -q -e -c "python3 scripts/smoke --docker 'sudo docker' --evidence /tmp/agentguard-smoke.jsonl" ~/agentguard-smoke.log`.

## 3. Secret scan of the full history, on the host

gitleaks by tag, in `git` mode (commits only: never `dir` mode, which would also read the
untracked `.env.demo`), with the repository's configuration, run as your own uid so git
trusts the mounted repository:

```sh
sudo docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/repo" -w /repo \
  ghcr.io/gitleaks/gitleaks:v8.28.0 \
  git --config /repo/.gitleaks.toml --redact --verbose /repo
echo "exit=$?"
```

Expected: `no leaks found`, `exit=0`. If gitleaks reports anything, do **not** push; you
triage **each** finding:

- **A real secret:** rotate it first; the history question is then an explicit, separate
  decision (no indiscriminate rewrite).
- **A false positive** (for example a fake value made up for a unit test): add its exact
  `Fingerprint` (as gitleaks prints it, `<commit>:<file>:<rule>:<line>`) to
  `.gitleaksignore` at the repository root, one fingerprint per line, each preceded by a
  one-line `#` comment saying why it is not a secret:

  ```
  # fake executor token made up for the unit tests, never used by any service
  <commit>:tests/unit/test_example.py:generic-api-key:42
  ```

  gitleaks reads `.gitleaksignore` from the scanned repository by itself; commit it, then
  rerun the scan until it exits 0.
- **Never** widen the `.gitleaks.toml` allowlist (no new regex, path, commit or
  stopword): it stays exactly the development values and the `dev-only-` marker
  (`tests/unit/test_gitleaks_config.py`).

Record: the gitleaks version line, the number of commits scanned, each finding's
fingerprint with its decision, the result line and the exit code.

## 4. Git identity for future commits, and `.mailmap` (no history rewrite)

The existing commits carry the placeholder author
`Miquel Moreno <TU_ID+TU_USUARIO@users.noreply.github.com>`. The history is **not**
rewritten (the audited commit ids stay valid); `.mailmap` maps the placeholder to the
real identity for `git log`, `git shortlog` and `git blame`.

```sh
git config user.name "Miquel Moreno"
git config user.email "OWNER_EMAIL"
printf '%s\n' 'Miquel Moreno <OWNER_EMAIL> Miquel Moreno <TU_ID+TU_USUARIO@users.noreply.github.com>' > .mailmap
git check-mailmap "Miquel Moreno <TU_ID+TU_USUARIO@users.noreply.github.com>"
git add .mailmap
git commit -m "chore: map the placeholder author to the real identity (.mailmap)"
git log --format='%aN <%aE>' | sort | uniq -c
```

Expected: `git check-mailmap` prints `Miquel Moreno <OWNER_EMAIL>` (with your real
address), and the last command shows that identity for every
commit, the new one included. Note: GitHub itself does not apply `.mailmap`, so the old
commits stay unlinked to your account on github.com; only new commits are.

## 5. Create the private GitHub repository

In the browser, on github.com: **New repository** → name `agentguard` → **Private** →
no README, no `.gitignore`, no license (the repository must be empty) → **Create**. Do
not add secrets, deploy keys or collaborators. Record: the repository URL and that it is
private.

## 6. Push from Windows PowerShell (Git Credential Manager)

No GitHub token, SSH key or `gh` login ever goes into WSL (the existing rule): Git for
Windows and its Credential Manager authenticate in the browser. In **Windows
PowerShell**:

```powershell
cd \\wsl.localhost\Ubuntu\home\miquel\agentguard
git config --global --add safe.directory '%(prefix)///wsl.localhost/Ubuntu/home/miquel/agentguard'
git remote add origin REPO_URL
git remote -v
git push -u origin main
```

The first push opens the Git Credential Manager sign-in in the browser. Record: the
pushed commit SHA (`git rev-parse HEAD`) and the remote URL (never a credential).

## 7. CI green, artifacts downloaded

The pushed `main` ends with the `.mailmap` commit of step 4, a child of the TASK-021
commit that adds only `.mailmap`; CI runs on it.

On github.com → the repository → **Actions** → the run for the pushed commit. All four
jobs must be green: `verify`, `integration`, `smoke`, `secret-scan`. Download the four
artifacts (`verify-<sha>`, `integration-<sha>`, `smoke-<sha>`, `secret-scan-<sha>`) from
the run's page. `docs/CI.md` ("Reading the evidence") says what to check in each.

Then the CI follow-ups in `docs/CI.md`: pin the actions to commit SHAs and enable branch
protection on `main`.

## 8. Record everything in `docs/evidence/`

Create `docs/evidence/<YYYY-MM-DD>_C8.md` (same layout as
`docs/evidence/2026-12-09_C7_isolation_probe.md`) with:

| Section | Content |
|---|---|
| Commit | the TASK-021 commit SHA and the `.mailmap` commit SHA; `git status --short --untracked-files=all` (empty) |
| Regression proof | step 1's summary lines and exit code |
| Smoke | step 2's JSON lines, verbatim, and exit code |
| Secret scan (host) | step 3's version, commits scanned, result, exit code |
| Git identity | step 4's `git check-mailmap` and `git log` output (your address may be replaced by `OWNER_EMAIL` if you prefer) |
| Repository | the private repository URL, created on `<date>` |
| CI run | the run URL, the commit, each job's result; from the artifacts: `versions.txt` of each job (Python, uv, OS, Docker, Compose, `postgres_repo_digests`), every `exit-codes.txt` line, the counts of `unit-junit.xml`, `regressions-junit.xml` and `integration-junit.xml` (tests / failures / errors / skipped), `stress.json` verbatim, `smoke.jsonl` verbatim, `gitleaks.json` (`[]`) |
| Not run | anything skipped, and why |

Never paste `.env`, `.env.demo`, a key, a token or a password. Commit the evidence file
and update `docs/ROADMAP.md` (gate C8 → PASS with the commit and a link to the evidence)
and `docs/STATUS.md` (TASK-021 → Done). Then the focused second external review of
C1–C8 can start (`docs/ROADMAP.md`).

## 9. Second-review proofs (conditions D1–D3; TASK-022, TASK-023)

The second external review (2026-12-09, `071c378`; `docs/ROADMAP.md`, "Second-review
conditions") needs these owner-run proofs on the commit under proof, each from a clean
tree (`git status --short --untracked-files=all` empty; the proof scripts refuse
untracked files). Run them in this order and record each summary line and exit code in
`docs/evidence/` (TASK-022's are in `docs/evidence/2026-12-09_D1_D2_regression_proofs.md`).

```sh
# D1 (R01): the PostgreSQL regression, FAILED on 071c378 and PASSED on HEAD (two Compose
# projects, agentguard-proof-old and agentguard-proof-head). It calls sudo docker: run it
# through `script`, never with a redirect.
script -q -e -c "bash scripts/regression-proof-db --docker 'sudo docker'" ~/regression-proof-db.log
echo "exit=$?"

# D2 (R02): the unit regressions against 071c378.
bash scripts/regression-proof --old 071c378 --file tests/regressions/test_review2_reproductions.py
echo "exit=$?"

# The first audit's regressions against 82b59b1 still hold (gate C8, step 1).
bash scripts/regression-proof
echo "exit=$?"
```

Expected: `regression-proof-db: PASS (2 tests fail on 071c378 and pass on HEAD)`,
`regression-proof: PASS (4 tests fail on 071c378 and pass on HEAD)` and
`regression-proof: PASS (3 tests fail on 82b59b1 and pass on HEAD)`, each `exit=0`.

D3 (R03): isolation by IP and port with positive controls (TASK-023). Bring the demo up
and issue the sandbox's agent key (`docs/DEMO.md`, "Owner commands", steps 1–4), rebuild
the sandbox image (step 5: it has its own image, which `up --wait app` and `ag-check test`
do not rebuild, so a stale image runs old probe code; TASK-024), then, directly in the
terminal (no pipe, no redirect; the evidence file must not exist):

```sh
sudo docker compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile demo build agent-sandbox
python3 scripts/demo-isolation-check --docker "sudo docker" --evidence ~/c7-ip-isolation.jsonl
echo "exit=$?"
```

Expected: `p1` and `p2` PASS (from `migrate`, on `backend`), `a`–`n` PASS (from
`agent-sandbox`), then
`{"check":"summary","result":"PASS","positive_exit":0,"sandbox_exit":0}` and `exit=0`.
The lines hold no address, key or secret. Then tear the demo down (`docs/DEMO.md` step 8).
Recorded for D3 on `02c395c`: `docs/evidence/2026-12-09_D3_ip_isolation.md`.
`scripts/smoke` deletes the demo volume (`down -v`): run it after this step, or bring the
demo up again afterwards.

Record: the commit, the clean-tree check, every summary line, each exit code, and the
verbatim contents of `~/c7-ip-isolation.jsonl`.

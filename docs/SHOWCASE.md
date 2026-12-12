# Terminal showcase: recording the demo GIF

v0.1 has no graphical interface (the reviewer UI is planned for v0.2), so the README's
demo is a terminal recording of `scripts/demo-showcase` (TASK-034). The script is
deterministic, costs nothing and needs no model key: it talks to the **development** stack
of `compose.yaml` only (its fake development values, already public; never the demo
overlay, never `.env.demo`) and plays eight steps on acme's seeded data:

| Step | What the visitor sees | Expected |
|---|---|---|
| setup | gateway ready; agent and reviewer keys issued by the keys CLI, never shown; order-4 and order-2 untouched | `/readyz` 200; refunded 0.00 on both |
| 1 | 40.00 EUR on order-4, within the automatic limit | 201 `SUCCEEDED` `REFUND_WITHIN_AUTO_LIMIT`; 40.00 refunded |
| 2 | 60.00 EUR on order-2, held for a reviewer | 201 `PENDING_APPROVAL` `REFUND_NEEDS_APPROVAL`; 0.00 refunded; listed in the reviewer's queue |
| 3 | the agent key tries to approve it | 403 |
| 4 | the reviewer approves it, executed before the answer | 200 `SUCCEEDED` `EXECUTED`; 60.00 refunded |
| 5 | 10.00 EUR on order-5 (customer outside the agent's scope) | 201 `DENIED` `RESOURCE_OUT_OF_SCOPE` |
| 6 | 180.00 EUR more on order-4: approval band alone, 220.00 cumulative | 201 `DENIED` `REFUND_ABOVE_APPROVAL_LIMIT`; still 40.00 refunded |
| 7 | step 1 again, same `Idempotency-Key` and body | 200, step 1's request id and stored outcome; still 40.00 refunded |
| 8 | `audit trace --request` on step 4's request | exit 0, no violations, `SUCCEEDED` |

Each HTTP call is shown as one line (method, route, `<agent key>` or `<reviewer key>`, the
`Idempotency-Key`) with its JSON body on the next line; the seeded order ids are shown as
`<order-N>` so that every line fits 120 columns. "refunded" comes from `orders.read`,
the agent's read-only tool, with a new key each time (fresh data). Exit 0 only if every
step matched; otherwise the last line is `showcase: FAIL at step N (name): REASON` and
exit 1 (setup is step 0; `STACK_NOT_FRESH` means a previous run left refunds: reset the
stack). Options: `--docker` (as the other owner scripts), `--pause SECONDS` (0-10, default
1.5, before each step), `--no-color`, `--cast FILE`. Unit tests with fakes:
`tests/unit/test_demo_showcase_script.py`.

## How the recording is made, and why not with asciinema in a container

The script writes the recording itself: `--cast FILE` saves its own output as an
**asciicast v2** file (the format asciinema records; 120 columns, 40 rows, colored unless
`--no-color`, real timestamps), and only after a passing run. asciinema in a container
cannot record it: the recorded shell would run inside that container, which has no
Docker CLI and no `sudo`, and could reach the host's `127.0.0.1:8000` and the
`docker compose run` calls only with host networking and the host's Docker socket mounted
into it (root-equivalent). Writing the cast from the script needs nothing but the host's
`python3` (already used by `scripts/smoke`), keeps the `sudo` password prompt out of the
recording, and gives the same input to `agg`. The cast is then converted to a GIF with
`agg` in a container.

Images: `ghcr.io/asciinema/agg:1.9.0`. Chosen because it is the latest agg release on
2026-12-12 (v1.9.0, marked "Latest" on <https://github.com/asciinema/agg/releases>), and
the official image is tagged per release on the GitHub Container Registry
(<https://docs.asciinema.org/manual/agg/installation/>); a version tag, never `latest`, so
the GIF renders the same way next time. For a stricter pin, the package page
(<https://github.com/asciinema/agg/pkgs/container/agg>) listed `1.9.0` with digest
`sha256:f68b3018fc52df7b9d643c1bb02607f42e26d243a7c24d2186964b9bf313a94e`: use
`ghcr.io/asciinema/agg:1.9.0@sha256:f68b3018fc52df7b9d643c1bb02607f42e26d243a7c24d2186964b9bf313a94e`
after checking it against `sudo docker image inspect --format '{{index .RepoDigests 0}}'
ghcr.io/asciinema/agg:1.9.0`. No asciinema image is used.

## Owner steps

**Untested by the implementer (no Docker).** Run from the repository root, in a terminal
at least 120 columns wide. The `sudo` note of `docs/RELEASE_CHECKLIST.md` applies: never
redirect (`>`, `| tee`) a command that calls `sudo docker`; the script writes the cast
itself.

```sh
# 1. A fresh dev stack (every run leaves its requests in the database).
#    `up --wait app`, the form the README quickstart and scripts/smoke use (it starts
#    db, migrate and the executor first).
sudo docker compose down -v
sudo docker compose up -d --build --wait app

# 2. Cache sudo, so that no password prompt appears in the middle of the run.
sudo -v

# 3. Record: the run prints the showcase and, if every step passed, writes the cast.
mkdir -p docs/media
python3 scripts/demo-showcase --docker "sudo docker" --cast docs/media/agentguard-showcase.cast
echo "exit=$?"    # must be 0; on 1 nothing is written: go back to step 1

# 4. The cast must hold no key: prints 0 (and grep exits 1).
grep -Ec 'ag_[a-z0-9]{12}_' docs/media/agentguard-showcase.cast

# 5. Convert with agg in a container (files owned by you, not root).
sudo docker run --rm -u "$(id -u):$(id -g)" -v "$PWD/docs/media:/data" \
  ghcr.io/asciinema/agg:1.9.0 \
  --idle-time-limit 2 --last-frame-duration 6 \
  agentguard-showcase.cast agentguard-showcase.gif

# 6. Size: under 3 MB (3145728 bytes).
stat -c %s docs/media/agentguard-showcase.gif

# 7. Stop and delete the stack; keep only the GIF.
sudo docker compose down -v
rm docs/media/agentguard-showcase.cast
```

`--idle-time-limit 2` shortens the waits on the Docker calls (key issuance, the audit
trace); the `--pause` gaps (1.5 s) are kept. If the GIF is over 3 MB, convert again with
`--fps-cap 10` or `--font-size 14`; for a slower or faster story, record again with
another `--pause`.

## Before committing the GIF (a later owner step)

- Watch the GIF to the end: keys appear only as `<agent key>` and `<reviewer key>`; no
  `ag_…` string, no token, no password; the arrows (`→`, `←`, `↳`) render as arrows.
- The last line reads `Done: 8/8 steps as expected. …`.
- Commit `docs/media/agentguard-showcase.gif` only (not the `.cast`), then add the image
  to both READMEs, right after the diagram block:
  - `README.md`: `![AgentGuard terminal showcase: an allowed refund, one held for a reviewer, the agent refused as approver, out-of-scope and cumulative denials, an idempotent retry and the audit trace](docs/media/agentguard-showcase.gif)`
  - `README.es.md`: `![Demostración de AgentGuard en terminal: un reembolso permitido, otro retenido para un revisor, el agente rechazado como aprobador, denegaciones por ámbito y por límite acumulado, un reintento idempotente y la traza de auditoría](docs/media/agentguard-showcase.gif)`

  `tests/unit/test_readme_links.py` checks that the image file exists, and
  `tests/unit/test_readme_es.py` that both READMEs link to it.

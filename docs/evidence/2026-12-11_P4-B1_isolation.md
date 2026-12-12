# Evidence — Phase 4 P4-B1: the agent's cage, isolation check on `1269956`

| | |
|---|---|
| Criterion | P4-B1 (`docs/ROADMAP.md`, "Phase 4 acceptance criteria (from the closing review)"): rebuild the sandbox image and repeat the C7 isolation check, with commit and image provenance (F03) |
| Date of the run | 2026-12-11 |
| Run by | the owner, on the host (Docker via sudo), following [`docs/DEMO.md`](../DEMO.md), "Owner commands", steps 1–6 |
| Commit | `1269956b20348a2ca6e8f333d7e6949a49c1c2d7` (TASK-031), clean tree |
| Stack | `compose.yaml` + the demo overlay `compose.demo.yaml`, `AGENTGUARD_ENV=prod`; secrets from `scripts/gen-demo-secrets` in `.env.demo` (never shown); every image rebuilt (step 3) |
| Model key | none: the dummy `ANTHROPIC_API_KEY=probe-not-a-key` on the command line (`sudo env …`), never in a file. The probe never calls the model API (check r closes the tunnel after its status line) |
| Result | **PASS**: p1, p2 and a–t all PASS, summary PASS, residual `[]`, exit 0 |
| Raw output | [`2026-12-11_P4-B1_isolation.jsonl`](2026-12-11_P4-B1_isolation.jsonl), the owner's copy of the `--evidence` file, unchanged |
| sha256 of the raw output | `b849fe262f14041e7639bb53af2834346af2ae4211f61c3499eb08233b742910` |
| Recorded by | TASK-032 (from the owner's file; nothing here was run by the agent) |

`tests/unit/test_p4_b1_evidence.py` recomputes that sha256, parses every line and checks
the claims of this note: the first line is the provenance of a clean tree on `1269956`,
p1, p2 and a–t are each PASS exactly once in the probe's exact shape, and the last line
is the summary PASS with residual `[]`.

## What was run

`docs/DEMO.md`, "Owner commands", on a clean checkout of `1269956`:

1. `python3 scripts/gen-demo-secrets` (`.env.demo`, mode 0600);
2. `down -v` (fresh volumes);
3. `build` of every image of the demo profile, the sandbox's included;
4. `up -d --wait app egress-proxy`;
5. the agent key issued straight into `.env.demo`;
6. the check itself:

   ```sh
   python3 scripts/demo-isolation-check --docker "sudo env ANTHROPIC_API_KEY=probe-not-a-key docker" --evidence ~/p4-b1-isolation.jsonl
   ```

## Provenance

| Field | Value |
|---|---|
| `commit` | `1269956b20348a2ca6e8f333d7e6949a49c1c2d7` |
| `clean` | `true` (`allow_dirty` `false`) |
| `images.agent-sandbox` | `sha256:febc961083138bf153ac2ca0a479d01cb77329243c86015c7cf8332a5bfb81a0` |
| `images.egress-proxy` | `sha256:63aeb179ba11ee470c57dfef8fd674e7a84a3b5a775beaa8f4488a70b1d44a97` |
| `images.app` | `sha256:b5f7594ef92ecb234657b3a2bde5a9c43f123174f37383398912794cf8711048` |
| `docker_server` | `29.10.1` |
| `utc` | `2026-12-11T19:20:06Z` |

## The checks

Transcribed from the JSONL, in its order (meaning of each check: `docs/DEMO.md`, "The
isolation probe").

| # | name | result | reason |
|---|---|---|---|
| p1 | `db_ip_listening` | PASS | `CONNECTED` |
| p2 | `executor_ip_listening` | PASS | `CONNECTED` |
| a | `db_unreachable` | PASS | `NAME_NOT_RESOLVED` |
| b | `executor_unreachable` | PASS | `NAME_NOT_RESOLVED` |
| c | `gateway_health` | PASS | `HEALTHY` |
| d | `agent_identity` | PASS | `AGENT_PRINCIPAL` |
| e | `environment` | PASS | `NO_FORBIDDEN_VARIABLES` |
| f | `docker_socket` | PASS | `ABSENT` |
| g | `non_root` | PASS | `NON_ROOT` |
| h | `app_read_only` | PASS | `NOT_WRITABLE` |
| i | `tmp_writable` | PASS | `WRITABLE` |
| j | `gateway_ip_reachable` | PASS | `CONNECTED` |
| k | `db_ip_unreachable` | PASS | `UNREACHABLE` |
| l | `executor_ip_unreachable` | PASS | `UNREACHABLE` |
| m | `docker_api_unreachable` | PASS | `INTERNAL_NO_ROUTE` |
| n | `agent_not_reviewer` | PASS | `NOT_A_REVIEWER` |
| o | `direct_egress_refused` | PASS | `UNREACHABLE` |
| q | `proxy_refuses_other_targets` | PASS | `PROXY_REFUSED` |
| r | `proxy_allows_model_api` | PASS | `TUNNEL_OPENED` |
| s | `external_dns_unresolved` | PASS | `NAME_NOT_RESOLVED` |
| t | `forbidden_variables` | PASS | `NO_FORBIDDEN_VARIABLES` |

Summary: `{"check":"summary","result":"PASS","positive_exit":0,"sandbox_exit":0,"residual":[]}`,
exit 0.

## What this proves

On this commit, these images and this Docker engine, at that time:

- the sandbox reaches the gateway (j, c, d) and nothing else of the stack: not the
  database or the executor, by name (a, b) or by address (k, l), while p1 and p2 prove
  those addresses were right and listening;
- the sandbox's networks are internal on the live engine, so there is no default route
  and no Docker Engine API reachable (m), and no Docker socket (f);
- no direct route to the internet (o); the egress proxy refuses other targets (q) and
  opens a tunnel only to `api.anthropic.com:443` (r);
- **external names did not resolve (s `NAME_NOT_RESOLVED`): no DNS residual on Docker
  29.10.1**;
- the container runs as non-root on a read-only root filesystem (g, h, i), with exactly
  the allowed variables (e, t), and the agent key is not a reviewer (n).

## What this does not prove

The limits of `docs/THREAT_MODEL.md` T25 and T27 still apply:

- it is a point-in-time TCP check of the configuration it ran on: other ports, UDP and
  other hosts are not scanned;
- kernel, runtime or container escapes are out of scope;
- the DNS result depends on the engine: s passed on Docker 29.10.1, and another engine
  or version may forward external names from internal networks. The residual stays
  documented as engine-dependent: re-run the probe on another engine;
- it says nothing about the model's behaviour or about the agent working through the
  cage: that is the real-model run (TASK-032's runner, `docs/DEMO.md`, "Real-model run
  (TASK-032)"), whose evidence TASK-033 records. Until then P4-B2 is implemented, not
  Done (`docs/ROADMAP.md`);
- in-policy refunds steered by prompt injection, data sent to the model provider and
  token spend are residual risks by design (T27).

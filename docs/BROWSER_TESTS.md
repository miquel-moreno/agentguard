# Browser tests

Added by TASK-040 (ADR-004 §15). They open the reviewer console in a real Chromium and check
what only a browser enforces: the content policy, cookies, framing, the layout and the
keyboard. Today that means signing in and out, the password and home pages, the inbox, the
decision screen, the theme, the languages and the error pages; each later screen adds its tests
here.

## Run them (owner)

The run publishes ports 8000 and 8002 on the host, so **no other stack of this repository may
be up**. The script refuses to start otherwise.

```bash
sudo docker compose down
bash scripts/console-browser --docker "sudo docker"
```

Run it directly, never with `> file` or `| tee`: `sudo` stops a job whose output is
redirected. The first run downloads Chromium and takes several minutes.

| Option | Meaning |
|---|---|
| `--out DIR` | Where the results go. Default `./browser-out`, which git ignores. A folder that has files and was not made by this script is refused |
| `--keep` | Leaves the stack running afterwards, and prints the command that removes it |

| Exit | Meaning |
|---|---|
| 0 | Every test passed |
| 1 | A test failed, the suite did not finish (its own exit code is printed), or a temporary password or an API key was found in the results or the logs (then nothing is copied) |
| 2 | A bad argument or environment: a taken port, a failed build or start, an account or a request that could not be made |
| 3 | A host check failed; the suite did not run |

The stack is new every time, under its own Compose project `agentguard-browser`, with
`compose.yaml`'s development values and synthetic data. The project and its volume are
removed at the end. The `agentguard` project and its volumes are never touched.

### Accounts and short sessions (TASK-042)

The script makes two accounts with the account CLI, one for each language's tests:
`browser-es` (`reviewer-alice` of acme) and `browser-en` (`reviewer-carol` of globex).

- **The temporary passwords stay in memory.** The script keeps them in two shell variables and
  writes them to the standard input of the test container, where they become two variables of
  the test process. They are in no argument, file, container configuration or output.
  Afterwards the script looks for both in the results and in the services' logs, and the
  suite's last test looks for every password it used in the results.
- **A temporary password works once**, so `test_the_first_sign_in` runs first. Any other test
  run alone makes the change itself.
- **Sessions last 60 seconds without use, and 300 in all**, instead of 30 minutes and 8 hours:
  two tests wait for the end of one, a minute each.
- **The suite makes 20 failed sign-ins.** All come from one address, which has to wait after 30.
  `tests/unit/test_browser_suite.py` counts them.

### The refund requests (TASK-043)

The seed has no requests, so the script makes them in the fresh stack, for each tenant, through
the gateway's public API and never with SQL. It issues an agent key and a reviewer key with
the key CLI (`reviewer-bob` and `reviewer-dave`, not the two who sign in), keeps them in memory
like the passwords, and looks for them afterwards in the same places.
`scripts/console-browser-requests` sends the calls.

| Request | How it gets there |
|---|---|
| Two that wait, on an order with an earlier refund | An agent asks |
| Refunded | A reviewer approves |
| Approved, not carried out | A reviewer approves more than the order's total |
| Rejected | A reviewer rejects |
| Revoked | The operator CLI (`agentguard.cli.revoke action`) |
| Result unknown | A reviewer approves while the executor is stopped; then it starts again |

The other rows of the state matrix need a deadline to pass, a crash at one exact moment or a
change in the database. Their pages are tested without a browser
(`tests/unit/console/test_console_review_pages.py`).

**An approval lasts 15 minutes.** The tests that need one run right after the first sign-in.

## What is in `browser-out/`

| File | Content |
|---|---|
| `host-check.json` | Checked **from the host**, not from a container (DR-10): the address of the console's port, the answer of `/healthz`, every port the project publishes, and the commit |
| `summary.json` | Tests run, passed and failed; the browser and axe-core versions; `second_port_receives_session_cookie` and `second_port_receives_real_session_cookie`; the accessibility findings: `accessibility_blocking` (`serious` and `critical`, which fail the run) and `accessibility_advisory` (the others) |
| `sign-in-*.png`, `404-*.png`, `failure-*.png`, `password-*.png`, `home-*.png` | 80 screenshots: five pages, two languages, two themes, four widths (1440, 1024, 768, 390). `failure` is a refused sign-in; `home` has the account panel open |
| `inbox-*.png`, `decision-waiting-*.png` | 32 screenshots of the review screen (the list and one request) in the same 16 views: `inbox`, as the link "Inbox" opens it, with the first request; `decision-waiting`, with the second one chosen, its row marked and three parts on the ruler, this request's hatched |
| `decision-refunded-*.png`, `-not_carried_out-`, `-rejected-`, `-revoked-`, `-unknown-` | 40 screenshots of the same screen with five requests that are over or unknown, so no row is marked; two languages, two themes, widths 1440 and 390 |
| `second-port-*.png` | The page of the second listener used by the DR-01 test |

## The second port (DR-01)

A browser sends a cookie to every port of the host that set it. So another program on
`127.0.0.1` could receive the console's session cookie if the reviewer's browser visited it
(THREAT_MODEL T29). The test opens such a listener on port 8003 and keeps two questions
apart:

- **Does the cookie reach it?** Recorded in `summary.json`, not asserted. **Observed: `true`**
  (the owner's first run, 2026-12-13, Chromium 160.0.8195.19). It is the documented residual, and the reason why no other local service
  should be open during a session. That cookie is synthetic, made during the run and placed
  by the test. TASK-042 asks again with the cookie that the console sets at a real sign-in:
  `second_port_receives_real_session_cookie`. **Observed: `true`** as well (the owner's run
  of 2026-12-13, Chromium 160.0.8195.19): the same residual. The listener compares digests in memory, and no cookie's value is ever
  kept, printed or written.
- **Can it write?** No, and this is asserted: a form posted from port 8003, or from a
  sandboxed frame (`Origin: null`), gets the fixed 403 and sets no cookie.

The test also asserts that the cookie is not sent to a different host name (`localhost`).

## The container, and one accepted residual

The service `browser` (Compose profile `browser`, never started by `up`) is for tests only. It
runs as uid 10001 with a read-only root, `/tmp` in memory, no capability and
`no-new-privileges`. It has no port, no network of its own and no secret in its
configuration. It shares the
console container's network namespace, not the host's. The script adds its only writable
mount, `/out`.

**Chromium runs with `--no-sandbox`** (Tech Lead decision, 2026-12-13, TASK-040):

- *Why:* Chromium's own sandbox needs a user namespace. Docker's default seccomp profile
  refuses one to a container without capabilities, and a custom profile was decided against.
- *What it means:* a page that exploited Chromium would hold the container's rights, without
  Chromium's inner barrier. The container's own limits, listed above, still apply.
- *Why it is accepted:* this browser opens only the synthetic console and the test's own
  listener. It holds no real data, and no credential but those of two synthetic accounts
  whose database is deleted with the run. No service image contains it.
- *Its limits:* this container only. It says nothing about the reviewer's browser, which keeps
  its sandbox. `tests/unit/test_browser_suite.py` checks that the option is written
  explicitly, in one place.

From inside that namespace the browser can reach what the console can, the gateway's port
included. That is more than a reviewer's browser has, which is why the published address is
checked from the host instead.

## What these tests do not show

- **They are not a WCAG conformance statement.** axe finds only some kinds of problem. The
  run fails on `serious` and `critical` findings and lists the others. Nobody has used a
  screen reader here.
- One browser engine (the Chromium build that Playwright 1.66.0 pins), not Firefox or Safari.
- No decision yet (TASK-044): the two buttons are checked to be disabled, and nothing more.

## Where the code is

`tests/browser/` is not collected by `make verify`, which needs no browser. The parts that can
be checked without one are in `tests/unit/test_browser_suite.py`,
`test_browser_packaging.py` and `test_console_browser_script.py`. CI runs the same script
([`CI.md`](CI.md), "The browser job").

# Amendments to the approved design reference (checkpoint 1)

2026-12-13 · TASK-038 · Base: [`DESIGN_REFERENCE.md`](DESIGN_REFERENCE.md), final.

The console implements `DESIGN_REFERENCE.md` **as amended by this file**. Where the two
differ, this file wins; where either differs from a backend contract
([ADR-004](../../adr/ADR-004-reviewer-console.md), ADR-002), the contract wins. The visual
direction (Ledger + Brief) does not change, and the approved files are not edited. DR ids
refer to the [checkpoint 1 result](../../audits/2026-12-13_v0.2_design_review_result.md).

`{…}` marks data from the backend or from configuration.

## Changes

| # | Reference section | Change | DR |
|---|---|---|---|
| 1 | §1 (3, 5), §5 "Agent statement", §6 | The agent statement block is removed | DR-13 |
| 2 | §1 (4), §5 "Decision panel" | Confirmation is a separate page, then a `POST` | DR-03, DR-13 |
| 3 | §3 "Theme selector", §7, §10 | Language in the path; theme by `POST` and cookie | DR-06, DR-13 |
| 4 | §5 "Decision panel", "Result banner"; §6 | Results are read back after the redirect | DR-08 |
| 5 | §5 "Hero", "Technical details"; §6 | Deadline copy comes from configuration | DR-08 |
| 6 | §6 (table and wording rules), Policy Lab note | Revocation copy | DR-08 |
| 7 | §5 "Exposure ruler" | Two readings, no false zero, conditional scale | DR-08 |
| 8 | §5 "Audit timeline", §6 "Integrity"; the Audit screen | The states of ADR-004 §12 | DR-04 |
| 9 | §2, §4 | Stacked history; local fonts and assets | DR-13 |
| 10 | §9, §10 | What numbers and screenshots prove | DR-13 |
| 11 | §6 "Session expiry" | Session-ended copy | DR-06 |
| 12 | §1 (4), §5 "Decision panel", "Hero"; §6 | Deciding: times, the confirmation page and its outcomes | DR-03, DR-08 |

### 1. No agent narrative (DR-13)
"Lo que dice el agente · sin verificar" / "What the agent says · unverified", its quote and its
caption are removed. The agent's narrative never reaches the gateway (ADR-003 D3), so there
is nothing to show. In its place, the screen shows the authoritative reason code in plain
language and the verified policy context. If it helps, a short note:

- ES: "Actarven no recoge la explicación del agente: aquí solo ves datos comprobados."
- EN: "Actarven does not collect the agent's explanation: you only see checked facts here."

### 2. A confirmation page (DR-03, DR-13)
Each button opens its own page, `GET /{lang}/approvals/{id}/approve` or `…/reject`. The page
repeats the amount, currency, customer, order and action, and its form sends the decision by
`POST`. The buttons no longer swap in place. Unchanged: the wording, the equal size and weight
of the two decisions, nothing preselected, no keyboard shortcut, no reason field.

### 3. Language and theme (DR-06, DR-13)
This replaces §3 "Theme selector" and the persistence rules of §7.

- The language is in the path (`/es/…`, `/en/…`). The selector is a link to the same page.
- The theme selector is a form: `POST /{lang}/theme` sets the cookie `ag_theme`, and the server
  writes `<html data-theme>`. Without the cookie, system CSS (`prefers-color-scheme`) decides,
  so the first paint is right.
- There is no `localStorage` and no inline script.

### 4. Results (DR-08)
After the `POST` the browser is redirected, and the page reads the stored state from the
gateway. Wherever §5 and §6 say "backend response", they mean that read, never the answer to
the `POST`.

### 5. Deadlines (DR-08)
No duration is written in the copy.

| Where | ES | EN |
|---|---|---|
| Deadline | "Caduca a las {HH:MM} · quedan {N} min" | "Expires at {HH:MM} · {N} min left" |
| Expired | "Nadie decidió en el plazo. Ya no se puede aprobar y no se ha movido dinero." | "Nobody decided in time. It can no longer be approved and no money moved." |
| Technical details | "{N} min desde la solicitud" | "{N} min from the request" |

### 6. Revocation (DR-08)
Revoking a policy version cancels, with no effect, the open requests decided under it that the
revocation covers. `UNKNOWN` requests are **not** revoked and still need reconciliation.
Executed refunds do not change. In §6, "that revocation is what ends open requests" is
replaced by this rule. The Policy Lab note becomes:

- ES: "La consola no publica políticas. Solo puede haber una versión publicada: para publicar
  la {v4}, un operador revoca antes la {v3}. Esa revocación cancela, sin efecto, las peticiones
  abiertas decididas con la {v3} a las que alcanza. Las que están sin confirmar no se revocan:
  un operador todavía tiene que conciliarlas. Los reembolsos ya ejecutados no cambian."
- EN: "The console does not publish policies. Only one version can be published: to publish
  {v4}, an operator first revokes {v3}. That revocation cancels, with no effect, the open
  requests decided under {v3} that it covers. Unconfirmed requests are not revoked: an operator
  still has to reconcile them. Executed refunds do not change."

### 7. Exposure ruler (DR-08)
- It shows two values separately, each with the time it was read: the cumulative amount **at
  the request**, and the current prefix, which is advisory.
- A missing or unusable fact is stated as unavailable, never drawn or written as zero.
- The scale with ticks at 50 € and 200 € is drawn only when the published policy has the demo
  policy's shape. Otherwise the ruler is replaced by a neutral numeric summary.

| Where | ES | EN |
|---|---|---|
| At the request | "Al solicitarlo ({HH:MM})" | "At the request ({HH:MM})" |
| Now | "Ahora ({HH:MM}) · orientativo, se vuelve a comprobar al ejecutar" | "Now ({HH:MM}) · advisory, checked again at execution" |
| Unavailable | "Dato no disponible" | "Not available" |

### 8. The Audit screen (DR-04)
Its states are those of ADR-004 §12, "The audit read model". "Cadena íntegra" / "Chain intact"
is **replaced**:

| State | ES | EN | Colour |
|---|---|---|---|
| Sealed | "Sellado en la base de datos (sello nº {N})" | "Sealed in the database (seal no. {N})" | neutral |
| Not sealed | "Aún sin sellar" + count | "Not sealed yet" + count | warn |
| Verified | "Verificado por el operador hasta el sello nº {N} a las {hh:mm}, con el punto de control nº {C} y la clave {F}" | "Verified by the operator up to seal no. {N} at {hh:mm}, against checkpoint no. {C}, key fingerprint {F}" | neutral |
| Seals after the checkpoint | "Los sellos posteriores al nº {C} no están anclados." | "The seals after no. {C} are not anchored." | warn |
| Checked without a checkpoint | "El operador comprobó la cadena sin un punto de control de confianza" | "The operator checked the chain without a trusted checkpoint" | warn |
| No record | "No hay ninguna verificación registrada" | "No verification recorded" | warn |
| Old record | "La verificación tiene más de {X}" | "Verification older than {X}" | warn |
| Failed | "La verificación ha fallado. Avisa a tu operador." | "Verification failed. Tell your operator." | danger |

It always adds:

- ES: "Esta página lee la misma base de datos que describe. La prueba independiente es el
  verificador sin conexión con el punto de control conservado."
- EN: "This page reads the same database it describes. The independent proof is the offline
  verifier with the retained checkpoint."

Nothing on this screen is green, and no text says that the server checked the chain: the
gateway reads the operator's record and verifies nothing. The "Puntos de control firmados"
table therefore has no source. The screen shows the latest record only.

### 9. Phones, fonts and assets (DR-13)
- History below 620 px is a stacked list, one block per request, not a scrolling table. At
  320 px and with zoom, no amount or currency is cut.
- Fonts and brand assets are served from the console's static path. Each font's licence,
  version and checksum are recorded beside it.

### 10. Evidence (DR-13)
The prototype's amounts, times, checkpoint numbers and outcomes are illustrative. Screenshots
of the working application show real backend states. Screenshots do not prove WCAG
conformance.

### 11. Session ended (DR-06)
Added by the implementer: ADR-004 §8 fixes a longer text than `copy/signin.json` and
`copy/states.json`.

- ES: "Tu sesión ha terminado. Si estabas decidiendo una petición, comprueba su estado en el
  Historial antes de volver a decidir; si no puedes verla, su resultado es desconocido: avisa a
  tu operador."
- EN: "Your session ended. If you were deciding a request, check its status in History before
  deciding again; if you cannot see it, its outcome is unknown: tell your operator."

### 12. Deciding (DR-03, DR-08)
Added by the implementer in TASK-044 ([ADR-004 Amendment 6](../../adr/ADR-004-reviewer-console.md#amendment-6-task-044)).
The reference's buttons and wording stay; these strings fill what change 2 left open.

- **Times** (`{when}` in the deadline, "Read …" and decided-at lines): today "a las {HH:MM}" /
  "at {HH:MM}"; tomorrow "mañana a las {HH:MM}" / "tomorrow at {HH:MM}"; any other day "el
  {fecha} a las {HH:MM}" / "on {date} at {HH:MM}"; always with the zone's abbreviation, measured
  from the gateway's reading time in the configured zone.
- **The confirmation page:** title "Confirma la aprobación" / "Confirm the approval" and
  "Confirma el rechazo" / "Confirm the rejection"; the facts (action, amount, currency,
  customer, order, deadline); the consequence — approve: "Aprobar autoriza el reembolso. Se
  vuelve a comprobar antes de llevarlo a cabo, y todavía puede fallar o caducar." / "Approving
  authorises the refund. It is checked again before it is carried out, and it can still fail or
  expire."; reject: "Rechazar termina la petición: el reembolso no se hará y se le comunica al
  agente." / "Rejecting ends the request: the refund will not be made, and the agent is told.";
  one button with the verb and the amount, "Aprobar reembolso de {importe}" / "Approve refund
  of {amount}" (and "Rechazar…" / "Reject…"); "Volver" / "Go back". While it is sent:
  "Enviando…" / "Sending…".
- **A decision that was not recorded** (409, from the stored state): "Ya lo aprobaste {when}." /
  "You approved this {when}." (a double submit, neutral); "Ya lo habías aprobado
  {when}. Esa decisión se mantiene; este rechazo no se ha registrado." and its mirror;
  "{name} ya lo aprobó {when}. Tu decisión no se ha registrado." and its mirror; expired or
  withdrawn first: "Decisión no registrada" / "Decision not recorded", with the state matrix's
  words for what it is.
- **The fixed pages:** "No se ha enviado nada. Abre la petición otra vez." / "Nothing was sent.
  Open the request again." (400, any check of the console); "No ha cambiado nada" / "Nothing
  changed" (409 `REVIEW_MISMATCH`); "No hemos podido confirmar el resultado" / "We could not
  confirm the result", which says the decision may or may not be recorded, not to send it
  again, and links to the stored state (502).
- **`UNKNOWN`** on the decision screen adds: "Resultado desconocido. No la pidas otra vez: un
  operador tiene que comprobarla. Revocar la política no la cancela." / "Result unknown. Do not
  request it again: an operator must check it. Revoking the policy does not cancel it."

## Strings in `copy/` that are superseded
The files stay as approved. The console's catalogue does not use these strings.

| File | Strings | Replaced by |
|---|---|---|
| `inbox.json` | "Lo que dice el agente · sin verificar", "Texto escrito por la IA…" | 1 |
| `inbox.json` | "15 min desde la solicitud" | 5 |
| `states.json` | "Nadie decidió en los 15 minutos del plazo…" | 5 |
| `states.json` | "El servidor no ha podido comprobar la cadena de auditoría…" | 8 |
| `states.json`, `signin.json` | "Tu sesión ha caducado…" | 11 |
| `policylab.json` | "La consola no publica políticas…" | 6 |
| `audit.json` | "Cada evento queda encadenado… Aquí solo aparece lo que el servidor ha comprobado.", "Hasta el punto #41", "Cadena íntegra", "1.284 eventos · comprobado por el servidor…", "Encadenados desde… todavía sin firma…", "Puntos de control firmados" and its table, "Si el servidor no puede comprobar la cadena…" | 8 |

## Reading notes
- `DESIGN_REFERENCE.md` says "TASK-038 onward" for the implementation. The plan was
  renumbered: it is TASK-039 onward.
- **Closed (ADR-004 Amendment 2, TASK-039):** the History prototype has a search box ("Buscar
  pedido o cliente") and day and outcome filters. v0.2 builds the outcome (state) filter and the
  cursor only. The search box and the day filter are not built: a customer name in a URL would
  break T36, and the cursor already orders by time.

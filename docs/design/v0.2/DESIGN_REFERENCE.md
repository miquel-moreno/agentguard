# Actarven v0.2 — Frontend implementation reference

Status: **Final** (visual design phase closed, 2026-12-13). Direction: **Ledger + Brief**, with the approved Actarven brand kit v1.0.
Design canvas: <https://claude.ai/artifact/CPN8Qf6s75iKcvDSJoAD12> (page "v0.2 · Diseño final").

This document is what the console implementation (Phase 5, TASK-038 onward) builds against. The canvas is the visual reference; this file, `tokens.css` and `copy/` are the normative inputs. Where this file and the canvas disagree, this file wins; where either disagrees with a backend contract (`docs/ARCHITECTURE.md`, `docs/GUARANTEES.md`, ADR-002, ADR-004), the backend contract wins and the UI copy changes.

Contents of this package:

| Path | What it is |
|---|---|
| `tokens.css` | Light and warm-graphite dark tokens, theme switching, and the reference CSS for every component below. |
| `copy/*.json` | Every visible UI string, Spanish and English, per screen (`[{es, en}]`). Strings with data are templated in the console; amounts and times there are synthetic. |
| `assets/` | Brand files used by the UI, byte-identical to the kit (`SHA256SUMS.txt`). |
| `screenshots/` | Visual QA evidence from the final inspection (see §9). |

## 1. Principles

1. **The console decides nothing.** It renders backend state and sends a reviewer's decision. Every outcome shown comes from a backend response.
2. **Four distinct facts, never merged:** approved (a person said yes) → authorised (a single-use permit was issued) → executed (the system confirmed `SUCCEEDED`) — and, separately, reconciliation for `UNKNOWN`. No screen implies a later fact from an earlier one.
3. **Verified vs stated.** Facts checked by Actarven are shown under a shield heading in solid tiles. Agent-written text is shown under a speech heading, as plain text in a dashed quote, labelled unverified, and never used as evidence.
4. **Deliberate decisions.** Approve and Reject are the same size and weight, each needs a second confirming click, and neither has a keyboard shortcut. Nothing is preselected and Enter never confirms implicitly.
5. **Plain language first, technical detail on demand.** The primary view answers: what, for whom, how much, why a person is needed, what was checked, what the agent claims, what happens next, what actually happened. IDs, hashes and event names sit in "Detalles técnicos" and the audit timeline.

## 2. Brand assets

- Header: horizontal lockup, `actarven-wordmark-original.png` (light) / `actarven-wordmark-original-on-dark.png` (dark), **26 px high × 102 px wide**, explicit `width`/`height` attributes. Sign-in: same files at **44 px × 173 px**.
- Swap the file with the theme (two `<img>` toggled by the theme attribute or a `<picture>` with `prefers-color-scheme` plus the explicit override). Never invert or filter the mark: the mint check must stay mint.
- Favicon: `favicon.ico` plus `favicon-32.png`, `favicon-180.png` (apple-touch), `favicon-192.png` / `-512.png` (manifest). All derived from the app tile.
- Serve everything from the console's own static path. No external font or image requests (IBM Plex woff2 files are vendored too).
- `alt="Actarven"` on the header logo, inside a link to the inbox whose accessible name is "Actarven · ir a la bandeja" / "Actarven · go to inbox".
- Clear space: at least the height of the symbol's "A" on every side. No stretching, shadows, gradients, decorative containers, or redrawing. The SVG traces in the kit are not used.
- The logo is branding, never a status indicator.

## 3. Tokens

All values are in `tokens.css`. Contrast was chosen so every text token passes WCAG AA on `bg`, `surface` and `sunken` in both themes. Measured: `text2` ≥ 6.8:1 (light) and ≥ 7.9:1 (dark); every status colour ≥ 6:1 on its own soft fill; button text on accent 7.3:1 / 10.0:1.

| Token | Light | Dark | Use |
|---|---|---|---|
| `bg` / `surface` / `sunken` | #F6F5F2 / #FFFFFF / #EFEEE9 | #111213 / #17181A / #212326 | page, panels, selected/hover fills |
| `line` / `line-strong` | #E2E0DA / #C4C2BA | #2A2C2F / #45484D | dividers / control borders |
| `text` / `text2` | #15161A / #4E5158 | #EEEDE9 / #B6B8BD | primary / secondary text |
| `accent` (+`-soft`, `on-accent`) | #0D6158 | #62D5C1 | primary action, current nav, authorised steps, focus |
| `warn` (+`-soft`) | #7F4B00 | #EDBB66 | needs decision, executing, unconfirmed, unsealed |
| `ok` (+`-soft`) | #1B6236 | #8BDAA5 | confirmed by the system only |
| `danger` (+`-soft`) | #9F2318 | #F39086 | reject, denied, stopped, integrity error |

Colour carries meaning only. Every coloured chip also carries a word; status is never conveyed by hue alone.

Theme selector: System / Light / Dark. The default is System (`prefers-color-scheme`). The choice persists in `localStorage["actarven-theme"]`, read defensively; if storage is unavailable, fall back to System. Apply it before first paint (inline script in `<head>` setting `data-theme`) to avoid a flash. Language persists the same way (`actarven-lang`); server-rendered pages also honour a cookie so the first response is in the right language.

Typography: IBM Plex Sans 400/500/600 and Plex Mono 400/500, tabular figures (`font-feature-settings: "tnum"`). Scale: amount 48/500 (40 below 620 px), page title 28/500, brief 18/1.55 (17 below 620 px), body 15, secondary ≥ 13, section label 12/600 uppercase with 0.06 em tracking, mono 12–13.

Spacing scale: 4 · 8 · 12 · 16 · 20 · 24 · 28 · 32 · 48. Corner radii: 8 for controls, 12 for panels, 14 for the decision panel, 16 for the sign-in card. All interactive targets are at least 44 px. Focus ring: 2 px `--focus`, 2 px offset, on every control.

## 4. Layout and responsive behaviour

| Width | Header | Inbox |
|---|---|---|
| > 1180 px | logo · nav · tenant + DEMO pill · language · theme · avatar | list (372 px) + detail (max 920 px) |
| 881–1180 px | language and theme move into the account menu (avatar) | same |
| ≤ 880 px | logo · "Menú" button; nav, tenant, DEMO pill and preferences in the menu panel | list stacked above detail |
| ≤ 620 px | — | single column; lifecycle 2×2; tiles stacked; "what happens next" stacked |
| ≤ 400 px | — | decision buttons stacked (Reject first) |

Nav labels are short in both languages (Bandeja/Inbox, Historial/History, Políticas/Policies, Auditoría/Audit); page titles may be longer. Tables keep `min-width: 760px` inside a horizontally scrolling, bordered box. In the implementation, History below 620 px should render the same data as a stacked list (one row per request). The canvas uses the scrolling table because the design tool only edits plain tables.

## 5. Components

- **Header** (`.hdr`): 60 px, surface, bottom line. The active tab has a 2 px accent underline and `aria-current="page"`. Menu panel: `role="dialog"`, closes on Escape and outside click, and returns focus to its trigger.
- **Inbox row** (`.row`, a real `<button>`): customer (ellipsis), amount (600), order, time left. The selected row gets a sunken fill, 600 weight, a 3 px accent bar on the right edge and `aria-current="true"`. ≤ 5 min left shows the time in `danger`. Sort is by expiry. Rows already decided show "· decidida" and "—".
- **Hero**: state chip + deadline (clock icon), amount, "a/to {customer}", then one **brief** sentence that states the request and *why a person is needed* (built from backend facts only: amount, cumulative, rule thresholds).
- **Lifecycle** (`ol.life`): Solicitada → Aprobada → Autorizada → Ejecutada. Each step has a 2 px top bar, a label and a note. The bar colour follows the confirmed state only (see §6).
- **Verified tiles** (`dl.tiles`): Cliente (in agent scope) · Pedido (total) · Regla aplicada (policy name + version).
- **Exposure ruler** (`.expo`): the order's **contractual cumulative if approved**, on a 0–200 € scale with ticks at 50 € (automatic limit) and 200 € (approval limit). Segments: already refunded (solid `text`), reserved by earlier in-flight requests (`text2`), this request (accent hatch). The legend repeats each amount in text, and the `role="img"` label states the total. The values come from the backend's contractual cumulative (refunded by earlier reservations in `reservation_seq` order + earlier in-flight reservations + this amount, ADR-002). They are never computed in the browser.
- **Agent statement** (`blockquote.quote`): plain text, `white-space: pre-line`, escaped, never Markdown or HTML, never linkified. Caption: "Texto escrito por la IA. Actarven no lo comprueba ni lo usa para decidir."
- **Decision panel** (`.decide`): title, three "what happens next" steps, then `Rechazar…` | `Aprobar {amount}`. Clicking either swaps the buttons for an inline confirmation (`Volver` + `Sí, aprobar {amount}` / `Sí, rechazar`). After a response the panel shows "Decisión registrada" and the backend outcome. Double submission is prevented in the UI (the button is disabled while the request is in flight); a repeated call gets 409 `APPROVAL_NOT_PENDING` and changes nothing.
- **Result banner** (`.banner`, `role="status"`, `aria-live="polite"`): shown only from the backend response; its wording per state is in §6.
- **Audit timeline** (`ol.tl`): time (mono), human label, event name (`action.requested`, `action.approved`, `action.grant_issued`, `action.executed`, `action.rejected`, …) from the request's events. A link leads to Audit integrity.
- **Technical details** (`details.tech`, closed by default): request id, tool, agent, policy version + sha256 prefix, argument fingerprint prefix, approval window.
- **Chips** (`.chip` + `c-ok|c-warn|c-no|c-neu|c-acc`): a dot plus a word.
- **Sign-in**: lockup above a 404 px card; language/theme top right; DEMO pill and a "reviewers only" note below. Fields: Usuario/Contraseña with visible labels and `autocomplete`. States: idle, loading (button disabled, spinner, "Entrando…"), invalid (inline per-field messages, `aria-invalid`), error (generic, never says which field), locked, session expired. No registration, password recovery or social login.

## 6. State and copy contract

The console maps backend states to UI exactly as below. The wording is in `copy/`. Any new backend code needs a row here before it can appear in the UI.

| Backend | Chip | Lifecycle | Banner / message (ES) | Money |
|---|---|---|---|---|
| `PENDING_APPROVAL` | Necesita tu decisión (warn) | Aprobada = "Pendiente de ti" | deadline "Caduca a las HH:MM · quedan N min" | none |
| approve 200, `EXECUTING` in flight | Aprobada · ejecutando (warn) | Aprobada + Autorizada accent; Ejecutando… warn | "Aprobada y autorizada. Actarven está haciendo la comprobación final. Todavía no hay resultado." | not yet |
| `SUCCEEDED` | Ejecutada (ok) | all four; Ejecutada ok | "Reembolso de X registrado una vez. Estado confirmado por el sistema: SUCCEEDED, hh:mm:ss." | once |
| `REJECTED` | Rechazada (danger) | Rechazada · por ti | "No se ha movido dinero." | none |
| `EXPIRED` / 409 `APPROVAL_EXPIRED` | Caducada | — | "Nadie decidió en los 15 minutos del plazo…" (the window comes from config, default 900 s) | none |
| 409 `APPROVAL_NOT_PENDING` | Ya decidida | — | "{reviewer} la decidió a las hh:mm… Tu decisión no se ha aplicado." | unchanged |
| `FAILED POLICY_STRICTER_AT_EXECUTION` | Detenida (warn) | — | "…en la comprobación final la misma versión de la política dio un resultado más estricto para el acumulado del pedido. No se ha movido dinero." | none |
| `REVOKED POLICY_NOT_PUBLISHED` / 409 `POLICY_REVOKED` | Revocada | — | "Un operador revocó la versión de la política… No se ha movido dinero." | none |
| `UNKNOWN` | Sin confirmar (warn) | — | "No es un éxito ni un fallo: no se reintenta y no hay que crear otra petición. Un operador lo concilia." | unknown |
| `DENIED` (history only) | Denegada (danger) | — | rule reason | none |

Wording rules:

- "Ejecutada" only for `SUCCEEDED` read from the backend. The executing state never shows a check mark or green.
- The guarantee is **at most one local effect per request** ("Como mucho, una vez"). Never "guaranteed", "always" or "exactly once" for execution.
- `POLICY_STRICTER_AT_EXECUTION` is a re-evaluation of the request's **own** immutable policy version at its contractual cumulative. It is not caused by publishing a newer policy. Publishing a new version requires revoking the current one, and that revocation is what ends open requests (`REVOKED`). The Policy Lab note says exactly this.
- Session expiry never claims a decision was or was not submitted. It sends the reviewer to History to check.
- Sign-in errors are generic. The UI shows no lockout thresholds or session durations until ADR-004's implemented values exist. Once they do, the copy may cite them from configuration.
- Integrity: "Cadena íntegra" only when the server's verification of the chain up to a signed checkpoint succeeded. The window of chained-but-unsealed events is always shown. If verification fails, the page shows the error in danger and hides the intact claim.
- Synthetic data: the DEMO · DATOS SINTÉTICOS pill is visible in the header (or the menu on narrow screens) and on sign-in whenever the deployment runs the demo seed.

## 7. Internationalisation

Spanish and English are complete for every screen (`copy/`). Locale formats: `120,00 €` / `€120.00`, 24-hour times, Europe/Madrid in the demo. The `lang` attribute follows the choice. Long customer names wrap in the detail and are truncated with an ellipsis in the list, which exposes the full name to assistive technology. Labels were checked at their English and Spanish lengths at 1024 px.

## 8. Accessibility

Real buttons, links and labelled inputs throughout. One `h1` per view. Section headings use `h2` with ids referenced by `aria-labelledby`. The lifecycle is an ordered list with `aria-current="step"`. Decision outcomes are announced through `aria-live`. The exposure ruler has a text label and a text legend. `prefers-reduced-motion` disables the spinner animation. Every target is ≥ 44 px, with visible focus everywhere.

## 9. Visual inspection performed (design phase)

The final canvas was rendered in a headless browser at **1440, 1280, 1024, 768 and 390 px**, in light and dark, Spanish and English. The checks covered:

- the menu open at 1024 and 390 px;
- the approve → confirm → executed flow at 1440 px;
- the reject flow at 390 px;
- sign-in idle, invalid, error and session expired;
- History, Policy Lab, Audit and States at all five widths.

Fixes made during inspection:

- the list header and tile layout wrapped awkwardly, and a 3-tile grid left an empty cell at 1024 px;
- the account panel duplicated the navigation on wide screens;
- hard line breaks in sample agent text broke awkwardly;
- several sign-in strings left orphans;
- the History and Policy Lab copy was corrected against the backend semantics (policy revocation vs `POLICY_STRICTER_AT_EXECUTION`).

The remaining checks found no clipping, overlap or page-level horizontal overflow at any width. Tables scroll inside their own box by design.

Representative screenshots are in `screenshots/`. They were rendered with locally installed IBM Plex; the brand images were served locally.

**During implementation** the same matrix (5 widths × 2 themes × 2 languages, plus the error and operational states listed in §6) is repeated against the running console. Screenshots are kept as release evidence under `docs/evidence/ui/`.

## 10. Known limitations of the design artefacts

- All amounts, times, checkpoint numbers and outcomes are illustrative until they are wired to backend responses.
- The audit sealer, signed checkpoints, reviewer accounts and sessions are v0.2 work (ADR-004). Their screens are designed against the proposed contracts, and the copy must be re-checked when those tasks land.
- History on phones is a scrolling table on the canvas. The implementation uses a stacked list (§4).
- The canvas prototype keeps theme/language in browser storage per viewer. The real console must also set them server-side (cookie) for a correct first paint.

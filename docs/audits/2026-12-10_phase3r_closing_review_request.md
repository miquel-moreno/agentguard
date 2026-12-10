# Revisión de cierre focalizada (C4 y C7) — AgentGuard

Fecha de la petición: 2026-12-10
Commit final: `b3aa879` (rama `main`, repositorio privado `miquel-moreno/agentguard`)
Commit de código bajo prueba: `2aa4350`. El commit `b3aa879` solo añade documentación de evidencia.
Revisión anterior: 2026-12-09, sobre `071c378`. Resultado **NO APTO**: C4 FAIL (R01, R02) y C7 FAIL por evidencia (R03). Está en `docs/audits/2026-12-09_phase3r_review_result.md`, copia byte a byte de tu informe, sha256 `a33b888e…`.

## 1. Qué te pido

Es el cierre focalizado que describiste en tu §5, último párrafo: solo C4 y C7, más la evidencia final (tu punto 4). No es una auditoría general.

1. **C4: PASS o FAIL.**
   - **R01.** Comprueba en el código que T4 nunca ejecuta con un resultado menos restrictivo que el de la política inmutable para el acumulado contractual.
   - **R02.** Comprueba que el cliente de referencia trata cualquier 2xx malformado como no confirmado y reintenta con la misma clave y el mismo cuerpo.
2. **C7: PASS o FAIL.** Comprueba con la evidencia que el aislamiento por IP y puerto está demostrado con controles positivos y negativos.
3. **Evidencia final (tu punto 4).** Commit identificable, diff acotado desde `071c378`, CI del commit corregido y confirmación de que no se ha debilitado C1, C2, C3, C5, C6 ni C8.
4. **Un defecto de CI que encontramos nosotros** (§5): valora si la corrección y la forma de leer las ejecuciones antiguas son aceptables.
5. **Veredicto final** para empezar la Fase 4: APTO, APTO CON RESERVAS (con la lista y si alguna bloquea) o NO APTO.

Cita fichero y línea. Si algo no se puede verificar con el material adjunto, dilo.

## 2. Material adjunto

| Fichero | Contenido |
|---|---|
| `agentguard-b3aa879.zip` | `git archive` del commit final. Solo ficheros versionados, sin secretos |
| `diff-071c378..b3aa879.patch` y `diff-stat-071c378..b3aa879.txt` | Diff acotado desde el snapshot que revisaste (sin `uv.lock`), con su resumen |
| `name-status-071c378..b3aa879.txt` | Ficheros cambiados desde tu snapshot |
| `name-status-b3bef37..071c378.txt` | Lo que pediste en R07 sobre la entrega anterior: confirma que `071c378` solo añadía documentación |
| `name-status-2aa4350..b3aa879.txt` | Confirma que el último commit solo añade documentación |
| `git-log.txt` | Historial desde `82b59b1` |
| `SHA256SUMS.txt` | Sumas de los ficheros de la entrega |
| `verify-2aa4350….zip`, `integration-2aa4350….zip`, `smoke-2aa4350….zip`, `secret-scan-2aa4350….zip` | Artifacts de la CI #12 (id `48510176430`) sobre `2aa4350` |
| `proof-db-32091e6.txt`, `proof-r02-32091e6.txt`, `proof-82b59b1-32091e6.txt` | Salidas completas de las tres pruebas antes/después que ejecutó el propietario |
| `c7-ip-isolation.jsonl`, `c7-ip-isolation-FAIL-stale-image.jsonl` | La prueba de aislamiento: la buena y el primer intento fallido |

`git-status.txt` no se adjunta porque está vacío (árbol limpio, 0 bytes). Su sha256 en `SHA256SUMS.txt` es el del fichero vacío, `e3b0c442…b855`.

Dentro del ZIP, las evidencias están en `docs/evidence/`. Los ficheros relevantes para este cierre son:
- `2026-12-09_D1_D2_regression_proofs.md`
- `2026-12-09_D3_ip_isolation.md`
- `2026-12-10_D4_final_evidence.md`

El estado de las condiciones está en `docs/ROADMAP.md`, sección "Second-review conditions".

## 3. C4: qué se cambió (TASK-022, `32091e6`)

**Decisión registrada** en `docs/ROADMAP.md`. La tomó el Tech Lead por delegación expresa del Product Owner.

- **Acumulado contractual.** Es lo ya reembolsado, más las reservas anteriores aún en vuelo, más el importe propio. Las reservas anteriores son las que tienen un `reservation_seq` menor. Es semántica de **prefijo de reservas**, elegida a propósito en lugar de la exposición global.
- **R01, alternativa elegida.** De tus dos alternativas elegimos la de reevaluar en T4; no la combinamos con la validación de monotonía.
  - T4 reevalúa, con sus bloqueos tomados, la misma versión inmutable de la política. Verifica su id y su sha256 y aplica el acumulado contractual.
  - Si el resultado es más estricto que el obtenido (`allow < require_approval < deny`), la petición termina en `FAILED POLICY_STRICTER_AT_EXECUTION`. El grant no se consume y no hay reembolso.
  - Si el resultado es igual o menos estricto, no se relaja nada.
  - Cualquier error termina en `INTEGRITY_ERROR` (fail closed).
  - La comprobación de cota anterior (`<=`) se mantiene como defensa en profundidad.
  - Código: `domain/execution.py`, `reevaluate_for_execution` y la comprobación 10 de `decide_execution`.
- **R06.** La migración 0014 añade `reservation_seq`. Es una secuencia bigint (CACHE 1, NO CYCLE) que se toma en el insert de T1, bajo el bloqueo del pedido. Es NOT NULL y UNIQUE, es inmutable por el trigger guard, y solo el gateway tiene `USAGE` sobre ella. T4 ordena por esta secuencia en lugar de por `(created_at, id)`.
- **R02.** `client/intent.py` valida cada 2xx:
  - el cuerpo es un objeto JSON;
  - `id` es una cadena UUID;
  - `state` pertenece a los estados públicos del contrato (`PUBLIC_STATES`, derivado de `domain/actions.py`).

  Si no se cumple, el cliente reintenta con la misma clave y el mismo cuerpo, y al agotar los intentos devuelve `NotConfirmed`. Es condición de la Fase 4 que el orquestador persista la intención y la clave fuera del modelo, y que nunca cree una intención nueva tras un `NotConfirmed`.
- **Pruebas antes/después** (ejecutadas por el propietario desde un árbol limpio sobre `32091e6`; salidas completas adjuntas):
  - `regression-proof-db`, con PostgreSQL y tu escenario de política no monótona, en sus variantes de reserva **rechazada** y **caducada**: 2 tests FAIL en `071c378` (por aserción, no por error) y PASS en HEAD.
  - `regression-proof --old 071c378`, con tus reproducciones R02: 4 tests FAIL en `071c378` y PASS en HEAD.
  - `regression-proof` contra `82b59b1`: tus 3 reproducciones de la primera auditoría siguen FAIL en `82b59b1` y PASS en HEAD.
- **Arreglos baratos de tus hallazgos no bloqueantes:**
  - R05: la CI ya no exporta los logs de `db`.
  - R06: comentarios corregidos.
  - R07: `regression-proof` rechaza ficheros sin seguimiento.

## 4. C7: qué se cambió (TASK-023, `02c395c`; evidencia en TASK-024)

`isolation_probe` conserva los checks a–i y añade, cuando recibe IPs:

| Check | Qué comprueba |
|---|---|
| j | Desde el sandbox, el gateway responde por IP. Control positivo: demuestra que la red del sandbox funciona |
| k, l | Desde el sandbox, la db y el executor **no** responden por IP y puerto |
| m | En la puerta de enlace del sandbox no hay API de Docker en los puertos 2375 ni 2376 |
| n | La clave del agente recibe 403 en la ruta de revisor |
| p1, p2 | Desde `migrate`, en la red backend, la db y el executor **sí** responden en esas mismas IPs. Control positivo de que las direcciones son correctas |

El script `scripts/demo-isolation-check` obtiene las IPs con `docker inspect` y nunca las imprime. Verifica la topología con `compose config` y falla cerrado ante cualquier salida inesperada.

Resultado, sobre `02c395c`, con el perfil demo en prod y secretos generados: p1, p2 y a–n en PASS. k y l dan `TIMEOUT` (paquetes descartados), m da `REFUSED` y n da `NOT_A_REVIEWER`. `exit=0`.

El **primer intento falló de forma cerrada** (`exit=1`, sin falso PASS) por una imagen vieja del sandbox. La documentación de la demo y la checklist incluyen ahora el paso de reconstruir esa imagen. Los dos ficheros de evidencia van adjuntos.

Límites declarados en THREAT_MODEL T25:
- es una comprobación TCP puntual;
- no se escanean otros puertos, UDP ni otros hosts;
- no cubre escapes de kernel o de contenedor;
- la salida a internet desde `frontend` está abierta por diseño; una allowlist de salida se decidirá en la Fase 4.

## 5. Defecto de CI encontrado por nosotros (transparencia)

Al revisar los artifacts, el Tech Lead encontró que el workflow no definía `shell:`. En ese caso GitHub ejecuta los pasos con `bash -e`, **sin pipefail**. Por eso un paso del tipo `cmd | tee log || status=$?` registraba el estado de `tee` (siempre 0), fuera cual fuera el resultado de `cmd`.

- **Falso verde observado:** solo uno, el `secret-scan` de la CI #10 sobre `071c378`. Gitleaks encontró 1 hallazgo, que era un falso positivo: la evidencia de C8 citaba el fixture de idempotencia. Aun así el job salió verde. El falso positivo está ahora ignorado por su fingerprint exacto (`79de943`) y la allowlist no se ha tocado.
- **Corrección (TASK-025, `2aa4350`):**
  - `defaults: run: shell: bash`, con el que GitHub ejecuta `bash --noprofile --norc -eo pipefail`;
  - `set -o pipefail` en cada paso que usa una tubería;
  - las sustituciones de comandos solo como asignaciones simples.
- **Tests de la corrección:**
  - tests estructurales del workflow;
  - tests de comportamiento que ejecutan el script real de cada paso con herramientas falsas que fallan a propósito: antes del arreglo el paso salía 0 y registraba `exit=0`; ahora sale 1 y registra `exit=1`.
- **Cómo leer las ejecuciones anteriores:** en las ejecuciones #1–#11, la autoridad son los JUnit y los logs, no `exit-codes.txt`. Todos los JUnit muestran 0 fallos y 0 errores. Está documentado en `docs/CI.md`, sección "Exit status (TASK-025)", y en una corrección fechada añadida a `docs/evidence/2026-12-09_C8.md`, sin reescribir el texto original.
- **CI #12 sobre `2aa4350`:** es la primera con estados de salida reales.
  - unit: 2646 tests;
  - regresiones: 7 tests;
  - integración: 661 tests;
  - todo con 0 fallos y 0 errores;
  - estrés 200/200 sin SQLSTATE;
  - smoke con 24 pasos y resumen en PASS;
  - gitleaks: 33 commits, sin hallazgos.

## 6. Pendientes que no tocamos

Siguen pendientes las reservas no bloqueantes de tu informe anterior (R04, logins separados por operador, fijar las acciones por SHA, protección de rama, aviso de deprecación de httpx, B05 solo para instalación limpia) y la allowlist de salida para la Fase 4. Dependabot tiene 4 PRs abiertos que no se fusionarán hasta después de esta revisión.

## 7. Formato de respuesta

1. C4: PASS o FAIL, con referencias.
2. C7: PASS o FAIL, con referencias.
3. Evidencia final: aceptada o no, y por qué.
4. Valoración del defecto de CI y de su corrección.
5. Hallazgos nuevos, si los hay: id, severidad, fichero:línea, reproducción y corrección.
6. Veredicto: APTO, APTO CON RESERVAS o NO APTO para la Fase 4, con sus condiciones.

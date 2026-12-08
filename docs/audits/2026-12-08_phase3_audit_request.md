# AgentGuard — Informe consolidado para la auditoría externa independiente (checkpoint Fase 3 → Fase 4)

Fecha: 8 de diciembre de 2026 · Preparado por: Tech Lead (Claude) · Para: auditor externo independiente (ChatGPT) y product owner (Miquel)

> **Estado del checkpoint.** Las cuatro tareas de la Fase 3 han pasado sus tests de integración y están commiteadas. Según `docs/ROADMAP.md`, la Fase 4 (agente real, CI y release v0.1) **está bloqueada** hasta que:
> 1. se revisen las conclusiones de esta auditoría;
> 2. el product owner autorice continuar de forma explícita (la autorización se registra con fecha en `docs/ROADMAP.md`).

---

## 1. Qué pedimos al auditor

Una revisión independiente de **seguridad, corrección y mantenibilidad** del repositorio adjunto. En concreto:

1. **Hallazgos.** Clasifícalos por severidad (crítica / alta / media / baja / informativa). Para cada uno indica:
   - el fichero y la función;
   - un escenario concreto de fallo o ataque;
   - una recomendación.
2. **Verificación de las garantías** de la sección 5. ¿Se sostienen con el código y los tests reales? Busca cualquier camino que produzca:
   - un efecto (reembolso) sin autorización válida;
   - un efecto duplicado;
   - un efecto con argumentos distintos a los aprobados;
   - un cambio de estado sin evento de auditoría.
3. **Las áreas de riesgo de la sección 8**, que hemos priorizado nosotros. No te limites a ellas.
4. **Calidad de los tests.** ¿Hay garantías que solo están "probadas" contra mocks o contra expectativas que el propio implementador escribió?
5. **Veredicto.** Uno de estos tres:
   - **apto para Fase 4**;
   - **apto con condiciones** (lista cerrada);
   - **no apto** (bloqueantes).

No buscamos opinión sobre el producto o el mercado, sino sobre si lo construido cumple lo que dice.

---

## 2. Qué es AgentGuard (resumen)

Es un gateway self-hosted de **autorización determinista para acciones de agentes de IA**. El agente solo *propone* una acción estructurada. AgentGuard:

1. autentica al agente;
2. valida estrictamente los argumentos;
3. decide con una política versionada (`allow` / `require_approval` / `deny`);
4. si hace falta, obtiene aprobación humana ligada a los argumentos exactos;
5. ejecuta el efecto en un **ejecutor separado**, con un permiso de un solo uso;
6. lo registra todo en una auditoría correlacionada y append-only.

La demo es sintética: reembolsos (`refund.create`) y consulta de pedidos (`orders.read`) en un modelo multi-tenant (`acme`, `globex`).

**Stack:** Python 3.12, FastAPI, PostgreSQL, SQLAlchemy Core (SQL explícito), Alembic, Docker Compose y uv. Es un monolito modular con **dos procesos**: gateway y ejecutor.

---

## 3. Estado del proyecto

| Fase | Contenido | Estado |
|---|---|---|
| 0 | Plan, evaluación de CapFence, entorno WSL2 endurecido, guardarraíles del implementador | Hecha |
| 1 | Bootstrap, arquitectura, threat model, ADR-001/002 | Hecha (CI pendiente → Fase 4) |
| 2 | Corte vertical: esquema y roles, auth por API key, evaluador, peticiones, ejecutor con grants, aprobaciones, auditoría | **Hecha** |
| 3 | Endurecimiento: reconciliador, revocación, carreras deterministas, matriz de fallos, escenarios e2e, bypass de lectura | **Hecha** |
| — | **Checkpoint: auditoría externa** | **En curso** |
| 4 | CI, agente Claude real en `examples/`, README, release v0.1 | Bloqueada |
| v0.2 | Policy lab (publicar/simular/diff), UI de revisión, cadena de hashes en auditoría | Más adelante |

**Commits por tarea** (un commit por tarea, tras pasar los tests de integración):

| Tarea | Commit | Contenido |
|---|---|---|
| TASK-001 | `bb07511` | Bootstrap |
| T-003 | `79cc77d` | Docs de diseño |
| TASK-004 | `d4f4dea` | Esquema núcleo, roles de BD, seed |
| TASK-005 | `d120c5f` | Auth por API key, aislamiento de tenant |
| TASK-006 | `e9b5e3f` | Evaluador determinista, JSON estricto |
| TASK-007a | `83b8bc6` | Action requests, decisión, idempotencia |
| TASK-008 | `0a47eca` | Ejecutor separado, grants, logins por servicio |
| TASK-009 | `b70a93e` | Aprobaciones humanas |
| TASK-010 | `9bda17a` | Auditoría append-only y correlación |
| TASK-011 | `174adcc` | Reconciliador |
| TASK-012 | `8d9df7b` | Revocación, lock de política en T1, pause points y carreras |
| TASK-013 | último commit | Bypass de lectura, matriz de fallos, escenarios e2e |

**Tests (última ejecución, 8-dic-2026):**
- **Unitarios:** 1.256 en verde (`make verify`, que también pasa ruff y mypy `--strict`).
- **Integración:** 487 en verde contra PostgreSQL real en Docker. Tardan unos 57 s e incluyen la prueba de estrés.
- **Fallos en la primera ejecución:** TASK-004, 008 y 013 tuvieron fallos que se analizaron uno a uno. En TASK-013, los 4 fallos eran expectativas erróneas de los tests, no errores del producto; se documentaron en el informe de la tarea antes de corregirlos.

---

## 4. Arquitectura implementada frente a la diseñada

| Elemento | Diseño (Fase 0) | Implementado | Diferencia |
|---|---|---|---|
| Procesos | Gateway y ejecutor separados | Igual. El ejecutor no publica puerto y solo está en la red interna `backend` | — |
| Ejecutor | Recibe solo un id | Recibe **solo `grant_id`**, más un token de servicio (`hmac.compare_digest`). Relee la petición inmutable de la BD y recalcula el fingerprint | — |
| Logins de BD | Uno por servicio | `gateway_app` → `agentguard_gateway`; `executor_app` → `agentguard_executor`. Los CLIs entran como owner y bajan de rol con `SET LOCAL ROLE` (reconciliador → gateway, revocación → `policy_admin`) | Falta un login dedicado de operador |
| Canonicalización | RFC 8785 | Implementación propia para un subconjunto sin floats, con enteros acotados a ±(2^53−1). Fingerprint SHA-256 | Subconjunto acotado a propósito |
| Transacciones | T1–T4 (ADR-002) | T1 decide; T2 aprueba; T3 emite el grant; T4 ejecuta el efecto y consume el grant **en la misma transacción**. Se añaden R (lectura), el reconciliador y la revocación | Se añaden R y el lock de política en T1 |
| Locks | Orden global | Advisory lock de política (compartido en T1–T4, R, reconciliador y revoke-action; exclusivo en revoke-policy) → request → approval → grant → order. `clock_timestamp()` tras los locks | — |
| Máquina de estados | Definida | Forzada por trigger, con columnas de contenido inmutables. Único condicional: `AUTHORIZED → SUCCEEDED` solo para herramientas `read_only` sin grant | — |
| Auditoría | Correlacionada | 17 tipos de evento catalogados (test AST en ambos sentidos), `verify_chain` y CLI `trace`. Append-only por trigger, también para el owner | Sin cadena de hashes (v0.2) |
| Aprobaciones | Ligadas al fingerprint | El revisor ve los `args_canonical` almacenados. El plazo de la aprobación limita el **efecto**: se comprueba en T2, se acota en T3 y se recomprueba en T4 | — |
| Policy lab / UI | Previsto en MVP | **Movido a v0.2** | Decisión de alcance |
| Reconciliador | Reconciliación de UNKNOWN | CLI de operador, una pasada, sin programador. Nunca reintenta ni crea efectos | Sin scheduling en v0.1 |
| Revocación | CLI | `revoke policy` / `revoke action`, con códigos de motivo cerrados y nombre de operador restringido | — |

**Documentos de referencia en el repo:**
- `docs/ARCHITECTURE.md`
- `docs/THREAT_MODEL.md` (T1–T16)
- `docs/adr/ADR-001-policy-evaluator.md`
- `docs/adr/ADR-002-authorization-execution.md`: el núcleo; incluye las notas de implementación por tarea
- `docs/FAULT_MATRIX.md`
- `docs/ROADMAP.md`
- `docs/STATUS.md`
- `CLAUDE.md`

---

## 5. Garantías que afirmamos (a verificar)

1. **Como mucho un efecto local por autorización**, y exactamente uno si T4 hace commit. Hay una fila de refund por request (UNIQUE) y el grant se consume atómicamente con el efecto: `CONSUMED` ⇔ `SUCCEEDED` para herramientas con efecto.
2. **Sin efecto con argumentos distintos a los autorizados.**
   - El ejecutor recalcula el fingerprint desde la fila almacenada y lo compara con el de la petición y con el del grant.
   - Los argumentos son inmutables por privilegios de columna y por trigger.
3. **Sin efecto tras perder validez.** Si la política se revoca, la aprobación caduca, el grant caduca o el saldo no alcanza, T4 lo comprueba bajo locks con `clock_timestamp()`.
4. **Sin cambio de estado sin su evento de auditoría** en la misma transacción. Fallo F8 inyectado: si falla el insert de auditoría, se revierte todo.
5. **Aislamiento de tenant.** El tenant sale de la credencial, todas las consultas lo filtran y las FKs compuestas lo incluyen. Otro tenant obtiene un 404 idéntico.
6. **Mínimo privilegio en BD.** El gateway no puede escribir refunds ni orders; el ejecutor no puede tocar políticas ni aprobaciones; nadie hace `DELETE`. Está probado con los logins reales (42501).
7. **Fail closed.**
   - Sin política, política manipulada o error de evaluación → `deny`.
   - BD caída → 503, sin registro.
   - Ejecutor caído → `UNKNOWN`, nunca una suposición.
8. **Sin eco de la entrada en errores ni logs.** Las respuestas son `problem+json` con mensajes fijos; los logs usan códigos fijos más el id de correlación.

**No afirmamos:**
- exactly-once frente a sistemas externos;
- protección frente a un superusuario de BD malicioso;
- detección de prompt injection;
- protección frente a DoS más allá de los límites básicos.

---

## 6. Decisiones técnicas relevantes

- **Evaluador propio y acotado** (ADR-001) en lugar de Cedar u OPA. Precedencia `deny > require_approval > allow`. Sin regla aplicable → `deny NO_MATCHING_RULE`. Documento de política validado con Pydantic `extra="forbid"`.
- **Advisory locks en lugar de `FOR SHARE` sobre `policy_versions`.** Evitan dar `UPDATE` sobre políticas a gateway y ejecutor. Son **cooperativos**: solo protegen el código que los toma.
- **El ejecutor no bloquea la fila de approval**, porque solo tiene `SELECT` y `FOR UPDATE` requiere `UPDATE`. Se apoya en que todo escritor de approvals bloquea antes la request. También es cooperativo.
- **`UNKNOWN` se resuelve por caducidad solo para el efecto local.**
  - El reconciliador prueba "sin efecto" con el grant caducado y no consumido más la ausencia de refund.
  - Para una futura herramienta externa queda documentado que habría que consultar al proveedor.
- **La revocación no toca `UNKNOWN`.** Afirmaría "sin efecto" sin pruebas.
- **El lock compartido en T1 (TASK-012)** cierra la carrera "petición creada durante la revocación".
- **El bypass de lectura (TASK-013)** no usa grant ni ejecutor, pero sí aplica la política, el lock, la auditoría y el mismo scoping que `get_order`. El resultado nunca se persiste ni se registra en logs. Un replay vuelve a leer.
- **Pause points de test** (`agentguard.testing.hooks`) dentro del paquete:
  - son inertes salvo con `AGENTGUARD_ENV=test` y `AGENTGUARD_TEST_HOOKS=1`;
  - el gateway, el ejecutor y todos los CLIs se niegan a arrancar con hooks fuera de `test`;
  - también sirven para inyectar fallos (`Crash`).
- **Auditoría sin texto libre.** Los motivos son códigos cerrados y hay claves de payload prohibidas (argumentos, importes, claves, tokens), comprobadas tanto en el catálogo como con un barrido de las filas.

---

## 7. Pruebas realizadas y resultados

| Bloque | Qué demuestra | Resultado |
|---|---|---|
| Evaluador (≥40 escenarios escritos a mano) | Límites de importe, divisa, scope, tenant, versión, políticas inválidas | Verde |
| Privilegios exactos | Grants exactos por rol y columna; denegaciones con los logins reales | Verde |
| Concurrencia | 20 llamadas concurrentes con un grant → 1 refund; 10 aprobaciones concurrentes → 1; dos refunds que exceden el saldo → uno `FAILED` | Verde |
| Carreras deterministas (pause points) | Revocación contra T1, T2, T4 y el reconciliador, en ambos órdenes; T4 bloqueado más allá de la caducidad | Verde |
| Estrés | 200 iteraciones con semilla, mezclando T4, aprobaciones, revocaciones y reconciliador. Sin `40P01`, con invariantes globales | Verde (≈30 s) |
| Matriz de fallos F1–F15 | BD caída, crash en T1/T3/T4/R/revocación/reconciliador, ejecutor caído o con token malo, fallo de auditoría, lock timeout, política manipulada | Verde |
| Escenarios e2e (51, escritos a mano) | Comportamiento completo por HTTP, legible como especificación | Verde |
| Auditoría | Cada escenario produce una cadena válida (`verify_chain`); una cadena manipulada se detecta (exit 3) | Verde |
| Smoke en vivo (TASK-008) | Stack completo en Docker con HTTP real gateway → ejecutor: 10 € → `SUCCEEDED`, 60 € → `PENDING_APPROVAL`, 300 € → `DENIED`, ejecutor sin token → 401 | Verde |

**Cómo se ejecutan:**

```bash
make verify
sudo docker compose --profile test build
sudo docker compose --profile test run --rm tests
```

`make verify` corre los tests unitarios, ruff y mypy. Los dos comandos de Docker lanzan la integración, que es la parte manual del owner.

---

## 8. Limitaciones conocidas y riesgos abiertos (dónde pedimos que mires primero)

**Riesgos técnicos**
1. **Advisory locks y lecturas de approvals cooperativas.** Cualquier camino futuro que escriba sin tomar los locks en el orden global rompería las garantías. ¿Hay hoy algún camino así?
2. **Los CLIs entran con la credencial del owner de migraciones** y bajan de rol con `SET LOCAL ROLE`. Un fallo antes del `SET ROLE`, o un CLI nuevo que lo olvide, operaría como owner. Falta un login dedicado de operador.
3. **La auditoría no es tamper-evident frente al superusuario.** Los triggers append-only pueden desactivarse y no hay cadena de hashes ni anclaje externo (v0.2).
4. **Ejecutor alcanzable desde el host.** En Linux, el host llega a las redes de Docker. La protección real es el token más la validez del grant; el aislamiento de red es solo defensa en profundidad. Verificado: sin token → 401.
5. **Código de test en el paquete de producción** (`testing/hooks.py`). Inerte y con negativa de arranque, pero es superficie.
6. **La mayoría de los tests de integración ejecutan el ejecutor en proceso.** La ruta HTTP real gateway → ejecutor solo se cubre en el smoke de TASK-008 y en los tests F5/F14, que usan un transport httpx sobre la app real del ejecutor.
7. **Sin rate limiting ni límites de carga** más allá del tamaño de cuerpo (16 KiB) y del timeout del ejecutor (5 s).
8. **Secretos de desarrollo falsos en `compose.yaml`**, nombrados `dev-only-not-a-secret-…`. No hay secretos reales en el repo.
9. **Aviso de deprecación de httpx** en `starlette.testclient`, pendiente.
10. **Demo limitada:** una divisa (EUR), importes enteros en unidades menores y un subconjunto de JSON sin floats.

**Riesgos de proceso (para valorar la independencia de las pruebas)**

11. **Mismo modelo para el código y los tests.**
    - El implementador (Claude Code) escribió tanto el código como los tests y sus expectativas.
    - El Tech Lead revisó cada diff antes de Docker, pero ambos son el mismo modelo base.
    - Los escenarios "escritos a mano" los escribió el implementador desde la especificación, no ejecutando el código; aun así, **no son independientes en sentido estricto**.
    - Por eso esta auditoría tiene valor.
12. **Desviaciones de la regla de edición.** El implementador incumplió tres veces la regla "editar solo con Write/Edit", y en las tres lo declaró en su informe:
    - TASK-011: `sed` y un script en tests y config;
    - TASK-012: formateador sobre tests;
    - TASK-013: un fichero de `src/agentguard/testing/` escrito con script y después reescrito con Write.

    Se revisaron los diffs afectados. Desde TASK-013, los formateadores `ruff format` y `--fix` están permitidos de forma explícita.
13. **Sin CI todavía.** Los tests de integración los ejecuta el owner a mano (`ag-check`). El repo aún no está en GitHub y el email de autor de git es un placeholder.
14. **Fallos de primera ejecución corregidos en tests, no en producto** (TASK-004, 008 y 013). Cada uno se analizó antes de tocar nada; pedimos que valores si alguno ocultaba un problema real.

---

## 9. Preguntas concretas para el auditor

1. ¿Existe alguna secuencia, concurrente o no, que produzca un refund sin `SUCCEEDED`, dos refunds para una request, o un refund tras una revocación ya confirmada?
2. ¿Es correcta la decisión de resolver `UNKNOWN` por caducidad para el efecto local? ¿Hay alguna ventana en la que el reconciliador marque `EXPIRED` y T4 todavía pueda hacer commit?
3. ¿Son suficientes el token de servicio y el grant como protección del ejecutor, o hace falta mTLS u otra capa antes de la v0.1?
4. ¿Es aceptable para la v0.1 el patrón owner + `SET LOCAL ROLE` en los CLIs, o es bloqueante?
5. ¿Ves fugas de datos en los logs, los errores o la auditoría, en especial en el bypass de lectura?
6. ¿Qué cambiarías **antes** de añadir el agente real de la Fase 4, que será la primera vez que un modelo genere peticiones de forma no controlada?

---

## 10. Contenido del paquete y cómo navegarlo

- `agentguard-<commit>.zip`: el repositorio completo en el último commit, generado con `git archive`, así que solo contiene ficheros versionados (sin `.venv`, `.env` ni cachés).
- `agentguard-reports.zip`: los informes del implementador de cada tarea (`REPORT_TASK-0NN.md`), con sus "decisiones para revisión" y desviaciones declaradas.
- `git-log.txt`: el historial de commits.
- Este documento.

**Orden de lectura sugerido:**
1. `docs/ARCHITECTURE.md`
2. `docs/adr/ADR-002-authorization-execution.md`
3. `docs/THREAT_MODEL.md`
4. `docs/FAULT_MATRIX.md`
5. Después el código:
   1. `src/agentguard/domain/` (lógica pura)
   2. `persistence/` (transacciones T1–T3, R, reconciliador, revocación)
   3. `executor/service.py` (T4)
   4. `migrations/versions/` (roles, triggers, privilegios)
6. Por último los tests: `tests/integration/test_faults.py`, `test_revocation*.py`, `test_e2e_scenarios.py` y `scenarios/e2e.json`.

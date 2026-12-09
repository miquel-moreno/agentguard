# Segunda revisión externa (focalizada) — Remediación Fase 3R de AgentGuard

Fecha de la petición: 2026-12-09
Commit bajo revisión: `071c378` (rama `main`, repositorio privado `miquel-moreno/agentguard`)
Auditoría anterior: 2026-12-08, sobre `82b59b1`, resultado **NO APTO** (`docs/audits/2026-12-08_phase3_audit_result.md`, copia byte a byte de tu informe).

## 1. Qué te pido

Esta es la revisión focalizada que pediste en tu informe (§8). No es una auditoría completa nueva. Te pido cuatro cosas:

1. Para **cada puerta C1–C8**, que digas **PASS** o **FAIL**. Basa el veredicto en el código de `071c378` y en la evidencia adjunta, no en lo que dicen nuestros documentos.
2. Que compruebes que las **reproducciones de tu informe** (§9.2 H03, §9.5 M02, §9.6 M05) fallan en `82b59b1` y pasan en `071c378`.
3. Que detectes **regresiones o fallos nuevos** introducidos por la remediación. Clasifícalos con la misma escala de severidad de tu informe.
4. Un **veredicto final** para empezar la Fase 4 (agente real + v0.1). Debe ser uno de estos tres:
   - **APTO**;
   - **APTO CON RESERVAS**, con la lista exacta de reservas y si alguna bloquea;
   - **NO APTO**.

Cita fichero y línea en cada conclusión. Si algo no puedes verificarlo con el material adjunto, dilo explícitamente en lugar de suponerlo.

## 2. Material adjunto

| Fichero | Contenido |
|---|---|
| `agentguard-071c378.zip` | `git archive` del commit `071c378`. Contiene solo ficheros versionados, sin secretos locales |
| `diff-82b59b1..071c378.patch` | Diff completo desde el snapshot auditado (sin `uv.lock`) |
| `diff-stat-82b59b1..071c378.txt` | Resumen del diff |
| `git-log.txt` | Historial completo, con fechas y autor |
| `git-status.txt` | Estado del árbol al empaquetar (debe estar vacío) |
| `SHA256SUMS.txt` | Sumas de los ficheros anteriores |
| `verify-b3bef37….zip`, `integration-b3bef37….zip`, `smoke-b3bef37….zip`, `secret-scan-b3bef37….zip` | Artifacts de la CI, ejecución `48366871962`, sobre `b3bef37` |

Dentro del ZIP del código, la evidencia está en `docs/evidence/` (C7 y C8). El estado de las puertas está en `docs/ROADMAP.md`. Las garantías reformuladas están en `docs/GUARANTEES.md` y la política de logs en `docs/LOGGING.md`. La CI está descrita en `docs/CI.md` y los pasos del propietario en `docs/RELEASE_CHECKLIST.md`.

Entre `b3bef37` y `071c378` hay un único commit, que solo toca documentación: `docs/ROADMAP.md`, `docs/STATUS.md` y `docs/evidence/2026-12-09_C8.md`. La CI de `071c378` (ejecución CI #10) también está en verde.

## 3. Puertas y commits

| Puerta | Hallazgos | Tarea | Commit |
|---|---|---|---|
| C1 | H01 (el replay de lectura devolvía datos frescos), B03 (`require_approval` en herramientas de solo lectura) | TASK-014 | `371bd12` |
| C2 | H02 (contrato temporal), B04 (T4 expiraba UNKNOWN) | TASK-016 | `0edcb60` |
| C3 | H03 (alcance y tenant configurables por política), M06 (inmutabilidad de políticas) | TASK-015 | `dc8128f` |
| C4 | M01 (límite acumulado por pedido), M05 (503 honesto) | TASK-017 | `9cb340a` |
| C5 | M02 (higiene de logs) | TASK-018 | `385cb7f` |
| C6 | M03 (verificador de la cadena de auditoría), M04 (garantías demostrables) | TASK-019 | `57e3ada` |
| C7 | M07 (roles mínimos de operador), M08 (aislamiento de la demo) | TASK-020 | `32d8883` |
| C8 | CI, reproducibilidad, smoke real de dos procesos | TASK-021 + pasos del propietario | `33d2269`, `b3bef37` |

## 4. Decisiones del Product Owner (8 dic 2026)

Están registradas en `docs/ROADMAP.md`. Son decisiones de diseño aceptadas: no te pido que las reabras, pero sí que verifiques que la implementación las cumple fielmente.

- **C2 / H02, opción A.** La validez se juzga en el punto de linealización de la autorización: la comprobación final en T4, con todos los bloqueos tomados y con el reloj de la base de datos (`clock_timestamp()`). La visibilidad del commit puede quedar después del deadline. **No** afirmamos "ningún commit después del deadline".
- **C4 / M01, opción B.** Los umbrales de aprobación y de denegación se aplican al importe acumulado por pedido, es decir, lo ya reembolsado más lo que está en vuelo más lo nuevo. Se vuelve a imponer en T4 bajo el bloqueo del pedido.

## 5. Evidencia del propietario (C7 y C8)

- **Prueba de aislamiento de la demo (C7)**, sobre `32d8883`, con el overlay de producción y secretos generados: 9 de 9 comprobaciones PASS (a–i), exit 0. Ver `docs/evidence/2026-12-09_C7_isolation_probe.md`.
- **Prueba de regresión** (`scripts/regression-proof`, sobre `33d2269`): las 3 reproducciones salen FAIL en `82b59b1` y PASS en HEAD, y la ejecución termina con exit 0.
- **Smoke real** (`scripts/smoke`, en el host): 24 pasos PASS. Cubre lo siguiente:
  - allow, replay, aprobación, deny;
  - el ejecutor rechaza las llamadas sin token;
  - con el ejecutor caído, la petición queda UNKNOWN y el reconciliador la cierra como EXPIRED sin pagar;
  - tres trazas de auditoría con exit 0.
- **gitleaks en todo el historial.** Hubo 1 hallazgo: `generic-api-key` en `tests/unit/test_intent_client.py:36`, cuyo valor es la clave de idempotencia de prueba `intent-0f3c9a1e`. Se clasificó como falso positivo y se ignoró por su huella exacta en `.gitleaksignore`, con una justificación. La allowlist de `.gitleaks.toml` no se tocó. Después, 0 hallazgos.
- **Identidad.** Se usa `.mailmap`, sin reescribir el historial.
- **CI** (ejecución `48366871962`, sobre `b3bef37`):
  - `verify`: 2243 unitarios + 3 de regresión;
  - `integration`: 640 tests, más `stress.json` con 200 de 200 iteraciones y sin errores SQLSTATE;
  - `smoke`: PASS;
  - `secret-scan`: PASS.

  Se registra el digest de la imagen `postgres:17`.

## 6. Incidencias del proceso y cambios en tests (transparencia)

- **TASK-014.** `ruff format` reformateó los bloques Python de tu informe dentro de `docs/audits`. Se restauró el original byte a byte, con los sha256 verificados (`ffc0f9ba…` la petición y `18445bae…` el resultado), y ruff excluye ahora `docs/audits`.
- **TASK-015.** El primer arranque falló porque el id de revisión de la migración 0011 tenía 33 caracteres y Alembic admite como máximo 32. Se acortó a `0011_policy_lifecycle` y se añadió un test unitario que vigila la longitud y la cadena de revisiones.
- **TASK-015.** Cambio de expectativa en los tests fuera de alcance: el motivo pasa de `NO_MATCHING_RULE` (y en dos fixtures de `REFUND_ABOVE_APPROVAL_LIMIT`) a `RESOURCE_OUT_OF_SCOPE`. El efecto `deny` no cambia.
- **TASK-017.** Se añadió la columna nueva al test de inventario de columnas monetarias.
- **TASK-018.** El cuerpo del 500 gana `"code": "INTERNAL_ERROR"`.
- **TASK-020.** Dos tests leían ficheros al importarse y daban errores de recolección dentro del contenedor. Ahora los leen de forma diferida, y un guard AST prohíbe la E/S de ficheros a nivel de módulo en los tests.
- **TASK-021.** El test de secretos de desarrollo fija una URL de administrador generada, porque el código nuevo rechaza antes la contraseña de dueño de ejemplo. Las aserciones no cambian.
- **Proceso.** El agente implementador escribió ficheros mediante scripts en algunas tareas, contra la norma del proyecto. Se declaró cada vez y se revisó el resultado. No se eliminó ningún test.

## 7. Pendientes declarados (no bloqueantes según nosotros; valóralo tú)

- **Acciones de GitHub.** Siguen fijadas por etiqueta mayor (v4/v5/v6), que generan avisos de deprecación de Node 20. Dependabot tiene abiertas propuestas para la v7, sin fusionar hasta esta revisión. Fijarlas por SHA y activar la protección de rama quedan para después.
- **Fichero de versiones de la CI.** En `versions.txt` de `integration`, la línea `tests_image_python` captura salida de Compose (cosmético).
- **Deprecación de `httpx` en el TestClient de Starlette.**
- **Límite acumulado.** Falta un índice para la consulta del acumulado y mostrar el acumulado al revisor humano.
- **Logins separados por operador.** Se usa `SET LOCAL ROLE` sobre un login común; los logins separados se harán después de la v0.1.
- **B05.** Tratado solo para instalación limpia.

## 8. Formato de respuesta

1. Tabla C1–C8: PASS/FAIL, evidencia y referencias.
2. Resultado de las reproducciones §9.2 / §9.5 / §9.6.
3. Hallazgos nuevos: id, severidad, fichero:línea, reproducción y corrección propuesta.
4. Opinión sobre los pendientes de la §7: cuáles aceptas como no bloqueantes.
5. Veredicto final: APTO / APTO CON RESERVAS / NO APTO para empezar la Fase 4, y las condiciones si las hay.

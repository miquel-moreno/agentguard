# AgentGuard — segunda revisión externa focalizada (Fase 3R → Fase 4)

**Fecha:** 9 de diciembre de 2026  
**Snapshot:** `071c378396740e72440023f2b05c06409383bbf7`  
**Referencia:** auditoría de 8-dic sobre `82b59b1`; petición `SEGUNDA_REVISION_FASE3R.md`, §§1–8.  
**Veredicto: NO APTO todavía para iniciar el agente real.** Seis puertas PASS; C4 FAIL funcional; C7 FAIL de suficiencia de evidencia. No hay motivo para rediseñar el sistema. Las correcciones son acotadas.

## 0. Método, integridad y alcance

- Leí el informe original (incluidos los criterios exactos §8 y reproducciones §9), la petición de segunda revisión, ambos archivos de código, el diff, el historial y los cuatro artifacts CI. La copia del informe original dentro del nuevo repositorio coincide byte a byte con la que entregué (SHA-256 `18445bae6928d49be82004783f3807ea799608c69e77561644b7a2f967e5ddad`).
- Verifiqué los cuatro SHA-256 de los ficheros disponibles en `SHA256SUMS.txt`: ZIP, patch, diff-stat y git log (nombre local `git-log(1).txt`); coinciden. El comentario ZIP contiene el SHA completo indicado. Apliqué el patch al archivo original: el contenido de los archivos resultantes coincide con el nuevo snapshot, salvo `uv.lock`, expresamente excluido del diff. No hay objetos Git para autenticar por sí mismos los commits intermedios. El `git-status.txt` vacío no se adjuntó: acepto la explicación de los 0 bytes como declaración del propietario, no como observación independiente del estado de su checkout.
- Ejecuté el fichero de tres regresiones sin cambios en ambos snapshots, utilizando `PYTHONPATH=src` y pytest local. Además, ejecuté una selección de 14 módulos unitarios de la remediación y tres reproducciones nuevas detalladas abajo. Entorno del auditor: Python 3.13.5, librerías preinstaladas, sin `psycopg`, Docker ni PostgreSQL. Resultado de selección: **450 passed, 22 failed, 19 errors**; los 41 fallos/errores tienen la misma causa observada (`ModuleNotFoundError: psycopg`). No equivalen a fallos de producto. No ejecuté la suite PostgreSQL ni reconstruí las imágenes. Los resultados de integración y smoke son evidencia aportada, no ejecuciones propias. No certifiqué GitHub remotamente ni el entorno de la torre.
- Los ZIP de CI son de `b3bef37005704cc77d8b8fd00eabad4ed14bedbe`, ejecución `48366871962.1` (verify/integration versions). El historial y la petición dicen que `071c378` solo agrega documentación; no se adjunta el diff entre esos dos commits ni los artifacts de CI #10. No confundo ambas ejecuciones. La evidencia de C8 es sustancial para el código probado; confirmar equivalencia y nueva CI en el próximo checkpoint.
- Se respetan las decisiones C2=A (validez temporal en el instante de autorización, no en commit físico) y C4=B (límite acumulado por pedido, no por llamada). No se exige v0.2, RLS, mTLS ni protección contra un DBA malicioso.

## 1. Tabla de puertas C1–C8

`PASS` = corrección y criterio suficientemente sustentados por el código y la evidencia disponible dentro del alcance v0.1. `FAIL` = discrepancia funcional o evidencia insuficiente para cerrar el criterio. No equivale necesariamente a vulnerabilidad explotada.

| Puerta | Veredicto | Evidencia y referencias |
|---|---|---|
| C1 — H01/B03 | **PASS** | `src/agentguard/api/actions.py:283–298` ya retorna 200 y `result=null` en replay sin invocar ReadStore; `persistence/reads.py:128–172` conserva lock de política, scoping, estado y auditoría de nueva lectura. `domain/policy.py:126–138` rechaza aprobación para lectura. `tests/integration/test_reads.py:175–269,318–358` cubre datos modificados, revocación confirmada y replay durante lock exclusivo, y política inválida; la CI registra PASS. |
| C2 — H02/B04 | **PASS** | `src/agentguard/executor/service.py:229–294` lee el reloj de BD una vez tras locks; `domain/execution.py:207–214,263–279` compara estrictamente contra deadlines y no concluye UNKNOWN; SQL de consumo `executor/service.py:149–154`, escrituras atómicas `347–392,436–442`. Tests `tests/integration/test_time_contract.py:215–350,371–465` ejercitan antes/después del deadline y UNKNOWN; los cuatro casos temporales aparecen PASS en integration.log:1715–1718. |
| C3 — H03/M06 | **PASS** | Guard obligatorio `src/agentguard/domain/evaluator.py:182–201`; tenant y scope SQL `persistence/orders.py:34–69`, hechos `persistence/facts.py:21–39`; recheck T4 `executor/service.py:188–199,281–283`, rechazo `domain/execution.py:285–288`. Política leída y hash verificado bajo lock `persistence/policies.py:112–141,155–182`; trigger lifecycle `migrations/versions/0011_scope_guard_policy_lifecycle.py:63–74,91–145`. Tests `tests/integration/test_scope_guard.py:220–301,346–466` y `test_policy_lifecycle.py:133–247`; H03 reproducido. |
| C4 — M01/M05 | **FAIL** | T1 sí serializa acumulado y decide correctamente (`persistence/policies.py:193–218`, `persistence/cumulative.py:44–62`, `persistence/actions.py:250–271`; 0012:48–54). T4 usa prefijo histórico y solo compara `actual <= registrado`, no asegura que la política aplicada siga siendo válida con el nuevo acumulado (`persistence/cumulative.py:64–84`, `domain/execution.py:217–224,297–303`). Nueva reproducción R01. M05 sí está corregido en `api/problems.py:40–44`; el cliente reutiliza clave, pero tiene defectos de validación de respuesta (R02). |
| C5 — M02 | **PASS** | `api/health.py:25–45`, `api/problems.py:144–164`, `api/correlation.py:65–140`, `logging_config.py:27–51`, `serve.py:40–42`, `compose.yaml:65–87`. Sentinels y excepción imprevista en `tests/integration/test_real_server_logs.py:88–185` por TCP real, PASS en integration.log:1509; reproducción M02 pasa. Limitado a logs HTTP de gateway/ejecutor, no a PostgreSQL ni todo el stack (R05). |
| C6 — M03/M04 | **PASS** | `domain/audit.py:616–643,697–793,801–835,1018–1100` comprueba actor, identidad, cardinalidad, transición y filas. `cli/audit.py:81,165–230,279–287` usa snapshot consistente y junta ambos verificadores. Oráculo SQL separado `tests/integration/invariants.py:90–173`; negativos plantados reales `test_audit_oracle.py:89–171,188–245`. `test_audit_chain_complete.py:135–185,226–382` detecta reproducción 9.3 y negativos; `test_audit_evidence.py:190–315` detecta ausencia o discordancia de filas. F8 de T4/T2/reconciliador PASS (integration.log:1346–1348). No es un comprobador forense universal (R04). |
| C7 — M07/M08 | **FAIL (evidencia de red)** | La implementación de roles y secretos y el perfil aislado son mejoras correctas: `migrations/versions/0013_operator_roles.py:64–79`, `persistence/roles.py:36–81`, `cli/audit.py:279–287`, `cli/keys.py:212`, `persistence/reconcile.py:237`, `persistence/revocation.py:189`, `compose.demo.yaml:14–66`, `compose.yaml:111–118`. Tests reales de roles `tests/integration/test_operator_roles.py:121–250,330–357` PASS. Sin embargo, la prueba de red solo intenta nombres DNS (`demo/isolation_probe.py:80,189–203`); sus dos PASS son NAME_NOT_RESOLVED (`docs/evidence/2026-12-09_C7_isolation_probe.md:45–46`). No se ha probado conectividad directa por IP a backend. Falta ese cierre de evidencia (R03); no he demostrado acceso indebido. |
| C8 — CI y reproducibilidad | **PASS** | Workflow `.github/workflows/ci.yml:10–19,33–92,94–163,165–240`: verify, integración real, smoke TCP y secret scan. Artifacts b3bef37: 2243 unitarios, 3 regresiones, 640 integración, 200/200 estrés, smoke 24 pasos + summary, gitleaks sin hallazgos; todos exit 0. Reproducciones históricas repetidas independientemente por mí. `scripts/smoke:402–417,437–455,509–517,532–578` comprueba estados, replay, token, caída y reconciliación, y trazas con veredicto. Reserva documental: no se aporta ejecución #10 ni diff específico b3bef37→071c378. |

Las rutas de los módulos abreviadas dentro de la tabla son relativas a `src/agentguard/`; las rutas de test, migraciones y scripts son relativas a la raíz del repo. Los rangos se refieren al ZIP 071c378, salvo cuando se especifica un artifact.

### 1.1. Contratos y detalles de las puertas aprobadas

**C1:** el replay no intenta releer datos ni auditar una lectura que no ocurrió. La decisión de exigir nueva clave para datos frescos es válida. Una respuesta 200 con estado histórico SUCCEEDED no significa que se hayan leído datos otra vez. Para nuevas lecturas, R mantiene el lock hasta el commit; se recomienda añadir tests deterministas R vs revocación en ambos órdenes, adicionales a los de replay. No hay bloqueo por este refuerzo.

**C2:** el criterio original ha cambiado por decisión explícita del propietario, no para hacer pasar un test. `test_time_contract.py:290–350` prueba que el instante persistido `consumed_at` es anterior al deadline y que el commit puede ser posterior. La semántica es coherente con T4 y no se exige demostrar un commit físico anterior. La revocación por el CLI sigue serializándose mediante locks; no extrapolar a escrituras SQL fuera del protocolo. El comentario de `domain/actions.py:54` todavía describe expiry respecto al commit; corregirlo (R06).

**C3:** las reglas ya no pueden omitir los controles de tenant y scope; los tests negativos también distinguen no existencia y tenant ajeno sin efecto. La revocación de una API key bloquea llamadas nuevas, no cancela autorizaciones previamente obtenidas (`test_scope_guard.py:432–466`); la pérdida de scope se vuelve a comprobar en T4, con los límites de escritores cooperativos descritos en el threat model. La mutación directa del contenido de políticas publicadas/revocadas se bloquea, no el DDL de un DBA. Para v0.1 no se exige un sistema de administración de scopes concurrente.

**C5:** el launcher y middleware corrigen las fugas observadas. Se conserva correlación validada (UUID); no afirmar que absolutamente ningún valor controlado por el cliente se registre, porque la correlación es una excepción deliberada. No registrar stdout de emisión de claves, ni variables de entorno ni configuración resuelta.

**C6:** mejora especialmente positiva: el oráculo no llama al verificador de dominio para calcular los invariantes económicos/relacionales. Los tests muestran deliberadamente que el rol executor puede insertar una fila de refund para una request DENIED por SQL directo (`test_audit_oracle.py:110–120`), y que se detecta. Es precisamente la distinción que pedí entre permisos DML y autorización de negocio por el protocolo. No es una regresión nueva ni un camino normal de API. Verificar no es prevenir, ni prueba integridad contra un propietario de BD malicioso. La comparación no cubre todos los campos posibles de aprobación/grant, ver R04.

**C8:** de los XML JUnit extraídos, los tres `testsuite` declaran 0 failures, 0 errors, 0 skipped: 2243, 3 y 640. `verify/exit-codes.txt` registra make verify, unit y regression exit=0; integration/smoke/secret-scan también exit=0. `integration/stress.json` declara 200 iteraciones completadas, 563 T4, seed 3368670894, sqlstates `{}`, passed=true. `integration/versions.txt` registra Python 3.12.16, uv 0.13.13, Docker 28.0.4, Compose 2.38.2, PostgreSQL 17 y digest `sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9`. En smoke.jsonl constan 24 pasos más el resumen PASS, incluido 401 sin token, UNKNOWN al parar el ejecutor y EXPIRED después del reconciliador. `secret-scan/gitleaks.json` es `[]`, y su log registra 23 commits. `.gitleaksignore:1–2` identifica una excepción por fingerprint exacto, consistente con el literal de idempotencia de test y no con un API key real. No prueba ausencia universal de secretos; sí es evidencia de un scan limpio con esa configuración. El workflow usa tags mutables; registrar digest no equivale a fijarlo de cara a futuras ejecuciones.

## 2. Reproducciones de la auditoría anterior (§9.2, §9.5, §9.6)

Ejecuté el fichero `tests/regressions/test_audit_reproductions.py` de 071c378 sobre una extracción separada del ZIP 82b59b1 (copiando exclusivamente ese fichero) y sobre 071c378. Comando por snapshot:

```bash
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 pytest -q -p no:cacheprovider tests/regressions/test_audit_reproductions.py
```

| Reproducción | 82b59b1, resultado observado | 071c378, resultado observado | Código nuevo |
|---|---|---|---|
| §9.2 H03 | FAIL: `allow` en vez de `deny` | PASS: `deny RESOURCE_OUT_OF_SCOPE`, sin rule_id | `tests/regressions/test_audit_reproductions.py:43–70`; `domain/evaluator.py:193–198` |
| §9.5 M02 | FAIL: `AGSENTINEL_READY` aparece en traceback de readiness | PASS: 503 y registro sin el marcador | `tests/regressions/test_audit_reproductions.py:76–117`; `api/health.py:32–45` |
| §9.6 M05 | FAIL: 503 contiene `Nothing was recorded` | PASS: no afirma ausencia de escritura | `tests/regressions/test_audit_reproductions.py:123–127`; `api/problems.py:40–44,87–93` |

Salida original: `3 failed in 0.69s`, exit 1. Salida corregida: `3 passed in 0.86s`, exit 0. Las tres fallaron por aserción esperada, no por importación o infraestructura. El test H03 verifica también el reason code, evitando que el nuevo requisito de acumulado sea por sí solo el motivo del deny. La reproducción §9.3 de audit chain está incorporada en `tests/unit/test_audit_chain_complete.py:135–185` y pasó en mi subconjunto. No he ejecutado el §9.7 contra PostgreSQL; sus tests de integración son parte de la evidencia CI.

## 3. Hallazgos nuevos y límites observados

### R01 — ALTO, bloqueante de C4: el nuevo recheck económico presupone políticas monótonas que la DSL no exige

**Evidencia.** `src/agentguard/domain/policy.py:89–97,120–150` admite `amount_gt` y `amount_lte` en cualquier efecto, sin condición de monotonía. `domain/evaluator.py:128–149,160–179` evalúa ambos comparadores y precedencia. `domain/execution.py:217–224,297–303` considera válido cualquier acumulado recalculado menor o igual al registrado. No reevalúa el efecto del documento en ese acumulado. `persistence/cumulative.py:64–84` cuenta únicamente el prefijo histórico; el requisito aprobado en `docs/ROADMAP.md:46` habla de reimponer el acumulado en T4. El test `tests/integration/test_cumulative_limit.py:396–412` impone explícitamente la exclusión de solicitudes posteriores. Esto es una elección adicional de semántica, no equivalente a recalcular literalmente toda la exposición en vuelo.

**Reproducción independiente (lógica real, sin DB):** una política válida con `deny` para acumulado <=1000, `require_approval` para 1000<acumulado<=2000, `allow` para acumulado>2000. A solicita 1500 en un pedido vacío y queda pendiente. B solicita 1000 mientras A reserva su importe; T1 observa 2500 y permite B. A es rechazada antes de T4 de B. El acumulado de B cae a 1000 y la política entonces deniega, pero el chequeo `1000 <= 2500` lo deja pasar. El siguiente ensayo usa los fixtures de filas reales de los tests unitarios para modelar esas instantáneas y el fingerprint; no simula la respuesta de las funciones de decisión:

```python
import dataclasses
from agentguard.domain.policy import parse_policy
from agentguard.domain.evaluator import evaluate, Facts, PolicyMeta
from agentguard.domain.execution import decide_execution, verified_call
from agentguard.domain.tools import validate_tool_call
from tests.unit.test_execution_logic import (
    REQUEST_ROW, GRANT_ROW, ORDER_ROW, AUTHORIZED_AT, POLICY,
)

def rule(id, effect, reason, *conditions):
    return dict(id=id, effect=effect, reason_code=reason,
                conditions=[dict(type='tool_is', value='refund.create'), *conditions])

p = parse_policy(dict(schema_version=1, rules=[
    rule('low', 'deny', 'LOW_DENY', dict(type='amount_lte', value=1000)),
    rule('mid', 'require_approval', 'MID_APPROVAL',
         dict(type='amount_gt', value=1000), dict(type='amount_lte', value=2000)),
    rule('high', 'allow', 'HIGH_ALLOW', dict(type='amount_gt', value=2000)),
]))
r = dataclasses.replace(REQUEST_ROW, cumulative_minor=2500)
c = verified_call(r, GRANT_ROW.fingerprint)
a = validate_tool_call('refund.create', 1, dict(
    order_id=str(r.resource_id), amount_minor=1500, currency='EUR'))
meta = PolicyMeta(POLICY, 'a'*64)
for call, amount in [(a, 1500), (c, 2500), (c, 1000)]:
    print(evaluate(p, meta, call, Facts(True, True, amount)).effect)
print(decide_execution(GRANT_ROW, r, 'published', ORDER_ROW,
    subject_in_scope=True, authorized_at=AUTHORIZED_AT, cumulative_before_minor=0))
```

Resultado observado: `require_approval`, `allow`, `deny`, `ApplyRefund(..., amount_minor=1000, currency='EUR')`. La secuencia de integración es inferida de las rutas SQL y está pendiente de reproducirse contra PostgreSQL: dos T1 sobre el mismo pedido, una T2 de rechazo entre T1/T3 y T4 de B. No afirmo haber realizado un reembolso real. Con la política demo ascendente, los tests I1–I5 sí prueban la prevención de la fragmentación normal. No hay evidencia de duplicación ni de bypass del límite superior de la política demo. El problema afecta al contrato general de políticas aceptadas y es nuevo por las reservas acumuladas.

**Corrección mínima preferida para v0.1:** conservar los límites acumulados y el esquema transaccional. Elegir y documentar explícitamente el significado de las reservas/prefijo (no volver al importe individual). Si se pretende conservar el chequeo de cota `<=`, imponer en la validación de política que el resultado no sea menos restrictivo cuando el acumulado aumenta, para cada tool/currency, considerando precedencias y no-match. Es verificable evaluando intervalos y puntos de corte de las condiciones enteras. La política no monótona anterior debe ser inválida y fail closed antes de T1. Alternativa: reevaluar bajo lock la misma versión inmutable en T4 con el acumulado contractual, conservar el requisito de aprobación ya obtenido y denegar si ahora se necesita aprobación no obtenida o si el nuevo resultado deniega; no relajar autorizaciones. No implementar ambas alternativas sin necesidad. En ambos casos añadir tests negativos, pruebas con cancelación/expiración de reservas y controles positivos de la política demo y concurrencia. Si el propietario requiere el acumulado global literal en T4, alinear el orden de locks y la consulta con esa semántica; no maquillar la diferencia con documentación. Mantener el límite de saldo y unicidad.

### R02 — MEDIO, bloqueante del cliente de Fase 4: respuesta 2xx malformada puede escapar o convertirse en estado conocido

**Evidencia:** `src/agentguard/client/intent.py:118–128,163–204`. `_action` pasa el valor recibido directamente a `uuid.UUID`, captura ValueError/TypeError/KeyError, pero no valida el tipo y no captura AttributeError. Acepta cualquier `state` str; `_attempt` lo convierte en `Recorded` salvo tres estados inciertos. El test `tests/unit/test_intent_client.py:244–248` solo cubre JSON inválido, y :207–214 solo estados válidos.

**Reproducción ejecutada:**

```python
import uuid, httpx
from pydantic import SecretStr
from agentguard.client.intent import IntentClient
for payload in [dict(id=123, state='SUCCEEDED'),
                dict(id=str(uuid.uuid4()), state='BOGUS')]:
    c = IntentClient('http://demo', SecretStr('fake'), max_attempts=1,
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json=payload)))
    try:
        print(c.submit('a', {}))
    except Exception as e:
        print(type(e).__name__)
    finally:
        c.close()
```

Observado: `AttributeError` y `Recorded(... state='BOGUS' ...)`. No hay un doble reembolso observado; el riesgo es que el orquestador interprete como resultado conocido una respuesta corrupta, o que la excepción lo empuje a crear una nueva intención. Un modelo real no debe encargarse de decidir retries.

**Corrección:** comprobar objeto JSON, id string UUID válido, estados exactos del contrato (no RECEIVED/estados internos no persistibles), convertir cualquier forma inválida en `_RetryableError('INVALID_RESPONSE')` y conservar la misma clave/cuerpo. Tests con id int/list/null, estado desconocido y estado no público, 2xx malformado seguido de replay válido y agotamiento → `NotConfirmed`. Persistir intención/clave fuera del LLM y no generar otra automáticamente en estados inciertos.

### R03 — MEDIO, bloqueante por insuficiencia de evidencia de C7: DNS no demuestra aislamiento de red

**Evidencia:** `src/agentguard/demo/isolation_probe.py:80,189–203,290–302`; comprueba `db:5432` y `executor:8001`, y trata `socket.gaierror` como PASS. La salida registrada en `docs/evidence/2026-12-09_C7_isolation_probe.md:44–56` demuestra solo que ambos nombres no resolvieron. El YAML es favorable (redes distintas, backend internal, sin puertos publicados, sandbox no root, sin mounts privilegiados), pero no prueba el filtrado IP efectivo del host/WSL/Docker. `compose.yaml:111–118` define frontend con salida normal, no una allowlist de egress. No he ejecutado una conexión directa ni demostrado bypass. No clasificar como explotación confirmada.

**Corrección:** el propietario obtiene las IP efímeras reales de db/executor de la configuración desplegada, comprueba controles positivos de escucha desde backend y negativos TCP desde agent-sandbox por IP y puerto, además de los nueve controles existentes. Guardar solo PASS/FAIL, no secretos ni direcciones si no son necesarias. Añadir comprobación de agent key frente a endpoint reviewer (403), que no existe Docker socket ni acceso a Docker remoto/host privilegiado en el entorno utilizado. Repetir sobre el commit final en perfil demo con secretos generados, y repetir el smoke del aislamiento cuando se incorpore el SDK real. Permitir tráfico saliente necesario al proveedor, pero no dar al modelo herramienta de shell/HTTP arbitrario, credenciales administrativas o control del contenedor. Un probe de este alcance no promete aislamiento frente a vulnerabilidades del kernel.

### R04 — MEDIO, no bloqueante dentro del contrato acotado de C6: verificador no detecta todas las incoherencias entre aprobaciones y eventos

**Evidencia:** `src/agentguard/domain/audit.py:387–395,1018–1036,1094–1100` compara id de approval y exige APPROVED para SUCCEEDED, pero no mapea todos los estados intermedios. `cli/audit.py:88–90,189–194` no lee reviewer_id/decided_at; `domain/audit.py:616–643` compara actor reviewer con payload, no con la fila de approval. La ruta correcta T2 actualiza estado, reviewer y request conjuntamente (`persistence/approvals.py:130–139,236–278`).

**Reproducción ejecutada:**

```python
from tests.unit import test_verifier_followups as t
from agentguard.domain.audit import verify_chain, verify_request_evidence
req = t._request('require_approval', t.S.PENDING_APPROVAL)
chain = [t._requested('require_approval'), t.APPROVAL_REQUESTED]
print(verify_chain(chain, req.state, req.chain_context()))
print(verify_request_evidence(req, t.APPROVED_ROW, None, None, chain))
```

Observado: `[]`, `[]`, pese a fila APPROVED y request/eventos PENDING. No se ha demostrado una ruta normal que produzca esas filas, y el verificador anterior tampoco lo detectaba: es una limitación residual de la funcionalidad nueva, no una regresión del efecto. Los casos explícitos de C6 pasan y el contrato del verificador en :1000–1016 enumera una comprobación más estrecha.

**Corrección recomendada:** replay de estados de aprobación/grant en el verificador de evidencia, comparación de reviewer_id contra la fila y de instantes de autorización/expiry cuando sean relevantes; controles de grants ISSUED/EXPIRED según estado, casos de approval revocada o caducada después de aprobación y efectos legítimos. Añadir pruebas plantadas con rollback y evitar falsos positivos en estados transitorios legítimos. Puede seguir como mejora posterior al gate si se mantiene el alcance y no se afirma que `trace` comprueba toda consistencia posible.

### R05 — BAJO en demo sintética, no bloqueante: la higiene de logs de aplicación no se extiende a PostgreSQL

**Evidencia:** `.github/workflows/ci.yml:147–151` exporta los logs de todos los servicios. `integration/services.log:83–104` incluye SQL fallido; :136–142 y :156–168 incluyen `DETAIL: Failing row contains` con valores de filas de pruebas. No reproduzco los valores. Son datos sintéticos del runner, no evidencia de secreto real. El problema de seguridad de logs del servidor DB no es una regresión de middleware; la exportación CI amplía la superficie. `docs/LOGGING.md:56–64` está orientado a las dos apps. Mantener esa delimitación.

**Corrección:** no exportar logs crudos de DB con datos reales; antes de uso no sintético establecer política de logging del servidor PostgreSQL (mensajes, detalles, statements y parámetros), retención y redacción, limitar artifacts y probar con marcadores sintéticos. No prometer que C5 protege todos los logs del stack. No activar logging SQL verbose ni capturar salida de claves.

### R06 — BAJO, no bloqueante: comentarios/contratos documentales desactualizados y orden temporal no estricto

- `src/agentguard/domain/actions.py:54` describe la caducidad respecto al commit, contradiciendo C2=A. `docs/LOGGING.md:117` dice que verify_chain aún no llama a la validación de payload; el verificador sí la aplica (`domain/audit.py:643–658,801–835`). Corregir ambos sin cambiar el contrato.
- `persistence/cumulative.py:27–29,66–80` usa `(created_at,id)` como aproximación al orden de reserva. No es una secuencia monótona garantizada: dos timestamps iguales se ordenan por UUID y el reloj puede retroceder. Con umbrales crecientes y T1 serializado esto puede causar falsos rechazos conservadores; no he demostrado un exceso económico con la política demo. Si se conserva el prefijo de reservas, valorar secuencia monotónica asignada bajo el lock de T1 y test de empate; no afirmar equivalencia exacta entre reloj y orden. Se puede tratar junto a R01, sin añadir un rediseño de almacenamiento innecesario.

### R07 — INFORMATIVO, no bloqueante: trazabilidad de CI y proceso

**Evidencia:** `verify/versions.txt:1–3`, `integration/versions.txt:1–3`, `git-log(1).txt:1–4` y la ausencia de artifacts #10. La CI adjunta es de b3bef37. Los archivos principales y el diff global son consistentes, pero no autentican por sí mismos la equivalencia del árbol de código del commit posterior. En la próxima entrega incluir `git diff --name-status b3bef37..071c378` o prueba equivalente y artifacts del commit final. `scripts/regression-proof:39–41` ignora archivos untracked en su precondición; no cambia el valor de mi prueba de archivos extraídos, pero conviene exigir árbol realmente limpio para el script. Las correcciones de tests documentadas son razonables en las áreas revisadas (p. ej. C1 cambió una expectativa que antes exigía el bypass; scope usa motivo más preciso sin cambiar deny). No certifico que cada incidencia histórica se haya ejecutado exactamente como se describe. Las reiteradas escrituras por shell fuera del protocolo deben seguir registrándose y revisándose antes de Docker; no ampliar permisos. Las reproducciones del auditor existían antes de las correcciones y las he repetido independientemente; no trato el número de tests generados por un mismo modelo como garantía suficiente.

## 4. Pendientes declarados (§7 de la petición)

| Pendiente | Dictamen para iniciar Fase 4 |
|---|---|
| Actions fijadas por etiqueta mayor, Node deprecado | No bloqueante para desarrollar demo privada sin secretos de CI. Antes de publicar, preferir acciones por SHA completo verificado y revisión de Dependabot; no fusionar todas las actualizaciones a ciegas. `.github/workflows/ci.yml:14–15,34–47,88,100,155,171,196,212,236`. |
| Protección de rama | No bloqueante en este entorno individual privado; antes de publicar, activar checks requeridos/revisión si el plan y configuración lo permiten. No es sustituto de revisión de código. |
| `tests_image_python` con líneas de Compose | Cosmético. `integration/versions.txt` conserva la versión real y digest; `.github/workflows/ci.yml:129–130`. |
| Deprecación httpx/TestClient | No bloqueante mientras lockfile y tests pasen. Gestionar como actualización normal, CI real después. |
| Índice acumulado | No bloqueante por sí mismo en demo pequeña. R01 sí bloquea C4. Medir consulta y añadir índice adecuado por tenant/resource/tool/state/order si procede. `persistence/cumulative.py:53–84`. |
| Mostrar acumulado al reviewer | No bloqueante para la corrección del sistema. Muy recomendable en Fase 4 para que la revisión humana entienda el motivo y el agregado sin enviar datos innecesarios al modelo; `persistence/actions.py:270` ya registra el valor. |
| Logins separados de operador | No bloqueante en v0.1 con dueño humano y credenciales fuera del agent. `persistence/roles.py:17–20` reconoce que SET LOCAL ROLE no es frontera de credencial; separar antes de producción o entorno multiusuario. |
| B05 solo instalación limpia | Aceptable para v0.1, con advertencia explícita en README/release: no migrar datos reales ni prometer upgrade soportado desde snapshots previos. `migrations/versions/0012_cumulative_minor.py:48–59`, `domain/audit.py:834–835`, `tests/integration/test_cumulative_limit.py:415–450`. |

## 5. Veredicto y condiciones cerradas

**NO APTO para empezar la Fase 4 (modelo real) sobre 071c378.** Es una decisión de cierre técnico, no un rechazo del trabajo realizado. H01, H02 según contrato aceptado, H03, M02 y M05 (respuesta del servidor) están corregidos. La nueva evidencia CI, el oráculo SQL, los roles y el smoke real tienen valor. No he encontrado un hallazgo crítico confirmado ni un camino nuevo de doble reembolso de la política demo. No he repetido la suite de PostgreSQL, por lo que tampoco garantizo ausencia de todos los defectos posibles.

Lista cerrada para desbloquear:

1. **C4/R01:** fijar y hacer cumplir el contrato acumulado con una de las correcciones propuestas; una regresión adversarial que falle en 071c378 y pase en el nuevo código; integración PostgreSQL con secuencia de cancelación de reserva (o rechazo explícito de política no monótona antes de autorizar), y mantener casos de fragmentación, concurrentes, expiry y saldo. Documentar decisión del propietario sobre prefijo de reservas vs exposición global. No volver al límite por acción.
2. **C4/R02:** cliente robusto ante respuesta 2xx malformada y estado no reconocido. Regresión negativa, mismo idempotency key en todos los retries y estado `NotConfirmed` si no puede verificarse el resultado. Persistencia de intención/clave fuera del modelo será condición del ejemplo real antes de ejecutarlo, no un nuevo motor de workflows.
3. **C7/R03:** probe de IP/puertos con controles positivos desde backend y negativos desde sandbox, agent key sin privilegio de reviewer, sin credenciales ni control del host. Registrar resultado del propietario en el nuevo snapshot, sin secretos. Sin evidencia negativa real de red, no declarar el aislamiento probado. No hace falta migrar a Kubernetes, montar una VPN ni añadir mTLS para cerrar esta puerta.
4. **Evidencia final:** commit identificable, diff acotado desde 071c378, CI verify/integration/smoke/secret-scan del commit corregido con JUnit/exit codes/stress y resultados de las pruebas nuevas. Confirmar que no se ha debilitado ninguna de C1/C2/C3/C5/C6/C8. No repetir toda la auditoría ni abrir temas v0.2. Registrar el veredicto externo y autorización expresa del propietario cuando se cierren las condiciones.

R04–R07 y pendientes de §4 son reservas no bloqueantes dentro de la demo sintética. La incorporación futura del modelo no debe darle shell, HTTP arbitrario, Docker, credenciales de administración/reviewer/ejecutor ni capacidad de crear una nueva intención por su cuenta cuando una anterior no se confirmó. La demo debe seguir mostrando un efecto local sintético, no dinero real ni exactly-once externo. Con estas condiciones cumplidas se podrá hacer el cierre focalizado de C4/C7 y pasar a Fase 4; no hay necesidad de una tercera auditoría general.

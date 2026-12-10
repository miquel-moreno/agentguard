# AgentGuard — Dictamen de cierre externo C4/C7

**Fecha:** 10 de diciembre de 2026  
**Snapshot:** `b3aa87918b7c545418a00eda47c708eaf7c273f1`  
**Código probado por CI:** `2aa4350692d499e42e282f5806271b076f2c3691`, run `48510176430.1`  
**Referencia:** segunda revisión del 9-dic (`071c378`), §5, condiciones D1–D4.  
**Dictamen:** **APTO CON RESERVAS para iniciar Fase 4**. Ninguna reserva bloquea empezar su desarrollo. Las condiciones de seguridad de la demo deben cumplirse antes de ejecutar el agente real y publicar; no es una certificación de producción.

## 0. Método y alcance

Revisión focalizada, no una nueva auditoría general. Inspeccioné los archivos del ZIP, comparé con el snapshot anterior, apliqué el diff sobre una copia de ese snapshot, revisé las rutas T1/T4, cliente, migración, probe de aislamiento, workflow y pruebas relevantes. Contrasté los resultados con los JUnit, logs y JSONL originales aportados, no solo con las declaraciones del Tech Lead.

- **12 hashes de 12 archivos presentes** de `SHA256SUMS(1).txt` coinciden (los nombres locales del patch y git log tienen sufijos). `git-status.txt` no fue entregado: su hash declarado es el de cero bytes; esto no permite constatar por mi cuenta el estado del working tree en el host.
- Los comentarios de ambos ZIP de Git contienen los SHA completos declarados. Comparación de contenido: exactamente 50 archivos distintos respecto a `071c378`, todos coincidentes con `name-status-071c378..b3aa879.txt`. Aplicar el patch al snapshot anterior reconstruye byte a byte los **238 archivos** del nuevo archive, incluido el lockfile sin cambios. Tres avisos de espacios finales del patch corresponden a Markdown de auditoría, no a fallos de aplicación. La copia de mi segunda auditoría en el repo coincide byte a byte con el archivo entregado originalmente.
- Los cuatro ZIP de CI tienen los hashes registrados en `docs/evidence/2026-12-10_D4_final_evidence.md:28–35`. El ZIP de integración contiene además copias de los ZIP de verify y smoke, idénticas a las entregadas por separado; no son ejecuciones adicionales.
- Ejecución independiente en este entorno (Python 3.13.5 y dependencias disponibles, no el entorno congelado 3.12.16 del proyecto): **395 tests superados**. Comando, desde el snapshot extraído:

```sh
PYTHONPATH=src:. python -m pytest -q tests/regressions \
 tests/unit/test_policy_reevaluation.py tests/unit/test_intent_client.py \
 tests/unit/test_ci_workflow.py tests/unit/test_isolation_probe_ip.py \
 tests/unit/test_demo_isolation_check_script.py tests/unit/test_reservation_seq.py
```

Resultado: `395 passed in 4.14s`. Ejecuté también las cuatro regresiones R02 nuevas sobre el código del archive `071c378`, antes de aplicarle el patch, usando el fichero de tests externo del snapshot nuevo: `4 failed in 0.16s`, por los defectos originales, no por recolección. Adicionalmente realicé tres ensayos de cliente HTTP sobre entradas nuevas (sección 5).

**Límites:** no dispongo de Docker, PostgreSQL ni psycopg aquí; no he repetido T4 real ni la prueba de red del host. Los resultados de integración, smoke y aislamiento son evidencias aportadas inspeccionadas, no ejecuciones propias. No tengo el repositorio Git ni metadatos autenticados del servidor de CI: los SHA, archivos name-status, versiones y hashes son coherentes entre sí, pero no constituyen una atestación firmada de procedencia. No puedo verificar directamente el estado privado de GitHub, la totalidad de runs históricos ni el árbol limpio de origen.

## 1. C4 — PASS en el alcance de cierre acordado (D1/D2)

### R01 — PASS

La alternativa de reevaluar en T4 está realmente implementada, no es un cambio exclusivamente documental:

1. T1 adquiere el lock compartido de política, carga su versión publicada y verificada y toma el advisory lock exclusivo de pedido antes del acumulado (`src/agentguard/persistence/policies.py:155–182,193–218`; `persistence/locks.py:45–50,79–85`). `persistence/actions.py:236–272` inserta bajo esa misma transacción argumentos, fingerprint, efecto, versión, hash y acumulado. El `nextval` de la nueva columna se evalúa en el insert.
2. La migración `migrations/versions/0014_reservation_seq.py:67–85` crea secuencia bigint `CACHE 1 NO CYCLE`, backfill transaccional, NOT NULL, UNIQUE, default, índice y USAGE de gateway (no UPDATE de la columna). El trigger existente sigue congelando contenido. Las pruebas de secuencia, reloj igual/retroceso, permisos, backfill y round-trip están en `tests/integration/test_reservation_seq.py:65–98,104–190,226–289`. No se exige que el DBA malicioso o el gateway comprometido no puedan introducir filas fuera del protocolo: modelo de amenazas original.
3. T4 bloquea política, petición, grant y pedido, toma `clock_timestamp()` una sola vez y obtiene los datos por tenant (`src/agentguard/executor/service.py:260–327`). No usa argumentos del modelo. Lee la versión concreta por tenant e id (`:149–152,235–247`), scope vigente y acumulado con el pedido bloqueado (`:250–257,312–315`). La fórmula real (`persistence/cumulative.py:55–97`) usa todos los reembolsos del pedido **menos los de reservas posteriores**, más las reservas anteriores aún en vuelo (incluido UNKNOWN) y el importe propio agregado en dominio. T1 cuenta todas las existentes; T4 cuenta el prefijo. Esta distinción evita que una reserva posterior invalide artificialmente una anterior. No es exposición global y no debe anunciarse como tal.
4. `domain/execution.py:281–296,329–346` vuelve a parsear el documento con límite, compara id y dos hashes, evalúa con el acumulado contractual y devuelve error si el resultado es más restrictivo; `:349–361,387–449` conserva los requisitos de aprobación, expiración, fingerprint, política publicada, scope, saldo y cota, y solo retorna ApplyRefund después de la nueva comprobación. `domain/evaluator.py:104–120,153–201` usa el importe acumulado real, con precedencia deny > require_approval > allow y fallo cerrado. La matriz de efectos nueva conserva una aprobación ya requerida aun cuando la reevaluación permitiera menos.
5. En `executor/service.py:356–377,380–425,438–476`, Conclude y Refuse no llaman a `_apply_refund`. El nuevo `POLICY_STRICTER_AT_EXECUTION` produce FAILED, grant EXPIRED (no CONSUMED) y evento `action.failed`; balance, refund, consumo, estado y auditoría de éxito permanecen en una transacción. No hay un camino normal nuevo que omita la reevaluación antes de aplicar el efecto.

**Prueba de mi contraejemplo original, ahora en PostgreSQL:** `tests/regressions_db/test_r01_reservation_cancel.py:85–159` construye la política no monótona, crea A (1500, PENDING) y B (1000, allow con acumulado 2500), emite grant de B, rechaza o caduca A, y ejecuta T4. Exige FAILED con motivo correcto, grant EXPIRED, cero refunds, saldo sin cambios e invariantes SQL. `proof-db-32091e6.txt:64–75,120–135` muestra que los dos tests fallaban por SUCCEEDED/EXECUTED en `071c378`, y `:155–188` muestra ambos PASS en `32091e6`, con migración 0014 y exit 0. El JUnit final de integración contiene ambos tests y no registra fallos. Los ensayos unitarios de la política adversarial y matriz de efectos (`tests/unit/test_policy_reevaluation.py:133–178,209–263,314–375`) también pasaron en mi ejecución. Se mantienen los positivos de fragmentación, concurrencia, límite y aprobación (`tests/integration/test_cumulative_limit.py:152–258,370–417,459–501`) y los de saldo/expiry.

**Conclusión D1:** corregido el defecto que motivó el NO APTO. No se vuelve a un límite por operación ni se exige restringir la DSL a políticas monótonas. Se admite la semántica de prefijo elegida por el PO; describir con precisión la exclusión de reembolsos posteriores (ver reserva documental F02). La reevaluación prueba una autorización sobre la instantánea leída bajo el protocolo de locks, no una promesa de que toda reserva permanezca vigente hasta el commit ni una garantía global sobre todas las operaciones futuras. C2 sigue siendo el contrato de autorización, no un deadline de visibilidad de commit.

### R02 — PASS para la forma de respuesta acordada, con un límite residual explícito

`src/agentguard/domain/actions.py:67–84` deriva los estados públicos de las transiciones (excluye RECEIVED). `src/agentguard/client/intent.py:124–154,189–230` comprueba objeto JSON, tipos y UUID, exige estado público, transforma respuestas estructuralmente inválidas en INVALID_RESPONSE y serializa una sola vez clave/cuerpo para cada submit. 200/201 válidos devuelven Recorded u OperatorNeeded; cualquier otro 2xx no reconocido acaba en retry; no fabrica una clave al reintentar. Los tres estados inciertos siguen separados de los finales.

`tests/regressions/test_review2_reproductions.py:43–55,96–127` verifica id int/list/null/incorrecto, array, estados BOGUS/RECEIVED, replay válido después de respuesta incorrecta y agotamiento con clave y bytes constantes. `tests/unit/test_intent_client.py:245–288` añade JSON ilegible, profundidad, tipos y campos ausentes. `proof-r02-32091e6.txt:1–7,20–71,72–81` muestra cuatro FAIL anteriores por las razones esperadas y cuatro PASS posteriores. Lo he repetido independientemente: 4 FAIL en `071c378`; las cuatro pasan en `b3aa879`. También están en el JUnit final de regresiones. D2 corrige los casos que originaron R02.

**Matiz importante:** no certifico el cuantificador literal «cualquier 2xx malformado» a nivel de codificación HTTP o JSON ambiguo. He reproducido excepciones residuales (F01, sección 5). C4 se acepta en el alcance de los D1/D2 originalmente acordados (campos de contrato, retries y aislamiento del modelo respecto a claves), no como un contrato universal de parsing de HTTP. Si se usa esa redacción absoluta, esa subafirmación no pasa. La corrección residual es pequeña y deberá entrar antes del primer agente real, no requiere mantener bloqueado el desarrollo de Fase 4 ni repetir Fase 3R.

## 2. C7 — PASS (D3)

Los archivos `compose.yaml:19–32,51–90,111–118` y `compose.demo.yaml:14–40,44–66` mantienen backend internal, DB y executor sin puertos publicados, gateway único con frontend, sandbox únicamente frontend, usuario no root, filesystem read-only, tmpfs, cap_drop ALL, no-new-privileges y sin credenciales internas ni reviewer en su entorno. No cambiaron las migraciones/CLIs de roles mínimos de C7 durante este cierre, salvo la concesión específica USAGE de la secuencia al gateway, comprobada por `tests/integration/test_roles.py` y `test_reservation_seq.py:172–190`.

`scripts/demo-isolation-check:167–188,261–296,328–357` valida topología, obtiene IP de contenedores en las redes especificadas, reutiliza las mismas IP de DB/executor en controles backend y negativos sandbox; `:300–326` exige todos los checks, resultados PASS y exit 0, rechaza salida inesperada, repetida, incompleta o fallo de ejecución. `src/agentguard/demo/isolation_probe.py:422–450,491–546,595–627` realiza conexiones TCP y clasifica errores con fail cerrado, prueba ambos puertos de API Docker de la puerta de enlace, y exige 403 (no 401 ni otro error) de la ruta reviewer. No basta DNS y no se presume conexión positiva de los servicios.

**Evidencia directa:**

| Archivo y líneas | Resultado | Qué demuestra |
|---|---|---|
| `c7-ip-isolation.jsonl:1–2` | p1,p2 CONNECTED | DB:5432 y executor:8001 escuchan desde backend |
| `:3–11` | a–i PASS | DNS, salud, identidad, entorno sin variables prohibidas, sin socket Docker, no root, escritura limitada |
| `:12` | j CONNECTED | el sandbox sí tiene conectividad por IP al gateway |
| `:13–14` | k,l TIMEOUT | no se establece TCP desde sandbox a los dos destinos backend comprobados |
| `:15–16` | m REFUSED, n NOT_A_REVIEWER | los dos puertos Docker estándar no conectan según el agregador; clave de agente no accede al reviewer |
| `:17` | summary PASS, positive_exit=0, sandbox_exit=0 | 16 checks efectivos + resumen |
| `c7-ip-isolation-FAIL-stale-image.jsonl:1–3` | summary FAIL, sandbox_exit=2 | la salida incompleta no pasa por la presencia de los positivos |

Ambos JSONL coinciden con el manifiesto. El primer FAIL demuestra la detección de prueba incompleta; la causa concreta (imagen vieja) es explicación del operador, no algo deducible únicamente del JSONL. La prueba válida fue registrada en `02c395c`; el diff posterior no modifica Compose, el probe ni el script de aislamiento. La corrección de CI y la documentación no cambian esa topología. Acepto la evidencia del propietario sobre ese despliegue; no la presento como una nueva prueba de red realizada aquí. Tests unitarios de clasificación, controles positivos/negativos y fallo ante checks faltantes pasaron en mi ejecución (`tests/unit/test_isolation_probe_ip.py:258–329`; `tests/unit/test_demo_isolation_check_script.py:338–353`).

No se prueba que los paquetes estén necesariamente descartados por una regla concreta: TIMEOUT acredita ausencia de conexión en ese instante. No se prueba aislamiento universal de IP/puertos, otros hosts, UDP o escapes del runtime. El check m comunica el primer motivo si ambos fallan; no muestra un motivo individual para cada puerto. Es suficiente para D3 acotado y no para un certificado general de seguridad del host. Mantener el aislamiento al introducir SDK real; repetir probe sobre la imagen reconstruida y resolver egress como decisión explícita de Fase 4.

## 3. Evidencia final D4 — ACEPTADA

Comparación de bytes y hashes descrita en §0. `git-log(2).txt:1–14` vincula commits y tareas. `name-status-2aa4350..b3aa879.txt:1–4` declara cambios solo en `CLAUDE.md` y tres docs de estado/evidencia; no toca archivos ejecutables ni configuración efectiva de CI. `name-status-b3bef37..071c378.txt:1–3` aporta la prueba que faltaba en R07. Acepto el bridge documental sobre el commit probado, no afirmo que haya ejecutado CI sobre `b3aa879` ni que se haya escaneado su último documento por gitleaks. CLAUDE.md es una instrucción operativa para agentes futuros, aunque no sea código runtime.

| Artifact de `2aa4350` (archivos internos) | Inspección real |
|---|---|
| verify: `unit-junit.xml`, `regressions-junit.xml`, `exit-codes.txt:1–3`, `versions.txt:1–7` | 2646 + 7 tests, 0 failures/errors/skipped, tres exits 0; SHA y run 48510176430.1 |
| integration: `integration-junit.xml`, `exit-codes.txt:1`, `versions.txt:1–12` | 661 tests, 0 failures/errors/skipped, exit 0; incluye dos R01 DB y los casos de secuencia; mismo SHA/run; Python 3.12.16, uv 0.13.13, digest postgres registrado |
| integration: `stress.json` | passed=true, completed_iterations=iterations=200, sqlstates={}, t4=600 operaciones, semilla 892364913 |
| smoke: `smoke.jsonl:1–25`, `exit-codes.txt:1`, `versions.txt:1–5` | 24 PASS + resumen PASS; allow/replay, approval/deny, token, UNKNOWN→EXPIRED, tres trazas, teardown; exit 0 y SHA correcto |
| secret-scan: `gitleaks.json`, `gitleaks.log`, `exit-codes.txt:1`, `versions.txt:1–3` | [], 33 commits escaneados, no leaks found, exit 0; versión/digest identificados. SHA viene del nombre del ZIP, no de versions.txt interno |

No observo debilitamiento de las puertas ya aprobadas en el diff:

- **C1:** `api/actions.py`, `persistence/reads.py`, validación de herramientas/política y tests de replay sin cambios; JUnit contiene `test_reads.py:175–288` (estado histórico solamente, incluso durante revocación). `domain/actions.py:47–84` no cambia transiciones, solo deriva estados públicos.
- **C2:** `domain/execution.py:252–259,387–395,434–438`; `executor/service.py:268–288,409–413` mantiene punto de reloj único y consumo condicional; no concluye UNKNOWN por T4. Los tests `test_time_contract.py:215–371` siguen presentes y verdes. Reevaluación no cambia el contrato de caducidad.
- **C3:** fingerprint, tenant y scope se conservan (`domain/execution.py:220–249,401–412`, `executor/service.py:149–152,312–315`); comprobación previa a Facts(True,True) de reevaluación. Política sigue inmutable por 0011. Las regresiones H03/M02/M05 constan en `proof-82b59b1-32091e6.txt:1–6,92–108` y el JUnit final; `test_scope_guard.py:220–405` mantiene casos reales.
- **C5:** middleware/launchers/logging no cambian. CI deja de exportar logs DB (`ci.yml:182–192`), no declara logs de PostgreSQL saneados. `tests/integration/test_real_server_logs.py:88` continúa pasando. R05 queda mitigado para artifacts, no es una garantía de logs del servidor DB.
- **C6:** `domain/audit.py:234–246` añade comentario de un motivo fijo sobre el evento ya existente; no altera estados, catálogo funcional ni verificador. `tests/integration/invariants.py:161–174` añade O8, no elimina O1–O7; `test_audit_oracle.py:177` comprueba que detecta un FAILED con efecto. R04 sigue siendo reserva conocida, no se afirma que toda manipulación de auditoría sea detectable.
- **C8:** se refuerza propagación de fallos, se mantienen cuatro jobs y pruebas de integración/smoke; excepción de gitleaks acotada a fingerprint. El cambio de fixture en `tests/integration/test_cumulative_limit.py:294–328` planta un `reservation_seq` anterior en lugar de depender de la fecha; no relaja las aserciones `:370–398`. Se añadieron tests, no se eliminaron archivos de tests. Esto no es un argumento basado solo en el aumento del número de tests.

## 4. Defecto de CI — corrección aceptada

El fallo era **alto como riesgo de proceso**, no una vulnerabilidad de ejecución ni prueba de filtración: un comando a la izquierda de una tubería podía fallar y el job concluir en verde. La corrección es adecuada. `.github/workflows/ci.yml:23–25` fija bash explícito; `:78–104,131–150,167–180,233–240,265–286` activa pipefail, conserva status y lo propaga al shell; las sustituciones relevantes son asignaciones simples. El `|| true` en `:182–192` es tolerancia para recoger diagnóstico tras fallos, no para el comando de aceptación. Las pruebas ejecutan scripts reales del workflow con herramientas falsas que fallan de forma controlada y con positivos (`tests/unit/test_ci_workflow.py:496–551,558–602,610–637`); pasaron independientemente. Es una corrección de causa raíz, no un test que fuerza un estado verde.

La segunda excepción de `.gitleaksignore:1–4` se acota a la huella exacta del falso positivo en la documentación: el texto de `docs/evidence/2026-12-09_C8.md:40–41` es un valor de fixture de idempotencia, no credencial. No cambió `.gitleaks.toml`. La CI #12 limpia es evidencia superior a los exits históricos potencialmente engañosos.

Acepto la lectura retrospectiva con una precisión: **no se pueden considerar válidos por sí solos ni el color del job ni exit-codes.txt de #1–#11**. JUnit completos sin fallos y logs completos respaldan las pruebas que realmente terminaron; una build o lint sin JUnit requiere su propia salida. He inspeccionado también los artifacts de `b3bef37` de la entrega previa (2243/3/640, JUnit sin errores/fallos, gitleaks [] y no leaks found), pero no dispongo de los once runs completos, en particular no del raw de #10. Por tanto no certifico que existiera un único falso verde. No es necesario reconstruir esos once runs para el cierre, porque la ejecución final con pipefail y artifacts coherentes reemplaza esa evidencia de aceptación. Conservar la divulgación fechada, sin reescribir los resultados anteriores.

## 5. Hallazgos residuales dentro del alcance

### F01 — MEDIO (reserva de robustez del cliente; no nuevo bloqueo para empezar Fase 4)

**Evidencia y reproducción propia:** `src/agentguard/client/intent.py:124–130,139–154,209–215`. `json.loads` acepta constantes NaN no estándar y claves duplicadas (última gana). Una respuesta con `Content-Encoding: gzip` y bytes inválidos puede producir `httpx.DecodingError` dentro de `post`, no subclase de `TransportError`, por lo que escapa. Con el código entregado, `httpx.MockTransport`, id UUID válido, max_attempts=3 y sleep sin espera, observé:

```python
import httpx, uuid
from pydantic import SecretStr
from agentguard.client.intent import IntentClient
u = str(uuid.uuid4())
examples = [
    (f'{{"id":"{u}","state":"SUCCEEDED","x":NaN}}'.encode(), {}),
    (f'{{"id":"{u}","state":"FAILED","state":"SUCCEEDED"}}'.encode(), {}),
    (b'not gzip', {'Content-Encoding': 'gzip'}),
]
for content, headers in examples:
    calls = []
    def respond(req):
        calls.append((req.headers['Idempotency-Key'], req.content))
        return httpx.Response(200, content=content, headers=headers)
    c = IntentClient('http://gateway.invalid', SecretStr('fake'),
                     transport=httpx.MockTransport(respond), max_attempts=3,
                     sleep=lambda _: None)
    try:
        result = c.submit('intent-test', {})
        print(type(result).__name__, getattr(result, 'state', None), len(calls))
    except Exception as exc:
        print(type(exc).__name__, len(calls))
    finally:
        c.close()
```

Resultado: `Recorded SUCCEEDED 1`, `Recorded SUCCEEDED 1`, `DecodingError 1`. Los dos primeros casos no demuestran una falsificación desde el agente contra el gateway confiable; el tercero no es una ejecución financiera indebida. No son regresiones introducidas por TASK-022 en el núcleo de autorización, sino un límite residual del cliente y de la nueva redacción universal. Impacto: una respuesta corrupta/ambigua puede confirmar indebidamente o escapar del mecanismo de retry. No hay evidencia de doble reembolso ni de fallo del servidor local en estos casos.

**Corrección acotada:** rechazar constantes no JSON y claves duplicadas al parsear respuestas (sin introducir un requisito de canonicalización que no corresponde a respuestas), capturar explícitamente `httpx.DecodingError` como respuesta no confirmada, reutilizar bytes/clave y añadir tres regresiones. Para Fase 4, el orquestador debe persistir intención antes de enviar y mantener el mismo identificador incluso ante excepciones inesperadas; nunca dejar la recuperación al LLM. No hace falta otra revisión externa completa: el Tech Lead puede verificar esta corrección en CI antes de la primera ejecución del agente real. No publicar la afirmación «cualquier respuesta 2xx malformada» hasta que el contrato de parsing se haya precisado y probado.

### F02 — BAJO (precisión documental, no bloqueante)

`persistence/cumulative.py:78–97` resta refunds de reservas posteriores. `docs/ROADMAP.md:74–80` y la petición §3 dicen «already refunded + earlier in-flight», sin esa resta explícita; `docs/adr/ADR-002-authorization-execution.md:245` sí especifica la fórmula exacta. La implementación coincide con el prefijo de reservas aprobado, pero el resumen puede interpretarse como importe global efectivamente reembolsado. Alinear el resumen, README y demo a: **reembolsos ya ejecutados del prefijo (más cualquier saldo previo aplicable) + reservas anteriores en vuelo + importe propio**. Ejemplo: si una reserva posterior paga primero, su refund no entra en el prefijo anterior. No se vende como cap global instantáneo ni como garantía de presupuesto externo; el saldo absoluto sigue protegido por T4. Sin cambio de arquitectura.

### F03 — INFORMATIVO (procedencia y alcance del probe; no bloqueante)

El archivo JSONL no incluye SHA, imagen ni topología ejecutada; `scripts/demo-isolation-check:328–357` registra resultados y exit, no esa procedencia. La vinculación a `02c395c` se apoya en el registro del operador y el diff que no toca aislamiento después, suficiente para la demo acotada. En Fase 4, incluir hash de commit e imagen y repetir en el host tras reconstruir el contenedor. No extrapolar a otros entornos ni a otros puertos del host. Tampoco se verificaron de forma independiente los metadatos remotos de CI. Es mejora de evidencia, no defecto confirmado de aislamiento.

## 6. Veredicto y condiciones cerradas

| Condición de mi segunda auditoría | Dictamen |
|---|---|
| D1 C4/R01 + orden de reserva | PASS |
| D2 C4/R02 (casos y esquema de respuesta acordados) | PASS, reserva F01 sobre afirmación universal |
| D3 C7/R03 | PASS |
| D4 CI/diff/evidencia | PASS con los límites de procedencia descritos |

**APTO CON RESERVAS para iniciar Fase 4, ninguna bloquea iniciar el desarrollo.** No encuentro un nuevo defecto alto/crítico confirmado en las rutas revisadas que justifique otra ronda de remediación de Fase 3. El problema original de política no monótona se corrigió y se verificó contra PostgreSQL; el cliente corrige las cuatro reproducciones originales; el aislamiento tiene pruebas negativas IP con positivos reales; la CI corrige su fallo de propagación y aporta resultados del código corregido. No confundir este veredicto con APTO para producción.

Reservas y momentos de aceptación:

1. **Antes de ejecutar el agente real:** resolver F01 (tests de codificación/JSON ambiguo), persistir intención, clave y cuerpo fuera del LLM antes del envío; no crear nueva intención por un resultado incierto o excepción. El agente usa solo herramientas permitidas, sin shell, HTTP arbitrario, credenciales de operador/revisor/DB/executor ni Docker. Demostrar con tests y escenarios adversariales. Es condición de ejecución de la demo, no de inicio de desarrollo.
2. **Antes de ejecutar la demo integrada:** reconstruir la imagen, repetir el aislamiento C7 y fijar/documentar el egress necesario al proveedor y gateway, sin exponer control de host. Usar secretos generados, datos y efectos sintéticos exclusivamente. No prometer exactly-once externo ni mover dinero real. Conservar contrato de prefijo y caducidad, clarificar F02.
3. **Antes de publicación:** pasar CI del SHA publicable tras cambios finales (incluido secret-scan del historial final), mantener checks requeridos/protección de rama en lo posible y fijar Actions a SHA completos verificados; revisar Dependabot una actualización cada vez. Si el plan no permite protección de rama, documentar control alternativo del propietario. No se requiere auditoría completa adicional; bastan los checks de release y evidencias.
4. **No bloqueantes aceptadas para v0.1 sintética:** R04 (alcance acotado del verificador), logins separados de operador pendientes (credenciales owner fuera del sandbox), instalación limpia B05, warning httpx/TestClient, R05 fuera del alcance de logs app, claridad de F02, provenance F03, política sin cadena de hashes/anti-DBA, mostrar acumulado al reviewer como mejora de UX. El índice acumulado ya está implementado en 0014:83. No confundir con aceptación de multiusuario de producción ni de migraciones generales de datos históricos.

**Acción de gobierno:** registrar el dictamen externo y la autorización explícita del Product Owner en `docs/ROADMAP.md` antes de cambiar el estado de Fase 4. No autorizo en nombre del propietario. El Tech Lead puede continuar directamente con la implementación del agente real bajo las condiciones anteriores, sin nueva auditoría general de Fase 3. Las reservas se convierten en criterios de aceptación de Fase 4 y del release, no en un rediseño del sistema.

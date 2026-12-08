# AgentGuard — Auditoría técnica externa independiente

**Resultado del checkpoint Fase 3 → Fase 4**  
**Fecha:** 8 de diciembre de 2026  
**Snapshot auditado:** `82b59b1` (TASK-013)  
**Destinatarios:** Product Owner y Tech Lead  
**Veredicto: NO APTO para iniciar la demo con el agente real o publicar v0.1 en el estado actual.**

> El veredicto no implica rechazar la arquitectura ni rehacer el proyecto. El núcleo transaccional del reembolso local es razonable y tiene buenas defensas. Hay, sin embargo, un bypass de autorización en lecturas, una ambigüedad contractual material sobre caducidad y un control de alcance que depende de cómo se redacte la política. Hay también garantías de auditoría, privacidad y tratamiento de fallos formuladas más fuerte de lo que demuestra el código. Deben corregirse y verificarse antes de abrir el sistema a un modelo real. Se autoriza como trabajo de remediación preparar CI privado y las pruebas necesarias; no equivale a aprobar la Fase 4.

## 1. Resumen ejecutivo

| Severidad | Hallazgos | Resumen |
|---|---:|---|
| Crítico | 0 | No he identificado un camino crítico confirmado dentro del modelo de amenazas acordado. No es una certificación de ausencia de vulnerabilidades. |
| Alto | 3 | H01 replay de lectura sin política vigente; H02 caducidad en el punto de chequeo frente a commit; H03 scope del agente opcional en las reglas. |
| Medio | 8 | M01 semántica de límites económicos; M02 fugas de logs; M03 verificador de auditoría incompleto; M04 invariantes no exigidas globalmente por BD; M05 errores ambiguos; M06 mutabilidad y revocación cooperativas; M07 privilegios de CLIs; M08 despliegue y secretos de demo. |
| Bajo | 5 | B01 disponibilidad; B02 correlación; B03 aprobación de lectura; B04 expiración tardía de UNKNOWN; B05 trazabilidad de migraciones. |
| Informativo | 3 | I01 fortalezas del núcleo; I02 límites de canonicalización y confianza; I03 reproducibilidad y proceso. |

**Conclusiones principales:**

- La garantía de como máximo un refund por request tiene respaldo estructural (`UNIQUE`) y transaccional. En las rutas normales examinadas no he encontrado un doble reembolso para la misma request ni un refund comprometido sin `SUCCEEDED`. No extiendo esa conclusión a escrituras SQL arbitrarias por servicios de confianza ni a un proveedor externo.
- El replay de `orders.read` sí tiene un camino accesible a un agente autenticado que evita la política vigente y devuelve datos nuevos después de su revocación. Es una funcionalidad deliberada, no una mera ausencia de tests.
- La validez comprobada bajo locks no equivale a validez hasta el instante físico del commit. El ADR afirma ambas cosas de forma incompatible. La revocación cooperativa y la caducidad temporal no son el mismo problema.
- La política demo incluye scope y tenant, pero el esquema permite una política válida sin ambos predicados. El evaluador no impone esos controles como invariantes y T4 no vuelve a comprobar scope.
- He reproducido un falso negativo del verificador de auditoría, la inclusión de texto de excepción en logs de readiness y la aceptación de una política sin scope. Las pruebas independientes no necesitan secretos ni un agente real.

## 2. Alcance, metodología y nivel de evidencia

He leído primero `AUDITORIA_EXTERNA_FASE3_AgentGuard.md`, después el snapshot del repositorio, el diseño y modelo de amenazas, las diez migraciones, las rutas de autorización y ejecución, los tests relevantes, los once informes de implementación y el historial facilitado. El informe del Tech Lead es una hipótesis que se contrasta, no una fuente suficiente para probar seguridad.

Los ficheros revisados son los adjuntos originales. El ZIP del repo declara en su comentario el commit completo `82b59b189415215d4f27309fade0bddafaeb7728`, coherente con la primera línea del git log. Contiene 167 entradas. Al ser un archivo de `git archive` sin `.git`, no puedo verificar la autenticidad del árbol respecto a un repositorio remoto ni recuperar los diffs históricos. No he alterado los adjuntos ni el código auditado.

| Artefacto | SHA-256 |
|---|---|
| `agentguard-82b59b1.zip` | `ba0e818329970183f3b23360053a237eac3c40b9c4f3ff1d06f15dd5bc414a1d` |
| `agentguard-reports.zip` | `b5ce54a3eb4141678b41f8be292c72326b014bd9dd6f535ba17ddfd743e19d6c` |
| `git-log.txt` | `c086c2e60ee4b83f4ae139250f5252517867f08f583d671c25023aa1c61cb837` |
| `AUDITORIA_EXTERNA_FASE3_AgentGuard.md` | `ffc0f9baaa0c4588f1d0f2c6e4cd7f6ec67efbbfb66de9815d0213c409fc355d` |

**Evidencia independiente obtenida:**

- Inspección estática de código, SQL, restricciones, roles, triggers, locks y pruebas, con seguimiento de los límites transaccionales y las rutas de error.
- Intento de ejecutar toda la suite unitaria: colección interrumpida por ausencia del driver `psycopg` (exit 2).
- Subconjunto de 13 módulos unitarios de lógica, canonicalización, evaluador, herramientas, ejecución, approvals, revocación, reconciliación y auditoría: **736 passed, 1 failed**. El fallo fue `test_app_starts_with_a_ttl_from_the_environment`, por `ModuleNotFoundError: No module named 'psycopg'`, no por una aserción funcional.
- Pruebas independientes directas de las funciones del snapshot: política sin scope, límites por acción, verificación de una cadena incoherente, rama de replay de lectura y respuesta de fallo de BD. Prueba de logs de readiness mediante una excepción con un marcador sintético. Resultados y cómo reproducirlos en §9.

**Límite importante:** el entorno de auditoría dispone de Python 3.13.5 y dependencias preinstaladas distintas de `uv.lock`; el proyecto fija Python 3.12. No dispone de PostgreSQL, Docker ni `psycopg`. No he ejecutado la suite de integración, el stress test, el stack Docker, ruff, mypy ni una CI reproducible con el lockfile. Los 1.256 unitarios y 487 integraciones verdes son resultados comunicados por el equipo, no una repetición independiente. El informe TASK-013 describe 483/487 en la primera ejecución, las cuatro correcciones y la colección final; no tengo un log crudo completo de la ejecución final. No se convierte una prueba leída en una prueba ejecutada.

**Convenciones:** `S/` = `src/agentguard/`; `M/` = `migrations/versions/`; `IT/` = `tests/integration/`. Las líneas corresponden a este snapshot, no a futuros commits. Un hallazgo **confirmado por código** puede estar pendiente de una regresión con PostgreSQL; **reproducido** implica que ejecuté la función relevante; **condicional** identifica requisitos de ataque o semántica de negocio. Las severidades consideran al agente autenticado no confiable como adversario principal; el host, el gateway, el ejecutor y el operador de BD son componentes confiables según `docs/THREAT_MODEL.md:39-40`.

## 3. Verificación de cada garantía de la sección 5

| Nº | Garantía | Resultado de la auditoría |
|---|---|---|
| G1 | Como máximo un efecto local por autorización; consumo atómico | **Sostenida para T4 exitoso por request**, no para cualquier commit de T4 ni para el mismo propósito empresarial con nuevas requests. Las restricciones no imponen por sí solas todas las equivalencias entre tablas. |
| G2 | Argumentos del efecto iguales a los autorizados | **Sostenida en la ruta normal**, bajo confianza en la creación de registros y la inmutabilidad. No es una firma de autorización independiente del gateway. |
| G3 | Sin efecto tras perder validez | **Parcial; no demostrada como está escrita.** Revocación cooperativa y saldo están bien protegidos; el límite temporal de commit y scope requieren cambios. Replay de lectura elude la política. |
| G4 | Sin cambio de estado sin auditoría en la misma transacción | **Sostenida en las rutas de servicio inspeccionadas; no como invariante SQL universal.** El verificador admite huecos relevantes. |
| G5 | Aislamiento de tenant | **Razonablemente sostenida a nivel API en los caminos examinados.** No hay RLS; aislamiento de cliente dentro del tenant no es universal. No toda operación cross-tenant responde 404. |
| G6 | Mínimo privilegio en BD | **Sostenida para las restricciones concretas de DML de los dos logins**, no para la totalidad de la autoridad del gateway, executor u operador. |
| G7 | Fail closed | **Parcial.** Política inválida en T1 deniega; un error puede dejar estados ya persistidos o un efecto ya confirmado. `503` no equivale a «nada registrado», ni toda caída acaba en UNKNOWN. |
| G8 | Sin eco de entrada en errores ni logs | **No sostenida de manera universal.** Las rutas previstas son cuidadosas, pero hay logs de excepciones sin sanear y falta prueba del servidor HTTP real. |

### G1 — Efecto local único y consumo atómico

**Código y BD.** `M/0002_core_schema.py:168-200` establece importe positivo, FKs por tenant, límites del saldo y `UNIQUE(action_request_id)` en refunds. `M/0006_execution_grants.py:178-222` limita un grant por request. T1 utiliza identidad tenant+agente+idempotency key y compara el hash de la petición (`S/persistence/actions.py:144-161,220-269`); no vuelve a despachar un replay de escritura (`S/api/actions.py:352-359`). T4 obtiene los locks, verifica el grant y estado, comprueba los datos financieros y usa un UPDATE condicional. Después inserta refund, consume grant, actualiza request y escribe auditoría en una sola transacción (`S/executor/service.py:174-225,278-327,358-360`). Si una de las escrituras falla, el contexto transaccional revierte todo. La existencia de un refund no es el criterio de éxito aislado.

**Tests revisados.** `IT/test_execution.py:259-340,455-512` comprueba ejecución, replay, conflictos y concurrencia; `IT/test_faults.py:286-351,451-525` cubre ventanas y fallos de auditoría; `IT/test_revocation_stress.py` utiliza PostgreSQL y un oráculo común de invariantes. Son pruebas sustantivas, no meros mocks del resultado de SQL.

**Límite.** T4 puede hacer commit de una negativa o un estado final sin refund. La redacción correcta es «exactamente un refund cuando T4 confirma un resultado exitoso de refund.create; como máximo uno por request». No existe garantía de deduplicación del propósito empresarial si se usan dos claves distintas. Tampoco una equivalencia bidireccional global impuesta por la BD (M03/M04). `orders.read` puede ser `SUCCEEDED` sin grant ni refund por diseño.

### G2 — Vinculación exacta de argumentos

`S/domain/strict_json.py:114-143` y `S/domain/tools.py:39-61,138-159` acotan tipos y normalizan; `S/domain/actions.py:99-121` incorpora tenant, principal, herramienta, versión, recurso, argumentos, request y versión de política al fingerprint. `S/domain/execution.py:146-176` reconstruye los argumentos canónicos, comprueba esquema, recurso, forma normalizada y compara los dos hashes. T4 recibe solo el grant id y el servicio relee la request; no utiliza argumentos de la llamada HTTP del ejecutor. El revisor ve los argumentos persistidos (`S/api/approvals.py:152-182`); su approval se vincula mediante la FK a esa request. Triggers y permisos limitan la modificación de contenido (`M/0006_execution_grants.py:143-159`, `M/0007_approvals.py:80-123`, `M/0010_read_only_tools.py:116-144`).

`IT/test_execution.py:455-488` y `IT/test_approvals.py:810-890` cubren datos manipulados, vinculación y permisos. La comparación de hashes y el diseño de lectura desde BD son buenas decisiones. No obstante, SHA-256 no autentica al escritor original: quien pueda fabricar una request y un grant coherentes no necesita romper SHA-256. El ejecutor confía en la decisión almacenada y no dispone de un segundo motor independiente de autorización. Es coherente con excluir un gateway comprometido, pero hay que explicitarlo (M04, I02).

### G3 — Vigencia, revocación, saldo

`S/persistence/locks.py:33-59` y `S/persistence/policies.py:114-141` mantienen el advisory lock durante T1; revocación toma el exclusivo y actualiza requests abiertas. T2 comprueba la aprobación; T3 acota la vigencia del grant por el plazo de approval; T4 bloquea request, grant y order, consulta reloj de BD después de adquirir locks y vuelve a comprobar aprobación, política, moneda y saldo (`S/domain/execution.py:179-236`, `S/executor/service.py:174-225`). El saldo se actualiza de forma condicional (`service.py:115-134,278-294`), defensa adicional frente a decisiones concurrentes. La lectura de aprobación en T4 está estabilizada por el request lock que adquieren sus escritores cooperativos.

`IT/test_revocation.py:142-172,353-406` cubre carreras y esperas hasta expiry, y `IT/test_approvals.py` comprueba aprobación vencida e integridad. Estas pruebas no cubren la expiración **después** del chequeo temporal y **antes** del commit. H02 es una contradicción contractual real. H03 muestra que scope no es una invariante de la decisión y H01 que una lectura repetida no pasa por la autorización de R. El procedimiento normal de revocación sí serializa los efectos locales con la confirmación de revocación; no he encontrado una carrera que lo rompa en esos caminos.

### G4 — Auditoría transaccional

T1 escribe request/approval y sus eventos; T2 decide, T3 emite, T4 consume y registra; R escribe estado y evento antes de devolver datos. Revocación y reconciliador incluyen sus eventos en sus propias transacciones (`S/persistence/actions.py:185-203,271-295`; `S/executor/service.py:278-360`; `S/persistence/reads.py:161-172`; `S/persistence/reconcile.py:326-374`). `IT/faults.py:206-231` inyecta un fallo real de INSERT mediante trigger; `IT/test_faults.py:451-525` prueba rollback de T4, T2 y reconciliador. Esta es evidencia de calidad porque induce un error SQL y comprueba ausencia del efecto, no solo el código HTTP.

`M/0008_audit_append_only.py` protege frente a UPDATE, DELETE y TRUNCATE normales incluso del owner. No obliga a insertar un evento cuando se modifica otra tabla. `IT/test_reads.py:209-215` ejecuta precisamente un UPDATE de estado válido sin evento, usando el gateway. `verify_chain` es un verificador lógico parcial, no prueba de autenticidad ni completitud universal: he reproducido su aceptación de una cadena sin solicitud de aprobación y con grants discordantes (M03/M04). El replay de lectura no genera transición de estado, así que no contradice literalmente «cada cambio de estado», pero sí la promesa más amplia de auditar cada acceso autorizado.

### G5 — Tenant y scope

La autenticación deriva tenant y principal de la credencial, no del payload (`S/auth/dependencies.py:62-84`, `S/persistence/credentials.py`). Requests se consultan por tenant/agente y las approvals por tenant/permisos de herramienta; las FKs compuestas impiden relaciones cross-tenant en las tablas principales (`M/0002_core_schema.py`, `0005_action_requests.py`, `0006_execution_grants.py`, `0007_approvals.py`). El lookup inicial de credencial o grant global no tiene por qué filtrar tenant, porque es precisamente donde se resuelve su identidad; las operaciones posteriores deben mantener el scoping. La búsqueda de pedidos `get_order` aplica scope de cliente. `IT/test_reads.py:172-184`, `IT/test_approvals.py:697-731`, `IT/test_actions.py`, `IT/test_orders.py` y `IT/test_auth.py` comprueban estos caminos.

No hay RLS: las credenciales de los servicios pueden leer múltiples tenants y la corrección del SQL es parte de la frontera. Esto no es un defecto bloqueante del modelo actual, pero no se debe anunciar aislamiento ante compromiso de un servicio. Las lecturas de requests/approvals inaccesibles pueden devolver 404 idéntico; una propuesta contra un pedido ajeno puede devolver 201 con `DENIED`, como verifica el propio test de lectura. H03 se refiere a otro cliente **dentro del mismo tenant**, no a saltar las FKs cross-tenant. El resultado depende hoy del documento de política.

### G6 — Privilegios

`M/0003_app_roles.py:83-94`, `M/0005_action_requests.py:242-246`, `M/0006_execution_grants.py:207-222` y `M/0007_approvals.py:191-195` separan permisos de negocio: gateway no puede escribir refunds/orders, ejecutor no puede modificar approvals/políticas, ambos sin DELETE. `S/cli/db.py:73-78,114-126` crea los logins NOSUPERUSER/NOCREATEROLE/NOBYPASSRLS y asigna los grupos y `lock_timeout`. `IT/test_roles.py:98-154`, `IT/test_execution.py:594-742` y `IT/test_approvals.py:890` en adelante realizan comprobaciones de permisos, incluyendo SQLSTATE 42501 con logins de servicio.

Los logins tienen capacidad de INSERT o UPDATE en sus tablas y amplios SELECT; no son limitaciones por operación de negocio ni por fila. No todos los CLIs usan rol restringido. El owner de migraciones conserva autoridad administrativa. Por tanto, las restricciones concretas sí son defendibles; «nadie hace DELETE» solo describe los roles de aplicación, no una prohibición universal (M04/M07).

### G7 — Fail closed y fallos parciales

`S/persistence/policies.py:77-105,144-154` rechaza política ausente, JSON no válido, hash incoherente o esquema inválido; `S/domain/evaluator.py:138-144` aplica una decisión segura ante errores de evaluación previstos. F9 en `IT/test_faults.py:526-554` altera la política antes de T1. No prueba alteración posterior a la decisión. Los errores SQL en T1 abortan T1; si T1 ya confirmó, no hay rollback retroactivo desde T3, T4 o R. F15 demuestra un 503 con request `AUTHORIZED` persistida (`IT/test_faults.py:691-729`). El dispatcher ante fallo de comunicación intenta un UPDATE condicional `EXECUTING → UNKNOWN`, que no puede sobrescribir un éxito previo (`S/persistence/grants.py:239-254`). Si falla esa escritura, puede quedar `EXECUTING`; si falla T3, puede quedar `AUTHORIZED`. La reconciliación trata estos estados.

Fail closed significa **no crear un nuevo efecto sin autorización válida**, no «todo fallo es un 503 y nunca ha ocurrido nada». Un commit puede ser exitoso y la respuesta perderse. M05 bloquea la integración con un agente que podría interpretar el texto actual como permiso para crear un nuevo intento con otra clave.

### G8 — Privacidad en errores, logs y auditoría

Las excepciones de entrada explícitas devuelven códigos fijos sin valores (`S/api/actions.py:312-338`); el catálogo de audit comprueba nombres de claves, y las consultas de lectura devuelven una proyección reducida (`S/persistence/reads.py`). Hay tests de inyección y de ausencia de resultados en eventos. `S/db.py:25-37` configura SQLAlchemy para ocultar parámetros. Esto es positivo, pero no sanea excepciones del driver ni logs del servidor.

`S/api/health.py:33` usa `exc_info=True`: he reproducido texto arbitrario de la excepción en logs mientras el HTTP permanecía saneado. El middleware de correlación relanza excepciones (`S/api/correlation.py:57-64`), y los logs de acceso del servidor no están sometidos al catálogo. M02 recoge las correcciones y la necesidad de probar también el proceso HTTP real. El replay H01 no escribe datos en la tabla audit pero sí devuelve datos nuevos sin nueva decisión. No he encontrado una ruta normal que persista el cuerpo del resultado de lectura en audit; no confundo ese punto con el bypass de autorización.

## 4. Hallazgos por severidad

### Crítico

Ningún hallazgo crítico confirmado en el modelo de amenazas acordado. No cuento como ataque público la posesión de una credencial de superusuario o de ejecución arbitraria dentro del gateway. Si la demo entrega al modelo acceso de shell/BD/credenciales administrativas, se rompe la frontera y debe reevaluarse la severidad de M04, M07 y M08.

### Alto

#### H01 — Replay de lectura evita la política vigente y el registro del nuevo acceso

**Estado:** confirmado por código; rama HTTP reproducida con doble de `ReadStore`. **Bloqueante.**

**Evidencia:** `S/persistence/actions.py:144-147,220-228` retorna una request anterior antes de llamar a `decide`. `S/api/actions.py:277-294,340-359` vuelve a consultar `orders.read` si la request ya era `SUCCEEDED`. `S/persistence/reads.py:175-179,198-200` hace una lectura SQL de solo lectura y aplica `get_order`, pero no consulta política, no toma advisory lock ni registra evento. La revocación procesa estados abiertos, no los éxitos históricos (`S/persistence/revocation.py:353-391`). `IT/test_reads.py:152-169` exige que el replay vea un nuevo saldo tras un refund y que los eventos sean exactamente los anteriores.

**Escenario:** un agente obtiene una lectura válida. El operador confirma la revocación de esa política. El agente, cuya credencial y scope siguen activos, reenvía exactamente la misma consulta con su clave de idempotencia anterior. La request histórica se devuelve como `SUCCEEDED`, se consulta el pedido en ese momento y se entregan datos actualizados sin evaluación de la política revocada o de una nueva política que deniegue. Una request nueva podría ser denegada mientras el replay sigue obteniendo datos. No exige comprometer gateway, DB ni executor.

**Impacto:** bypass de autorización de confidencialidad, capacidad de sondeo continuado de nuevos datos, falta de trazabilidad de esos accesos. No rompe por sí solo el aislamiento de tenant ni el scope actual de `get_order`.

**Corrección mínima preferida:** que el replay devuelva solo el estado histórico (`result: null` u otra respuesta explícita de estado) y que cualquier dato fresco requiera una request nueva, T1 + R y auditoría. Alternativa: cada nueva lectura, incluso bajo una clave repetida, se reautoriza con política vigente, scope y lock, y tiene registro propio; no mezclar la decisión histórica con una nueva ejecución. No convertir una request `SUCCEEDED` en `REVOKED` para corregirlo.

**Aceptación:** integración HTTP con lectura inicial válida, revocación confirmada, cambio de datos y replay; no se devuelve resultado nuevo. Nueva lectura sin política/denegada tampoco devuelve datos. Probar carrera replay/revocación, misma clave con argumentos cambiados (409), y mantener las garantías de no grant y no refund para lectura. Actualizar el test que actualmente exige el comportamiento inseguro y el threat model.

#### H02 — El plazo se verifica antes de escribir, no hasta el commit que afirma el ADR

**Estado:** contradicción confirmada estáticamente; regresión temporal con PostgreSQL pendiente. **Bloqueante hasta resolver contrato y probarlo.**

**Evidencia:** `docs/adr/ADR-002-authorization-execution.md:26,29,34,38,53` declara simultáneamente que la autorización vale en el instante tras adquirir locks, que commit es el punto de no retorno y que `approval.expires_at` es el deadline para hacer commit. `S/executor/service.py:199-225` obtiene las comprobaciones temporales; `:278-327,358-360` escribe balance, refund, grant, estado y evento antes del commit del contexto. `T4_BEFORE_COMMIT` ocurre después de las escrituras. `S/domain/execution.py:189-191,206-225` usa los booleanos ya leídos. `M/0006_execution_grants.py:189-197` limita el orden temporal de consumo respecto a emisión, no el instante de commit respecto a expiración. `IT/test_revocation.py:353-406` prueba espera antes de la comprobación, no después.

**Escenario:** T4 obtiene todos los locks, observa grant y aprobación válidos, ejecuta las escrituras y queda detenido en `T4_BEFORE_COMMIT` hasta que vence el plazo; al continuar, puede confirmar el efecto. Incluso sin hooks, la planificación del proceso o la latencia de commit pueden atravesar el límite. Un lock detiene a otro escritor, no al reloj.

**Impacto:** la afirmación literal «sin efecto tras la caducidad / commit antes de expiry» no se cumple. No es una carrera con una revocación de política confirmada: el exclusivo de revocación sigue esperando hasta el final de T4.

**Corrección:** decidir explícitamente el significado del deadline con el Product Owner. Recomiendo para v0.1 un punto de linealización de autorización definido, medido por el reloj de BD bajo todos los locks, y un efecto/consumo atómico posterior en esa misma transacción. Acotar la distancia entre comprobación y escritura; idealmente comprobar al ejecutar la mutación condicional y persistir el instante relevante. Documentar que un commit puede hacerse visible después del deadline aunque se haya autorizado a tiempo. Si se exige literalmente no confirmar después de una hora límite física, no basta una segunda lectura de reloj ni un trigger diferido (el propio commit todavía puede tardar); se debe rediseñar y demostrar el requisito o no ofrecerlo. No afirmar que esa garantía estricta está resuelta.

**Aceptación:** tests deterministas en ambos lados del deadline: espera previa al chequeo, espera tras el chequeo/antes de commit y grant/approval vencidos. Establecer los plazos desde BD y confirmar que el resultado coincide con el contrato, no cambiar expectativas después de ejecutar. Si se elige el punto de autorización, testear y auditar ese instante, actualizar ADR, threat model y README. No rebajar silenciosamente la garantía: aprobación explícita del Product Owner.

#### H03 — Scope de cliente y comprobaciones de recurso son condiciones opcionales, no límites obligatorios

**Estado:** evaluador reproducido; efecto SQL de escenario pendiente de integración. **Bloqueante.**

**Evidencia:** `S/domain/policy.py:93-105` exige exactamente un `tool_is`, pero no `subject_in_scope` ni `resource_tenant_matches`. `S/domain/evaluator.py:85-135` evalúa solo condiciones presentes. `S/persistence/facts.py:17-35` calcula los hechos; `S/persistence/policies.py:144-154` los pasa a `evaluate` sin guard obligatorio. El documento demo de `S/seed.py:93-147` incluye esos predicados, pero no es la única política válida. `S/domain/execution.py:227-236` verifica pedido, moneda y balance, no scope del agente; `S/executor/service.py:188-198` busca el pedido en el tenant. La lectura R sí vuelve a usar `get_order`.

**Escenario:** una versión de política válida, publicada por un operador, contiene una regla `allow` con solo `tool_is=refund.create`. El evaluador devuelve allow con `Facts(False, True)` (reproducido). Un agente de un cliente del tenant solicita refund para un pedido de otro cliente del mismo tenant. T4 puede aplicar el refund si el pedido existe y tiene saldo. No hay un endpoint de publicación en v0.1 y no he demostrado este ataque contra el seed exacto sin cambios; el problema es que una configuración admitida rompe un control de seguridad que se presenta como fundamental. La misma debilidad existe si se omite scope en una regla `require_approval`, aunque necesita aprobación humana. Si un scope se retira entre T1 y T4, la request previa no se revalida.

**Impacto:** autorización horizontal dentro del tenant dependiente de redactar correctamente todas las políticas. Las FKs evitan un efecto cross-tenant ordinario, pero no protegen clientes distintos del mismo tenant.

**Corrección:** separar invariantes no configurables de los criterios configurables de negocio. Denegar antes de permitir/solicitar aprobación si recurso fuera del tenant o sujeto fuera de scope. Mantener el rechazo genérico que no revela existencia. Si los scopes pueden cambiar operativamente, revalidar bajo un protocolo coherente en T4; si la autorización hace snapshot del scope y el scope solo cambia mediante una revocación que invalida las requests, documentar y probar esa semántica. Evitar que el Policy Lab futuro pueda publicar una regla que elimine este límite. La política no debe poder ampliar permisos fundamentales.

**Aceptación:** política válida con solo `tool_is`, pedido del mismo tenant de otro cliente, y pedido de tenant distinto, sin refund ni resultado; caso de approval equivalente, caso positivo legítimo, pérdida de scope entre T1/T2/T3/T4 conforme al contrato elegido. Probar con gateway/executor reales y verificar balance, grant y audit. No se necesita introducir RLS global para esta remediación.

### Medio

#### M01 — El límite de aprobación se aplica por acción, no al propósito económico acumulado

**Estado:** comportamiento del evaluador reproducido; riesgo condicionado a la regla de negocio. **Bloquea la definición de la demo, no obliga a desarrollar un motor de presupuestos si el contrato es por acción.**

**Evidencia:** `S/seed.py:93-147` define la política de importes por llamada. `S/persistence/actions.py:220-269` deduplica por clave, no por pedido ni caso de soporte; `S/domain/execution.py:234-236` limita por saldo restante. El evaluador demo permite 5.000 céntimos y exige aprobación para 10.000. Dos solicitudes de 5.000 con claves distintas, sobre un pedido con saldo suficiente, pueden resultar autorizadas separadamente.

**Impacto:** no viola el at-most-once por request, pero un agente autónomo puede fragmentar un propósito de 100 € en dos llamadas de 50 € si el negocio pretendía aprobación por reembolso total de un caso. No he encontrado garantía de presupuesto acumulado en el producto; tampoco debe suponerse que las devoluciones parciales legítimas sean duplicados.

**Corrección:** definir el límite de negocio y mostrarlo expresamente en demo/README. Si es acumulado por pedido/caso, evaluar el agregado y reservar o revalidar el límite bajo lock de order en T4, con una identidad estable de intención/caso y tratamiento de aprobaciones. Si se mantiene por acción, declarar que las acciones distintas son autorizaciones distintas y que el límite acumulado de esta demo es el saldo del pedido. En ambos casos, usar idempotency key estable ante incertidumbre y demostrar la fragmentación con dos requests; no atribuir al producto una defensa de presupuesto que aún no ofrece.

#### M02 — Los logs no están saneados en todas las rutas de excepción y servidor

**Estado:** fuga de texto de excepción reproducida. Exposición de URL/query en logs de acceso identificada como superficie a verificar con versión fijada. **Bloqueante para la afirmación de privacidad y la demo.**

**Evidencia:** `S/api/health.py:25-43` utiliza `exc_info=True`; una excepción `SQLAlchemyError('AUDIT_SENTINEL_NOT_A_SECRET')` produce 503 sin marcador en cuerpo pero con marcador en log. `S/api/correlation.py:57-64` responde error fijo cuando puede y relanza la excepción; Uvicorn puede registrar traceback. `compose.yaml:59,77` y `Dockerfile` ejecutan Uvicorn sin configuración explícita de saneamiento de access logs; la ruta/query y las excepciones del framework no están cubiertas por el catálogo. `S/main.py:40` permite debug configurable. `S/cli/keys.py:107-117,133-142,204-223` imprime identificadores/nombres y emite deliberadamente la clave recién creada una vez; el nombre es entrada de operador, no un valor de agente, pero un filtro de nombres de claves JSON no protege todos los valores. No he encontrado un secreto real filtrado en los adjuntos; el marcador es sintético.

**Impacto:** detalles SQL/driver, identificadores, contenido de un error inesperado y potencialmente una query con información sensible pueden terminar en logs aunque el JSON HTTP sea seguro. No es equivalente a afirmar que cualquier agente pueda leer esos logs; el riesgo es una violación de la política de minimización y una futura exposición operativa.

**Corrección:** logging fijo sin `exc_info` en rutas normales, tratamiento seguro de excepciones no controladas, debug desactivado en perfil demo/release, access logs desactivados o sustituidos por método + nombre de ruta + estado + UUID validado, sin URL cruda/query/headers/body. Diferenciar diagnóstico privilegiado con política explícita de redacción. Asegurar respuestas 404/405/500 coherentes sin valores de entrada (preservar headers semánticos). No recoger stdout de emisión de claves en logs/CI. Limitar valores de auditoría a tipos/códigos admitidos.

**Aceptación:** marcadores sintéticos en argumento inválido, query, header, excepción SQL y excepción imprevista; observar HTTP, gateway, executor y logs de Uvicorn real. Ningún marcador ni credencial en logs normales; los resultados legítimos solo en la respuesta autorizada. Mantener el UUID correlacionado y no silenciar errores operativos útiles.

#### M03 — El verificador de auditoría acepta cadenas incompletas e identificadores inconsistentes

**Estado:** falso negativo reproducido sin BD. **Bloqueante para usar `verify_chain` como evidencia de completitud.**

**Evidencia:** `S/domain/audit.py:119-172,264-292,313-393` valida actor **tipo**, forma de payload y transiciones, pero no todos los identificadores, la existencia/cardinalidad de eventos auxiliares ni la relación con filas de refund/grant/approval. `S/cli/audit.py:119-136` contrasta con estado, no con todos los registros de negocio. He construido una cadena `requested(require_approval) → approved → grant_issued(A) → executed(B)` con A != B, sin `approval_requested` y con `actor_id` arbitrario. `verify_chain(..., SUCCEEDED)` devuelve `[]`. No es necesario alterar la BD para demostrar el defecto del verificador.

`IT/invariants.py:25-65,75-89` verifica refund ⇒ SUCCEEDED y CONSUMED ⇔ SUCCEEDED, pero no SUCCEEDED effectful ⇒ exactamente un refund, ni que coincidan importe, moneda y recurso con los argumentos de la request. Un escenario hipotético de SUCCEEDED+CONSUMED sin refund y con saldo consistente puede pasar los SELECT. Para el historial usa el mismo `trace_request` que se audita; `IT/test_audit.py` incluye un evento sobrante sobre DENIED pero no demuestra detección de todos estos huecos.

**Impacto:** un estado inconsistente podría no detectarse. Esto no demuestra que la ruta T4 produzca esas filas en operación normal. Sí invalida tratar «la cadena verifica» como un oráculo completo de seguridad o una prueba de integridad criptográfica.

**Corrección:** validar presencia, orden, cardinalidad e identidad de los eventos necesarios según el tipo de request; enlace grant/approval/refund y actores esperados, payload con tipos/códigos/UUID; contraste de registros SQL y estado en el CLI de request. Añadir un oráculo de integración independiente que consulte las tablas sin usar `verify_chain` para demostrar las invariantes críticas: un refund si y solo si SUCCEEDED de refund.create, grant consumido en tal caso, importe/moneda/order iguales a argumentos normalizados, saldo consistente, approval correcta si se exigió y eventos coherentes. Distinguir auditoría de request de los eventos de credenciales/operación.

**Aceptación:** la cadena reproducida debe fallar; tests de missing/duplicate approval_requested, grant id distinto, actor id inválido, refund ausente o importe/moneda/recurso discordantes y evento sobrante. Probar también el caso correcto y estados legítimos incompletos no terminales. No hace falta introducir hash chain antes de la v0.1.

#### M04 — Atomicidad e inmutabilidad de las rutas normales no son invariantes globales de escritura en BD

**Estado:** confirmado por SQL/roles y por un test explícito; no es bypass remoto ordinario. **Bloquea la redacción universal, no exige rediseñar los servicios de confianza en v0.1.**

**Evidencia:** `M/0003_app_roles.py:83-94`, `M/0005_action_requests.py:242-246`, `M/0006_execution_grants.py:178-222`, `M/0010_read_only_tools.py:75-90,116-144`. El executor puede INSERT en refunds y UPDATE de saldo/estado; la FK compuesta verifica pertenencia al tenant pero no que la request tenga el estado, herramienta o argumentos apropiados; el trigger de request valida transiciones/contenido, no una fila de audit por transición. `IT/test_reads.py:209-215` cambia directamente una request de lectura a SUCCEEDED como gateway sin evento. Es un contraejemplo concreto a «sin cambio de estado sin su auditoría» si se interpreta universalmente.

**Escenario:** un bug SQL interno o una credencial executor comprometida permite insertar un refund positivo referenciando una request DENIED del mismo tenant y un order válido, sin consumir grant o actualizar saldo. La unicidad sigue evitando dos refunds para esa request. Un gateway capaz de fabricar una request coherente y grant puede ejercer autoridad que el executor no vuelve a decidir: el fingerprint es un hash no secreto y T4 confía en effect/approval persistidos. Estos escenarios no requieren un superusuario, pero sí violar la confianza en el código o login interno; quedan fuera del adversario agente normal.

**Impacto:** la separación de roles reduce el radio de daño, no constituye una autorización independiente de cada escritura. Append-only impide modificar/borrar eventos existentes mediante roles normales, no impide insertar eventos falsos. Las FKs no comprueban todas las invariantes cruzadas.

**Corrección:** describir las garantías como propiedades de las transacciones autorizadas del servicio, no de todo SQL permitido; incluir tests negativos SQL que muestren el límite y oráculos que lo detecten (M03). Como endurecimiento posterior, restringir DML directo a operaciones de negocio encapsuladas, con permisos EXECUTE y funciones cuidadosamente diseñadas, o constraints/triggers diferidos para invariantes cruzadas cuando sean viables. Evaluar coste, migraciones y seguridad de `SECURITY DEFINER` antes de adoptar. No introducirlos a toda prisa solo para reforzar una afirmación que no pertenece al threat model v0.1.

#### M05 — `503` comunica falsamente que nada se ha registrado; la caída del executor no siempre es UNKNOWN

**Estado:** confirmado por código y contradicción directa con F15. **Bloqueante antes de automatizar retries.**

**Evidencia:** `S/api/problems.py:67-72` devuelve `DATABASE_UNAVAILABLE` con texto `The database could not complete the request. Nothing was recorded.`. `IT/test_faults.py:691-729` induce fallo en R y comprueba 503, pero también request AUTHORIZED y evento `action.requested` ya confirmados por T1. `S/api/dispatch.py:60-89` devuelve AUTHORIZED si falla emisión de grant, y puede devolver EXECUTING si falla registrar UNKNOWN. `S/persistence/grants.py:239-254` protege estados finales con transición condicional. F3/F5/F6 de `IT/test_faults.py:286-451` distinguen ventanas de crash, caída y respuesta perdida.

**Impacto:** el sistema puede estar seguro respecto a una request, pero un cliente que cree que nada ocurrió puede generar otra idempotency key, ocasionando otra autorización/otro refund. Incluso una excepción observada al hacer commit puede ser ambigua sobre si el servidor de BD confirmó. No se debe equiparar resultado HTTP a estado durable.

**Corrección:** mensaje veraz y fijo, sin afirmar ausencia de escritura: no se pudo completar o confirmar la operación; usar la misma clave para consultar/repetir de forma idempotente, sin nueva intención automática. Exponer/documentar la semántica de cada estado (`AUTHORIZED`, `EXECUTING`, `UNKNOWN`, terminal), distinguiendo decisión inicial del resultado operativo. El agente no debe interpretar 503, timeout ni UNKNOWN como autorización para reiniciar una devolución con otra clave. Si hace falta un código de error separado por fase, mantener compatibilidad y ausencia de datos sensibles.

**Aceptación:** tests para fallo antes de T1, posterior a T1, commit T4 con respuesta perdida, fallo de registro UNKNOWN, retry con misma clave y payload cambiado. El cliente de demo conserva la clave de intención, consulta estado y deriva incertidumbre a operador; ninguna segunda request automática por esa incertidumbre.

#### M06 — Política publicada, alcance y revocación dependen de escritores cooperativos

**Estado:** confirmado como límite de diseño; no hay una ruta pública normal para modificar política publicada. **Bloquea clarificar la semántica operativa, no exige protegerse contra un DBA malicioso.**

**Evidencia:** `M/0002_core_schema.py:119-153` contiene estados de versión y hash, pero no trigger que haga inmutable el contenido publicado ni una máquina monotónica para el ciclo de política. `S/persistence/policies.py:77-105,114-141` carga contenido y hash antes de adquirir el lock y vuelve a comprobar estado, no relee documento bajo lock; T3/T4/R consultan el estado de la versión. F9 comprueba manipulación **antes** de T1, no después. `S/persistence/revocation.py` toma locks y revoca bajo rol dedicado; `S/persistence/grants.py:239-254` es un camino de cambio a UNKNOWN sin advisory lock, pero el UPDATE condicional toma el request lock y no puede crear un efecto ni sobrescribir SUCCEEDED. `S/cli/keys.py:148-167` revoca la credencial sin barrer requests pendientes; `S/auth/dependencies.py:62-84` comprueba la credencial al inicio de cada llamada. No he localizado un escritor normal de approvals que no adquiera primero el request lock.

**Impacto:** un cambio administrativo accidental de contenido o estado fuera del protocolo puede crear decisiones bajo contenido antiguo, volver a publicar una versión revocada o permitir un efecto de una autorización ya emitida pese a un cambio de scope. Revocar una API key bloquea autenticaciones nuevas, no necesariamente todas las requests aprobadas/en vuelo; son semánticas distintas. La revocación normal por CLI sí serializa T4. No cuento como vulnerabilidad pública que un owner hostil pueda alterar todo.

**Corrección:** inmutabilidad y ciclo de versiones claros; preferible trigger que impida editar contenido publicado y volver a publicar una versión revocada por las rutas normales, relectura/verificación bajo lock, y comparar versión/hash de la request cuando se revalide. El futuro escritor de políticas deberá tomar los mismos locks. En v0.1, si no se incorpora edición de políticas, prohibirla operativamente y añadir pruebas/contrato; la corrección H03 debe definir scope mutable. Distinguir revocar clave, acción, política y acceso de cliente; especificar si invalida solo llamadas nuevas o también autorizaciones existentes. Si se ofrece invalidación inmediata de pendientes, implementar el sweep bajo locks y tests en ambos órdenes. Mantener a UNKNOWN fuera de afirmaciones no demostradas.

#### M07 — CLIs con credenciales de owner: la reducción de rol no es una frontera de privilegio

**Estado:** confirmado; riesgo operativo aceptable solo para demo local controlada. **No bloquea por sí solo si se aplica la condición de aislamiento.**

**Evidencia:** `compose.yaml:30-45` suministra al contenedor migrate la URL admin y las contraseñas de servicios. Reconciliador y revocación usan `SET LOCAL ROLE` antes de operaciones (`S/persistence/reconcile.py:143-144,437-439`; `S/persistence/revocation.py:133,185-223`). Sin embargo, `S/cli/audit.py:185-215` abre engine admin y transacción read-only, no login de auditor, y `S/cli/keys.py:185-198` usa operaciones de owner. Migrations/bootstrap/seed necesitan privilegios por separado. SET LOCAL ROLE restringe la operación mientras se mantiene, pero la sesión autenticada como owner puede recuperar sus permisos. La transacción read-only es útil contra accidente, no aislamiento de un proceso con esa credencial.

**Impacto:** un CLI nuevo u omitido, un bug o acceso de shell al entorno migrate podría realizar operaciones mucho más amplias que el rol declarado. El alcance del informe, «los CLIs bajan de rol», no es general.

**Corrección:** v0.1: solo owner humano, contenedor de administración separado, no exponer credencial/CLI al agente, no usar admin para gateway/executor, tests que prueben el rol efectivo y fallos al reducirlo. Antes de despliegue compartido, logins operadores no-superuser separados para auditoría de solo lectura, gestión de credenciales y revocación/reconciliación según funciones; login de migración solo en operación de schema. No compartir entorno ni stdout con el modelo.

#### M08 — El perfil de demo incluye credenciales conocidas y la red no es una frontera frente al host

**Estado:** confirmado en configuración. **Bloqueante el aislamiento efectivo del agente real; no es requisito mTLS para el escenario local.**

**Evidencia:** `compose.yaml:7-13,37-39,53-54,68-79,101-106` contiene defaults de desarrollo, PostgreSQL/ejecutor internos y gateway publicado en loopback. `S/config.py:100-108` valida presencia/longitud del token, no aleatoriedad ni rechazo de un default conocido. `S/cli/db.py:85-99` valida formato de contraseñas; no garantiza entropía. Los pause points solo están activos en test y los servicios rechazan hooks fuera de test (`S/config.py:86-98`), pero el paquete runtime los contiene. La red de Docker no impide a un host privilegiado acceder a contenedores internos, como reconoce el informe.

**Impacto:** los defaults son correctos para tests sintéticos explícitos, no para un perfil presentado como despliegue seguro. Un modelo con herramienta de shell o red arbitraria en un entorno con credenciales conocidas podría saltarse las fronteras de AgentGuard. Eso sería un cambio del threat model, no una propiedad tolerable de la demo.

**Corrección:** agente en proceso/entorno separado con herramientas de negocio estrictamente allowlisted y solo credencial del agente; conectividad únicamente a gateway y proveedor de modelo, nunca DB, executor, Docker socket, shell privilegiada, fichero de configuración administrativo ni clave del revisor. Rotar token y contraseñas para demo/release y exigir valores no-default en perfil no-test; no volcar Compose resuelto con secretos. Confirmar `DEBUG=false`, hooks off y ausencia de mounts peligrosos. Limitar datos a sintéticos, sin proveedor de pagos ni PII. HTTPS/TLS si se sale de localhost/red confiable; mTLS puede ser una mejora posterior para identidad entre hosts. No utilizar la red interna como sustituto del token/grant.

### Bajo

#### B01 — Presupuesto de disponibilidad incompleto y reconciliador sin garantía de progreso

**Evidencia:** `S/cli/db.py:73-78,114-126` sí configura `lock_timeout` de los logins, y los CLIs fijan uno local. `S/db.py:25-37` configura conexión, no presupuesto total por statement/transacción. `S/api/dispatch.py:70-89` puede esperar el registro de UNKNOWN tras el timeout del cliente. `S/persistence/reconcile.py:306-320,413-424` selecciona los más antiguos y no cambia las anomalías; con límite bajo pueden reaparecer los mismos candidatos y retrasar otros. `IT/test_revocation_stress.py:200-215,246-295` contabiliza lock failures y falla ante deadlocks detectados, pero no prueba latencia máxima ni equidad.

**Impacto:** cola, espera o necesidad de intervención manual, no duplicación demostrada. El timeout HTTP no cancela necesariamente un T4 que ya corre; tratar su resultado como incierto es correcto. No hay scheduling del reconciliador, según alcance.

**Corrección:** presupuestos de statement/request, pruebas con TCP y locks reales, límites de concurrencia/rate y procedimiento operativo para anomalías persistentes/paginación. Medir y publicar límites de demo; no prometer resistencia DoS ni progreso automático 24/7.

#### B02 — El correlation id suministrado no es identidad única de request

**Evidencia:** `S/api/actions.py:224-238`, `S/persistence/actions.py:254`, `M/0005_action_requests.py:173,228-232` admiten UUID de correlación sin unicidad por request; `S/cli/audit.py:139-161` traza todos los eventos de ese UUID dentro del tenant sin emitir un veredicto por request.

**Impacto:** múltiples requests pueden compartir correlación, intencionadamente o por error. Un operador puede mezclar historias si toma el trace de correlación como verificación única. No se cruza tenant por ese motivo.

**Corrección:** request_id generado por servidor como ancla inmutable del verificador; correlación como agrupador de trazas. Mostrar ambas y explicar en CLI/README que `--correlation` lista, mientras `--request` verifica. Si se exige una identidad de correlación exclusiva, generarla por request y mantener el trace externo como campo separado. Tests de dos requests con misma correlación.

#### B03 — Una política válida puede solicitar aprobación para una herramienta de lectura sin vía coherente de ejecución

**Evidencia:** `S/domain/policy.py:93-105` admite `require_approval` para cualquier tool; `S/domain/approvals.py:219-222` impide emitir grants de lectura; `S/api/actions.py:287-294` solo sirve lectura nueva autorizada inmediatamente.

**Impacto:** una aprobación de lectura puede acabar autorizada pero sin servicio del resultado y depender del reconciliador. No hay efecto no autorizado por ese camino, sí una combinación válida del DSL sin semántica funcional.

**Corrección:** rechazar ese tipo de regla al validar/publicar (si lectura no debe necesitar aprobación), o implementar explícitamente R tras aprobación con sus propios locks y comprobaciones. Para v0.1 prefiero limitar el DSL, no ampliar alcance. Añadir test de política y resultado.

#### B04 — Una llamada tardía de T4 puede resolver expiración de UNKNOWN antes que el reconciliador

**Evidencia:** `S/domain/execution.py:206-211` comprueba expiry antes de requerir estado EXECUTING; `S/executor/service.py:254-275` puede concluir y transicionar cuando la máquina lo permite; `S/domain/actions.py` admite UNKNOWN → EXPIRED. `docs/adr/ADR-002-authorization-execution.md:45` afirma que T4 no modifica UNKNOWN.

**Impacto:** desviación de semántica de reconciliación y posible omisión del periodo de gracia. Para efecto local y camino normal, el request lock impide refund posterior y no he identificado doble efecto. No generalizar a herramientas externas.

**Corrección:** comprobar estado antes de expiry para grants ISSUED de requests no EXECUTING, dejando UNKNOWN al reconciliador como dice el ADR, o documentar y probar el camino alternativo y su gracia. Caso de llamada tardía tras timeout, antes y después de expiración.

#### B05 — Migración de approvals históricas sin evento de creación; upgrade de estados vivos no queda demostrado

**Evidencia:** `M/0007_approvals.py:128-136,183-195` añade approvals PENDING ya vencidas para requests PENDING_APPROVAL existentes, sin crear evento `action.approval_requested`. `IT/test_approvals.py:1129-1196` prueba backfill/expiry; los fixtures históricos no equivalen a una base real de release anterior con trazas completas. M03 muestra que el verificador actual no exige ese evento.

**Impacto:** una base con datos intermedios de desarrollo puede producir una historia incompleta y dejar de pasar un verificador reforzado. No hay releases previas anunciadas, de modo que no es un fallo de un upgrade público ya soportado.

**Corrección:** v0.1 primera instalación limpia o procedimiento documentado para migrar históricos, con evento de migración explícito si corresponde, nunca inventar una aprobación humana retroactiva. Prueba upgrade desde estado anterior con datos y traza reales; documentar qué versiones se soportan. No borrar datos para conseguir verde sin declarar el alcance.

### Informativo

#### I01 — Las decisiones principales de atomicidad y concurrencia son buenas

Mantener la separación gateway/executor, el `grant_id` como único input de T4, la request inmutable, el estado condicional, UNIQUE por request, los locks de orden estable y la transacción única del efecto local. Evidencia: `S/executor/service.py:174-225,278-360`, `M/0002_core_schema.py:199`, `M/0006_execution_grants.py:198`, `IT/test_revocation.py`, `IT/test_faults.py`. Es un buen núcleo de portafolio, pero estas propiedades deben conservar sus límites precisos. No convertir la remediación en una migración a microservicios.

#### I02 — Canonicalización y autenticidad tienen un alcance deliberadamente reducido

`S/domain/strict_json.py`, `S/domain/canonical.py`, `S/domain/tools.py` y sus tests establecen un subconjunto JSON sin floats con enteros acotados, UUID normalizado y claves controladas. Es adecuado para la demo de céntimos EUR; no debe denominarse implementación RFC 8785 completa ni generalizarse a arbitrary JSON sin pruebas independientes de vectores Unicode/escape/orden/integers e interoperabilidad. El digest SHA-256 vincula datos y detecta discordancias, no es una prueba de identidad del autor ni un MAC. Mantener esta distinción y el scope local.

#### I03 — Buena trazabilidad del proceso, pero reproducibilidad aún pendiente

`git-log.txt:1-14` muestra commits por tarea; `docs/ROADMAP.md:7-20` establece el gate, aunque en el snapshot todavía describe owner runs pendientes y CI diferida. Los informes declaran limitaciones y correcciones. Actualizar estado real, publicar CI privada y asociar las evidencias a un commit completo verificable. No presentar el informe del modelo como una auditoría automatizada o un certificado de seguridad.

## 5. Revisión crítica de mis propias directrices de arquitectura

No traslado al implementador toda la responsabilidad de los hallazgos. Varias debilidades proceden de decisiones que la dirección técnica y estratégica aceptó al comienzo del proyecto.

| Directriz original | Evaluación independiente actual | Cambio |
|---|---|---|
| T4 transaccional, efecto local y grant de un solo uso | Correcta para un único PostgreSQL y un único request. No generaliza a APIs externas ni a intención duplicada con nuevas keys. | Conservar; aclarar semántica de éxito, intentos y límites de negocio. |
| Fecha de caducidad medida después de locks + commit como punto de no retorno | Insuficientemente definida. Permitimos la contradicción H02 entre validez puntual y deadline de commit. | Definir un punto de linealización real y prueba a ambos lados; no prometer más. |
| Policy DSL incluye scope, tenant y límites económicos | Mezclaba límites de identidad/autorización básica con criterios configurables de negocio. | Guard no configurable (H03), límites de negocio explícitos (M01). |
| Bypass de lectura y replay sin persistir resultados | Buena minimización de datos, pero «releer en replay» es una nueva operación y requiere una nueva autorización. Esta excepción no se justificó correctamente. | Replay de estado sin dato fresco, o nueva autorización auditable (H01). |
| Privilegios por servicio y locks cooperativos | Buena defensa en profundidad para servicios confiables; no impone cada regla financiera en BD. | Corregir modelo de confianza y testear contratos SQL/locks. |
| Append-only y auditoría correlacionada sin hash chain | Adecuado para v0.1; el verificador que reproduce solo estados era insuficiente para detectar omisiones y enlaces falsos. | Invariantes de datos y de historia independientes. Hash chain diferible. |
| SHA-256 de argumentos canónicos | Correcto como binding dentro de una autoridad confiable, no como prueba de autenticidad externa. | Documentar límites; conservar el mecanismo. |
| CLI administrativo con `SET LOCAL ROLE` | Compromiso de bootstrap que no debería presentarse como separación de credenciales. | Aislamiento demo y roles de operador antes de despliegue real. |
| CI diferida a Fase 4 | Facilitó avanzar en entorno local, pero acumuló deuda de reproducibilidad justo antes de una revisión de seguridad. | Mover CI privada a la remediación, con tests independientes. |
| Tests escritos por el implementador y revisados por Tech Lead | Útiles para rapidez y verificación, insuficientes como única evidencia de seguridad. | Añadir oráculos y regresiones con expectativas fijadas por un revisor antes de implementar. |

Mantengo la elección del monolito modular, PostgreSQL y reglas deterministas, y la exclusión de proveedor financiero externo, UI y Policy Lab de v0.1. No recomiendo cambiar de stack, incorporar mTLS en localhost por defecto, ni introducir una cadena de hashes únicamente para superar este gate. Sí recomiendo que la arquitectura declare claramente cuál es la autoridad de cada control y qué actor se considera de confianza.

## 6. Sección 8: valoración de riesgos técnicos y de proceso

| Riesgo enumerado por el Tech Lead | Valoración tras el contraste |
|---|---|
| 8.1 Advisory locks y approvals cooperativas | **Medio, parcialmente controlado.** Los escritores normales T2/T3/revoke/reconcile bloquean request; T4 la utiliza para leer approval. `mark_outcome_unknown` no toma advisory lock, pero serializa por request y no crea efectos. H01 sí es una ruta de lectura fuera de la política/lock. M06 cubre los escritores futuros y las mutaciones administrativas. |
| 8.2 CLIs con owner | **Medio.** El alcance es mayor que reconciliador/revoke: audit usa read-only admin y keys escribe como admin. M07. |
| 8.3 Audit no tamper-evident | **Aceptado en v0.1** frente a DBA malicioso explícitamente excluido. No confundir con el falso negativo M03 ni la capacidad de INSERT de M04; esos son problemas distintos. |
| 8.4 Ejecutor accesible desde host | **Medio condicional.** No publicado no significa inaccesible para host. Token robusto + grant válido + aislamiento agente son suficientes para demo estricta; defaults conocidos y herramientas arbitrarias no. M08. |
| 8.5 Hooks de test dentro del paquete | **Bajo, condicionado.** Gates de entorno y rechazo al arrancar son positivos; hooks ejecutados por código de test, no expuestos como endpoint. No permitir que agente configure entorno; tests de arranque y revisión de imagen final. Separarlos en distribución de producción es deseable después. |
| 8.6 Executor in-process en tests | **Medio.** La lógica y PostgreSQL sí se ejercitan, pero no todo el transporte. F5 usa `FailingTransport`, no aplicación real (IT/test_faults.py:379-407); F6/F8/F10/F14 usan `ExecutorBridge` sobre app real (líneas 422,458,566,664-667). ASGI/transport no es TCP ni procesos independientes. Smoke TASK-008 aporta evidencia histórica, no ejecución del snapshot final. |
| 8.7 Sin rate limiting | **Bajo/medio de disponibilidad.** Body y evaluación acotados, timeout HTTP y DB lock timeout, pero no presupuesto total. No requerido para adversario DoS fuera de scope; demo limitada y B01. |
| 8.8 Secrets falsos de Compose | **Medio, alto si agente tiene shell/host.** Son defaults conocidos, no secretos filtrados. Exigir rotación y aislamiento para demo, M08. |
| 8.9 Deprecación de httpx | **Bajo.** Registrar versión y warning exacto con `uv.lock`, corregir en mantenimiento; no ocultarlo globalmente ni asumir incompatibilidad de la suite del owner con mi entorno. |
| 8.10 EUR/enteros/JSON acotado | **Aceptado.** Alcance válido, documentar sin prometer estándar completo. I02. |
| 8.11 Mismo modelo para código, pruebas y revisión | **Medio-alto de proceso.** Correlación de errores plausible y concretada por H01, que tiene un test afirmando el bypass, y M03, donde producción y oráculo comparten lógica. Se necesitan expectativas independientes y tests negativos, no solo más casos verdes. |
| 8.12 Incumplimientos Write/Edit | **Medio de proceso.** Los informes los declaran; el ensayo C10b anterior ya había mostrado que shell puede modificar archivos bajo sandbox. No presentar la regla como barrera fuerte. Mantener revisión del owner, diff/status completos, permisos reales y registrar excepciones explícitas. No hay prueba aquí de que un incidente haya comprometido el host. |
| 8.13 Sin CI, repo no subido, autor placeholder | **Medio-alto de reproducibilidad.** Commits por tarea ayudan, pero no dispongo de logs íntegros o árbol Git autenticable. CI privada en la remediación; identidad Git real del autor sin reescritura indiscriminada del historial, secret scan y pruebas en entorno limpio. |
| 8.14 Fallos de primera ejecución corregidos en tests | **Medio de proceso.** No son automáticamente defectos del producto ni prueba de independencia. Evaluación individual abajo; conservar resultados antes/después, contrato fijado y evidencia de diff. |

### 6.1 Calidad de pruebas y cambios de expectativas

**Fortalezas:** escenarios e2e declarativos, PostgreSQL con roles de servicio, restricciones SQL, barriers/pause points, F8 con un fallo real de auditoría, pruebas de pérdida de respuesta, saldo insuficiente, revocación y reconciliación. Son mucho más valiosas que mocks que retornan siempre éxito. La separación de lógica pura también permite casos independientes pequeños. `IT/conftest.py` crea bases aisladas por módulo y motores por servicio; `IT/invariants.py` es un buen punto de partida para un oráculo SQL.

**Debilidades que requieren actuación:**

- La suite de integración no se ejecutó aquí. Una prueba bien escrita no sustituye evidencia en la versión final. Los hooks lanzan excepciones/pausas; no todos representan matar un proceso real, perder una conexión o reiniciar Postgres. F1 simula error de conexión con configuración inválida, no todos los modos de una BD que cae en producción.
- El test de replay en `IT/test_reads.py:152-169` codifica un requisito inseguro. No lo consideraría «prueba pasada» de seguridad solo porque la expectativa coincide con código. Debe convertirse en regresión negativa antes de cambiar implementación.
- Los oráculos de `IT/invariants.py` necesitan la dirección inversa de refund/SUCCEEDED y comparación de registros/argumentos/eventos. Los tests del verificador deben tener expectativas independientes del catálogo que él mismo consume. Añadir mutaciones negativas de los datos y confirmar que las detectan.
- La semilla de `IT/test_revocation_stress.py:246-295` reproduce mezcla de operaciones/escenarios, no planificación exacta de hilos o BD. Se registran deadlocks y lock timeouts; se exige cero deadlocks detectados, no cero lock timeouts. Publicar semilla, número de operaciones, resultados, SQLSTATE y duración. No interpretar 200 iteraciones verdes como prueba matemática. No reducir iteraciones ni ampliar umbrales solo para conseguir verde.
- Falta ejecución real de dos procesos en CI del commit final, pruebas de kill/timeout de TCP antes y después del commit y verificación independiente de los logs del servidor. H02 necesita prueba determinista de la ventana post-chequeo; H01 necesita replay tras revocación; H03 necesita políticas que omiten scope.

### 6.2 Fallos históricos: qué considero justificado y qué no puedo certificar

| Informe | Evaluación de la corrección de tests |
|---|---|
| `REPORT_TASK-004.md` | La inserción de un importe negativo puede infringir simultáneamente más de una CHECK del esquema (`M/0002_core_schema.py:168-171`). Exigir que Postgres elija un nombre de constraint concreto cuando dos fallan no es una garantía de negocio. Ajustar el test para aislar cada restricción es razonable; conservar que todos los datos inválidos se rechazan con SQLSTATE apropiado. |
| `REPORT_TASK-008.md` | Un test de emisión de claves apuntó a la BD equivocada y produjo 401; la separación de URLs/fixtures de la base de pruebas es una corrección real del harness (`IT/test_auth.py:295-317`). No prueba fallo de auth, pero sí riesgo de contaminar la BD principal con una credencial de test. Revisar/revocar esa credencial de desarrollo y confirmar aislamiento antes de volver a ejecutar. |
| `REPORT_TASK-013.md`, F1 y F2 | El fixture de emisión de credencial ya produce un evento; exigir una tabla audit totalmente vacía era incorrecto. Comparar snapshot antes/después y exigir ausencia de eventos de la operación fallida preserva el requisito. No generalizar F1 a todas las caídas ni F2 a crash físico de proceso. |
| `REPORT_TASK-013.md`, test de lectura/replay | La corrección de expectativa de correlación almacenada puede ser coherente con el contrato de idempotencia; el test final de replay conserva una decisión histórica. Eso no resuelve H01: relectura actual sin autorización vigente sigue siendo insegura. |
| `REPORT_TASK-013.md`, fixture de upgrade | Seed posterior usa columna `read_only` creada en `0010`; no se debe ejecutar ese seed contra schema `0006`. Plantar los datos mínimos compatibles para upgrade y seedear después es razonable. Añadir prueba de upgrade con historia consistente, B05. |

Sin diffs de commits anteriores ni logs de ejecución originales, no puedo certificar que solo se cambiaron tests, ni que todos los fallos quedaron explicados. La plausibilidad de una explicación no sustituye esa evidencia. TASK-011 (sed/script), TASK-012 (formateo) y TASK-013 (fichero de testing escrito con script y reescrito con Write) están declarados en los informes y sección 8. No los considero ataques demostrados, pero confirman que el cumplimiento del flujo depende de revisión humana. Permitir explícitamente Ruff como formateador es sensato; preservar trazabilidad y no aprobar un diff de infraestructura sin verlo. Mantener Docker/sudo/credenciales fuera del implementador.

## 7. Respuestas directas a las seis preguntas de la sección 9

### 7.1 ¿Refund sin SUCCEEDED, dos refunds por request, o refund después de revocación confirmada?

**En las rutas normales examinadas: no he encontrado esa secuencia.** T4 protege request, grant y order y confirma las cuatro escrituras de negocio/auditoría juntas. Una segunda ejecución del mismo grant queda rechazada; dos grants por request y dos refunds por request están restringidos por UNIQUE. La revocación de política tiene lock exclusivo y el efecto lo tiene compartido hasta commit: si revocación confirma primero, T4 no puede observar la política como publicada en la ruta normal; si T4 confirma primero, el refund precede a la confirmación de revocación. En revocación individual ambos serializan en la request. Un timeout de revocación o dry-run no equivale a revocación confirmada. La conclusión presupone que los escritores toman los locks, la versión revocada no se republica fuera del protocolo y los servicios son confiables.

**Fuera de esa ruta:** el SQL permitido al executor puede insertar un refund sin SUCCEEDED (M04), pero no dos para una misma request mientras se mantenga UNIQUE. La caducidad posterior al chequeo (H02) es diferente de la revocación confirmada. Dos requests distintas para el mismo propósito son diferentes autorizaciones (M01). La lectura después de revocación (H01) viola autorización de acceso, aunque no inserte refund. Esas distinciones son esenciales.

### 7.2 ¿Es correcto resolver UNKNOWN por caducidad? ¿Puede marcar EXPIRED y luego confirmar T4?

**Sí para el efecto local, bajo las hipótesis actuales. No he encontrado esa ventana en los caminos cooperativos.** `S/persistence/reconcile.py:377-424` adquiere policy lock, request, approval y grant; relee estado, tiempo y existencia de refund. T4 adquiere request antes de grant y conserva sus locks hasta el final. Si T4 confirma primero, el reconciliador observa estado actualizado y no lo expira (RACED u otro skip). Si el reconciliador confirma EXPIRED primero, el grant ya no es ISSUED y T4 no puede aplicar el efecto. No basta el reloj: la ausencia de refund, el grant no consumido/caducado y el lock que excluye T4 concurrente son parte de la prueba. El periodo de gracia aporta prudencia operativa, no es la razón fundamental de seguridad.

La llamada tardía a T4 sobre UNKNOWN puede tomar la ruta de expiración antes que el reconciliador (B04), pero no produce refund. Es una incoherencia semántica que conviene corregir. En ningún caso debe extrapolarse a un pago por API externa: expiry del grant local no demuestra que otro sistema no haya realizado el efecto. Ahí se necesita reconciliación con proveedor e idempotencia externa, entre otros mecanismos.

### 7.3 ¿Bastan token de servicio y grant o hace falta mTLS?

**Bastan para la demo local estrictamente acotada**, con token aleatorio exclusivo, separación real del agente, gateway único expuesto, executor sin puerto público, credenciales restringidas y sin efecto externo. `hmac.compare_digest` evita la comparación ingenua del token, y el grant no permite enviar nuevos argumentos. El token es una credencial de servicio, no prueba de autorización de una operación; el grant y T4 completan esa decisión. No recomendaría añadir mTLS como bloqueante de v0.1. Si se despliega entre hosts/no se confía en transporte o red, sí se exige TLS y una identidad de servicio gestionada (mTLS es una opción), más rotación y revocación. M08 es condición previa a la demo. Los defaults conocidos de Compose no son credenciales adecuadas para una demo expuesta.

### 7.4 ¿Owner + SET LOCAL ROLE para CLIs es aceptable?

**Aceptable de forma condicionada para una demo local operada manualmente por un único humano confiable.** No es mínimo privilegio de la sesión ni debe ser accesible al agente. Si las herramientas de administración se automatizan, se exponen a otros usuarios o se ejecutan en un entorno donde el modelo controla shell, pasa a ser bloqueante. Introducir logins de operación restringidos antes de un despliegue de producción o compartido. El login admin de migración sigue existiendo para migraciones, no para el runtime. `audit` y `keys` requieren también revisión (M07), no solo revoke/reconcile.

### 7.5 ¿Fugas de datos en logs, errores o auditoría, especialmente el bypass de lectura?

**Sí, la garantía absoluta no se sostiene.** Reproduje la salida de un marcador de excepción en readiness (M02). Las excepciones inesperadas y access logs son superficies aún sin prueba de saneamiento en procesos reales. En el camino de `orders.read` no he hallado persistencia normal del valor del resultado en audit; la respuesta se calcula desde BD y el evento de R es reducido. Pero el replay vuelve a entregar datos sin autorización vigente y sin un evento de acceso (H01). Un catálogo de nombres de claves no controla el contenido de todos los valores. También hay salida intencionada de secretos recién emitidos por el CLI de claves, que debe permanecer fuera de logging y del contexto del agente. No he demostrado filtración de una credencial real ni acceso del agente a los logs.

### 7.6 ¿Qué cambiar antes del agente real?

Remediar H01-H03, cerrar la semántica de errores e idempotencia (M01/M05), sanear logs (M02), reforzar oráculos y auditoría (M03), explicitar fronteras de confianza y ciclo de política (M04/M06/M07), y demostrar aislamiento efectivo con secretos no-default (M08). Activar CI reproducible y un smoke real de dos procesos sobre el commit de remediación. El agente debe ser un **cliente no confiable**: herramienta de argumentos estrictos, identidad propia, límite de operaciones/tiempo, claves idempotentes estables por intención, sin reviewer key, sin aprobación simulada por el propio modelo, sin shell/SQL/host mounts, sin acceso al executor ni a operadores. El Product Owner debe poder confirmar una aprobación auténtica y ver los argumentos exactos. Probar prompts adversarios que pidan saltar políticas, reutilizar un grant, cambiar argumentos, fragmentar un importe, leer tras revocación y reintentar tras respuesta perdida. Las decisiones se verifican por código y BD, no por una respuesta del modelo diciendo que obedeció.

## 8. Plan de remediación y gate de entrada a Fase 4

**Veredicto del snapshot 82b59b1: NO APTO.** La lista de condiciones bloqueantes es cerrada para este checkpoint. No pido abordar v0.2 ni otros riesgos de producción no incluidos en el alcance. El Product Owner puede permitir tareas de remediación y CI privada sin iniciar la demo real o declarar release. La aprobación requiere evidencia sobre un nuevo snapshot identificable, no solo promesa del Tech Lead.

| Gate | Trabajo bloqueante | Criterio observable de PASS |
|---|---|---|
| C1 — H01 | Eliminar replay de lectura sin autorización vigente. | Prueba HTTP con política revocada y resultado cambiado no entrega dato nuevo; relectura autorizada tiene decisión y auditoría propia. Verificar los dos órdenes de carrera y el caso de idempotencia. |
| C2 — H02 | Fijar contrato temporal con aprobación del Product Owner; implementar los chequeos y documentación coherentes. | Test determinista de expiry antes y después del punto de autorización, incluida la pausa antes del commit. El instante registrado y los resultados prueban el contrato real. Si se mantiene exigencia de deadline de commit físico, debe demostrarse; de lo contrario NO PASS. |
| C3 — H03/M06 | Imponer scope y tenant obligatorios; definir validez de políticas y scopes, revocación de credencial vs autorización. | Política que omite guard no autoriza a otro cliente; ambas ramas allow/approval y ambos tenants comprobados, sin efecto ni filtración. Scope perdido y política revocada/manipulada en distintas ventanas se comportan según contrato. Prohibir edición directa de versiones en v0.1 o añadir enforcement y tests. No exigir defensa frente a DBA malicioso. |
| C4 — M01/M05 | Semántica de límite por acción o agregado y retry seguro ante fallo. | Ejemplo de fragmentación con expectativa de negocio aprobada; si hay límite agregado, prueba concurrente de enforcement. Respuestas no afirman falsamente ausencia de escritura; cliente de demo reutiliza clave por intención y no reemite en UNKNOWN/503/timeout. |
| C5 — M02 | Saneamiento de logs y errores de ambos procesos. | Marcadores sintéticos ausentes de logs normales y errores, incluido access log de Uvicorn y excepción no prevista. Correlación útil, debug off, secretos de CLI no recolectados. |
| C6 — M03/M04 | Verificador y oráculo de invariantes reforzados; corregir claims sobre BD y audit. | Casos negativos independientes detectan aprobación ausente, grant id distinto, actor inválido, SUCCEEDED sin refund y refund discordante; todos los escenarios positivos y F8 pasan. Documentación distingue rutas normales de SQL privilegiado. |
| C7 — M07/M08 | Perfil de demo aislado y secretos no-default. | Agent runtime solo accede a herramientas gateway, sin credenciales reviewer/admin/executor, shell privilegiada, Docker socket o acceso directo BD/ejecutor. Token no-default, runtime sin debug/hooks; datos sintéticos. Demostrar con prueba de red/permisos, sin exponer secretos en evidencias. |
| C8 — I03/proceso | Reproducción del stack en entorno limpio, tests independientes y CI privada. | Commit completo, árbol limpio, CI `make verify` y suite integration en Python 3.12 y PostgreSQL fijados; logs completos, exit codes, conteos, versiones, stress seeds y resultados. Smoke real gateway→executor sobre TCP, autenticación sin token, refund/approval/replay, fallo de transporte y reconciliación. Pruebas independientes se escriben con expectativas fijadas antes de implementación y se demuestra al menos una regresión que falla en 82b59b1 y pasa en la corrección. Revisión externa focalizada de diff y evidencias. |

**Orden recomendado:**

1. El Tech Lead registra este informe como `NO APTO / remediación abierta` en `docs/ROADMAP.md` y actualiza `docs/STATUS.md`; no declara completado el gate. Resolver decisiones C2/C3/C4 con el Product Owner antes de codificar. Preparar CI privada ahora, sin necesidad de publicar v0.1. Secret scan antes del push y confirmar identidad Git.
2. Crear tareas pequeñas para H01, H02, H03, errores/logs y auditoría/oráculo. Para cada defecto, escribir primero una regresión negativa basada en la especificación revisada, registrar fallo esperado en el snapshot original y luego corregir. No debilitar tests anteriores para obtener PASS; si una expectativa era incorrecta, justificarla con contrato y conservar evidencia.
3. Consolidar pruebas adversarias de transporte, aislamiento y recuperación; ejecutar toda la suite limpia con el owner y CI. Evitar que el implementador tenga Docker/sudo/credenciales administrativas, conforme al proceso acordado. Obtener commit/diff exacto y los artefactos de ejecución.
4. Segunda revisión externa focalizada de los cambios y de C1-C8. Si todos pasan, proponer APTO para Fase 4 y registrar autorización expresa, fecha y commit del Product Owner. Hasta entonces, no iniciar el ejemplo con el modelo real ni una publicación.

**No bloqueantes si el alcance permanece controlado:** logins dedicados de operador (M07, antes de producción), RLS/funciones de negocio encapsuladas (M04), hash chain/anclaje externo, mTLS local, scheduler y rate limiting avanzado (B01), mejora de correlación B02, lectura con approval B03 (documentar que no se soporta o limitar reglas), B04/B05 (documentar o corregir al tocar áreas afectadas), deprecaciones, multimoneda, JSON general, UI y Policy Lab. Ninguna de estas excepciones permite presentar una garantía más fuerte que la implementada. Si aparece un entorno multiusuario, dinero real, herramienta externa, exposición pública o agente con shell, reevaluar threat model y estas prioridades.

### Evidencias que debe entregar el Tech Lead en el próximo checkpoint

- Tabla C1-C8 con PASS/FAIL, commit y fichero/test específico; ADRs actualizados y decisión explícita de semántica temporal y límites por acción/agregado.
- Diff desde `82b59b1`, `git log` completo y `git status --short --untracked-files=all`; ZIP `git archive` del commit nuevo y referencia a CI privada accesible o logs exportados. No incluir `.env`, claves, tokens, contraseñas ni datos privados.
- Resultados unitarios, integración, ruff, mypy, pruebas de red/roles, stress y pruebas nuevas independientes. Indicar entorno, versiones, exit codes y qué no se ejecutó.
- Registro de incidencias/correcciones de tests, explicación del resultado esperado antes de cambiar producción y de cualquier modificación de permisos, infraestructura o guardrails.

## 9. Reproducciones independientes y regresiones propuestas

Los siguientes ensayos son del auditor, no un resumen de la suite del implementador. Los resultados se obtuvieron contra las funciones de este snapshot. Los doubles se declaran como tales. Se reproducen desde raíz del repo con `PYTHONPATH=src` y un entorno de dependencias del proyecto (preferiblemente Python 3.12 con `uv sync --frozen`). No requieren credenciales reales.

### 9.1 Subconjunto unitario

Comando de auditoría (entorno local ya existente, no lockfile reproducido):

```bash
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 pytest -q -p no:cacheprovider \
  tests/unit/test_{action_domain,approvals_domain,canonical,decision_fixtures,evaluator,execution_logic,policy_model,strict_json,tools,reconcile,revocation,audit_chain,audit_catalogue}.py
```

Resultado observado: `1 failed, 736 passed in 1.70s`. Fallo: `test_app_starts_with_a_ttl_from_the_environment` por import de `psycopg`, ausente del entorno. Intento de toda la suite: exit 2 durante colección por el mismo driver ausente. No atribuyo esos fallos al producto. No se ejecutó integración.

### 9.2 H03 y M01 — Una política válida sin scope y límite por acción

```python
import uuid
from agentguard.domain.tools import validate_tool_call
from agentguard.domain.policy import parse_policy
from agentguard.domain.evaluator import evaluate, Facts, PolicyMeta
from agentguard.seed import DEMO_POLICY_DOCUMENT

order = uuid.uuid4()
meta = PolicyMeta(uuid.uuid4(), 'a' * 64)
def call(amount):
    return validate_tool_call('refund.create', 1, {
        'order_id': str(order), 'amount_minor': amount, 'currency': 'EUR'})

policy = parse_policy({'schema_version': 1, 'rules': [{
    'id': 'only-tool', 'effect': 'allow', 'reason_code': 'ALLOW_TOOL',
    'conditions': [{'type': 'tool_is', 'value': 'refund.create'}]}]})
print(evaluate(policy, meta, call(5000), Facts(False, True)).effect)
seed = parse_policy(DEMO_POLICY_DOCUMENT)
print(evaluate(seed, meta, call(5000), Facts(True, True)).effect,
      evaluate(seed, meta, call(10000), Facts(True, True)).effect)
```

Resultado observado:

```text
allow
allow require_approval
```

Interpretación: se ha ejecutado el evaluador real, no SQL/T4. El primer caso debe dejar de autorizar fuera de scope mediante guard obligatorio en la capa adecuada; testear esa capa, no solo forzar un cambio de la función pura si su contrato queda delimitado. El segundo es la política por importe de cada acción, no demuestra por sí solo un refund ya insertado. Integración propuesta: dos clientes de un tenant, un agente con scope de uno solo, política publicada con guard omitido y pedido del otro; comprobar las tablas tras el intento. Para M01, dos intents con claves distintas sobre pedido con saldo suficiente.

### 9.3 M03 — El verificador devuelve cero violaciones para una cadena incompleta

```python
import uuid
from agentguard.domain.actions import ActionState
from agentguard.domain.audit import AuditRecord, verify_chain

u = uuid.uuid4
request, correlation, grant, approval, refund = [u() for _ in range(5)]
base = {'request_id': str(request)}
def event(i, name, actor, payload):
    return AuditRecord(i, name, actor, 'unverified-actor', correlation, base | payload)
chain = [
    event(1, 'action.requested', 'agent', {'tool_id': 'refund.create',
          'tool_version': 1, 'effect': 'require_approval',
          'reason_code': 'REFUND_NEEDS_APPROVAL'}),
    event(2, 'action.approved', 'reviewer', {'approval_id': str(approval),
          'reason_code': 'APPROVED', 'reviewer_id': str(u()),
          'reviewer_correlation_id': str(u())}),
    event(3, 'action.grant_issued', 'service', {'grant_id': str(grant)}),
    event(4, 'action.executed', 'service', {'grant_id': str(u()),
          'refund_id': str(refund), 'reason_code': 'EXECUTED'}),
]
print(verify_chain(chain, ActionState.SUCCEEDED))
```

Resultado observado: `[]`. Faltan solicitud de aprobación y vínculo grant→execution; el actor id no se comprueba. Repetir con identificadores válidos enlazados, eventos necesarios y un actor correcto para un control positivo. Si se añade comprobación contra filas SQL, separar los tests puros de forma/identidad de los que validan evidencia durable.

### 9.4 H01 — La rama de replay vuelve a leer sin evaluación

```python
import uuid, json
from agentguard.domain.tools import validate_tool_call
from agentguard.domain.actions import ActionState
from agentguard.domain.reads import OrderView
from agentguard.persistence.actions import StoredAction
from agentguard.auth.principal import Principal, PrincipalType
from agentguard.api.actions import _read_only_response

u = uuid.uuid4
order = u()
call = validate_tool_call('orders.read', 1, {'order_id': str(order)})
p = Principal(u(), 'test', PrincipalType.AGENT, u(), 'demo')
a = StoredAction(u(), ActionState.SUCCEEDED, 'allow', 'ORDER_READ_IN_SCOPE',
                 'rule', u(), u(), 'b' * 64)
class ReadDouble:
    def serve(self, *args):
        raise AssertionError('unexpected new read')
    def reread(self, principal, order_id):
        return OrderView(order_id, 'EUR', 12000, 5000)
response = _read_only_response(p, call, False, a, ReadDouble())
print(response.status_code, json.loads(response.body)['result'])
```

Resultado observado: HTTP 200 con result `PARTIALLY_REFUNDED`, `currency=EUR`, `total_minor=12000`, `refunded_minor=5000`. La función real llama a reread; el store es un double, no una prueba contra BD ni una revocación ejecutada. La prueba estática de `EngineReadStore.reread`/`reread` demuestra ausencia de política en la consulta real. Regresión de integración: usar PostgreSQL, pedido existente, request SUCCEEDED, revocación vía CLI confirmada y datos cambiados; replay con la misma key debe carecer de resultado nuevo. Añadir control de que una request fresca se deniega.

### 9.5 M02 — Fuga del texto de excepción a logs

```python
import logging, io
from sqlalchemy.exc import SQLAlchemyError
from agentguard.api.health import readyz

marker = 'AUDIT_SENTINEL_NOT_A_SECRET'
class Probe:
    def ping(self):
        raise SQLAlchemyError(marker)
s = io.StringIO()
logger = logging.getLogger('agentguard.api.health')
h = logging.StreamHandler(s)
logger.addHandler(h)
logger.setLevel(logging.WARNING)
try:
    response = readyz(Probe())
    print(response.status_code, marker in s.getvalue(),
          marker.encode() in response.body)
finally:
    logger.removeHandler(h)
```

Resultado observado: `503 True False` (marcador en log, no en HTTP). Es una excepción sintética deliberada; no he utilizado un secreto. La corrección debe mantener 503 con mensaje fijo y el marcador fuera de logs normales. Repetir con stack real y sentinels no sensibles en access logs y errores imprevistos.

### 9.6 M05 — Texto de 503 incompatible con F15

```python
from agentguard.api.problems import database_unavailable
print(database_unavailable().body().decode())
```

Resultado observado: `{"type":"about:blank","title":"Service Unavailable","status":503,"detail":"The database could not complete the request. Nothing was recorded.","code":"DATABASE_UNAVAILABLE"}`.

Contrastar con `IT/test_faults.py:710-712`: en un 503 ya existe la request AUTHORIZED y `action.requested`. El test actual de F15 comprueba HTTP y BD, pero no la afirmación engañosa del detalle. Añadir criterio de respuesta y comportamiento del cliente en caso incierto.

### 9.7 H02 — Regresión temporal propuesta, aún no ejecutada

1. Crear una request que exige aprobación, aprobarla y emitir grant con una ventana temporal suficientemente corta y controlada en reloj de BD, manteniendo las restricciones de inmutabilidad.
2. Ejecutar T4 con hook `T4_BEFORE_COMMIT` y comprobar que la pausa fue alcanzada después de los chequeos y escrituras. No simular el resultado del reloj del executor.
3. Desde conexión separada esperar hasta que el reloj de BD supere el deadline almacenado, sin adquirir un lock que la propia T4 mantiene. Liberar la pausa y observar el resultado de commit y las filas finales.
4. En el snapshot auditado, el análisis de flujo predice SUCCEEDED y refund aunque el deadline ya pasó. No he ejecutado ese resultado en PostgreSQL. Fijar primero el contrato futuro; si es validez en el punto de autorización, este resultado puede ser correcto bajo ese contrato, y el test debe probar el instante válido de autorización y que el commit posterior no se anuncia como ocurrido antes del deadline. Si el contrato exige commit antes de deadline, debe rechazar este caso y además abordar la ventana física de commit.
5. Control complementario con `T4_AFTER_LOCKS` y deadline cruzado antes del chequeo: no refund, grant/request EXPIRED. Repetir tanto con grant como con approval. Incluir tests de revocación confirmada en ambos órdenes, que son semánticamente distintos.

## 10. Cierre

**AgentGuard no necesita reiniciar su desarrollo.** El diseño de un permiso de un solo uso, la separación de credenciales de los dos procesos y la atomicidad local tienen una base defendible. La auditoría ha identificado tres hallazgos altos dentro de contratos de autorización que no deben pasar a un agente autónomo sin remediación. También ha identificado carencias de verificación y comunicación de garantías que un simple contador de tests verdes no revela.

No se ha demostrado una doble ejecución del mismo request por el flujo normal, ni un camino normal de refund tras revocación confirmada, ni un defecto crítico confirmado. Esto no sustituye la ejecución reproducible de PostgreSQL, las pruebas de las regresiones ni la revisión de los cambios. **Gate actual: NO APTO.** Reabrir al entregar evidencias C1-C8; conservar los no bloqueantes como deuda explícita. El Product Owner conserva la autorización final y debe registrarla con commit y fecha tras la revisión externa de remediación.

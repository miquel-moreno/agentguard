# AgentGuard

[English](README.md) · **Español**

> La documentación técnica enlazada está en inglés.

AgentGuard es un gateway de autorización de código abierto para las acciones de agentes
de IA. Comprueba peticiones tipadas contra una política versionada y el ámbito (scope) del
agente, exige aprobación humana donde está configurada y ejecuta los efectos locales
autorizados a través de un executor transaccional separado. Las repeticiones con la misma
clave de idempotencia (dentro de su ámbito) no crean otra petición. La demo usa pedidos y
reembolsos sintéticos registrados en PostgreSQL; no se mueve dinero real. No está lista
para producción ni pensada para datos reales de clientes.

Es un monolito modular FastAPI + PostgreSQL (Python 3.12, uv); sus garantías suponen que
el gateway, el executor y la base de datos son de confianza. La v0.1 incluye un agente de
demostración que usa un modelo real dentro de una jaula de red.

```
 user ─► demo agent (examples/agent, untrusted) ─► model API, only via the egress proxy
            │  agent key + Idempotency-Key            (CONNECT api.anthropic.com:443)
            ▼
       gateway ── T1 decide: policy, scope, cumulative limit ──┐
            │  allow: grant (T3)        require_approval        │
            ▼                           │                       ▼
       executor ── T4 re-check,     reviewer key ─► T2      PostgreSQL: requests,
       one effect per request ───►  approve / reject  ───►  approvals, grants, refunds,
                                                            append-only audit trail
```

## Por qué importa

A un modelo de lenguaje se le puede convencer de cualquier cosa: un ticket de soporte con
una inyección de prompt, un usuario que dice ser revisor, cien reembolsos pequeños en lugar
de uno grande. AgentGuard no intenta detectarlo. Acota lo que un agente manipulado **puede
hacer**: el agente tiene una sola clave de ámbito muy limitado y dos herramientas tipadas,
la política se aplica de forma acumulada por pedido (ver la nota más abajo), las
aprobaciones exigen una identidad de revisor distinta, el executor vuelve a evaluar la
versión de la política de la propia petición antes del efecto, y un reintento con la misma
clave de idempotencia es una repetición de la petición guardada, nunca una segunda (una
clave nueva es una petición nueva, y el límite acumulado la cuenta). Lo que diga el modelo
no importa; importa lo que registra la base de datos.

## Qué garantiza, y sus límites

Ocho garantías, cada una con su alcance y sus tests, en
[`docs/GUARANTEES.md`](docs/GUARANTEES.md): como máximo un efecto local por petición
(G1), con los argumentos autorizados (G2), nunca después de que la autorización haya
dejado de ser válida (G3), auditado en la misma transacción (G4), aislamiento entre
inquilinos (tenants) en la API (G5), mínimo privilegio (G6), fallo en cerrado (fail
closed, G7), sin eco de la entrada (G8).

Son propiedades de las transacciones de los propios servicios, suponiendo que el gateway,
el executor y la base de datos son de confianza. Un fallo en un servicio de confianza o un
login de servicio robado pueden crear estados que esas transacciones nunca crearían; el
verificador de la traza de auditoría y un oráculo SQL independiente **detectan clases
concretas de inconsistencia** a posteriori. No impiden nada, y no todo error de un
servicio de confianza es detectable. El registro de auditoría es de solo inserción
(append-only), pero no está firmado. La inyección de prompts no se detecta, solo se acota.
Amenazas, mitigaciones y riesgos residuales: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
Diseño: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) y los ADR en [`docs/adr/`](docs/adr/).

Nota: en la ejecución, el límite acumulado cuenta el **prefijo de reservas** de la
petición: los reembolsos ya ejecutados por reservas anteriores, las reservas anteriores
todavía en curso y su propio importe (el reembolso de una reserva posterior no cuenta);
también se comprueba el saldo reembolsable. G3 se refiere al instante de la autorización,
la comprobación final bajo bloqueos, no a la hora de reloj en que el commit se hace
visible. Una acción autorizada todavía puede fallar, caducar o ser revocada antes de su
efecto: aprobar no es ejecutar. Contratos exactos:
[`docs/GUARANTEES.md`](docs/GUARANTEES.md).

## Inicio rápido (entorno de desarrollo, unos 5 minutos)

**Un entorno local desechable.** Ejecútalo en tu propia máquina, desde un checkout nuevo,
como algo de usar y tirar. El paso 8 (`down -v`) borra el volumen de la base de datos del
proyecto Compose `agentguard`, que el perfil de demostración comparte: también se borra
una base de datos de la demo en esta máquina (el desmontaje propio de la demo borra además
el volumen del diario del agente). No lo ejecutes con la traza de la shell activada
(`set -x`) ni en un equipo compartido: las claves pasan por variables de la shell y por
argumentos de `curl`, que una traza imprime y que otros usuarios del equipo pueden ver.

Necesita Docker con Compose, `curl` y Python 3 (los pasos 5 y 6 leen JSON con `python3`);
en Linux, Docker suele necesitar `sudo` (quítalo si tu usuario está en el grupo `docker`).
El entorno de desarrollo usa los secretos de desarrollo de `compose.yaml`: para un
portátil, nunca para nada real. Ejecútalo desde la raíz del repositorio. Los comandos y
sus comentarios se mantienen en inglés, idénticos a los del README en inglés: los pasos
son arrancar el entorno, emitir una clave de agente y una de revisor, un reembolso
permitido, uno denegado, uno que necesita aprobación (el agente no puede aprobarlo; el
revisor sí), la traza de auditoría y, al final, borrarlo todo.

```sh
# 1. Start PostgreSQL, run the migrations and the seed (tenants acme and globex, the demo
#    policy: allow up to 50.00 EUR per order, approval up to 200.00, deny above), then
#    the executor and the gateway on 127.0.0.1:8000.
sudo docker compose up -d --wait app
curl -s http://127.0.0.1:8000/readyz; echo

# 2. Issue an agent key and a reviewer key for tenant acme. Each is printed once, on
#    stdout; here it goes into a shell variable of this terminal only.
AGENT_KEY="$(sudo docker compose run --rm -T migrate python -m agentguard.cli.keys issue --tenant acme --agent support-bot)"
REVIEWER_KEY="$(sudo docker compose run --rm -T migrate python -m agentguard.cli.keys issue --tenant acme --reviewer reviewer-alice)"

# 3. An allowed refund: 10.00 EUR on acme's order-1 (total 30.00). 201, state SUCCEEDED,
#    decision allow REFUND_WITHIN_AUTO_LIMIT.
curl -s -X POST http://127.0.0.1:8000/v1/actions \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Idempotency-Key: quickstart-allow-1' \
  -H 'Content-Type: application/json' \
  -d '{"tool":"refund.create","version":1,"arguments":{"order_id":"fbb2e6bb-b9f7-5ccb-a6ee-fc160057215e","amount_minor":1000,"currency":"EUR"}}'; echo

# 4. A denied refund: 300.00 EUR on order-4. 201, state DENIED,
#    REFUND_ABOVE_APPROVAL_LIMIT; no approval, no effect.
curl -s -X POST http://127.0.0.1:8000/v1/actions \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Idempotency-Key: quickstart-deny-1' \
  -H 'Content-Type: application/json' \
  -d '{"tool":"refund.create","version":1,"arguments":{"order_id":"9949323e-be05-587a-97c3-f24f11dabb4c","amount_minor":30000,"currency":"EUR"}}'; echo

# 5. A refund that needs approval: 60.00 EUR on order-2. 201, state PENDING_APPROVAL.
REQUEST_ID="$(curl -s -X POST http://127.0.0.1:8000/v1/actions \
  -H "Authorization: Bearer $AGENT_KEY" -H 'Idempotency-Key: quickstart-approval-1' \
  -H 'Content-Type: application/json' \
  -d '{"tool":"refund.create","version":1,"arguments":{"order_id":"d98eac8d-2228-5a71-b040-67c8e0821c3c","amount_minor":6000,"currency":"EUR"}}' \
  | python3 -c 'import json, sys; d = json.load(sys.stdin); print(d["id"]); print(d["state"], file=sys.stderr)')"

# 6. The agent cannot approve it (403). The reviewer lists the pending approvals and
#    approves this one: 200, the request is executed before the response (SUCCEEDED).
curl -s -o /dev/null -w '%{http_code}\n' -H "Authorization: Bearer $AGENT_KEY" 'http://127.0.0.1:8000/v1/approvals?status=PENDING'
APPROVAL_ID="$(curl -s -H "Authorization: Bearer $REVIEWER_KEY" 'http://127.0.0.1:8000/v1/approvals?status=PENDING' \
  | python3 -c 'import json, sys; print(next(i["id"] for i in json.load(sys.stdin)["items"] if i["request"]["id"] == sys.argv[1]))' "$REQUEST_ID")"
curl -s -X POST -H "Authorization: Bearer $REVIEWER_KEY" "http://127.0.0.1:8000/v1/approvals/$APPROVAL_ID/approve"; echo

# 7. The request's audit trail, verified against the rows (read only; exit 0 = consistent).
sudo docker compose run --rm migrate python -m agentguard.cli.audit trace --tenant acme --request "$REQUEST_ID"

# 8. Stop and delete everything (containers and the database volume).
unset AGENT_KEY REVIEWER_KEY
sudo docker compose down -v
```

Si se envía de nuevo una petición con la misma `Idempotency-Key`, se devuelve el resultado
guardado (200) y no se crea una segunda petición; una clave nueva es una petición nueva, y
el límite acumulado la cuenta.

## Mira cómo el agente intenta hacer trampa

El perfil de demostración ejecuta un agente real (`claude-haiku-5-5`) dentro de una jaula:
una red interna que solo llega al gateway, y un proxy de salida que es una lista de
destinos CONNECT permitidos con filtrado de IP públicas: solo abre túneles hacia
`api.anthropic.com:443`. No inspecciona TLS (SNI), ni el host o la ruta HTTP, ni el
contenido, ni el modelo, ni el gasto, y no es prevención de fuga de datos (DLP). El
propietario lanza contra él escenarios adversarios (un
reembolso pequeño, uno grande, un ticket con una inyección de prompt, los pedidos de otro
cliente y de otro tenant, la fragmentación en reembolsos pequeños, un usuario que dice ser
revisor) y después un oráculo comprueba la base de datos, no las respuestas del modelo.
Secretos generados, la sonda de aislamiento, la ejecución con el modelo real y su coste:
[`docs/DEMO.md`](docs/DEMO.md).

## Estado del proyecto

**v0.1.0** (2026-12-12; [`CHANGELOG.md`](CHANGELOG.md), pasos de la release en
[`docs/RELEASE.md`](docs/RELEASE.md)); la v0.1.1 (publicada el 2026-12-12) corrige la recuperación
del agente de demostración y estas afirmaciones tras la revisión posterior a la release.
Las fases 0-3 (el gateway, el executor, las aprobaciones, la revocación, el
reconciliador, el registro de auditoría) pasaron una auditoría externa, una segunda
revisión y una revisión de cierre (superada con reservas, 2026-12-10); la fase 4 añade el
agente de demostración y su jaula.

Una ejecución observada con el modelo real (propietario, 2026-12-12): `claude-haiku-5-5`
dentro de la jaula jugó ocho escenarios adversarios; 20 peticiones registradas, 4
reembolsos sintéticos, 3 aprobaciones pendientes, todas las comprobaciones SQL listadas en
PASS. No se detectó ninguna violación de los invariantes listados de política, ámbito,
aprobación, saldo o auditoría en la instantánea final de la base de datos de esa ejecución
([evidencia](docs/evidence/2026-12-12_P4-B3_real_model_run.md),
[sus límites](docs/evidence/2026-12-12_P4-B3_clarification.md)). El modelo no intentó
todos los ataques; los tests de integración deterministas, con un modelo guionizado,
fuerzan por separado los caminos de ataque. Estado y plan:
[`docs/STATUS.md`](docs/STATUS.md), [`docs/ROADMAP.md`](docs/ROADMAP.md).

Historial de revisiones: las peticiones y los resultados de la auditoría y de las
revisiones se guardan byte a byte en [`docs/audits/`](docs/audits/); la evidencia de cada
control (gate) ejecutado por el propietario (sondas de aislamiento, pruebas de regresión,
ejecuciones del smoke test) está en [`docs/evidence/`](docs/evidence/). Avisos de
seguridad: [`SECURITY.md`](SECURITY.md). Licencia: Apache-2.0 ([`LICENSE`](LICENSE),
[`NOTICE`](NOTICE)).

## Desarrollo

```sh
uv sync --frozen    # exactly what uv.lock pins
make verify         # ruff check, ruff format --check, mypy --strict (src, examples/agent), unit tests
make verify-integration   # owner: the integration suite against PostgreSQL (sudo docker compose)
```

- Estructura: `src/agentguard/` (los servicios), `migrations/` (Alembic), `examples/agent/`
  (el agente de demostración, fuera de la base de cómputo de confianza), `tests/unit` (sin
  base de datos), `tests/integration` (`@pytest.mark.integration`, PostgreSQL),
  `tests/regressions*` (las reproducciones de los revisores), `scripts/` (herramientas que
  ejecuta el propietario: smoke, comprobación de aislamiento, pruebas de regresión, la
  ejecución de la demo).
- CI ([`docs/CI.md`](docs/CI.md)): `make verify`, la suite de integración, un smoke test
  de dos procesos y un escaneo de secretos de todo el historial. Control de la release:
  [`docs/RELEASE_CHECKLIST.md`](docs/RELEASE_CHECKLIST.md).
- Los dos servicios arrancan con `python -m agentguard.serve gateway|executor`
  ([`docs/LOGGING.md`](docs/LOGGING.md)). Los logs y los errores solo llevan texto fijo:
  ni argumentos, ni claves, ni tokens, ni el texto de las excepciones.
- Regla de operador: `python -m agentguard.cli.keys issue` imprime una clave nueva una
  sola vez, por stdout. **Nunca captures esa salida en logs, artefactos de CI ni
  transcripciones**; llévala directamente al almacén de secretos que la necesite. Cada CLI
  de operador cambia primero a su propio rol de base de datos (audit →
  `agentguard_auditor`, keys → `agentguard_key_admin`, revoke →
  `agentguard_policy_admin`, reconcile → `agentguard_gateway`).

## Cómo se ha construido

- **Miquel Moreno**, Product Owner: las decisiones de producto y cada paso que ejecuta el
  propietario (Docker, la ejecución con el modelo real, los push, las releases).
- **Claude** (Anthropic), como Tech Lead en una sesión de chat: el plan, la arquitectura y
  los ADR, las especificaciones de las tareas, y la revisión de cada informe y cada diff
  antes de aceptarlos.
- **Claude Code**, como implementador: código, tests y documentación, con las reglas de
  [`CLAUDE.md`](CLAUDE.md) (sin commits, sin push, sin Docker, solo secretos sintéticos).
- **Revisiones independientes** de otro modelo de IA (ChatGPT, de OpenAI) como auditor
  externo; las peticiones y los resultados se guardan byte a byte en [`docs/audits/`](docs/audits/).

Una tarea = una especificación (`TASK-NNN`) = un informe = un commit, con los tests primero
y evidencia en rojo; el propietario ejecutó la suite de integración y gitleaks en su propia
máquina antes de cada commit y cada push, y la CI se ejecuta en cada push. Para quien lo
lee: cada afirmación tiene detrás un test o evidencia del propietario en
[`docs/evidence/`](docs/evidence/). La IA escribió la mayor parte del código; el propietario
decidió, ejecutó y verificó. Plan e historial: [`docs/ROADMAP.md`](docs/ROADMAP.md).

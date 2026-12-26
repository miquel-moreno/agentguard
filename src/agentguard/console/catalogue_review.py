"""The strings of the overview, the inbox and the decision screen, in Spanish and English
(TASK-043; ADR-004 §8, §11). They are `Strings.review` of `agentguard.console.catalogue`, and
the rules of that module hold here: both languages, no HTML, `tú` in Spanish.

The approved wording is docs/design/v0.2/copy/inbox.json and states.json, as amended by
AMENDMENTS.md there (no agent statement, no duration written in the copy, the revocation and
exposure texts). The test of the catalogue lists the strings that have no approved wording.

`reasons` has one sentence for every reason code that the code or the demo policy can store.
The tests take the list from the enums. A sentence says what happened; it never says that no
money moved, because that depends on the stored state (`states.Situation`), not on a code.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final


@dataclass(frozen=True)
class Step:
    title: str
    text: str


@dataclass(frozen=True)
class SituationText:
    chip: str
    message: str
    # What the lifecycle says under "approved", "authorized" and "executed".
    notes: tuple[str, str, str]


@dataclass(frozen=True)
class ReviewText:
    # The navigation and the overview.
    main_navigation: str
    inbox: str
    pending: str
    pending_note: str
    needs_operator: str
    needs_operator_note: str
    decided: str
    nothing_decided: str
    states: Mapping[str, str]  # domain.actions.ActionState
    nothing_waiting: str
    read_at: str  # {when}
    go_to_inbox: str
    # The inbox.
    by_expiry: str
    inbox_lead: str
    order_line: str  # {order}
    urgent: str
    minutes_left: str  # {minutes}
    one_minute_left: str
    under_a_minute_left: str
    next_page: str
    first_page: str
    # The decision screen.
    refund_request: str
    refund_of: str
    to_customer: str
    expires_at: str  # {when}
    expired_at: str  # {when}
    brief_over_limit: str  # {agent}, {amount}, {order}, {limit}
    brief_cumulative: str  # {agent}, {amount}, {order}, {limit}, {cumulative}
    brief_other: str  # {agent}, {amount}, {order}
    brief_unreadable: str  # {agent}
    request_status: str
    steps: tuple[str, str, str, str]
    situations: Mapping[str, SituationText]  # states.Situation
    approved_by_me: str  # {when}
    approved_by: str  # {name}, {when}
    rejected_by_me: str  # {when}
    rejected_by: str  # {name}, {when}
    refresh: str
    checked: str
    customer: str
    in_scope: str
    out_of_scope: str
    order: str
    order_total: str  # {total}
    rule_applied: str
    rule_band: str  # {lower}, {upper}
    rules: Mapping[str, str]  # the rule ids of the demo policy
    other_rule: str
    policy_line: str  # {tenant}, {version}
    policy_not_published: str
    exposure: str
    at_request: str  # {time}
    now: str  # {time}
    already_refunded: str
    reserved: str
    this_request: str
    total_if_approved: str
    exposure_note: str
    automatic_mark: str  # {limit}
    ruler: str  # {total}, {automatic}, {limit}
    not_available: str
    gaps: Mapping[str, str]  # domain.review_facts.FactGap
    reason: str
    reasons: Mapping[str, str]
    other_reason: str
    your_decision: str
    what_happens: str
    next_steps: tuple[Step, Step, Step]
    reject: str
    approve: str  # {amount}
    no_shortcuts: str
    no_agent_statement: str
    audit_log: str
    events: Mapping[str, str]  # domain.audit.CATALOGUE
    other_event: str
    events_truncated: str
    technical_details: str
    request: str
    tool: str
    agent: str
    policy_version: str
    fingerprint: str
    approval_deadline: str
    window: str  # {minutes}
    # A time, as `{when}` above (TASK-044): today, tomorrow, or another day with its date.
    today_at: str  # {time}
    tomorrow_at: str  # {time}
    day_at: str  # {date}, {time}
    # The decision screen's last rows (TASK-044; ADR-004 §8).
    unknown_advice: str
    # The confirmation page (TASK-044; ADR-004 §5, §8; AMENDMENTS change 2).
    confirm_approve_title: str
    confirm_reject_title: str
    action_label: str
    action_approve: str
    action_reject: str
    amount_label: str
    currency_label: str
    deadline_label: str
    approve_consequence: str
    reject_consequence: str
    confirm_approve: str  # {amount}
    confirm_reject: str  # {amount}
    go_back: str
    sending: str
    # After a decision that was not recorded: from the attempted verb and the stored state.
    recorded: str
    already_decided: str
    decided_by_other: str
    you_approved: str  # {when}
    you_rejected: str  # {when}
    you_had_approved: str  # {when}
    you_had_rejected: str  # {when}
    other_approved: str  # {name}, {when}
    other_rejected: str  # {name}, {when}
    not_recorded_title: str
    not_recorded: str
    # The fixed pages of a decision.
    nothing_sent_title: str
    nothing_sent: str
    open_request: str
    mismatch_title: str
    mismatch: str
    unconfirmed_title: str
    unconfirmed: str
    see_stored_state: str


_ES: Final = ReviewText(
    main_navigation="Principal",
    inbox="Bandeja",
    pending="Pendientes",
    pending_note="Esperan la decisión de una persona.",
    needs_operator="Necesitan a un operador",
    needs_operator_note="Su resultado no está confirmado. No las pidas otra vez.",
    decided="Decididas en las últimas 24 horas",
    nothing_decided="Nadie ha decidido nada en las últimas 24 horas.",
    states={
        "RECEIVED": "Recibida",
        "DENIED": "Denegada",
        "PENDING_APPROVAL": "Pendiente",
        "AUTHORIZED": "Aprobada, sin confirmar",
        "REJECTED": "Rechazada",
        "EXPIRED": "Caducada",
        "REVOKED": "Revocada",
        "EXECUTING": "Aprobada, ejecutando",
        "SUCCEEDED": "Ejecutada",
        "FAILED": "Aprobada, no realizada",
        "UNKNOWN": "Sin confirmar",
    },
    nothing_waiting="No hay nada esperando tu decisión.",
    read_at="Leído {when}.",
    go_to_inbox="Ir a la bandeja",
    by_expiry="Por caducidad",
    inbox_lead="Aquí solo llega lo que necesita a una persona.",
    order_line="Pedido {order}",
    urgent="Urgente",
    minutes_left="quedan {minutes} min",
    one_minute_left="queda 1 min",
    under_a_minute_left="queda menos de 1 min",
    next_page="Página siguiente",
    first_page="Volver al principio",
    refund_request="Petición de reembolso",
    refund_of="Reembolso de",
    to_customer="a",
    expires_at="Caduca {when}",
    expired_at="Caducó {when}",
    brief_over_limit=(
        "El agente de IA {agent} pide devolver {amount} del pedido {order}. Supera el límite "
        "automático de {limit}, así que decide una persona."
    ),
    brief_cumulative=(
        "El agente de IA {agent} pide devolver {amount} del pedido {order}. Por sí solo no "
        "supera el límite automático de {limit}, pero al solicitarlo el acumulado del pedido "
        "llegaba a {cumulative}, así que decide una persona."
    ),
    brief_other="El agente de IA {agent} pide devolver {amount} del pedido {order}.",
    brief_unreadable=(
        "El agente de IA {agent} hizo esta petición, pero no podemos leer sus datos."
    ),
    request_status="Estado de la petición",
    steps=("Solicitada", "Aprobada", "Autorizada", "Ejecutada"),
    situations={
        "waiting": SituationText(
            "Necesita tu decisión",
            "Todavía nadie ha decidido esta petición.",
            ("Pendiente de ti", "Después de aprobar", "Después de autorizar"),
        ),
        "elapsed": SituationText(
            "Caducada",
            "Nadie decidió en el plazo. Ya no se puede aprobar y no se ha movido dinero.",
            ("Caducada", "No llegó", "No llegó"),
        ),
        "refunded": SituationText(
            "Ejecutada",
            "Aprobada y devuelta. El reembolso se registró una vez.",
            ("Aprobada", "Autorizada", "Confirmada por el sistema"),
        ),
        "not_carried_out": SituationText(
            "Detenida",
            "Se aprobó, pero el reembolso no se llevó a cabo.",
            ("Aprobada", "Autorizada", "Detenida al ejecutar"),
        ),
        "ran_out": SituationText(
            "Detenida",
            "Se aprobó, pero no se llevó a cabo: la autorización caducó antes.",
            ("Aprobada", "Autorizada", "Caducó antes"),
        ),
        "withdrawn": SituationText(
            "Revocada",
            "Se aprobó, pero no se llevó a cabo: la autorización se retiró antes.",
            ("Aprobada", "Autorizada", "Retirada antes"),
        ),
        "unconfirmed": SituationText(
            "Aprobada, sin confirmar",
            "Se aprobó. Todavía no hay un resultado confirmado. Si sigue así, un operador tiene "
            "que revisarla.",
            ("Aprobada", "Autorizada", "Sin confirmar todavía"),
        ),
        "unknown": SituationText(
            "Sin confirmar",
            "Se intentó ejecutar, pero no llegó confirmación. No es un éxito ni un fallo: no se "
            "reintenta y no hay que crear otra petición. Un operador lo concilia.",
            ("Aprobada", "Autorizada", "Resultado desconocido"),
        ),
        "rejected": SituationText(
            "Rechazada",
            "Una persona rechazó esta petición. No se ha movido dinero.",
            ("Rechazada", "No llegó", "No llegó"),
        ),
        "expired": SituationText(
            "Caducada",
            "Nadie decidió en el plazo. Ya no se puede aprobar y no se ha movido dinero.",
            ("Caducada", "No llegó", "No llegó"),
        ),
        "revoked": SituationText(
            "Revocada",
            "La retiró un operador, directamente o al revocar la política con la que se decidió. "
            "No se ha movido dinero.",
            ("Retirada", "No llegó", "No llegó"),
        ),
        "revoked_after_approval": SituationText(
            "Revocada",
            "Se había aprobado, pero un operador la retiró antes de que se ejecutara, "
            "directamente o al revocar la política con la que se decidió. No se ha movido "
            "dinero.",
            ("Aprobada", "Autorizada", "Retirada antes"),
        ),
        "inconsistent": SituationText(
            "Registro incoherente",
            "Registro incoherente. Un operador debe revisarlo.",
            ("No se sabe", "No se sabe", "No se sabe"),
        ),
    },
    approved_by_me="Aprobada por ti {when}",
    approved_by="Aprobada por {name} {when}",
    rejected_by_me="Rechazada por ti {when}",
    rejected_by="Rechazada por {name} {when}",
    refresh="Actualizar",
    checked="Comprobado por Actarven",
    customer="Cliente",
    in_scope="Asignado a este agente",
    out_of_scope="Ya no está asignado a este agente",
    order="Pedido",
    order_total="de {total}",
    rule_applied="Regla aplicada",
    rule_band="De {lower} a {upper} decide una persona",
    rules={
        "refund-deny-above-approval-limit": "Por encima del límite de aprobación se deniega",
        "refund-require-approval": "Por encima del límite automático decide una persona",
        "refund-allow-small": "Hasta el límite automático decide la política",
        "orders-read-in-scope": "Los pedidos asignados al agente se pueden consultar",
    },
    other_rule="Una regla de la política pide que decida una persona",
    policy_line="Política {tenant} · versión {version}",
    policy_not_published="Esta versión ya no está publicada",
    exposure="Total acumulado en este pedido",
    at_request="Al solicitarlo ({time})",
    now="Ahora ({time}) · orientativo, se vuelve a comprobar al ejecutar",
    already_refunded="Ya devuelto",
    reserved="Reservado por otras peticiones",
    this_request="Esta petición",
    total_if_approved="Total si se aprueba",
    exposure_note=(
        "Cuenta las peticiones anteriores a esta. Las posteriores del mismo pedido no se cuentan."
    ),
    automatic_mark="{limit} · automático",
    ruler=(
        "Acumulado de {total}. Hasta {automatic} es automático y hasta {limit} decide una persona."
    ),
    not_available="Dato no disponible",
    gaps={
        "ARGUMENTS_UNUSABLE": "Los datos guardados de la petición no se pueden leer.",
        "ORDER_NOT_FOUND": "No encontramos este pedido.",
        "POLICY_NOT_FOUND": "La petición no tiene una versión de la política.",
        "NOT_RECORDED": "No quedó registrado.",
        "NOT_COMPUTED": "Los datos guardados no permiten calcularlo.",
        "REQUEST_FINISHED": "La petición ya terminó: no reserva nada.",
        "OTHER_VERSION": "La política publicada no es la que decidió esta petición.",
        "OTHER_SHAPE": "La política no tiene dos límites de importe.",
        "TRUNCATED": "Hay más eventos. Solo se muestran los últimos.",
    },
    reason="Motivo",
    reasons={
        # The policy's evaluation.
        "NO_MATCHING_RULE": "Ninguna regla de la política permite esta acción.",
        "EVALUATION_ERROR": "No se pudo evaluar la política, así que se denegó.",
        "NO_POLICY": "No hay ninguna política publicada.",
        "POLICY_INVALID": "La política guardada no es válida.",
        "POLICY_INTEGRITY_ERROR": "La política guardada no coincide con su huella.",
        "RESOURCE_OUT_OF_SCOPE": "El pedido no está asignado a este agente.",
        # The demo policy.
        "REFUND_ABOVE_APPROVAL_LIMIT": "El acumulado del pedido supera el límite de aprobación.",
        "REFUND_NEEDS_APPROVAL": "El acumulado del pedido supera el límite automático.",
        "REFUND_WITHIN_AUTO_LIMIT": "El acumulado del pedido no supera el límite automático.",
        "ORDER_READ_IN_SCOPE": "El pedido está asignado a este agente.",
        # The reviewer's decision.
        "APPROVED": "Una persona la aprobó.",
        "REJECTED": "Una persona la rechazó.",
        "APPROVAL_NOT_PENDING": "Ya estaba decidida.",
        "APPROVAL_EXPIRED": "El plazo para aprobarla había terminado.",
        "POLICY_REVOKED": "Un operador revocó la política con la que se decidió.",
        # The authorization.
        "NOT_AUTHORIZED": "La petición no estaba autorizada.",
        "APPROVAL_REQUIRED": "Faltaba la aprobación de una persona.",
        "APPROVAL_NOT_VALID": "La aprobación ya no valía.",
        "READ_ONLY_TOOL": "Esta herramienta solo consulta datos y no se autoriza así.",
        # The final check and the execution.
        "EXECUTED": "El reembolso se registró.",
        "GRANT_NOT_USABLE": "La autorización ya se había usado o no valía.",
        "REQUEST_NOT_EXECUTING": "La petición no estaba en ejecución.",
        "GRANT_EXPIRED": "La autorización caducó antes de ejecutarse.",
        "APPROVAL_INTEGRITY_ERROR": "La aprobación guardada no es coherente.",
        "INTEGRITY_ERROR": "Los datos guardados no coinciden con los que se autorizaron.",
        "POLICY_NOT_PUBLISHED": "La política con la que se decidió ya no está publicada.",
        "UNSUPPORTED_TOOL": "El ejecutor no admite esta herramienta.",
        "ORDER_NOT_FOUND": "El pedido no existe.",
        "CURRENCY_MISMATCH": "La moneda no es la del pedido.",
        "CUMULATIVE_LIMIT_EXCEEDED": (
            "El acumulado del pedido era mayor que cuando se decidió la petición."
        ),
        "INSUFFICIENT_REFUNDABLE_BALANCE": "Al pedido no le quedaba saldo suficiente.",
        "POLICY_STRICTER_AT_EXECUTION": (
            "En la comprobación final, la misma versión de la política dio un resultado más "
            "estricto para el acumulado del pedido."
        ),
        # The reads.
        "READ_SERVED": "Se entregó el dato consultado.",
        "NOT_READ_ONLY": "Esta herramienta no es de solo consulta.",
        "ORDER_NOT_VISIBLE": "El agente ya no puede ver el pedido.",
        # The reconciler.
        "RECONCILED_NO_EFFECT": "Un operador comprobó que no se llegó a ejecutar.",
        "DISPATCH_ABANDONED": "Nunca se llegó a enviar al ejecutor.",
        "APPROVAL_DEADLINE_PASSED": "Nadie decidió en el plazo.",
        "REFUND_WITHOUT_SUCCESS": "Hay un reembolso registrado y la petición no lo refleja.",
        "GRANT_STATE_MISMATCH": "La autorización y la petición no concuerdan.",
        "NOT_DUE": "Todavía no toca conciliarla.",
        "NOT_RECONCILABLE": "No hay nada que conciliar.",
        "RACED": "Cambió mientras se conciliaba.",
        "LOCKED": "Estaba ocupada. Se volverá a intentar.",
        # A revocation by an operator.
        "OPERATOR_REQUEST": "Un operador decidió retirarla.",
        "SECURITY_INCIDENT": "Un operador la retiró por un incidente de seguridad.",
        "POLICY_ERROR": "Un operador la retiró por un error en la política.",
        "CUSTOMER_REQUEST": "Un operador la retiró a petición del cliente.",
        # No confirmation from the executor.
        "TIMEOUT": "El ejecutor no respondió a tiempo.",
        "CONNECTION_ERROR": "Se perdió la conexión con el ejecutor.",
        "HTTP_STATUS": "El ejecutor respondió con un error.",
        "INVALID_RESPONSE": "No se pudo entender la respuesta del ejecutor.",
        # A console decision that the gateway refused before T2 (TASK-044).
        "REVIEW_MISMATCH": "Lo que confirmaste no coincide con la petición guardada.",
    },
    other_reason="La política o el sistema dieron un motivo que esta consola no conoce.",
    your_decision="Tu decisión",
    what_happens="Qué pasa si apruebas",
    next_steps=(
        Step("Autorizas solo esto", "Este reembolso, con este importe y para este pedido."),
        Step(
            "Actarven vuelve a comprobar",
            "Plazo, política, acumulado y saldo, justo antes de ejecutar.",
        ),
        Step(
            "Como mucho, una vez",
            "Si algo ha cambiado, se detiene sin mover dinero y verás por qué.",
        ),
    ),
    reject="Rechazar…",
    approve="Aprobar {amount}",
    no_shortcuts="Sin atajos de teclado: cada decisión pide confirmación.",
    no_agent_statement=(
        "Actarven no recoge la explicación del agente: aquí solo ves datos comprobados."
    ),
    audit_log="Registro de auditoría de esta petición",
    events={
        "action.requested": "El agente hizo la petición",
        "action.approval_requested": "Se pidió la decisión de una persona",
        "action.approved": "Una persona la aprobó",
        "action.rejected": "Una persona la rechazó",
        "action.approval_expired": "Terminó el plazo sin decisión",
        "action.grant_issued": "Se autorizó una sola ejecución",
        "action.executed": "Se registró el reembolso",
        "action.expired": "La autorización caducó",
        "action.revoked": "Se retiró la petición",
        "action.failed": "La comprobación final la detuvo",
        "action.integrity_error": "Los datos guardados no coincidían y se detuvo",
        "action.outcome_unknown": "No llegó confirmación del resultado",
        "action.execution_refused": "Se rechazó un intento de ejecución",
        "action.read_served": "Se entregó el dato consultado",
    },
    other_event="Evento que esta consola no conoce",
    events_truncated="Hay más eventos. Solo se muestran los últimos.",
    technical_details="Detalles técnicos",
    request="Petición",
    tool="Herramienta",
    agent="Agente",
    policy_version="Versión de política",
    fingerprint="Huella de argumentos",
    approval_deadline="Plazo de aprobación",
    window="{minutes} min desde la solicitud",
    today_at="a las {time}",
    tomorrow_at="mañana a las {time}",
    day_at="el {date} a las {time}",
    unknown_advice=(
        "Resultado desconocido. No la pidas otra vez: un operador tiene que comprobarla. "
        "Revocar la política no la cancela."
    ),
    confirm_approve_title="Confirma la aprobación",
    confirm_reject_title="Confirma el rechazo",
    action_label="Acción",
    action_approve="Aprobar este reembolso",
    action_reject="Rechazar este reembolso",
    amount_label="Importe",
    currency_label="Moneda",
    deadline_label="Plazo",
    approve_consequence=(
        "Aprobar autoriza el reembolso. Se vuelve a comprobar antes de llevarlo a cabo, y todavía "
        "puede fallar o caducar."
    ),
    reject_consequence=(
        "Rechazar termina la petición: el reembolso no se hará y se le comunica al agente."
    ),
    confirm_approve="Aprobar reembolso de {amount}",
    confirm_reject="Rechazar reembolso de {amount}",
    go_back="Volver",
    sending="Enviando…",
    recorded="Decisión registrada",
    already_decided="Ya decidida",
    decided_by_other="Decidida por otra persona",
    you_approved="Ya lo aprobaste {when}.",
    you_rejected="Ya lo rechazaste {when}.",
    you_had_approved=(
        "Ya lo habías aprobado {when}. Esa decisión se mantiene; este rechazo no se ha registrado."
    ),
    you_had_rejected=(
        "Ya lo habías rechazado {when}. Esa decisión se mantiene; esta aprobación no se ha "
        "registrado."
    ),
    other_approved="{name} ya lo aprobó {when}. Tu decisión no se ha registrado.",
    other_rejected="{name} ya lo rechazó {when}. Tu decisión no se ha registrado.",
    not_recorded_title="Decisión no registrada",
    not_recorded="Tu decisión no se ha registrado.",
    nothing_sent_title="No se ha enviado nada",
    nothing_sent="No se ha enviado nada. Abre la petición otra vez.",
    open_request="Abrir la petición",
    mismatch_title="No ha cambiado nada",
    mismatch=(
        "Tu decisión no se ha registrado y no ha cambiado nada: lo que confirmaste no coincide con "
        "la petición guardada. Abre la petición otra vez."
    ),
    unconfirmed_title="No hemos podido confirmar el resultado",
    unconfirmed=(
        "Puede que tu decisión se haya registrado o no. No la envíes otra vez: consulta el estado "
        "guardado."
    ),
    see_stored_state="Ver el estado guardado",
)

_EN: Final = ReviewText(
    main_navigation="Main",
    inbox="Inbox",
    pending="Pending",
    pending_note="They are waiting for a person's decision.",
    needs_operator="Need an operator",
    needs_operator_note="Their outcome is not confirmed. Do not request them again.",
    decided="Decided in the last 24 hours",
    nothing_decided="Nobody has decided anything in the last 24 hours.",
    states={
        "RECEIVED": "Received",
        "DENIED": "Denied",
        "PENDING_APPROVAL": "Awaiting a decision",
        "AUTHORIZED": "Approved, unconfirmed",
        "REJECTED": "Rejected",
        "EXPIRED": "Expired",
        "REVOKED": "Revoked",
        "EXECUTING": "Approved, executing",
        "SUCCEEDED": "Executed",
        "FAILED": "Approved, not carried out",
        "UNKNOWN": "Unconfirmed",
    },
    nothing_waiting="Nothing is waiting for your decision.",
    read_at="Read {when}.",
    go_to_inbox="Go to the inbox",
    by_expiry="By expiry",
    inbox_lead="Only what needs a person comes here.",
    order_line="Order {order}",
    urgent="Urgent",
    minutes_left="{minutes} min left",
    one_minute_left="1 min left",
    under_a_minute_left="less than 1 min left",
    next_page="Next page",
    first_page="Back to the start",
    refund_request="Refund request",
    refund_of="Refund of",
    to_customer="to",
    expires_at="Expires {when}",
    expired_at="Expired {when}",
    brief_over_limit=(
        "The AI agent {agent} asks to refund {amount} on order {order}. It is above the "
        "automatic limit of {limit}, so a person decides."
    ),
    brief_cumulative=(
        "The AI agent {agent} asks to refund {amount} on order {order}. On its own it is not "
        "above the automatic limit of {limit}, but at the request the total on the order came "
        "to {cumulative}, so a person decides."
    ),
    brief_other="The AI agent {agent} asks to refund {amount} on order {order}.",
    brief_unreadable="The AI agent {agent} made this request, but we cannot read its data.",
    request_status="Request status",
    steps=("Requested", "Approved", "Authorised", "Executed"),
    situations={
        "waiting": SituationText(
            "Needs your decision",
            "Nobody has decided this request yet.",
            ("Waiting for you", "After it is approved", "After it is authorised"),
        ),
        "elapsed": SituationText(
            "Expired",
            "Nobody decided in time. It can no longer be approved and no money moved.",
            ("Expired", "Not reached", "Not reached"),
        ),
        "refunded": SituationText(
            "Executed",
            "Approved and refunded. The refund was recorded once.",
            ("Approved", "Authorised", "Confirmed by the system"),
        ),
        "not_carried_out": SituationText(
            "Stopped",
            "It was approved, but the refund was not carried out.",
            ("Approved", "Authorised", "Stopped at execution"),
        ),
        "ran_out": SituationText(
            "Stopped",
            "It was approved, but not carried out: the authorisation ran out first.",
            ("Approved", "Authorised", "Ran out first"),
        ),
        "withdrawn": SituationText(
            "Revoked",
            "It was approved, but not carried out: the authorisation was withdrawn first.",
            ("Approved", "Authorised", "Withdrawn first"),
        ),
        "unconfirmed": SituationText(
            "Approved, unconfirmed",
            "It was approved. There is no confirmed result yet. If this stays so, an operator "
            "must look at it.",
            ("Approved", "Authorised", "Not confirmed yet"),
        ),
        "unknown": SituationText(
            "Unconfirmed",
            "Execution was attempted but no confirmation arrived. It is neither success nor "
            "failure: it is not retried and no new request should be created. An operator "
            "reconciles it.",
            ("Approved", "Authorised", "Outcome unknown"),
        ),
        "rejected": SituationText(
            "Rejected",
            "A person rejected this request. No money moved.",
            ("Rejected", "Not reached", "Not reached"),
        ),
        "expired": SituationText(
            "Expired",
            "Nobody decided in time. It can no longer be approved and no money moved.",
            ("Expired", "Not reached", "Not reached"),
        ),
        "revoked": SituationText(
            "Revoked",
            "An operator withdrew it, directly or by revoking the policy it was decided under. "
            "No money moved.",
            ("Withdrawn", "Not reached", "Not reached"),
        ),
        "revoked_after_approval": SituationText(
            "Revoked",
            "It had been approved, but an operator withdrew it before it executed, directly or "
            "by revoking the policy it was decided under. No money moved.",
            ("Approved", "Authorised", "Withdrawn first"),
        ),
        "inconsistent": SituationText(
            "Inconsistent record",
            "Inconsistent record. An operator must check it.",
            ("Not known", "Not known", "Not known"),
        ),
    },
    approved_by_me="Approved by you {when}",
    approved_by="Approved by {name} {when}",
    rejected_by_me="Rejected by you {when}",
    rejected_by="Rejected by {name} {when}",
    refresh="Refresh",
    checked="Checked by Actarven",
    customer="Customer",
    in_scope="Assigned to this agent",
    out_of_scope="No longer assigned to this agent",
    order="Order",
    order_total="of {total}",
    rule_applied="Rule applied",
    rule_band="From {lower} to {upper} a person decides",
    rules={
        "refund-deny-above-approval-limit": "Above the approval limit it is denied",
        "refund-require-approval": "Above the automatic limit a person decides",
        "refund-allow-small": "Up to the automatic limit the policy decides",
        "orders-read-in-scope": "Orders assigned to the agent can be read",
    },
    other_rule="A rule of the policy asks for a person's decision",
    policy_line="{tenant} policy · version {version}",
    policy_not_published="This version is no longer published",
    exposure="Running total on this order",
    at_request="At the request ({time})",
    now="Now ({time}) · advisory, checked again at execution",
    already_refunded="Already refunded",
    reserved="Reserved by other requests",
    this_request="This request",
    total_if_approved="Total if approved",
    exposure_note=(
        "It counts the requests made before this one. Later ones on the same order are not counted."
    ),
    automatic_mark="{limit} · automatic",
    ruler="Total of {total}. Up to {automatic} is automatic and up to {limit} a person decides.",
    not_available="Not available",
    gaps={
        "ARGUMENTS_UNUSABLE": "The stored data of the request cannot be read.",
        "ORDER_NOT_FOUND": "We cannot find this order.",
        "POLICY_NOT_FOUND": "The request has no policy version.",
        "NOT_RECORDED": "It was not recorded.",
        "NOT_COMPUTED": "The stored data does not let us work it out.",
        "REQUEST_FINISHED": "The request is over: it reserves nothing.",
        "OTHER_VERSION": "The published policy is not the one that decided this request.",
        "OTHER_SHAPE": "The policy does not have two amount limits.",
        "TRUNCATED": "There are more events. Only the latest are shown.",
    },
    reason="Reason",
    reasons={
        # The policy's evaluation.
        "NO_MATCHING_RULE": "No rule of the policy allows this action.",
        "EVALUATION_ERROR": "The policy could not be evaluated, so it was denied.",
        "NO_POLICY": "There is no published policy.",
        "POLICY_INVALID": "The stored policy is not valid.",
        "POLICY_INTEGRITY_ERROR": "The stored policy does not match its fingerprint.",
        "RESOURCE_OUT_OF_SCOPE": "The order is not assigned to this agent.",
        # The demo policy.
        "REFUND_ABOVE_APPROVAL_LIMIT": "The total on the order is above the approval limit.",
        "REFUND_NEEDS_APPROVAL": "The total on the order is above the automatic limit.",
        "REFUND_WITHIN_AUTO_LIMIT": "The total on the order is within the automatic limit.",
        "ORDER_READ_IN_SCOPE": "The order is assigned to this agent.",
        # The reviewer's decision.
        "APPROVED": "A person approved it.",
        "REJECTED": "A person rejected it.",
        "APPROVAL_NOT_PENDING": "It was already decided.",
        "APPROVAL_EXPIRED": "The time to approve it was over.",
        "POLICY_REVOKED": "An operator revoked the policy it was decided under.",
        # The authorization.
        "NOT_AUTHORIZED": "The request was not authorised.",
        "APPROVAL_REQUIRED": "A person's approval was missing.",
        "APPROVAL_NOT_VALID": "The approval was no longer valid.",
        "READ_ONLY_TOOL": "This tool only reads data and is not authorised this way.",
        # The final check and the execution.
        "EXECUTED": "The refund was recorded.",
        "GRANT_NOT_USABLE": "The authorisation had been used already or was not valid.",
        "REQUEST_NOT_EXECUTING": "The request was not being executed.",
        "GRANT_EXPIRED": "The authorisation ran out before it was executed.",
        "APPROVAL_INTEGRITY_ERROR": "The stored approval is not consistent.",
        "INTEGRITY_ERROR": "The stored data does not match what was authorised.",
        "POLICY_NOT_PUBLISHED": "The policy it was decided under is no longer published.",
        "UNSUPPORTED_TOOL": "The executor does not support this tool.",
        "ORDER_NOT_FOUND": "The order does not exist.",
        "CURRENCY_MISMATCH": "The currency is not the order's.",
        "CUMULATIVE_LIMIT_EXCEEDED": (
            "The total on the order was higher than when the request was decided."
        ),
        "INSUFFICIENT_REFUNDABLE_BALANCE": "The order did not have enough balance left.",
        "POLICY_STRICTER_AT_EXECUTION": (
            "At the final check the same policy version gave a stricter outcome for the order's "
            "total."
        ),
        # The reads.
        "READ_SERVED": "The data was returned.",
        "NOT_READ_ONLY": "This tool is not a read-only one.",
        "ORDER_NOT_VISIBLE": "The agent can no longer see the order.",
        # The reconciler.
        "RECONCILED_NO_EFFECT": "An operator checked that it was never executed.",
        "DISPATCH_ABANDONED": "It was never sent to the executor.",
        "APPROVAL_DEADLINE_PASSED": "Nobody decided in time.",
        "REFUND_WITHOUT_SUCCESS": "A refund is recorded and the request does not show it.",
        "GRANT_STATE_MISMATCH": "The authorisation and the request do not agree.",
        "NOT_DUE": "It is too early to reconcile it.",
        "NOT_RECONCILABLE": "There is nothing to reconcile.",
        "RACED": "It changed while it was being reconciled.",
        "LOCKED": "It was busy. It will be tried again.",
        # A revocation by an operator.
        "OPERATOR_REQUEST": "An operator decided to withdraw it.",
        "SECURITY_INCIDENT": "An operator withdrew it because of a security incident.",
        "POLICY_ERROR": "An operator withdrew it because of an error in the policy.",
        "CUSTOMER_REQUEST": "An operator withdrew it at the customer's request.",
        # No confirmation from the executor.
        "TIMEOUT": "The executor did not answer in time.",
        "CONNECTION_ERROR": "The connection to the executor was lost.",
        "HTTP_STATUS": "The executor answered with an error.",
        "INVALID_RESPONSE": "The executor's answer could not be understood.",
        # A console decision that the gateway refused before T2 (TASK-044).
        "REVIEW_MISMATCH": "What you confirmed does not match the stored request.",
    },
    other_reason="The policy or the system gave a reason that this console does not know.",
    your_decision="Your decision",
    what_happens="What happens if you approve",
    next_steps=(
        Step("You authorise only this", "This refund, for this amount, on this order."),
        Step(
            "Actarven checks again",
            "Deadline, policy, cumulative and balance, right before executing.",
        ),
        Step("At most once", "If anything changed, it stops without moving money and shows why."),
    ),
    reject="Reject…",
    approve="Approve {amount}",
    no_shortcuts="No keyboard shortcuts: every decision asks for confirmation.",
    no_agent_statement=(
        "Actarven does not collect the agent's explanation: you only see checked facts here."
    ),
    audit_log="Audit log for this request",
    events={
        "action.requested": "The agent made the request",
        "action.approval_requested": "A person's decision was asked for",
        "action.approved": "A person approved it",
        "action.rejected": "A person rejected it",
        "action.approval_expired": "The time ran out without a decision",
        "action.grant_issued": "One single execution was authorised",
        "action.executed": "The refund was recorded",
        "action.expired": "The authorisation ran out",
        "action.revoked": "The request was withdrawn",
        "action.failed": "The final check stopped it",
        "action.integrity_error": "The stored data did not match, and it was stopped",
        "action.outcome_unknown": "No confirmation of the result arrived",
        "action.execution_refused": "An attempt to execute was refused",
        "action.read_served": "The data was returned",
    },
    other_event="An event that this console does not know",
    events_truncated="There are more events. Only the latest are shown.",
    technical_details="Technical details",
    request="Request",
    tool="Tool",
    agent="Agent",
    policy_version="Policy version",
    fingerprint="Argument fingerprint",
    approval_deadline="Approval deadline",
    window="{minutes} min from the request",
    today_at="at {time}",
    tomorrow_at="tomorrow at {time}",
    day_at="on {date} at {time}",
    unknown_advice=(
        "Result unknown. Do not request it again: an operator must check it. Revoking the policy "
        "does not cancel it."
    ),
    confirm_approve_title="Confirm the approval",
    confirm_reject_title="Confirm the rejection",
    action_label="Action",
    action_approve="Approve this refund",
    action_reject="Reject this refund",
    amount_label="Amount",
    currency_label="Currency",
    deadline_label="Deadline",
    approve_consequence=(
        "Approving authorises the refund. It is checked again before it is carried out, and it "
        "can still fail or expire."
    ),
    reject_consequence=(
        "Rejecting ends the request: the refund will not be made, and the agent is told."
    ),
    confirm_approve="Approve refund of {amount}",
    confirm_reject="Reject refund of {amount}",
    go_back="Go back",
    sending="Sending…",
    recorded="Decision recorded",
    already_decided="Already decided",
    decided_by_other="Decided by someone else",
    you_approved="You approved this {when}.",
    you_rejected="You rejected this {when}.",
    you_had_approved=(
        "You had already approved this {when}. That decision stands; this rejection was not "
        "recorded."
    ),
    you_had_rejected=(
        "You had already rejected this {when}. That decision stands; this approval was not "
        "recorded."
    ),
    other_approved="{name} already approved this {when}. Your decision was not recorded.",
    other_rejected="{name} already rejected this {when}. Your decision was not recorded.",
    not_recorded_title="Decision not recorded",
    not_recorded="Your decision was not recorded.",
    nothing_sent_title="Nothing was sent",
    nothing_sent="Nothing was sent. Open the request again.",
    open_request="Open the request",
    mismatch_title="Nothing changed",
    mismatch=(
        "Your decision was not recorded and nothing changed: what you confirmed does not match the "
        "stored request. Open the request again."
    ),
    unconfirmed_title="We could not confirm the result",
    unconfirmed=(
        "Your decision may or may not have been recorded. Do not send it again: read the stored "
        "state."
    ),
    see_stored_state="See the stored state",
)

REVIEW: Final[Mapping[str, ReviewText]] = {"es": _ES, "en": _EN}

"""Every visible string of the console, in Spanish and English (ADR-004 §11).

One typed object per language: a missing key is a type error, and
tests/unit/console/test_console_catalogue.py compares keys, placeholders and the error
statuses, and refuses HTML. Templates contain no literal text. Spanish uses `tú`. The strings
of the overview, the inbox and the decision screen are in `catalogue_review`
(`Strings.review`).

The strings of the header, the sign-in page and the selectors are the approved ones
(docs/design/v0.2/copy/signin.json, states.json, as amended; "session ended" is
AMENDMENTS.md §11). The skip link, the links back, the error pages, the greeting and the
password page have no approved copy: they were written here. The approved "Revisora · acme"
names one person's gender, which the console does not know: it says "Persona revisora".
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from agentguard.console.catalogue_review import REVIEW, ReviewText
from agentguard.console.routes_matrix import LANGUAGES

FALLBACK_LANGUAGE: Final = "es"  # Product Owner decision 8 (ADR-004 §1)


@dataclass(frozen=True)
class ErrorText:
    title: str
    message: str


@dataclass(frozen=True)
class Strings:
    brand: str
    demo_pill: str
    skip_to_content: str
    language: str
    theme: str
    theme_system: str
    theme_light: str
    theme_dark: str
    sign_in_title: str
    sign_in_lead: str
    username: str
    password: str
    sign_in: str
    reviewers_only: str
    go_to_sign_in: str
    reference: str
    # TASK-042. A `{name}` is filled by `pages`, then escaped by the template like any text.
    sign_in_failed: str
    sign_in_wait: str
    session_ended: str
    home: str
    go_home: str
    greeting: str  # {name}
    session_ends: str  # {time}
    menu: str
    account_and_preferences: str  # {name}
    reviewer_role: str  # {tenant}
    stay_signed_in: str
    sign_out: str
    password_title: str
    password_lead_temporary: str
    password_lead: str
    password_rules: tuple[str, ...]  # {minimum}, {maximum} in the first one
    current_password: str
    new_password: str
    confirm_password: str
    save_password: str
    password_refusals: Mapping[str, str]  # passwords.Refusal and credentials.ChangeRefusal
    errors: Mapping[int, ErrorText]
    # TASK-043.
    change_password: str
    review: ReviewText


# The languages' own names and labels are the same on every page.
LANGUAGE_LABELS: Final[Mapping[str, tuple[str, str]]] = {
    "es": ("ES", "Español"),
    "en": ("EN", "English"),
}

_ES: Final = Strings(
    brand="Actarven",
    demo_pill="DEMO · DATOS SINTÉTICOS",
    skip_to_content="Saltar al contenido",
    language="Idioma",
    theme="Tema",
    theme_system="Tema del sistema",
    theme_light="Tema claro",
    theme_dark="Tema oscuro",
    sign_in_title="Consola de revisión",
    sign_in_lead="Entra con la cuenta que te dio tu operador.",
    username="Usuario",
    password="Contraseña",  # noqa: S106 - a field's label
    sign_in="Entrar",
    reviewers_only="Solo para revisores. Las cuentas las crea un operador.",
    go_to_sign_in="Ir a la página de entrada",
    reference="Referencia",
    sign_in_failed="No se ha podido iniciar sesión. Revisa el usuario y la contraseña.",
    sign_in_wait="Demasiados intentos fallidos. Espera unos minutos y vuelve a intentarlo.",
    session_ended=(
        "Tu sesión ha terminado. Si estabas decidiendo una petición, comprueba su estado en el "
        "Historial antes de volver a decidir; si no puedes verla, su resultado es desconocido: "
        "avisa a tu operador."
    ),
    home="Inicio",
    go_home="Ir al inicio",
    greeting="Hola, {name}",
    session_ends="Tu sesión termina a las {time}.",
    menu="Menú",
    account_and_preferences="Cuenta y preferencias de {name}",
    reviewer_role="Persona revisora · {tenant}",
    stay_signed_in="Seguir conectado",
    sign_out="Cerrar sesión",
    password_title="Elige tu contraseña",  # noqa: S106 - a heading
    password_lead_temporary=(  # noqa: S106 - a sentence
        "La contraseña que te dio tu operador es temporal. Elige la tuya para continuar."
    ),
    password_lead="Al cambiarla se cierran todas tus sesiones y se abre una nueva aquí.",  # noqa: S106
    password_rules=(
        "Tiene entre {minimum} y {maximum} caracteres. Una frase larga vale.",
        "No es una contraseña muy común ni un solo carácter repetido.",
        "No contiene tu usuario.",
        "Es distinta de la actual.",
    ),
    current_password="Contraseña actual",  # noqa: S106 - a field's label
    new_password="Contraseña nueva",  # noqa: S106 - a field's label
    confirm_password="Repite la contraseña nueva",  # noqa: S106 - a field's label
    save_password="Guardar contraseña",  # noqa: S106 - a button
    password_refusals={
        "CURRENT_IS_WRONG": "La contraseña actual no es correcta.",
        "CONFIRMATION_DIFFERS": "Las dos contraseñas nuevas no coinciden.",
        "SAME_AS_CURRENT": "La contraseña nueva es igual que la actual. Elige otra.",
        "NOT_TEXT": "La contraseña tiene un carácter que no podemos leer. Elige otra.",
        "TOO_SHORT": "La contraseña es demasiado corta.",
        "TOO_LONG": "La contraseña es demasiado larga.",
        "TOO_MANY_BYTES": "La contraseña ocupa demasiado. Usa menos símbolos especiales.",
        "REPEATED_CHARACTER": "La contraseña es un solo carácter repetido. Elige otra.",
        "COMMON": "Esa contraseña es muy común y fácil de adivinar. Elige otra.",
        "CONTAINS_LOGIN_NAME": "La contraseña contiene tu usuario. Elige otra.",
    },
    errors={
        400: ErrorText(
            "No hemos podido leer la petición",
            "La dirección o los datos no son los esperados. Abre la consola con la dirección "
            "exacta que te dio tu operador y prueba otra vez.",
        ),
        403: ErrorText(
            "Petición rechazada",
            "El envío no viene de una página abierta de esta consola. Vuelve a abrir la página "
            "y prueba otra vez.",
        ),
        404: ErrorText(
            "No encontramos esta página",
            "La dirección no existe o no está disponible para ti.",
        ),
        405: ErrorText(
            "Acción no disponible",
            "Esta página no admite esa acción.",
        ),
        413: ErrorText(
            "Has enviado demasiados datos",
            "El envío supera el límite de esta página.",
        ),
        415: ErrorText(
            "Formato no admitido",
            "Esta página solo acepta los formularios de la consola.",
        ),
        500: ErrorText(
            "Algo ha fallado",
            "No hemos podido completar ni confirmar la petición. Avisa a tu operador y dale la "
            "referencia.",
        ),
        503: ErrorText(
            "La consola está ocupada",
            "Espera un momento y prueba otra vez.",
        ),
    },
    change_password="Cambiar contraseña",  # noqa: S106 - a link
    review=REVIEW["es"],
)

_EN: Final = Strings(
    brand="Actarven",
    demo_pill="DEMO · SYNTHETIC DATA",
    skip_to_content="Skip to content",
    language="Language",
    theme="Theme",
    theme_system="System theme",
    theme_light="Light theme",
    theme_dark="Dark theme",
    sign_in_title="Review console",
    sign_in_lead="Use the account your operator gave you.",
    username="Username",
    password="Password",  # noqa: S106 - a field's label
    sign_in="Sign in",
    reviewers_only="Reviewers only. Accounts are created by an operator.",
    go_to_sign_in="Go to the sign-in page",
    reference="Reference",
    sign_in_failed="Could not sign you in. Check your username and password.",
    sign_in_wait="Too many failed attempts. Wait a few minutes and try again.",
    session_ended=(
        "Your session ended. If you were deciding a request, check its status in History before "
        "deciding again; if you cannot see it, its outcome is unknown: tell your operator."
    ),
    home="Home",
    go_home="Go to the home page",
    greeting="Hello, {name}",
    session_ends="Your session ends at {time}.",
    menu="Menu",
    account_and_preferences="Account and preferences for {name}",
    reviewer_role="Reviewer · {tenant}",
    stay_signed_in="Stay signed in",
    sign_out="Sign out",
    password_title="Choose your password",  # noqa: S106 - a heading
    password_lead_temporary=(  # noqa: S106 - a sentence
        "The password your operator gave you is temporary. Choose your own to continue."
    ),
    password_lead="Changing it closes all your sessions and opens a new one here.",  # noqa: S106
    password_rules=(
        "It has {minimum} to {maximum} characters. A long phrase works well.",
        "It is not a very common password, nor one repeated character.",
        "It does not contain your username.",
        "It is different from your current one.",
    ),
    current_password="Current password",  # noqa: S106 - a field's label
    new_password="New password",  # noqa: S106 - a field's label
    confirm_password="Repeat the new password",  # noqa: S106 - a field's label
    save_password="Save password",  # noqa: S106 - a button
    password_refusals={
        "CURRENT_IS_WRONG": "The current password is not correct.",
        "CONFIRMATION_DIFFERS": "The two new passwords are not the same.",
        "SAME_AS_CURRENT": "The new password is the same as the current one. Choose another.",
        "NOT_TEXT": "The password has a character we cannot read. Choose another.",
        "TOO_SHORT": "The password is too short.",
        "TOO_LONG": "The password is too long.",
        "TOO_MANY_BYTES": "The password takes too much space. Use fewer special symbols.",
        "REPEATED_CHARACTER": "The password is one repeated character. Choose another.",
        "COMMON": "That password is very common and easy to guess. Choose another.",
        "CONTAINS_LOGIN_NAME": "The password contains your username. Choose another.",
    },
    errors={
        400: ErrorText(
            "We could not read the request",
            "The address or the data is not what we expected. Open the console at the exact "
            "address your operator gave you and try again.",
        ),
        403: ErrorText(
            "Request refused",
            "It was not sent from an open page of this console. Open the page again and retry.",
        ),
        404: ErrorText(
            "Page not found",
            "The address does not exist or is not available to you.",
        ),
        405: ErrorText(
            "Action not available",
            "This page does not support that action.",
        ),
        413: ErrorText(
            "Too much data",
            "What you sent is over the limit for this page.",
        ),
        415: ErrorText(
            "Format not supported",
            "This page only accepts the console's own forms.",
        ),
        500: ErrorText(
            "Something went wrong",
            "We could not complete or confirm the request. Tell your operator and give them the "
            "reference.",
        ),
        503: ErrorText(
            "The console is busy",
            "Wait a moment and try again.",
        ),
    },
    change_password="Change password",  # noqa: S106 - a link
    review=REVIEW["en"],
)

CATALOGUE: Final[Mapping[str, Strings]] = {"es": _ES, "en": _EN}


def path_language(path: str) -> str:
    """The language a path names (`/es`, `/en/…`), else Spanish."""
    first = path.split("/", 2)[1:2]
    return first[0] if first and first[0] in LANGUAGES else FALLBACK_LANGUAGE

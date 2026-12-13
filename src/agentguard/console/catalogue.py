"""Every visible string of the console, in Spanish and English (ADR-004 §11).

One typed object per language: a missing key is a type error, and
tests/unit/console/test_console_catalogue.py compares keys, placeholders and the error
statuses, and refuses HTML. Templates contain no literal text. Spanish uses `tú`.

The strings of the header, the sign-in page and the selectors are the approved ones
(docs/design/v0.2/copy/signin.json, states.json, as amended). The skip link, the link back
to the sign-in page and the error pages have no approved copy: they were written here.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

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
    errors: Mapping[int, ErrorText]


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
)

CATALOGUE: Final[Mapping[str, Strings]] = {"es": _ES, "en": _EN}


def path_language(path: str) -> str:
    """The language a path names (`/es`, `/en/…`), else Spanish."""
    first = path.split("/", 2)[1:2]
    return first[0] if first and first[0] in LANGUAGES else FALLBACK_LANGUAGE

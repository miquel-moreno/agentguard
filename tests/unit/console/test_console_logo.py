"""Each theme shows its own logo and no other, on every page (TASK-040, first browser run).

The header showed both logos in the light theme: `.brand img{display:block}` in tokens.css
was stronger than `.logo-dark{display:none}` in console.css. No text check finds that, so this
file resolves the cascade of `display` for the pages' images: the rules of both stylesheets in
order, their specificity, and the two kinds of media query they use. It knows only the selectors
these files have, and raises on one it cannot judge. The real check is the browser's
(tests/browser); this one runs in `make verify`.
"""

import re
from collections.abc import Iterator
from html.parser import HTMLParser

import pytest

from agentguard.console.app import ConsoleApp
from agentguard.console.pages import TEMPLATES_ROOT
from agentguard.console.static_files import STATIC_ROOT
from tests.unit.console.support import LANGUAGES, call, console

Element = tuple[str, dict[str, str]]
VOID = {"meta", "link", "img", "input"}
STATES = {":hover", ":focus", ":focus-visible", ":disabled", "::before", "::after"}
TOKEN = re.compile(
    r"(?P<type>[A-Za-z][\w-]*|\*)|\.(?P<cls>[\w-]+)|#(?P<id>[\w-]+)"
    r"|\[(?P<attr>[\w-]+)(?:=\"?(?P<value>[^\"\]]*)\"?)?\]"
    r"|:not\((?P<negated>[^()]*)\)|(?P<pseudo>::?[\w-]+)"
)
RULE = re.compile(
    r"@media(?P<media>[^{]*)\{(?P<body>(?:[^{}]*\{[^{}]*\})*)\s*\}"
    r"|(?P<selectors>[^{}]+)\{(?P<declarations>[^{}]*)\}"
)
# (the server's data-theme, the system's setting, the logo that must show)
THEMES = [
    ("light", "light", "logo-light"),
    ("light", "dark", "logo-light"),
    ("dark", "light", "logo-dark"),
    ("dark", "dark", "logo-dark"),
    (None, "light", "logo-light"),
    (None, "dark", "logo-dark"),
]


class _Images(HTMLParser):
    """Every <img> as its chain of elements, from <html> down to itself."""

    def __init__(self, html: str) -> None:
        super().__init__()
        self._open: list[Element] = []
        self.chains: list[list[Element]] = []
        self.feed(html)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        element = (tag, {name: value or "" for name, value in attrs})
        if tag == "img":
            self.chains.append([*self._open, element])
        if tag not in VOID:
            self._open.append(element)

    def handle_endtag(self, tag: str) -> None:
        assert self._open.pop()[0] == tag


def _rules(css: str, media: str = "") -> Iterator[tuple[str, str, str]]:
    """(media query, one selector, declarations), in the order of the file."""
    for rule in RULE.finditer(re.sub(r"/\*.*?\*/", "", css, flags=re.DOTALL)):
        if rule["body"] is not None:
            yield from _rules(rule["body"], rule["media"].replace(" ", ""))
        elif not rule["selectors"].strip().startswith("@"):
            for selector in rule["selectors"].split(","):
                yield media, selector.strip(), rule["declarations"]


def _applies(media: str, system: str, width: int) -> bool:
    if found := re.fullmatch(r"\(max-width:(\d+)px\)", media):
        return width <= int(found[1])
    return media in ("", f"(prefers-color-scheme:{system})")


def _is(compound: str, element: Element, root: bool) -> bool:
    tag, attributes = element
    pseudos = []
    for token in TOKEN.finditer(compound):
        if token["type"] and token["type"] not in ("*", tag):
            return False
        if token["cls"] and token["cls"] not in attributes.get("class", "").split():
            return False
        if token["id"] and token["id"] != attributes.get("id"):
            return False
        if token["attr"] and (
            token["attr"] not in attributes
            or token["value"] not in (None, attributes[token["attr"]])
        ):
            return False
        if token["negated"] and _is(token["negated"], element, root):
            return False
        if token["pseudo"] == ":root" and not root:
            return False
        if token["pseudo"] and token["pseudo"] != ":root":
            pseudos.append(token["pseudo"])
    if not set(pseudos) <= STATES:
        raise NotImplementedError(compound)
    return not pseudos  # a page at rest: nothing is hovered, focused or disabled


def _matches(selector: str, chain: list[Element]) -> bool:
    *ancestors, subject = re.split(r"[\s>+~]+", selector)
    if not _is(subject, chain[-1], len(chain) == 1):
        return False
    if re.search(r"[>+~]", selector):
        raise NotImplementedError(selector)
    above = len(chain) - 1
    for compound in reversed(ancestors):
        above -= 1
        while above >= 0 and not _is(compound, chain[above], above == 0):
            above -= 1
        if above < 0:
            return False
    return True


def _specificity(selector: str) -> tuple[int, int, int]:
    ids = classes = types = 0
    for token in TOKEN.finditer(selector.replace(":not(", " ").replace(")", "")):
        ids += token["id"] is not None
        classes += any(token[kind] for kind in ("cls", "attr")) or token["pseudo"] == ":root"
        types += token["type"] not in (None, "*")
    return ids, classes, types


def _display(css: str, chain: list[Element], system: str, width: int) -> str:
    best, shown = (0, 0, 0), "inline"
    for media, selector, declarations in _rules(css):
        found = re.findall(r"(?:^|;)\s*display\s*:\s*([\w-]+)", declarations)
        if found and _applies(media, system, width) and _matches(selector, chain):
            specificity = _specificity(selector)
            if specificity >= best:  # on a tie the later rule wins
                best, shown = specificity, found[-1]
    return shown


def _shown(html: str, css: str, theme: str | None, system: str, width: int = 1440) -> list[str]:
    """The classes of the logos a visitor sees."""
    found = []
    for chain in _Images(html).chains:
        root = ("html", {"data-theme": theme} if theme else {})
        if _display(css, [root, *chain[1:]], system, width) != "none":
            found.append(chain[-1][1]["class"])
    return found


def _css() -> str:
    """Both stylesheets, in the order the pages load them."""
    folder = STATIC_ROOT / "css"
    css = "\n".join((folder / name).read_text("utf-8") for name in ("tokens.css", "console.css"))
    assert "!important" not in css  # this file does not model it
    return css


@pytest.fixture(scope="module")
def app() -> ConsoleApp:
    return console()


@pytest.mark.parametrize("width", [1440, 1024, 768, 390])
@pytest.mark.parametrize(("theme", "system", "logo"), THEMES)
@pytest.mark.parametrize("path", ["sign-in", "no-such-page"])
@pytest.mark.parametrize("language", LANGUAGES)
def test_one_logo_per_theme(
    app: ConsoleApp, language: str, path: str, theme: str | None, system: str, logo: str, width: int
) -> None:
    html = call(app, "GET", f"/{language}/{path}").text
    assert html.index("/tokens.css") < html.index("/console.css")
    assert _shown(html, _css(), theme, system, width) == [logo]


def test_positive_control_the_first_stylesheet_showed_both(app: ConsoleApp) -> None:
    """The rules of 96cd3f8: wrong in the header in light, right everywhere else."""
    old = _css().replace(".app img.logo-", ".logo-")
    assert old != _css()
    header = call(app, "GET", "/es/no-such-page").text
    sign_in = call(app, "GET", "/es/sign-in").text
    both = ["logo-light", "logo-dark"]
    assert [_shown(header, old, theme, system) for theme, system, _ in THEMES] == [
        *(both, both, ["logo-dark"], ["logo-dark"], both, ["logo-dark"]),
    ]
    assert [_shown(sign_in, old, theme, system) for theme, system, _ in THEMES] == [
        [logo] for _, _, logo in THEMES
    ]


def test_every_template_has_the_logos_in_pairs() -> None:
    found = 0
    for path in sorted(TEMPLATES_ROOT.rglob("*.html")):
        source = path.read_text(encoding="utf-8")
        images = re.findall(r"<img\b[^>]*>", re.sub(r"\{\{.*?\}\}", "", source))
        classes = [re.findall(r'class="([^"]*)"', image) for image in images]
        assert classes == [["logo-light"], ["logo-dark"]] * (len(images) // 2), path.name
        found += len(images)
    assert found == 4  # the sign-in page and the header

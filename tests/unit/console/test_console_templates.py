"""Every template is inert markup around escaped catalogue text (TASK-039; ADR-004 §9, §11).

The scan works on the template sources, so a branch no page renders yet is covered too:
- the parsed Jinja tree: no `safe`, no `autoescape` block, only allowed filters, and no
  string literal that a user would read;
- the markup with every expression replaced by a placeholder: no `<script>` or `<style>`,
  no `style` or `on*` attribute, every attribute value quoted, and no literal visible text
  (text nodes, `title`, `alt`, `aria-label`, `placeholder`).

A positive control feeds each forbidden construct to the scanner. The rendered pages are
checked as well.
"""

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
from jinja2 import Environment, StrictUndefined, UndefinedError, nodes

from agentguard.console.app import ConsoleApp
from agentguard.console.pages import TEMPLATES_ROOT
from agentguard.console.static_files import STATIC_ROOT
from tests.unit.console.support import HOST, LANGUAGES, ORIGIN, call, console, post_form

CONSOLE_ROOT = TEMPLATES_ROOT.parent
TEMPLATES = sorted(TEMPLATES_ROOT.rglob("*"))
ALLOWED_FILTERS = {"join"}
# Literals inside `{{ }}`: attribute values and the title's separator, never a sentence.
ALLOWED_LITERALS = {"true", "false", " · "}
VISIBLE_ATTRIBUTES = {"title", "alt", "aria-label", "aria-description", "placeholder", "label"}
HOLE = "\x00"  # what an expression becomes


class _Markup(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.found: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in ("script", "style"):
            self.found.append(f"<{tag}>")
        for name, value in attrs:
            if name == "style" or name.startswith("on"):
                self.found.append(f"{name}=")
            if name in VISIBLE_ATTRIBUTES and (value or "").strip(f"{HOLE} "):
                self.found.append(f"literal {name}")
        source = self.get_starttag_text() or ""
        without_values = re.sub(r"=\s*(\"[^\"]*\"|'[^']*')", "", source)
        if "=" in without_values:
            self.found.append("unquoted attribute")

    def handle_data(self, data: str) -> None:
        if data.replace(HOLE, "").strip():
            self.found.append("literal text")

    def handle_entityref(self, name: str) -> None:
        self.found.append(f"literal text &{name};")

    def handle_charref(self, name: str) -> None:
        self.found.append(f"literal text &#{name};")


def _tree_violations(source: str) -> list[str]:
    tree = Environment(autoescape=True, undefined=StrictUndefined).parse(source)
    found = []
    if next(tree.find_all((nodes.EvalContextModifier, nodes.ScopedEvalContextModifier)), None):
        found.append("autoescape")
    found += [f"filter {f.name}" for f in tree.find_all(nodes.Filter)]
    found = [item for item in found if item.removeprefix("filter ") not in ALLOWED_FILTERS]
    found += [f"name {n.name}" for n in tree.find_all(nodes.Name) if n.name == "Markup"]
    for output in tree.find_all(nodes.Output):
        asset_names = {
            id(argument)
            for called in output.find_all(nodes.Call)
            if isinstance(called.node, nodes.Name) and called.node.name == "static"
            for argument in called.args
        }
        for constant in output.find_all(nodes.Const):
            if isinstance(constant.value, str) and id(constant) not in asset_names:
                compared = next(output.find_all(nodes.Compare), None) is not None
                if constant.value not in ALLOWED_LITERALS and not compared:
                    found.append("literal in an expression")
    return found


# The one script (TASK-044): the console's own file, by digest, deferred, in `shell.html`.
THE_SCRIPT = "<script src=\"{{ static('console.js') }}\" defer></script>"


def violations(source: str) -> list[str]:
    found = _tree_violations(source)
    markup = re.sub(r"\{#.*?#\}", "", source, flags=re.DOTALL)
    markup = markup.replace(THE_SCRIPT, "")
    markup = re.sub(r"\{\{.*?\}\}", HOLE, markup, flags=re.DOTALL)
    markup = re.sub(r"\{%.*?%\}", "", markup, flags=re.DOTALL)
    parser = _Markup()
    parser.feed(markup)
    parser.close()
    return found + parser.found


def test_the_scan_covers_the_templates() -> None:
    names = {path.name for path in TEMPLATES}
    assert names >= {"base.html", "shell.html", "sign_in.html", "error.html", "_preferences.html"}
    assert names >= {"auth.html", "home.html", "password.html", "_account.html", "_csrf.html"}
    assert {path.suffix for path in TEMPLATES} == {".html"}


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda path: path.name)
def test_a_template_has_no_violation(path: Path) -> None:
    assert violations(path.read_text(encoding="utf-8")) == []


_BAD = {
    "safe": "<p>{{ t.x | safe }}</p>",
    "another filter": "<p>{{ t.x | tojson }}</p>",
    "autoescape": "{% autoescape false %}{{ t.x }}{% endautoescape %}",
    "Markup": "<p>{{ Markup(t.x) }}</p>",
    "inline script": "<script>1</script>",
    "script file": '<script src="/static/a/b.js"></script>',
    "inline style": "<style>p{color:red}</style>",
    "style attribute": '<p style="color:red">{{ t.x }}</p>',
    "handler": '<p onclick="{{ t.x }}">{{ t.x }}</p>',
    "handler in capitals": '<p ONCLICK="{{ t.x }}">{{ t.x }}</p>',
    "unquoted": "<a href={{ t.x }}>{{ t.x }}</a>",
    "unquoted constant": "<input type=text>",
    "text": "<p>Hello {{ t.x }}</p>",
    "entity": "<p>&copy;</p>",
    "alt": '<img src="{{ t.x }}" alt="Logo">',
    "aria-label": '<nav aria-label="Main {{ t.x }}"></nav>',
    "text in an expression": '<p>{{ "Hello" }}</p>',
    "text in a hidden branch": "{% if x %}<p>Hello</p>{% endif %}",
}


@pytest.mark.parametrize("name", sorted(_BAD))
def test_positive_control_the_scanner_catches(name: str) -> None:
    assert violations(_BAD[name]) != []


@pytest.mark.parametrize(
    "variant",
    [
        "<script src=\"{{ static('console.js') }}\"></script>",  # not deferred
        "<script src=\"{{ static('other.js') }}\" defer></script>",
        "<script src=\"{{ static('console.js') }}\" defer>alert(1)</script>",
        '<script src="{{ x }}" defer></script>',
        "<script defer src=\"{{ static('console.js') }}\"></script>",
    ],
)
def test_positive_control_only_the_one_script_tag_passes(variant: str) -> None:
    assert violations(variant) != []
    assert violations(THE_SCRIPT) == []


def test_only_the_shell_has_the_script() -> None:
    """Every page with the console's header loads it; the sign-in page needs nothing of it."""
    found = {path.name for path in TEMPLATES if "<script" in path.read_text(encoding="utf-8")}
    assert found == {"shell.html"}
    assert (TEMPLATES_ROOT / "shell.html").read_text(encoding="utf-8").count(THE_SCRIPT) == 1


def test_negative_control_a_clean_template_passes() -> None:
    clean = '{# a note #}<a href="{{ x }}"{% if y %} aria-current="true"{% endif %}>{{ t.x }}</a>'
    assert violations(clean) == []


def test_the_python_code_never_marks_text_as_safe() -> None:
    for path in sorted(CONSOLE_ROOT.rglob("*.py")):
        code = path.read_text(encoding="utf-8")
        assert not re.search(r"\bMarkup\b|markupsafe|autoescape=(?!True)", code), path.name


def test_a_missing_variable_is_an_error_and_text_is_escaped() -> None:
    environment = console().pages._environment
    with pytest.raises(UndefinedError):
        environment.from_string("{{ missing }}").render()
    rendered = environment.from_string("{{ x }}").render(x="<b>\"'&")
    assert rendered == "&lt;b&gt;&#34;&#39;&amp;"


# --- the rendered pages -------------------------------------------------------------------


@pytest.fixture(scope="module")
def app() -> ConsoleApp:
    return console()


class _Page(HTMLParser):
    def __init__(self, html: str) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.feed(html)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, dict(attrs)))

    def all(self, tag: str) -> list[dict[str, str | None]]:
        return [attributes for found, attributes in self.tags if found == tag]


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("path", ["sign-in", "no-such-page"])
def test_a_page_is_self_contained(app: ConsoleApp, language: str, path: str) -> None:
    html = call(app, "GET", f"/{language}/{path}").text
    page = _Page(html)
    assert html.startswith("<!doctype html>")
    assert page.all("html") == [{"lang": language}]
    assert len(page.all("h1")) == len(page.all("main")) == len(page.all("title")) == 1
    assert page.all("style") == []
    # The console's own script only, on the pages with its header (TASK-044).
    scripts = page.all("script")
    if path == "sign-in":
        assert scripts == []
    else:
        assert scripts == [{"src": app.static_files.url("console.js"), "defer": None}]
    assert "localStorage" not in html
    for _, attributes in page.tags:
        for name in ("href", "src", "action"):
            url = attributes.get(name)
            if url is None or url == "#content":
                continue
            assert re.fullmatch(r"/(es|en|static)/[A-Za-z0-9._/-]+", url), url
            if url.startswith("/static/"):
                assert call(app, "GET", url).status == 200, url
    # The skip link is the first link and its target exists.
    assert page.all("a")[0]["href"] == "#content"
    assert page.all("main")[0]["id"] == "content"


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_sign_in_page(app: ConsoleApp, language: str) -> None:
    answer = call(app, "GET", f"/{language}/sign-in")
    page = _Page(answer.text)
    theme, sign_in = page.all("form")
    assert (theme["method"], theme["action"]) == ("post", f"/{language}/theme")
    assert (sign_in["method"], sign_in["action"]) == ("post", f"/{language}/sign-in")
    theme_next, *inputs = page.all("input")
    assert (theme_next["name"], theme_next["value"]) == ("next", f"/{language}/sign-in")
    fields = {f["name"]: f for f in inputs}
    assert len(inputs) == 3 and set(fields) == {"next", "login", "password"}
    assert fields["next"]["value"] == f"/{language}/"  # the home page
    assert not {"value"} & (fields["login"].keys() | fields["password"].keys())
    assert fields["login"]["autocomplete"] == "username"
    assert fields["password"]["autocomplete"] == "current-password"
    assert fields["password"]["type"] == "password"
    assert {label["for"] for label in page.all("label")} == {
        fields["login"]["id"],
        fields["password"]["id"],
    }
    links = [link for link in page.all("a") if "hreflang" in link]
    assert [(link["href"], link.get("aria-current")) for link in links] == [
        ("/es/sign-in", "true" if language == "es" else None),
        ("/en/sign-in", "true" if language == "en" else None),
    ]
    themes = [button for button in page.all("button") if button.get("name") == "theme"]
    assert [button["value"] for button in themes] == ["system", "light", "dark"]
    pill = {"es": "DEMO · DATOS SINTÉTICOS", "en": "DEMO · SYNTHETIC DATA"}[language]
    assert pill in answer.text
    # Both themes' logos are there; the CSS shows one.
    assert {image["class"] for image in page.all("img")} == {"logo-light", "logo-dark"}


def _words(text: str) -> list[str]:
    """The words axe compares: without what is in brackets, which it ignores."""
    return re.findall(r"\w+", re.sub(r"\([^()]*\)", "", text).lower())


def _names_its_text(text: str, name: str) -> bool:
    seen, spoken = _words(text), _words(name)
    return any(spoken[i : i + len(seen)] == seen for i in range(len(spoken) - len(seen) + 1))


@pytest.mark.parametrize("language", LANGUAGES)
@pytest.mark.parametrize("path", ["sign-in", "no-such-page"])
def test_an_accessible_name_contains_the_visible_text(
    app: ConsoleApp, language: str, path: str
) -> None:
    """WCAG 2.5.3, axe's `label-content-name-mismatch`: whole words, not "es" in "Español"."""
    html = call(app, "GET", f"/{language}/{path}").text
    checked = []
    for match in re.finditer(r"<(a|button)\b([^>]*)>(.*?)</\1>", html, re.DOTALL):
        label = re.search(r'aria-label="([^"]*)"', match[2])
        text = re.sub(r"<[^>]*>", "", match[3]).strip()
        if label and text:
            assert _names_its_text(text, label[1]), (text, label[1])
            checked.append((text, label[1]))
    assert checked == [("ES", "ES · Español"), ("EN", "EN · English")]


def test_positive_control_a_name_without_the_visible_text() -> None:
    assert not _names_its_text("ES", "Español")  # the first version of the language links
    assert not _names_its_text("ES", "Español (ES)")


# --- the static files ---------------------------------------------------------------------


def test_every_url_of_the_css_is_served(app: ConsoleApp) -> None:
    css = (STATIC_ROOT / "css" / "console.css").read_text(encoding="utf-8")
    urls = re.findall(r"url\(([^)]*)\)", css)
    assert len(urls) == 6
    served = set()
    for quoted in urls:
        match = re.fullmatch(r'"\.\./([0-9a-f]{16})/([a-z0-9-]+\.woff2)"', quoted)
        assert match is not None, quoted
        answer = call(app, "GET", f"/static/{match[1]}/{match[2]}")
        assert (answer.status, answer.one("content-type")) == (200, "font/woff2"), quoted
        served.add(match[2])
    assert served == {name for name in app.static_files.names if name.endswith(".woff2")}


def test_the_css_asks_for_nothing_else() -> None:
    for name in ("tokens.css", "console.css"):
        css = (STATIC_ROOT / "css" / name).read_text(encoding="utf-8")
        assert "@import" not in css and "http" not in css and "expression(" not in css
        assert name != "tokens.css" or "url(" not in css


SCRIPT = STATIC_ROOT / "js" / "console.js"


def _code(source: str) -> str:
    """The script without its comments, which may name what it does not do."""
    without_blocks = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return "\n".join(line.split("//", 1)[0] for line in without_blocks.splitlines())


def test_the_one_script_does_only_its_two_jobs() -> None:
    """TASK-044: no markup written, no network, no storage, no code from strings, no inline
    handler, no framework. Its only effects: the decision button and the session notice."""
    assert sorted(path.name for path in (STATIC_ROOT / "js").iterdir()) == ["console.js"]
    code = _code(SCRIPT.read_text(encoding="utf-8"))
    for forbidden in (
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "Function(",
        "setInterval",
        "fetch(",
        "XMLHttpRequest",
        "WebSocket",
        "EventSource",
        "sendBeacon",
        "localStorage",
        "sessionStorage",
        "indexedDB",
        "document.cookie",
        "import(",
        "import ",
        "require(",
        "http",
        ".submit(",
        "location",
        "postMessage",
        "onclick",
        'setAttribute("on',
    ):
        assert forbidden not in code, forbidden
    # A timer only with a function, never with a string of code.
    assert re.findall(r"setTimeout\(\s*([^,\s]+)", code) == ["function"]
    assert set(re.findall(r'querySelector(?:All)?\("([^"]*)"\)', code)) == {
        "form[data-decision]",
        "button[type=submit]",
    }
    assert re.findall(r'getElementById\("([^"]*)"\)', code) == ["session-notice"]


def test_the_script_is_served_as_a_script(app: ConsoleApp) -> None:
    url = app.static_files.url("console.js")
    answer = call(app, "GET", url)
    assert answer.status == 200
    assert answer.one("content-type") == "text/javascript; charset=utf-8"
    assert answer.body == SCRIPT.read_bytes()


def test_positive_control_the_script_scanner_sees_code_but_not_comments() -> None:
    assert "innerHTML" not in _code("// innerHTML is never used\nvar a = 1;")
    assert "innerHTML" in _code("el.innerHTML = x; // no")
    assert "fetch(" not in _code("/* fetch(url) */ var b;")


def test_the_design_tokens_are_the_approved_file() -> None:
    approved = CONSOLE_ROOT.parents[2] / "docs/design/v0.2/tokens.css"
    assert (STATIC_ROOT / "css" / "tokens.css").read_bytes() == approved.read_bytes()


def test_a_static_file_needs_its_own_digest_and_name(app: ConsoleApp) -> None:
    url = app.static_files.url("favicon-32.png")
    _, _, digest, name = url.split("/")
    answer = call(app, "GET", url)
    assert answer.one("content-type") == "image/png"
    assert answer.body == (STATIC_ROOT / "brand" / name).read_bytes()
    _, _, other_digest, _ = app.static_files.url("tokens.css").split("/")
    for target in (
        f"/static/{other_digest}/{name}",
        f"/static/{'0' * 16}/{name}",
        f"/static/{digest.upper()}/{name}",
        f"/static/{digest[:-1]}/{name}",
        f"/static/{digest}/favicon-33.png",
        f"/static/{digest}/brand/{name}",
        f"/static/{digest}/..%2F..%2Fapp.py",
        f"/static/{digest}/%2e%2e",
        f"/static/{digest}/FONTS.md",  # kept beside the fonts, not served
        f"/static/{digest}/LICENSE-ibm-plex-sans.txt",
        f"/static/{digest}/",
        f"/static/{name}",
    ):
        missing = call(app, "GET", target)
        assert missing.status == 404, target
        assert missing.one("content-type") == "text/html; charset=utf-8"


def test_the_theme_form_works_from_the_page_itself(app: ConsoleApp) -> None:
    """What a browser without JavaScript does: press a button of the rendered form."""
    page = _Page(call(app, "GET", "/es/sign-in").text)
    form = page.all("form")[0]
    action, hidden = form["action"], page.all("input")[0]
    assert action is not None and hidden["value"] is not None
    answer = post_form(app, action, [("next", hidden["value"]), ("theme", "dark")])
    assert (answer.status, answer.one("location")) == (303, "/es/sign-in")
    cookie = answer.one("set-cookie").split(";")[0]
    again = call(app, "GET", answer.one("location"), [("cookie", cookie), ("origin", ORIGIN)])
    assert 'data-theme="dark"' in again.text
    assert HOST not in again.text

"""TASK-034: the Spanish README and the "How it was built" sections.

- `README.es.md` exists, and both READMEs carry the language switch under the title;
- the Spanish file has the English file's `##` sections, in the same order, through an
  explicit heading map (one Spanish heading per English heading);
- every fenced code block of `README.md` appears byte-identical in `README.es.md`, in
  the same order (commands are never translated);
- the Spanish file links to the same relative targets as the English one (each target
  resolving is checked by `test_readme_links.py`, which lists `README.es.md`), and says
  once that the linked documentation is in English;
- both files have the "How it was built" section, last, naming Claude, Claude Code and
  linking `CLAUDE.md`, `docs/ROADMAP.md` and `docs/audits/`.

Files are read when a test runs, never at import.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EN, ES = "README.md", "README.es.md"
SWITCH = {
    EN: "**English** · [Español](README.es.md)",
    ES: "[English](README.md) · **Español**",
}
HEADINGS = {
    "Why it matters": "Por qué importa",
    "What it guarantees, and the limits": "Qué garantiza, y sus límites",
    "Quickstart (dev stack, about 5 minutes)": (
        "Inicio rápido (entorno de desarrollo, unos 5 minutos)"
    ),
    "See the agent try to cheat": "Mira cómo el agente intenta hacer trampa",
    "Project status": "Estado del proyecto",
    "Development": "Desarrollo",
    "How it was built": "Cómo se ha construido",
}
BUILT = {EN: "How it was built", ES: "Cómo se ha construido"}
NOTE_ES = "La documentación técnica enlazada está en inglés."
_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
_FENCE = re.compile(r"(?ms)^```[^\n]*\n.*?^```$")


def _text(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def _headings(name: str) -> list[str]:
    return re.findall(r"(?m)^## (.+)$", _text(name))


def _section(name: str, heading: str) -> str:
    return _text(name).split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]


def _relative_links(text: str) -> set[str]:
    return {
        target
        for target in _LINK.findall(text)
        if not re.match(r"[a-z][a-z0-9+.-]*:", target) and not target.startswith("#")
    }


def test_the_spanish_readme_exists() -> None:
    assert (ROOT / ES).is_file()


def test_both_readmes_carry_the_language_switch_under_the_title() -> None:
    for name, switch in SWITCH.items():
        lines = _text(name).splitlines()
        assert lines[0] == "# AgentGuard", name
        assert lines[1] == "", name
        assert lines[2] == switch, name
        assert _text(name).count(switch) == 1, name


def test_the_spanish_sections_map_one_to_one_in_order() -> None:
    english, spanish = _headings(EN), _headings(ES)
    assert len(spanish) == len(english)
    assert set(english) == set(HEADINGS), "update HEADINGS with README.md"
    assert [HEADINGS[h] for h in english] == spanish
    assert len(set(HEADINGS.values())) == len(HEADINGS)


def test_every_english_code_block_is_byte_identical_in_spanish() -> None:
    english, spanish = _FENCE.findall(_text(EN)), _FENCE.findall(_text(ES))
    assert len(english) >= 3
    assert spanish == english


def test_the_spanish_links_have_the_english_targets() -> None:
    switch = {EN, ES}  # each file links the other through its language switch
    assert _relative_links(_text(ES)) - switch == _relative_links(_text(EN)) - switch
    assert EN in _relative_links(_text(ES)) and ES in _relative_links(_text(EN))


def test_the_spanish_readme_says_the_linked_docs_are_in_english() -> None:
    text = _text(ES)
    assert text.count(NOTE_ES) == 1
    assert text.index(NOTE_ES) < text.index("\n## ")


def test_how_it_was_built_is_the_last_section_of_both() -> None:
    for name, heading in BUILT.items():
        assert _headings(name)[-1] == heading, name
        section = _section(name, heading)
        assert "Claude Code" in section, name
        assert re.search(r"\bClaude\b(?! Code)", section), name
        assert "Miquel Moreno" in section, name
        assert {"CLAUDE.md", "docs/ROADMAP.md", "docs/audits/"} <= _relative_links(section), name
        lines = [line for line in section.strip().splitlines() if line.strip()]
        assert 8 <= len(lines) <= 15, (name, len(lines))

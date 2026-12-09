"""A strict reader for the YAML subset the Compose files use (TASK-020, U3 and U6).

PyYAML is not a dependency of this project (dependencies change only via `pyproject.toml`
and `uv lock`), so the unit tests read `compose.yaml` and `compose.demo.yaml` with this
reader. It accepts only what those files use and raises `YamlSubsetError` on anything
else, so a construct it does not understand can never be misread silently:

- block mappings (`key: value`, `key:` + an indented block), duplicate keys rejected;
- block sequences of scalars (`- item`), indented under their key or at its indentation;
- flow sequences of scalars (`[a, "b c"]`) and the empty flow mapping (`{}`);
- plain, double-quoted and single-quoted scalars; plain `true`/`false`, `null`/`~` and
  integers are typed, every other plain scalar is a string;
- anchors (`&name`) on a scalar or a block, aliases (`*name`);
- full-line comments and ` #` comments after a value.

Not supported (raises): merge keys (`<<`), block scalars (`|`, `>`), non-empty flow
mappings, mappings inside sequences, multi-document streams, tabs in indentation.
"""

import re
from dataclasses import dataclass
from typing import Any


class YamlSubsetError(ValueError):
    """The text uses a construct outside the supported subset."""


@dataclass(frozen=True, slots=True)
class _Line:
    number: int
    indent: int
    content: str


_INT = re.compile(r"[-+]?[0-9]+")
_ANCHOR = re.compile(r"[A-Za-z0-9_-]+")


def _strip_comment(text: str) -> str:
    """`text` without a trailing ` # comment` (outside quotes)."""
    quote: str | None = None
    for index, char in enumerate(text):
        if quote is not None:
            if char == quote:
                quote = None
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or text[index - 1] in " \t"):
            return text[:index].rstrip()
    if quote is not None:
        raise YamlSubsetError("unterminated quoted scalar")
    return text


def _lines(text: str) -> list[_Line]:
    found: list[_Line] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped == "---" or stripped.startswith("--- "):
            raise YamlSubsetError(f"line {number}: document markers are not supported")
        leading = raw[: len(raw) - len(raw.lstrip())]
        if "\t" in leading:
            raise YamlSubsetError(f"line {number}: tab in indentation")
        found.append(_Line(number, len(leading), _strip_comment(raw.strip())))
    return found


def _split_key(content: str) -> tuple[str, str] | None:
    """(key, rest) when `content` is a mapping entry, else None."""
    quote: str | None = None
    depth = 0
    for index, char in enumerate(content):
        if quote is not None:
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        elif char == ":" and depth == 0:
            after = content[index + 1 : index + 2]
            if after in ("", " "):
                return content[:index].strip(), content[index + 1 :].strip()
    return None


def _quoted(text: str, line: int) -> str:
    quote = text[0]
    if len(text) < 2 or text[-1] != quote:
        raise YamlSubsetError(f"line {line}: a quoted scalar must be the whole value")
    body = text[1:-1]
    if quote == "'":
        if "'" in body.replace("''", ""):
            raise YamlSubsetError(f"line {line}: stray single quote")
        return body.replace("''", "'")
    if '"' in body.replace('\\"', ""):
        raise YamlSubsetError(f"line {line}: stray double quote")
    if "\\" in body.replace('\\"', "").replace("\\\\", ""):
        raise YamlSubsetError(f"line {line}: unsupported escape")
    return body.replace('\\"', '"').replace("\\\\", "\\")


def _plain(text: str, line: int) -> object:
    if text[:1] in ("|", ">", "!", "%", "@", "`"):
        raise YamlSubsetError(f"line {line}: unsupported scalar")
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if text in ("null", "Null", "NULL", "~"):
        return None
    if _INT.fullmatch(text):
        return int(text)
    return text


def _scalar(text: str, line: int) -> object:
    if text[:1] in ("'", '"'):
        return _quoted(text, line)
    return _plain(text, line)


def _flow_items(body: str, line: int) -> list[object]:
    items: list[str] = []
    current: list[str] = []
    quote: str | None = None
    for char in body:
        if quote is not None:
            current.append(char)
            if char == quote:
                quote = None
            continue
        if char in "\"'":
            quote = char
            current.append(char)
        elif char in "[]{}":
            raise YamlSubsetError(f"line {line}: nested flow collections are not supported")
        elif char == ",":
            items.append("".join(current).strip())
            current = []
        else:
            current.append(char)
    tail = "".join(current).strip()
    if tail:
        items.append(tail)
    if any(not item for item in items):
        raise YamlSubsetError(f"line {line}: empty flow sequence item")
    return [_scalar(item, line) for item in items]


class _Parser:
    def __init__(self, lines: list[_Line]) -> None:
        self.lines = lines
        self.position = 0
        self.anchors: dict[str, object] = {}

    def _peek(self) -> _Line | None:
        return self.lines[self.position] if self.position < len(self.lines) else None

    @staticmethod
    def _is_item(line: _Line) -> bool:
        return line.content == "-" or line.content.startswith("- ")

    def _inline(self, text: str, line: int) -> object:
        if text.startswith("&"):
            raise YamlSubsetError(f"line {line}: an anchor must precede the whole value")
        if text.startswith("*"):
            name = text[1:]
            if name not in self.anchors:
                raise YamlSubsetError(f"line {line}: unknown alias")
            return self.anchors[name]
        if text.startswith("["):
            if not text.endswith("]"):
                raise YamlSubsetError(f"line {line}: unterminated flow sequence")
            return _flow_items(text[1:-1], line)
        if text.startswith("{"):
            if text != "{}":
                raise YamlSubsetError(f"line {line}: only the empty flow mapping is supported")
            return {}
        return _scalar(text, line)

    def _value(self, rest: str, line: _Line) -> object:
        anchor: str | None = None
        if rest.startswith("&"):
            name, _, rest = rest[1:].partition(" ")
            if not _ANCHOR.fullmatch(name):
                raise YamlSubsetError(f"line {line.number}: invalid anchor")
            anchor, rest = name, rest.strip()
        if rest:
            value = self._inline(rest, line.number)
        else:
            following = self._peek()
            if following is not None and following.indent > line.indent:
                value = self.block(following.indent)
            elif (
                following is not None
                and following.indent == line.indent
                and self._is_item(following)
            ):
                value = self._sequence(line.indent)
            else:
                value = None
        if anchor is not None:
            self.anchors[anchor] = value
        return value

    def block(self, indent: int) -> object:
        first = self._peek()
        if first is None:
            return None
        if self._is_item(first):
            return self._sequence(indent)
        return self._mapping(indent)

    def _mapping(self, indent: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        while (line := self._peek()) is not None and line.indent >= indent:
            if line.indent > indent:
                raise YamlSubsetError(f"line {line.number}: unexpected indentation")
            if self._is_item(line):
                raise YamlSubsetError(f"line {line.number}: a sequence item inside a mapping")
            entry = _split_key(line.content)
            if entry is None:
                raise YamlSubsetError(f"line {line.number}: not a mapping entry")
            raw_key, rest = entry
            key = _scalar(raw_key, line.number)
            if not isinstance(key, str) or key == "<<":
                raise YamlSubsetError(f"line {line.number}: unsupported key")
            if key in result:
                raise YamlSubsetError(f"line {line.number}: duplicate key")
            self.position += 1
            result[key] = self._value(rest, line)
        return result

    def _sequence(self, indent: int) -> list[object]:
        result: list[object] = []
        while (line := self._peek()) is not None and line.indent == indent and self._is_item(line):
            item = line.content[1:].strip()
            self.position += 1
            if not item:
                raise YamlSubsetError(f"line {line.number}: nested blocks in sequences")
            if _split_key(item) is not None:
                raise YamlSubsetError(f"line {line.number}: mappings in sequences")
            result.append(self._inline(item, line.number))
        if (line := self._peek()) is not None and line.indent > indent:
            raise YamlSubsetError(f"line {line.number}: unexpected indentation")
        return result


def load(text: str) -> Any:
    """The value of the YAML document `text` (a mapping for a Compose file)."""
    lines = _lines(text)
    if not lines:
        return None
    if lines[0].indent != 0:
        raise YamlSubsetError(f"line {lines[0].number}: the document must start at column 0")
    parser = _Parser(lines)
    value = parser.block(0)
    if parser.position != len(lines):
        raise YamlSubsetError(f"line {lines[parser.position].number}: unparsed content")
    return value

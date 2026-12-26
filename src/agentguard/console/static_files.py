"""The console's static files, addressed by digest (ADR-004 §9; Amendment 1, DR-13).

`/static/{digest}/{name}`: the digest is the first 16 hex characters of the SHA-256 of the
file's bytes, computed once at start-up, so a URL names one exact content and can be cached
for ever. Only the files found in `css/`, `fonts/` and `brand/` with a known type are
served; notes and licences kept beside them are not. Nothing is read from disk after
start-up, and no path from a request ever reaches the file system.

Since TASK-044 also `js/`: the console's one script, `console.js` (CSP `script-src 'self'`).
"""

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

STATIC_ROOT: Final = Path(__file__).resolve().parent / "static"
DIGEST_LENGTH: Final = 16
_FOLDERS: Final = ("css", "fonts", "brand", "js")
_MEDIA_TYPES: Final[Mapping[str, str]] = {
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".woff2": "font/woff2",
    ".png": "image/png",
    ".ico": "image/x-icon",
}


@dataclass(frozen=True)
class Asset:
    name: str
    digest: str
    media_type: str
    content: bytes

    @property
    def url(self) -> str:
        return f"/static/{self.digest}/{self.name}"


class StaticFiles:
    def __init__(self, assets: Mapping[str, Asset]) -> None:
        self._assets = dict(assets)

    @classmethod
    def load(cls, root: Path = STATIC_ROOT) -> "StaticFiles":
        assets: dict[str, Asset] = {}
        for folder in _FOLDERS:
            for path in sorted((root / folder).iterdir()):
                media_type = _MEDIA_TYPES.get(path.suffix)
                if media_type is None:
                    continue
                if path.name in assets:  # the URL has no folder
                    raise ValueError("two static files with the same name")
                content = path.read_bytes()
                digest = hashlib.sha256(content).hexdigest()[:DIGEST_LENGTH]
                assets[path.name] = Asset(path.name, digest, media_type, content)
        return cls(assets)

    @property
    def names(self) -> frozenset[str]:
        return frozenset(self._assets)

    def get(self, digest: str, name: str) -> Asset | None:
        asset = self._assets.get(name)
        return asset if asset is not None and asset.digest == digest else None

    def url(self, name: str) -> str:
        """The URL of a file, for the templates. KeyError if there is no such file."""
        return self._assets[name].url

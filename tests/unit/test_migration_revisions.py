"""DB-free checks of the Alembic revision ids and chain, over every migration file.

Regression for the TASK-015 owner run: migration 0011's first revision id had 33
characters and did not fit `alembic_version.version_num`, which Alembic creates as
`varchar(32)`, so `alembic upgrade head` failed with StringDataRightTruncation while
stamping the version, after the migration itself had run. It is now
`0011_policy_lifecycle`; file names may be longer than 32 characters.
"""

import functools
import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

_VERSIONS = Path(__file__).resolve().parents[2] / "migrations/versions"
# Length of `alembic_version.version_num` as Alembic creates it.
VERSION_NUM_MAX_LENGTH = 32

_FILES = sorted(_VERSIONS.glob("[0-9][0-9][0-9][0-9]_*.py"))


def _load(path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(f"migration_rev_{path.stem}", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_NAMES = sorted(path.name for path in _FILES)


@functools.cache
def _migrations() -> dict[str, ModuleType]:
    """Every migration module by file name, loaded on first use (never at import)."""
    return {path.name: _load(path) for path in _FILES}


def _down_revisions(module: ModuleType) -> tuple[str, ...]:
    down = module.down_revision
    if down is None:
        return ()
    if isinstance(down, str):
        return (down,)
    return tuple(down)


def test_every_migration_file_is_found() -> None:
    assert len(_migrations()) >= 11
    assert all(isinstance(m.revision, str) and m.revision for m in _migrations().values())


@pytest.mark.parametrize("name", _NAMES)
def test_revision_id_fits_alembic_version_num(name: str) -> None:
    revision = _migrations()[name].revision
    assert len(revision) <= VERSION_NUM_MAX_LENGTH, (
        f"{name}: revision id {revision!r} has {len(revision)} characters; "
        f"alembic_version.version_num is varchar({VERSION_NUM_MAX_LENGTH})"
    )


def test_revision_ids_are_unique() -> None:
    revisions = [m.revision for m in _migrations().values()]
    assert len(set(revisions)) == len(revisions)


@pytest.mark.parametrize("name", _NAMES)
def test_every_down_revision_exists(name: str) -> None:
    known = {m.revision for m in _migrations().values()}
    missing = [d for d in _down_revisions(_migrations()[name]) if d not in known]
    assert missing == [], f"{name}: down_revision {missing} is not a known revision"


def test_the_chain_is_linear_from_one_base_to_one_head() -> None:
    bases = [m.revision for m in _migrations().values() if not _down_revisions(m)]
    parents = [d for m in _migrations().values() for d in _down_revisions(m)]
    heads = [m.revision for m in _migrations().values() if m.revision not in parents]
    assert len(bases) == 1
    assert len(heads) == 1
    assert len(parents) == len(set(parents))  # no branch: each revision has one child
    # Walking down from the head visits every migration exactly once.
    by_revision = {m.revision: m for m in _migrations().values()}
    seen: list[str] = []
    current: str | None = heads[0]
    while current is not None:
        seen.append(current)
        downs = _down_revisions(by_revision[current])
        current = downs[0] if downs else None
    assert sorted(seen) == sorted(by_revision)

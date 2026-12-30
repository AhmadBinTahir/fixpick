"""Version ordering for PyPI (PEP 440) and npm (SemVer 2.0), and OSV range matching."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from functools import cmp_to_key
from typing import Any

from packaging.version import InvalidVersion, Version

PYPI = "PyPI"
NPM = "npm"
ECOSYSTEMS = (PYPI, NPM)

_SEMVER = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$"
)

SemVer = tuple[int, int, int, tuple[tuple[int, int | str], ...] | None]


def parse_semver(text: str) -> SemVer | None:
    m = _SEMVER.match(text.strip())
    if not m:
        return None
    pre = None
    if m.group(4) is not None:
        pre = tuple((0, int(p)) if p.isdigit() else (1, p) for p in m.group(4).split("."))
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), pre


def _cmp(a: Any, b: Any) -> int:
    return int(a > b) - int(a < b)


def _cmp_semver(a: SemVer, b: SemVer) -> int:
    c = _cmp(a[:3], b[:3])
    if c:
        return c
    pa, pb = a[3], b[3]
    if pa is None or pb is None:
        # A release sorts after its prereleases.
        return _cmp(pa is None, pb is None)
    for x, y in zip(pa, pb, strict=False):
        c = _cmp(x, y)
        if c:
            return c
    return _cmp(len(pa), len(pb))


class Ordering:
    """Parses and compares the versions of one ecosystem."""

    def __init__(self, ecosystem: str) -> None:
        if ecosystem not in ECOSYSTEMS:
            raise ValueError(f"unsupported ecosystem: {ecosystem}")
        self.ecosystem = ecosystem

    def valid(self, v: str) -> bool:
        if self.ecosystem == NPM:
            return parse_semver(v) is not None
        try:
            Version(v)
        except InvalidVersion:
            return False
        return True

    def compare(self, a: str, b: str) -> int:
        """Compare two versions. Raises ValueError if either cannot be parsed."""
        if self.ecosystem == NPM:
            sa, sb = parse_semver(a), parse_semver(b)
            if sa is None or sb is None:
                raise ValueError(f"not a SemVer version: {a if sa is None else b}")
            return _cmp_semver(sa, sb)
        try:
            return _cmp(Version(a), Version(b))
        except InvalidVersion as e:
            raise ValueError(str(e)) from e

    def sort(self, versions: Iterable[str]) -> list[str]:
        return sorted((v for v in versions if self.valid(v)), key=cmp_to_key(self.compare))

    def is_prerelease(self, v: str) -> bool:
        if self.ecosystem == NPM:
            s = parse_semver(v)
            return s is not None and s[3] is not None
        try:
            return Version(v).is_prerelease
        except InvalidVersion:
            return False

    def major(self, v: str) -> tuple[int, ...]:
        """The part of a version whose change usually signals a breaking change.

        For 0.x versions the minor number is included, as SemVer and common
        Python practice treat 0.x minors as breaking.
        """
        if self.ecosystem == NPM:
            s = parse_semver(v)
            if s is None:
                return ()
            return (0, s[1]) if s[0] == 0 else (s[0],)
        try:
            rel = Version(v).release
        except InvalidVersion:
            return ()
        if rel[0] == 0:
            return (0, rel[1] if len(rel) > 1 else 0)
        return (rel[0],)


def _events_cover(
    events: Sequence[Mapping[str, str]], version: str, cmp: Callable[[str, str], int]
) -> bool:
    """Apply OSV range events sorted by version, as the OSV schema defines them."""
    affected = False
    ordered = list(events)
    try:
        ordered.sort(key=cmp_to_key(lambda x, y: _cmp_events(x, y, cmp)))
    except ValueError:
        pass  # An unparseable event version: keep the published order.
    for e in ordered:
        try:
            if "introduced" in e:
                if e["introduced"] == "0" or cmp(version, e["introduced"]) >= 0:
                    affected = True
            elif "fixed" in e:
                if cmp(version, e["fixed"]) >= 0:
                    affected = False
            elif "last_affected" in e:
                if cmp(version, e["last_affected"]) > 0:
                    affected = False
            elif "limit" in e and e["limit"] != "*" and cmp(version, e["limit"]) >= 0:
                affected = False
        except ValueError:
            continue
    return affected


def _event_version(e: Mapping[str, str]) -> str:
    for k in ("introduced", "fixed", "last_affected", "limit"):
        if k in e:
            return e[k]
    return ""


def _cmp_events(x: Mapping[str, str], y: Mapping[str, str], cmp: Callable[[str, str], int]) -> int:
    vx, vy = _event_version(x), _event_version(y)
    if vx == "0" or vy == "0":
        return _cmp(vx != "0", vy != "0")
    return cmp(vx, vy)


def affected_by(entry: Mapping[str, Any], version: str, order: Ordering) -> bool:
    """Whether one OSV `affected` entry covers this version."""
    if version in (entry.get("versions") or []):
        return True
    for r in entry.get("ranges") or []:
        if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        if _events_cover(r.get("events") or [], version, order.compare):
            return True
    return False


def fixed_versions(entry: Mapping[str, Any]) -> list[str]:
    """The `fixed` versions named in an OSV `affected` entry, in event order."""
    out: list[str] = []
    for r in entry.get("ranges") or []:
        if r.get("type") in ("ECOSYSTEM", "SEMVER"):
            out += [e["fixed"] for e in r.get("events") or [] if "fixed" in e]
    return out

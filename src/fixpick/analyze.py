"""Decide which version each vulnerable dependency should move to."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

from .lockfiles import Dependency, normalize_pypi
from .sources import FetchError, Release, Sources
from .versions import PYPI, Ordering, affected_by, fixed_versions

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1}


@dataclass
class Advisory:
    """One vulnerability, merged across the OSV records that alias each other."""

    id: str
    aliases: list[str]
    summary: str
    severity: str | None
    entries: list[dict[str, Any]]  # OSV `affected` entries for this package
    sources: list[str]  # GitHub Advisory Database paths, for history

    def covers(self, version: str, order: Ordering) -> bool:
        return any(affected_by(e, version, order) for e in self.entries)

    def fixed(self) -> list[str]:
        out: list[str] = []
        for e in self.entries:
            out += [v for v in fixed_versions(e) if v not in out]
        return out


@dataclass
class Revision:
    advisory: str
    first_published: str | None
    first_fixed: list[str]
    now_fixed: list[str]
    first_fix_now_affected: list[str]


@dataclass
class Finding:
    dependency: Dependency
    advisories: list[Advisory]
    minimum_fix: str | None = None
    minimum_fix_advisories: list[Advisory] = field(default_factory=list)
    recommended: str | None = None
    recommended_same_major: str | None = None
    unfixed: list[Advisory] = field(default_factory=list)
    latest: str | None = None
    revisions: list[Revision] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def status(self) -> str:
        """A one-word verdict, used for exit codes and grouping."""
        if self.on_revised_fix:
            return "fix-revised"
        if self.minimum_fix is None:
            return "no-fix"
        if self.minimum_fix_advisories:
            return "fix-still-affected"
        if any(r.first_fix_now_affected for r in self.revisions):
            return "fix-revised"
        return "fix-clean"

    @property
    def on_revised_fix(self) -> list[Revision]:
        """Revisions whose first published fix is the version in use and is now affected."""
        return [r for r in self.revisions if self.dependency.version in r.first_fix_now_affected]

    @property
    def severity(self) -> str | None:
        ranked = sorted(
            (a.severity for a in self.advisories if a.severity),
            key=lambda s: SEVERITY_ORDER.get(s.upper(), 0),
        )
        return ranked[-1] if ranked else None


def _matches(entry: dict[str, Any], dep: Dependency) -> bool:
    pkg = entry.get("package") or {}
    if pkg.get("ecosystem") != dep.ecosystem:
        return False
    name = pkg.get("name") or ""
    if dep.ecosystem == PYPI:
        return normalize_pypi(name) == dep.name
    return bool(name == dep.name)


def _rank_id(i: str) -> tuple[int, str]:
    return (0 if i.startswith("GHSA-") else 1 if i.startswith("CVE-") else 2, i)


def merge_records(records: Iterable[dict[str, Any]], dep: Dependency) -> list[Advisory]:
    """Group OSV records that alias each other (for example PYSEC and GHSA copies)."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        while parent.setdefault(x, x) != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    kept = []
    for r in records:
        if r.get("withdrawn") or not r.get("id"):
            continue
        entries = [e for e in r.get("affected") or [] if _matches(e, dep)]
        if not entries:
            continue
        kept.append((r, entries))
        for a in r.get("aliases") or []:
            parent[find(a)] = find(r["id"])
        find(r["id"])

    groups: dict[str, list[tuple[dict[str, Any], list[dict[str, Any]]]]] = {}
    for r, entries in kept:
        groups.setdefault(find(r["id"]), []).append((r, entries))

    out = []
    for members in groups.values():
        ids = {r["id"] for r, _ in members}
        aliases = {a for r, _ in members for a in r.get("aliases") or []} | ids
        main_id = min(ids, key=_rank_id)
        main = next(r for r, _ in members if r["id"] == main_id)
        severity = None
        sources: list[str] = []
        for r, entries in members:
            sev = (r.get("database_specific") or {}).get("severity")
            if isinstance(sev, str) and severity is None:
                severity = sev.upper()
            for e in entries:
                src = (e.get("database_specific") or {}).get("source") or ""
                if "/blob/main/" in src and r["id"].startswith("GHSA-"):
                    path = src.split("/blob/main/", 1)[1]
                    if path not in sources:
                        sources.append(path)
        summary = main.get("summary") or next(
            (r.get("summary") for r, _ in members if r.get("summary")), ""
        )
        out.append(
            Advisory(
                id=main_id,
                aliases=sorted(aliases - {main_id}, key=_rank_id),
                summary=summary or "",
                severity=severity,
                entries=[e for _, entries in members for e in entries],
                sources=sources,
            )
        )
    return sorted(out, key=lambda a: _rank_id(a.id))


def candidates(dep: Dependency, releases: list[Release], order: Ordering) -> list[str]:
    """Releases newer than the current one that a project could move to, oldest first."""
    allow_pre = order.is_prerelease(dep.version)
    usable = [
        r.version
        for r in releases
        if not r.yanked
        and not r.deprecated
        and order.valid(r.version)
        and (allow_pre or not order.is_prerelease(r.version))
    ]
    sorted_versions = order.sort(usable)
    if not order.valid(dep.version):
        return sorted_versions
    return [v for v in sorted_versions if order.compare(v, dep.version) > 0]


def _revision(adv: Advisory, dep: Dependency, order: Ordering, sources: Sources) -> Revision | None:
    for path in adv.sources:
        first = sources.first_revision(path)
        if not first:
            continue
        before: list[str] = []
        for e in first["record"].get("affected") or []:
            if _matches(e, dep):
                before += [v for v in fixed_versions(e) if v not in before]
        now = adv.fixed()
        if sorted(before) == sorted(now):
            return None
        return Revision(
            advisory=adv.id,
            first_published=first.get("date"),
            first_fixed=before,
            now_fixed=now,
            first_fix_now_affected=[v for v in before if adv.covers(v, order)],
        )
    return None


def analyze_one(dep: Dependency, known_ids: list[str], sources: Sources, history: bool) -> Finding:
    order = Ordering(dep.ecosystem)
    every = merge_records(sources.advisories(dep.ecosystem, dep.name), dep)
    ids = set(known_ids)
    current = [
        a
        for a in every
        if ids & ({a.id} | set(a.aliases))
        or (order.valid(dep.version) and a.covers(dep.version, order))
    ]
    finding = Finding(dep, current)
    if not current:
        finding.notes.append("OSV lists advisories for this version but none could be read")
        return finding

    later = candidates(dep, sources.releases(dep.ecosystem, dep.name), order)
    if later:
        finding.latest = later[-1]
    else:
        finding.notes.append("no newer release found in the registry")

    # Advisories that cover every newer release cannot be avoided by upgrading. Report them,
    # but do not let them hide the upgrade that clears everything else.
    unavoidable = {a.id for a in every if all(a.covers(v, order) for v in later)}
    finding.unfixed = [a for a in current if a.id in unavoidable]
    fixable = [a for a in current if a.id not in unavoidable]
    avoidable = [a for a in every if a.id not in unavoidable]
    current_ids = {a.id for a in current}

    if fixable:
        for v in later:
            if not any(a.covers(v, order) for a in fixable):
                finding.minimum_fix = v
                finding.minimum_fix_advisories = [
                    a for a in avoidable if a.id not in current_ids and a.covers(v, order)
                ]
                break

        clean = [v for v in later if not any(a.covers(v, order) for a in avoidable)]
        if clean:
            finding.recommended = clean[0]
            same = [v for v in clean if order.major(v) == order.major(dep.version)]
            finding.recommended_same_major = same[0] if same else None
        elif finding.minimum_fix:
            finding.notes.append("every newer release is covered by at least one advisory")

    if history:

        def revise(a: Advisory) -> Revision | None:
            try:
                return _revision(a, dep, order, sources)
            except FetchError:
                return None  # Sources.history_error says why; the CLI reports it once.

        with ThreadPoolExecutor(max_workers=4) as ex:
            finding.revisions = [r for r in ex.map(revise, current) if r]
    return finding


def analyze(
    deps: Iterable[Dependency],
    sources: Sources,
    history: bool = False,
    workers: int = 8,
    progress: Callable[[str], None] | None = None,
) -> list[Finding]:
    deps = sorted(set(deps))
    hit = sources.affected_ids(deps)
    if progress:
        progress(f"{len(deps)} dependencies checked, {len(hit)} covered by an advisory")
    with ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        findings = list(ex.map(lambda d: analyze_one(d, hit[d], sources, history), sorted(hit)))
    return findings

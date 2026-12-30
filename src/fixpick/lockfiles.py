"""Read pinned dependencies from requirements files and lockfiles."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .versions import NPM, PYPI


@dataclass(frozen=True, order=True)
class Dependency:
    ecosystem: str
    name: str
    version: str


@dataclass
class Inventory:
    dependencies: set[Dependency] = field(default_factory=set)
    sources: dict[Dependency, list[str]] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)

    def add(self, dep: Dependency, source: str) -> None:
        self.dependencies.add(dep)
        where = self.sources.setdefault(dep, [])
        if source not in where:
            where.append(source)


class LockfileError(Exception):
    pass


def normalize_pypi(name: str) -> str:
    """PEP 503 name normalization."""
    return re.sub(r"[-_.]+", "-", name).lower()


_REQ = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([^\s;,#\\]+)\s*(.*)$")


def read_requirements(path: Path, inv: Inventory, seen: set[Path] | None = None) -> None:
    seen = seen if seen is not None else set()
    real = path.resolve()
    if real in seen:
        return
    seen.add(real)
    text = path.read_text(encoding="utf-8-sig")
    # Join backslash continuations, as pip does.
    text = re.sub(r"\\\r?\n", " ", text)
    for raw in text.splitlines():
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        if line.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
            target = line.split(None, 1)[1].strip()
            read_requirements(path.parent / target, inv, seen)
            continue
        if line.startswith("-"):
            continue  # Other pip options such as --index-url or --hash on its own line.
        m = _REQ.match(line)
        if not m or "*" in m.group(3):
            inv.skipped.append(f"{path}: not an exact pin: {line}")
            continue
        inv.add(Dependency(PYPI, normalize_pypi(m.group(1)), m.group(3)), str(path))


def _npm_name(key: str) -> str:
    return key.rsplit("node_modules/", 1)[-1]


def read_package_lock(path: Path, inv: Inventory) -> None:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, meta in packages.items():
            if not key or "node_modules/" not in key or not isinstance(meta, dict):
                continue
            if meta.get("link") or meta.get("inBundle"):
                continue
            version = meta.get("version")
            name = meta.get("name") or _npm_name(key)
            if isinstance(version, str) and version:
                inv.add(Dependency(NPM, name, version), str(path))
        return

    def walk(deps: Any) -> None:
        if not isinstance(deps, dict):
            return
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            version = meta.get("version")
            if isinstance(version, str) and version and not version.startswith(("file:", "link:")):
                inv.add(Dependency(NPM, name, version), str(path))
            walk(meta.get("dependencies"))

    walk(data.get("dependencies"))


def _split_npm(spec: str) -> tuple[str, str] | None:
    """`name@version` or `@scope/name@version` into its parts."""
    at = spec.rfind("@")
    if at <= 0:
        return None
    return spec[:at], spec[at + 1 :]


_PNPM_KEY = re.compile(r"^  (['\"]?)(/?)(.+?)\1:\s*$")


def read_pnpm_lock(path: Path, inv: Inventory) -> None:
    """pnpm-lock.yaml, lockfile versions 5 to 9, read line by line without a YAML parser."""
    section = None
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if line and not line[0].isspace():
            section = line.rstrip(":").strip()
            continue
        if section not in ("packages", "snapshots"):
            continue
        m = _PNPM_KEY.match(line)
        if not m:
            continue
        key = re.sub(r"\(.*$", "", m.group(3))  # Peer dependency suffix: name@1.0.0(react@18.0.0)
        parts: tuple[str, str] | None = None
        if m.group(2):
            # Lockfile v5 keys are /name/1.0.0 or /@scope/name/1.0.0_peer@2.0.0.
            name, sep, ver = key.rpartition("/")
            if sep and name and ver[:1].isdigit():
                parts = (name, ver.split("_", 1)[0])
        if parts is None:
            parts = _split_npm(key)
        if parts is None:
            continue
        name, version = parts
        if ":" in version or "/" in version:
            continue  # link:, file:, git or tarball sources.
        inv.add(Dependency(NPM, name, version), str(path))


_YARN_VERSION = re.compile(r"""^\s+version:?\s+["']?([^"'\s]+)["']?\s*$""")


def read_yarn_lock(path: Path, inv: Inventory) -> None:
    """yarn.lock, classic (v1) and Berry formats."""
    names: list[str] = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            names = []
            if line.startswith("__metadata"):
                continue
            for spec in line.rstrip(":").split(","):
                spec = spec.strip().strip("\"'")
                at = spec.find("@", 1)  # The range follows the name and may hold an @ itself.
                parts = (spec[:at], spec[at + 1 :]) if at > 0 else None
                if parts is None:
                    continue
                name, rng = parts
                if ":" in rng and not rng.startswith("npm:"):
                    continue  # workspace:, patch:, file:, link:, git sources.
                if rng.startswith("npm:") and "@" in rng[4:].lstrip("@"):
                    alias = _split_npm(rng[4:])  # name@npm:real-name@^1.0.0
                    if alias:
                        name = alias[0]
                names.append(name)
            continue
        m = _YARN_VERSION.match(line)
        if m and names:
            for name in dict.fromkeys(names):
                inv.add(Dependency(NPM, name, m.group(1)), str(path))
            names = []


def read_toml_lock(path: Path, inv: Inventory) -> None:
    """poetry.lock, uv.lock and pylock.toml all list packages as [[package]] tables."""
    data = tomllib.loads(path.read_text(encoding="utf-8-sig"))
    for pkg in data.get("package") or data.get("packages") or []:
        name, version = pkg.get("name"), pkg.get("version")
        source = pkg.get("source") or {}
        if isinstance(source, dict) and (
            source.get("editable") or source.get("virtual") or source.get("type") == "directory"
        ):
            continue  # The project itself or a local path, not a published release.
        if isinstance(name, str) and isinstance(version, str):
            inv.add(Dependency(PYPI, normalize_pypi(name), version), str(path))


def read_path(path: Path, inv: Inventory) -> None:
    name = path.name.lower()
    try:
        if name in ("package-lock.json", "npm-shrinkwrap.json"):
            read_package_lock(path, inv)
        elif name == "pnpm-lock.yaml":
            read_pnpm_lock(path, inv)
        elif name == "yarn.lock":
            read_yarn_lock(path, inv)
        elif name in ("poetry.lock", "uv.lock", "pylock.toml") or (
            name.startswith("pylock.") and name.endswith(".toml")
        ):
            read_toml_lock(path, inv)
        elif name.endswith((".txt", ".in")):
            read_requirements(path, inv)
        else:
            raise LockfileError(f"{path}: unknown file type (see `fixpick --help`)")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, tomllib.TOMLDecodeError) as e:
        raise LockfileError(f"{path}: {e}") from e


FILENAMES = (
    "requirements.txt",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "uv.lock",
    "pylock.toml",
)


def discover(root: Path) -> list[Path]:
    """Lockfiles directly in a directory, the place a build would read them from."""
    found = [root / n for n in FILENAMES if (root / n).is_file()]
    if not (root / "requirements.txt").is_file():
        found += sorted(p for p in root.glob("requirements*.txt") if p.is_file())
    return found


def parse_spec(spec: str) -> Dependency:
    """`name==version` for PyPI or `name@version` (including `@scope/name@version`) for npm."""
    spec = spec.strip()
    if "==" in spec:
        name, _, version = spec.partition("==")
        if name and version:
            return Dependency(PYPI, normalize_pypi(name.strip()), version.strip())
    parts = _split_npm(spec)
    if parts:
        return Dependency(NPM, *parts)
    raise LockfileError(f"cannot read {spec!r}: use name==version (PyPI) or name@version (npm)")

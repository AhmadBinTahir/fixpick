import json

import pytest

from fixpick.lockfiles import (
    Dependency,
    Inventory,
    LockfileError,
    discover,
    parse_spec,
    read_path,
)


def read(path):
    inv = Inventory()
    read_path(path, inv)
    return inv


def test_requirements_pins_includes_and_skips(tmp_path):
    (tmp_path / "base.txt").write_text("Django==4.2.1\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(
        "\n".join(
            [
                "# comment",
                "-r base.txt",
                "--index-url https://example.invalid/simple",
                "Jinja2==2.10 ; python_version >= '3'  # pinned",
                "requests[socks]==2.19.0 \\",
                "    --hash=sha256:abc",
                "flask>=2",
                "urllib3==1.*",
                "-r base.txt",
            ]
        ),
        encoding="utf-8",
    )
    inv = read(tmp_path / "requirements.txt")
    assert inv.dependencies == {
        Dependency("PyPI", "django", "4.2.1"),
        Dependency("PyPI", "jinja2", "2.10"),
        Dependency("PyPI", "requests", "2.19.0"),
    }
    assert len(inv.skipped) == 2


def test_package_lock_v3_handles_nesting_scopes_and_links(tmp_path):
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.15"},
            "node_modules/@babel/core": {"version": "7.0.0"},
            "node_modules/a/node_modules/minimist": {"version": "1.2.0"},
            "node_modules/local": {"link": True, "resolved": "../local"},
            "node_modules/aliased": {"name": "real-name", "version": "2.0.0"},
        },
    }
    p = tmp_path / "package-lock.json"
    p.write_text(json.dumps(lock), encoding="utf-8")
    assert read(p).dependencies == {
        Dependency("npm", "lodash", "4.17.15"),
        Dependency("npm", "@babel/core", "7.0.0"),
        Dependency("npm", "minimist", "1.2.0"),
        Dependency("npm", "real-name", "2.0.0"),
    }


def test_package_lock_v1(tmp_path):
    lock = {
        "lockfileVersion": 1,
        "dependencies": {
            "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}},
            "c": {"version": "file:../c"},
        },
    }
    p = tmp_path / "package-lock.json"
    p.write_text(json.dumps(lock), encoding="utf-8")
    assert read(p).dependencies == {
        Dependency("npm", "a", "1.0.0"),
        Dependency("npm", "b", "2.0.0"),
    }


def test_uv_and_poetry_locks_skip_the_project_itself(tmp_path):
    (tmp_path / "uv.lock").write_text(
        """
version = 1
[[package]]
name = "my-app"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "PyYAML"
version = "5.3"
source = { registry = "https://pypi.org/simple" }
""",
        encoding="utf-8",
    )
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "Pillow"\nversion = "8.0.0"\n', encoding="utf-8"
    )
    assert read(tmp_path / "uv.lock").dependencies == {Dependency("PyPI", "pyyaml", "5.3")}
    assert read(tmp_path / "poetry.lock").dependencies == {Dependency("PyPI", "pillow", "8.0.0")}


def test_pylock_toml(tmp_path):
    p = tmp_path / "pylock.toml"
    p.write_text('lock-version = "1.0"\n[[packages]]\nname = "idna"\nversion = "2.8"\n', "utf-8")
    assert read(p).dependencies == {Dependency("PyPI", "idna", "2.8")}


def test_unknown_and_broken_files_raise(tmp_path):
    p = tmp_path / "Pipfile"
    p.write_text("", encoding="utf-8")
    with pytest.raises(LockfileError):
        read(p)
    bad = tmp_path / "package-lock.json"
    bad.write_text("{", encoding="utf-8")
    with pytest.raises(LockfileError):
        read(bad)


def test_discover(tmp_path):
    (tmp_path / "requirements-dev.txt").write_text("", encoding="utf-8")
    (tmp_path / "uv.lock").write_text("", encoding="utf-8")
    assert [p.name for p in discover(tmp_path)] == ["uv.lock", "requirements-dev.txt"]


@pytest.mark.parametrize(
    ("spec", "dep"),
    [
        ("Requests==2.19.0", Dependency("PyPI", "requests", "2.19.0")),
        ("lodash@4.17.15", Dependency("npm", "lodash", "4.17.15")),
        ("@babel/core@7.0.0", Dependency("npm", "@babel/core", "7.0.0")),
    ],
)
def test_parse_spec(spec, dep):
    assert parse_spec(spec) == dep


@pytest.mark.parametrize("spec", ["requests", "@scope/only", "==1.0"])
def test_parse_spec_rejects(spec):
    with pytest.raises(LockfileError):
        parse_spec(spec)


PNPM_V9 = """lockfileVersion: '9.0'

importers:
  .:
    dependencies:
      lodash:
        specifier: ^4.17.0
        version: 4.17.15

packages:
  '@babel/core@7.0.0':
    resolution: {integrity: sha512-x}
  lodash@4.17.15:
    resolution: {integrity: sha512-y}
  local-thing@file:../local:
    resolution: {directory: ../local}

snapshots:
  react-dom@18.0.0(react@18.0.0):
    dependencies:
      react: 18.0.0
"""

PNPM_V6 = """lockfileVersion: '6.0'
packages:
  /@babel/core@7.0.0:
    resolution: {integrity: sha512-x}
  /react-dom@18.0.0(react@18.0.0):
    dev: false
"""

PNPM_V5 = """lockfileVersion: 5.4
packages:
  /@babel/core/7.0.0:
    resolution: {integrity: sha512-x}
  /react-dom/17.0.2_react@17.0.2:
    dev: false
"""


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            PNPM_V9,
            {("@babel/core", "7.0.0"), ("lodash", "4.17.15"), ("react-dom", "18.0.0")},
        ),
        (PNPM_V6, {("@babel/core", "7.0.0"), ("react-dom", "18.0.0")}),
        (PNPM_V5, {("@babel/core", "7.0.0"), ("react-dom", "17.0.2")}),
    ],
)
def test_pnpm_lock_versions(tmp_path, text, expected):
    p = tmp_path / "pnpm-lock.yaml"
    p.write_text(text, encoding="utf-8")
    assert {(d.name, d.version) for d in read(p).dependencies} == expected


def test_yarn_classic(tmp_path):
    p = tmp_path / "yarn.lock"
    p.write_text(
        """# yarn lockfile v1


"@babel/core@^7.0.0", "@babel/core@^7.1.0":
  version "7.0.0"
  resolved "https://registry.yarnpkg.com/x"

lodash@^4.17.0, lodash@^4.17.15:
  version "4.17.15"

string-width-cjs@npm:string-width@^4.2.0:
  version "4.2.3"
""",
        encoding="utf-8",
    )
    assert {(d.name, d.version) for d in read(p).dependencies} == {
        ("@babel/core", "7.0.0"),
        ("lodash", "4.17.15"),
        ("string-width", "4.2.3"),
    }


def test_yarn_berry(tmp_path):
    p = tmp_path / "yarn.lock"
    p.write_text(
        """__metadata:
  version: 8
  cacheKey: 10c0

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."

"lodash@npm:^4.17.15":
  version: 4.17.15
  resolution: "lodash@npm:4.17.15"
  dependencies:
    other: "npm:^1.0.0"
""",
        encoding="utf-8",
    )
    assert {(d.name, d.version) for d in read(p).dependencies} == {("lodash", "4.17.15")}

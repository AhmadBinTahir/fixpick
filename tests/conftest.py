from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import pytest

from fixpick.sources import FetchError, Sources


class FakeTransport:
    """Serves OSV, registry and GitHub answers from dictionaries, and records every call."""

    def __init__(
        self,
        vulns: dict[tuple[str, str], list[dict[str, Any]]],
        releases: dict[tuple[str, str], list[str]],
        yanked: set[tuple[str, str, str]] | None = None,
        history: dict[str, tuple[str, dict[str, Any]]] | None = None,
        fail_github: bool = False,
    ) -> None:
        self.vulns = vulns
        self.releases = releases
        self.yanked = yanked or set()
        self.history = history or {}
        self.fail_github = fail_github
        self.calls: list[str] = []

    def _all(self, eco: str, name: str) -> list[dict[str, Any]]:
        return self.vulns.get((eco, name), [])

    def request(
        self, url: str, body: Any | None = None, headers: Mapping[str, str] | None = None
    ) -> Any:
        self.calls.append(url)
        from fixpick.versions import Ordering, affected_by

        if url.endswith("/querybatch"):
            results = []
            for q in body["queries"]:
                eco, name = q["package"]["ecosystem"], q["package"]["name"]
                order = Ordering(eco)
                hits = [
                    {"id": r["id"]}
                    for r in self._all(eco, name)
                    if any(
                        affected_by(e, q["version"], order)
                        for e in r["affected"]
                        if e["package"]["name"] == name
                    )
                ]
                results.append({"vulns": hits} if hits else {})
            return {"results": results}
        if url.endswith("/v1/query"):
            p = body["package"]
            return {"vulns": self._all(p["ecosystem"], p["name"])}
        if url.startswith("https://pypi.org/pypi/"):
            name = url.split("/")[4]
            if ("PyPI", name) not in self.releases:
                return None
            return {
                "releases": {
                    v: [{"yanked": ("PyPI", name, v) in self.yanked}]
                    for v in self.releases[("PyPI", name)]
                }
            }
        if url.startswith("https://registry.npmjs.org/"):
            name = url.split("registry.npmjs.org/")[1].replace("%2F", "/").replace("%2f", "/")
            if ("npm", name) not in self.releases:
                return None
            return {"versions": {v: {} for v in self.releases[("npm", name)]}}
        if url.startswith("https://api.github.com/"):
            if self.fail_github:
                raise FetchError("HTTP Error 403: rate limit exceeded")
            path = url.split("path=")[1].split("&")[0]
            if path not in self.history:
                return []
            return [
                {"sha": "new", "commit": {"committer": {"date": "2025-02-01T00:00:00Z"}}},
                {"sha": "old", "commit": {"committer": {"date": "2025-01-01T00:00:00Z"}}},
            ]
        if url.startswith("https://raw.githubusercontent.com/"):
            path = url.split("/old/")[1]
            return json.loads(json.dumps(self.history[path][1]))
        raise AssertionError(f"unexpected request {url}")


def ghsa(
    gid: str,
    eco: str,
    name: str,
    events: list[dict[str, str]],
    severity: str = "HIGH",
    aliases: list[str] | None = None,
    path: str | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "package": {"ecosystem": eco, "name": name},
        "ranges": [{"type": "ECOSYSTEM" if eco == "PyPI" else "SEMVER", "events": events}],
    }
    if path:
        entry["database_specific"] = {
            "source": f"https://github.com/github/advisory-database/blob/main/{path}"
        }
    return {
        "id": gid,
        "aliases": aliases or [],
        "summary": f"Problem {gid}",
        "database_specific": {"severity": severity},
        "affected": [entry],
    }


@pytest.fixture
def make_sources():
    def make(**kw: Any) -> tuple[Sources, FakeTransport]:
        t = FakeTransport(**kw)
        return Sources(transport=t), t

    return make

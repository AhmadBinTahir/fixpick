"""Network sources: the OSV API, the PyPI and npm registries, and advisory history on GitHub."""

from __future__ import annotations

import http.client
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from ._version import __version__
from .lockfiles import Dependency
from .versions import NPM, PYPI

OSV = "https://api.osv.dev/v1"
USER_AGENT = f"fixpick/{__version__} (+https://github.com/AhmadBinTahir/fixpick)"
ADVISORY_REPO = "github/advisory-database"


class FetchError(Exception):
    pass


class Transport(Protocol):
    def request(
        self, url: str, body: Any | None = None, headers: Mapping[str, str] | None = None
    ) -> Any:
        """Return the decoded JSON response, None for a 404, or raise FetchError."""


class HttpTransport:
    def __init__(self, timeout: float = 30.0, retries: int = 3) -> None:
        self.timeout = timeout
        self.retries = retries

    def request(
        self, url: str, body: Any | None = None, headers: Mapping[str, str] | None = None
    ) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        h = {"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})}
        if data is not None:
            h["Content-Type"] = "application/json"
        last: Exception | None = None
        for attempt in range(self.retries):
            req = urllib.request.Request(url, data=data, headers=h)  # noqa: S310 (fixed https hosts)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return None
                last = e
                if e.code not in (429, 500, 502, 503, 504):
                    break
            except (OSError, http.client.HTTPException, json.JSONDecodeError) as e:
                # URLError, timeouts, resets and dropped connections are all retried.
                last = e
            time.sleep(1.5 * (attempt + 1))
        raise FetchError(f"{url}: {last}")


@dataclass(frozen=True)
class Release:
    version: str
    yanked: bool = False
    deprecated: bool = False


class Sources:
    """Cached lookups. Safe to call from several threads."""

    def __init__(self, transport: Transport | None = None, github_token: str | None = None):
        self.t = transport or HttpTransport()
        self.github_token = github_token
        self._lock = threading.Lock()
        self._cache: dict[tuple[str, ...], Any] = {}
        self.history_error: str | None = None

    def _cached(self, key: tuple[str, ...], fetch: Any) -> Any:
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        value = fetch()
        with self._lock:
            self._cache[key] = value
        return value

    # OSV -----------------------------------------------------------------

    def affected_ids(self, deps: list[Dependency]) -> dict[Dependency, list[str]]:
        """Which advisories cover each exact version, via /v1/querybatch."""
        out: dict[Dependency, list[str]] = {}
        for start in range(0, len(deps), 1000):
            chunk = deps[start : start + 1000]
            queries: list[dict[str, Any]] = [
                {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version}
                for d in chunk
            ]
            results: list[list[str]] = [[] for _ in chunk]
            pending = list(range(len(chunk)))
            tokens: dict[int, str] = {}
            while pending:
                body = {
                    "queries": [
                        {**queries[i], **({"page_token": tokens[i]} if i in tokens else {})}
                        for i in pending
                    ]
                }
                resp = self.t.request(f"{OSV}/querybatch", body)
                if not isinstance(resp, dict) or len(resp.get("results", [])) != len(pending):
                    raise FetchError("OSV querybatch returned an unexpected response")
                nxt = []
                for i, r in zip(pending, resp["results"], strict=True):
                    results[i] += [v["id"] for v in r.get("vulns") or []]
                    if r.get("next_page_token"):
                        tokens[i] = r["next_page_token"]
                        nxt.append(i)
                pending = nxt
            for d, ids in zip(chunk, results, strict=True):
                if ids:
                    out[d] = ids
        return out

    def advisories(self, ecosystem: str, name: str) -> list[dict[str, Any]]:
        """Every OSV record for a package, whatever version it covers."""

        def fetch() -> list[dict[str, Any]]:
            records: list[dict[str, Any]] = []
            body: dict[str, Any] = {"package": {"name": name, "ecosystem": ecosystem}}
            while True:
                resp = self.t.request(f"{OSV}/query", body)
                if resp is None:
                    return records
                if not isinstance(resp, dict):
                    raise FetchError("OSV query returned an unexpected response")
                records += resp.get("vulns") or []
                token = resp.get("next_page_token")
                if not token:
                    return records
                body = {**body, "page_token": token}

        result: list[dict[str, Any]] = self._cached(("osv", ecosystem, name), fetch)
        return result

    # Registries ----------------------------------------------------------

    def releases(self, ecosystem: str, name: str) -> list[Release]:
        def fetch() -> list[Release]:
            if ecosystem == PYPI:
                doc = self.t.request(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
                if not isinstance(doc, dict):
                    return []
                out = []
                for v, files in (doc.get("releases") or {}).items():
                    if not files:
                        continue  # Nothing to install.
                    out.append(Release(v, yanked=all(f.get("yanked") for f in files)))
                return out
            if ecosystem == NPM:
                doc = self.t.request(
                    f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}",
                    headers={"Accept": "application/vnd.npm.install-v1+json"},
                )
                if not isinstance(doc, dict):
                    return []
                return [
                    Release(v, deprecated=bool((meta or {}).get("deprecated")))
                    for v, meta in (doc.get("versions") or {}).items()
                ]
            raise ValueError(ecosystem)

        result: list[Release] = self._cached(("reg", ecosystem, name), fetch)
        return result

    # Advisory history ----------------------------------------------------

    def first_revision(self, path: str) -> dict[str, Any] | None:
        """The first published revision of a file in the GitHub Advisory Database."""

        if self.history_error:
            raise FetchError(self.history_error)

        def fetch() -> dict[str, Any] | None:
            headers = {"Accept": "application/vnd.github+json"}
            if self.github_token:
                headers["Authorization"] = f"Bearer {self.github_token}"
            q = urllib.parse.quote(path)
            url = f"https://api.github.com/repos/{ADVISORY_REPO}/commits?path={q}&per_page=100"
            commits: list[Any] = []
            for page in range(1, 20):
                got = self.t.request(f"{url}&page={page}", headers=headers)
                if not isinstance(got, list):
                    break
                commits += got
                if len(got) < 100:
                    break
            if not commits:
                return None
            first = commits[-1]
            sha = first.get("sha")
            if not isinstance(sha, str):
                return None
            raw = f"https://raw.githubusercontent.com/{ADVISORY_REPO}/{sha}/{q}"
            record = self.t.request(raw)
            if not isinstance(record, dict):
                return None
            date = ((first.get("commit") or {}).get("committer") or {}).get("date")
            return {"sha": sha, "date": date, "record": record}

        try:
            result: dict[str, Any] | None = self._cached(("hist", path), fetch)
        except FetchError as e:
            # Usually the unauthenticated rate limit: stop asking for the rest of the run.
            self.history_error = str(e)
            raise
        return result

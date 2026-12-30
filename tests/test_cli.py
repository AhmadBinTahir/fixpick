import json

import pytest
from conftest import FakeTransport, ghsa

from fixpick import cli, sources


@pytest.fixture
def fake(monkeypatch):
    t = FakeTransport(
        vulns={
            ("PyPI", "lib"): [
                ghsa("GHSA-aaaa", "PyPI", "lib", [{"introduced": "0"}, {"fixed": "1.1"}]),
                ghsa("GHSA-bbbb", "PyPI", "lib", [{"introduced": "1.1"}, {"fixed": "1.3"}]),
            ]
        },
        releases={("PyPI", "lib"): ["1.0", "1.1", "1.3"]},
    )
    real = sources.Sources.__init__

    def init(self, transport=None, github_token=None):
        real(self, transport=t, github_token=github_token)

    monkeypatch.setattr(sources.Sources, "__init__", init)
    return t


def test_text_report_and_exit_status(fake, capsys):
    assert cli.main(["-p", "lib==1.0", "--no-history"]) == 1
    out = capsys.readouterr().out
    assert "lib 1.0 (PyPI): GHSA-aaaa (high)" in out
    assert "still covered by GHSA-bbbb" in out
    assert "move to      1.3" in out


def test_fail_on_filters(fake):
    assert cli.main(["-p", "lib==1.0", "--no-history", "--fail-on", "no-fix"]) == 0
    assert cli.main(["-p", "lib==1.0", "--no-history", "--fail-on", "never"]) == 0
    assert cli.main(["-p", "lib==1.0", "--no-history", "--fail-on", "fix-still-affected"]) == 1
    assert cli.main(["-p", "lib==1.0", "--fail-on", "bogus"]) == 2


def test_json_and_markdown_reports(fake, tmp_path, capsys):
    out = tmp_path / "r.json"
    cli.main(["-p", "lib==1.0", "--no-history", "-f", "json", "-o", str(out)])
    doc = json.loads(out.read_text(encoding="utf-8"))
    f = doc["findings"][0]
    assert (f["status"], f["minimum_fix"], f["recommended"]) == ("fix-still-affected", "1.1", "1.3")
    assert f["minimum_fix_advisories"][0]["id"] == "GHSA-bbbb"

    cli.main(["-p", "lib==1.0", "--no-history", "-f", "markdown"])
    md = capsys.readouterr().out
    assert (
        "| `lib` (PyPI) | 1.0 | GHSA-aaaa (high) | 1.1 ⚠ still covered by GHSA-bbbb | 1.3 |" in md
    )


def test_clean_project_and_directory_discovery(fake, tmp_path, capsys):
    (tmp_path / "requirements.txt").write_text("lib==1.3\n", encoding="utf-8")
    assert cli.main([str(tmp_path), "--no-history"]) == 0
    assert "none covered" in capsys.readouterr().out


def test_usage_errors(fake, tmp_path, capsys):
    assert cli.main([str(tmp_path / "missing.txt")]) == 2
    assert cli.main([str(tmp_path)]) == 2
    (tmp_path / "requirements.txt").write_text("lib>=1\n", encoding="utf-8")
    assert cli.main([str(tmp_path / "requirements.txt")]) == 2
    assert "no pinned dependencies" in capsys.readouterr().err


def test_long_advisory_lists_are_summarised():
    from fixpick.analyze import Advisory
    from fixpick.report import describe

    advs = [
        Advisory(f"GHSA-{i}", [], "", sev, [], [])
        for i, sev in enumerate(["HIGH"] * 4 + ["LOW", None])
    ]
    assert describe(advs) == "6 advisories: 4 high, 1 low, 1 unrated"
    assert describe(advs[:2]) == "GHSA-0 (high), GHSA-1 (high)"


def test_dropped_connections_are_retried(monkeypatch):
    import http.client
    import io

    calls = []

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout):
        calls.append(req.full_url)
        if len(calls) == 1:
            raise http.client.RemoteDisconnected("closed")
        return Resp(b'{"ok": true}')

    monkeypatch.setattr(sources.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(sources.time, "sleep", lambda s: None)
    assert sources.HttpTransport().request("https://api.osv.dev/v1/query", {}) == {"ok": True}
    assert len(calls) == 2


def test_network_failure_exits_2(monkeypatch, capsys):
    def boom(*a, **k):
        raise sources.FetchError("down")

    monkeypatch.setattr(sources.Sources, "affected_ids", boom)
    assert cli.main(["-p", "lib==1.0"]) == 2
    assert "request failed" in capsys.readouterr().err

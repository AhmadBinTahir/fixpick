from conftest import ghsa

from fixpick.analyze import analyze, merge_records
from fixpick.lockfiles import Dependency

PATH_A = "advisories/github-reviewed/2025/01/GHSA-aaaa/GHSA-aaaa.json"


def one(findings):
    assert len(findings) == 1
    return findings[0]


def test_minimum_fix_still_covered_by_another_advisory(make_sources):
    sources, _ = make_sources(
        vulns={
            ("PyPI", "lib"): [
                ghsa("GHSA-aaaa", "PyPI", "lib", [{"introduced": "0"}, {"fixed": "1.1"}]),
                ghsa("GHSA-bbbb", "PyPI", "lib", [{"introduced": "1.1"}, {"fixed": "1.3"}], "LOW"),
            ]
        },
        releases={("PyPI", "lib"): ["1.0", "1.1", "1.2", "1.3", "2.0rc1"]},
    )
    f = one(analyze([Dependency("PyPI", "lib", "1.0")], sources))
    assert [a.id for a in f.advisories] == ["GHSA-aaaa"]
    assert f.minimum_fix == "1.1"
    assert [a.id for a in f.minimum_fix_advisories] == ["GHSA-bbbb"]
    assert f.recommended == "1.3"
    assert f.recommended_same_major == "1.3"
    assert f.latest == "1.3"  # Prereleases are not offered to a project on a final release.
    assert f.status == "fix-still-affected"
    assert f.severity == "HIGH"


def test_clean_minimum_fix(make_sources):
    sources, _ = make_sources(
        vulns={
            ("npm", "pkg"): [
                ghsa("GHSA-aaaa", "npm", "pkg", [{"introduced": "0"}, {"fixed": "1.0.1"}])
            ]
        },
        releases={("npm", "pkg"): ["1.0.0", "1.0.1", "1.1.0"]},
    )
    f = one(analyze([Dependency("npm", "pkg", "1.0.0")], sources))
    assert (f.minimum_fix, f.recommended, f.status) == ("1.0.1", "1.0.1", "fix-clean")


def test_yanked_releases_are_skipped(make_sources):
    sources, _ = make_sources(
        vulns={
            ("PyPI", "lib"): [
                ghsa("GHSA-aaaa", "PyPI", "lib", [{"introduced": "0"}, {"fixed": "1.1"}])
            ]
        },
        releases={("PyPI", "lib"): ["1.0", "1.1", "1.1.1"]},
        yanked={("PyPI", "lib", "1.1")},
    )
    f = one(analyze([Dependency("PyPI", "lib", "1.0")], sources))
    assert f.minimum_fix == "1.1.1"


def test_clean_release_only_in_next_major(make_sources):
    sources, _ = make_sources(
        vulns={
            ("npm", "pkg"): [
                ghsa("GHSA-aaaa", "npm", "pkg", [{"introduced": "0"}, {"fixed": "1.2.0"}]),
                ghsa("GHSA-bbbb", "npm", "pkg", [{"introduced": "1.2.0"}, {"fixed": "2.0.0"}]),
            ]
        },
        releases={("npm", "pkg"): ["1.0.0", "1.2.0", "2.0.0"]},
    )
    f = one(analyze([Dependency("npm", "pkg", "1.0.0")], sources))
    assert f.recommended == "2.0.0"
    assert f.recommended_same_major is None


def test_no_fix(make_sources):
    sources, _ = make_sources(
        vulns={("PyPI", "lib"): [ghsa("GHSA-aaaa", "PyPI", "lib", [{"introduced": "0"}])]},
        releases={("PyPI", "lib"): ["1.0", "1.1"]},
    )
    f = one(analyze([Dependency("PyPI", "lib", "1.0")], sources))
    assert (f.minimum_fix, f.recommended, f.status) == (None, None, "no-fix")


def test_unaffected_dependencies_produce_no_finding(make_sources):
    sources, t = make_sources(
        vulns={
            ("PyPI", "lib"): [
                ghsa("GHSA-aaaa", "PyPI", "lib", [{"introduced": "0"}, {"fixed": "1.1"}])
            ]
        },
        releases={},
    )
    assert (
        analyze([Dependency("PyPI", "lib", "1.1"), Dependency("PyPI", "other", "1.0")], sources)
        == []
    )
    assert len(t.calls) == 1  # One batch query, nothing else.


def test_aliases_are_merged_and_ghsa_wins():
    pysec = ghsa(
        "PYSEC-2020-1",
        "PyPI",
        "Lib",
        [{"introduced": "0"}, {"fixed": "1.1"}],
        aliases=["GHSA-aaaa", "CVE-2020-1"],
    )
    del pysec["database_specific"]
    gh = ghsa(
        "GHSA-aaaa", "PyPI", "lib", [{"introduced": "0"}, {"fixed": "1.1"}], aliases=["CVE-2020-1"]
    )
    other_pkg = ghsa("GHSA-zzzz", "PyPI", "unrelated", [{"introduced": "0"}])
    withdrawn = {
        **ghsa("GHSA-wwww", "PyPI", "lib", [{"introduced": "0"}]),
        "withdrawn": "2025-01-01",
    }
    advs = merge_records([pysec, gh, other_pkg, withdrawn], Dependency("PyPI", "lib", "1.0"))
    assert [a.id for a in advs] == ["GHSA-aaaa"]
    assert advs[0].aliases == ["CVE-2020-1", "PYSEC-2020-1"]
    assert advs[0].severity == "HIGH"


def test_revised_fix_is_reported(make_sources):
    now = ghsa("GHSA-aaaa", "PyPI", "lib", [{"introduced": "0"}, {"fixed": "1.2"}], path=PATH_A)
    first = ghsa("GHSA-aaaa", "PyPI", "lib", [{"introduced": "0"}, {"fixed": "1.1"}], path=PATH_A)
    sources, _ = make_sources(
        vulns={("PyPI", "lib"): [now]},
        releases={("PyPI", "lib"): ["1.0", "1.1", "1.2"]},
        history={PATH_A: ("old", first)},
    )
    f = one(analyze([Dependency("PyPI", "lib", "1.0")], sources, history=True))
    assert len(f.revisions) == 1
    r = f.revisions[0]
    assert (r.first_fixed, r.now_fixed, r.first_fix_now_affected) == (["1.1"], ["1.2"], ["1.1"])
    assert r.first_published == "2025-01-01T00:00:00Z"
    assert f.minimum_fix == "1.2"
    assert f.status == "fix-revised"


def test_unchanged_history_and_failed_history(make_sources):
    rec = ghsa("GHSA-aaaa", "PyPI", "lib", [{"introduced": "0"}, {"fixed": "1.1"}], path=PATH_A)
    sources, _ = make_sources(
        vulns={("PyPI", "lib"): [rec]},
        releases={("PyPI", "lib"): ["1.0", "1.1"]},
        history={PATH_A: ("old", rec)},
    )
    assert one(analyze([Dependency("PyPI", "lib", "1.0")], sources, history=True)).revisions == []

    sources, _ = make_sources(
        vulns={("PyPI", "lib"): [rec]},
        releases={("PyPI", "lib"): ["1.0", "1.1"]},
        fail_github=True,
    )
    f = one(analyze([Dependency("PyPI", "lib", "1.0")], sources, history=True))
    assert f.revisions == [] and f.minimum_fix == "1.1"
    assert "rate limit" in (sources.history_error or "")


def test_unfixed_advisory_does_not_hide_the_upgrade(make_sources):
    sources, _ = make_sources(
        vulns={
            ("PyPI", "lib"): [
                ghsa("GHSA-aaaa", "PyPI", "lib", [{"introduced": "0"}, {"fixed": "1.1"}]),
                ghsa("GHSA-nnnn", "PyPI", "lib", [{"introduced": "0"}, {"last_affected": "9.0"}]),
            ]
        },
        releases={("PyPI", "lib"): ["1.0", "1.1", "1.2"]},
    )
    f = one(analyze([Dependency("PyPI", "lib", "1.0")], sources))
    assert [a.id for a in f.unfixed] == ["GHSA-nnnn"]
    assert (f.minimum_fix, f.recommended, f.status) == ("1.1", "1.1", "fix-clean")


def test_version_in_use_is_a_withdrawn_fix(make_sources):
    now = ghsa("GHSA-aaaa", "npm", "pkg", [{"introduced": "0"}, {"fixed": "1.0.1"}], path=PATH_A)
    first = ghsa("GHSA-aaaa", "npm", "pkg", [{"introduced": "0"}, {"fixed": "1.0.0"}], path=PATH_A)
    sources, _ = make_sources(
        vulns={("npm", "pkg"): [now]},
        releases={("npm", "pkg"): ["1.0.0", "1.0.1"]},
        history={PATH_A: ("old", first)},
    )
    f = one(analyze([Dependency("npm", "pkg", "1.0.0")], sources, history=True))
    assert [r.advisory for r in f.on_revised_fix] == ["GHSA-aaaa"]
    assert f.status == "fix-revised"

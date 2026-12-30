import pytest

from fixpick.versions import Ordering, affected_by, fixed_versions


def test_semver_order_follows_the_spec():
    o = Ordering("npm")
    chain = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-alpha.beta",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0-rc.1",
        "1.0.0",
        "1.0.1",
        "1.10.0",
        "2.0.0",
    ]
    assert o.sort(reversed(chain)) == chain
    assert o.compare("1.0.0+build.5", "1.0.0") == 0


def test_pep440_order():
    o = Ordering("PyPI")
    assert o.sort(["2.0", "1.10", "1.9.post1", "1.9", "2.0rc1", "1.9a1"]) == [
        "1.9a1",
        "1.9",
        "1.9.post1",
        "1.10",
        "2.0rc1",
        "2.0",
    ]
    assert o.is_prerelease("2.0rc1") and not o.is_prerelease("2.0")


def test_invalid_versions_are_dropped_from_sort_and_raise_on_compare():
    o = Ordering("npm")
    assert o.sort(["1.0.0", "latest", "2.0"]) == ["1.0.0"]
    with pytest.raises(ValueError):
        o.compare("1.0.0", "nope")


def test_major_treats_zero_minor_as_breaking():
    assert Ordering("npm").major("0.4.2") == (0, 4)
    assert Ordering("npm").major("3.1.0") == (3,)
    assert Ordering("PyPI").major("0.9") == (0, 9)
    assert Ordering("PyPI").major("2024.1") == (2024,)


def entry(*events, versions=None):
    e = {"ranges": [{"type": "ECOSYSTEM", "events": list(events)}]}
    if versions:
        e["versions"] = versions
    return e


@pytest.mark.parametrize(
    ("version", "expected"),
    [("0.9", False), ("1.0", True), ("1.4", True), ("1.5", False), ("2.0", True), ("2.1.1", False)],
)
def test_ranges_with_two_intervals(version, expected):
    # Published out of order on purpose: OSV says to sort events by version.
    e = entry(
        {"introduced": "2.0"},
        {"fixed": "1.5"},
        {"introduced": "1.0"},
        {"last_affected": "2.1"},
    )
    assert affected_by(e, version, Ordering("PyPI")) is expected


def test_introduced_zero_and_explicit_versions():
    o = Ordering("PyPI")
    e = entry({"introduced": "0"}, {"fixed": "3.0"})
    assert affected_by(e, "0.0.1", o)
    assert not affected_by(e, "3.0", o)
    assert affected_by({"versions": ["9.9"]}, "9.9", o)


def test_git_ranges_are_ignored():
    e = {"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}
    assert not affected_by(e, "1.0", Ordering("PyPI"))


def test_fixed_versions_in_order():
    e = entry({"introduced": "0"}, {"fixed": "1.2"}, {"introduced": "2.0"}, {"fixed": "2.3"})
    assert fixed_versions(e) == ["1.2", "2.3"]

"""Text, Markdown and JSON reports."""

from __future__ import annotations

import json
from typing import Any

from .analyze import Advisory, Finding, Revision

STATUS_TEXT = {
    "fix-still-affected": "the minimum fix is covered by another advisory",
    "fix-revised": "an advisory's first published fix was later found affected",
    "no-fix": "no fixed release",
    "fix-clean": "the minimum fix is clean",
}

SEVERITIES = ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW")
LIST_LIMIT = 4


def _adv(a: Advisory) -> str:
    return f"{a.id} ({a.severity.lower()})" if a.severity else a.id


def _ids(advs: list[Advisory]) -> str:
    if len(advs) <= LIST_LIMIT:
        return ", ".join(a.id for a in advs)
    shown = ", ".join(a.id for a in advs[:LIST_LIMIT])
    return f"{len(advs)} advisories ({shown}, ...)"


def describe(advs: list[Advisory]) -> str:
    """All IDs when there are few, otherwise counts by severity."""
    if len(advs) <= LIST_LIMIT:
        return ", ".join(_adv(a) for a in advs)
    counts = {s: 0 for s in (*SEVERITIES, "unrated")}
    for a in advs:
        counts[a.severity if a.severity in SEVERITIES else "unrated"] += 1
    parts = [f"{n} {s.lower()}" for s, n in counts.items() if n]
    return f"{len(advs)} advisories: " + ", ".join(parts)


def _fixes(versions: list[str]) -> str:
    return f"fixed in {', '.join(versions)}" if versions else "no fixed version"


def revision_text(r: Revision) -> str:
    when = f" ({r.first_published[:10]})" if r.first_published else ""
    return f"first published{when} with {_fixes(r.first_fixed)}, now lists {_fixes(r.now_fixed)}"


def warnings(f: Finding) -> list[str]:
    return [
        f"{f.dependency.version} is the fix {r.advisory} first published; "
        f"the advisory now lists it as affected ({_fixes(r.now_fixed)})"
        for r in f.on_revised_fix
    ]


def lines_for(f: Finding) -> list[tuple[str, str]]:
    """Label and text pairs shared by the text and Markdown reports."""
    rows: list[tuple[str, str]] = [("warning", w) for w in warnings(f)]
    if f.minimum_fix:
        text = f.minimum_fix
        if f.minimum_fix_advisories:
            text += f", but still covered by {_ids(f.minimum_fix_advisories)}"
        rows.append(("minimum fix", text))
    else:
        rows.append(("minimum fix", "none released"))
    if f.unfixed:
        rows.append(("no fix yet", f"{_ids(f.unfixed)} covers every newer release"))
    if f.recommended:
        text = f.recommended
        if f.recommended == f.minimum_fix:
            text += " (same as the minimum fix)"
        clear = "every advisory that has a fix" if f.unfixed else "every known advisory"
        rows.append(("move to", f"{text}, clear of {clear}"))
        if f.recommended_same_major and f.recommended_same_major != f.recommended:
            rows.append(("same major", f.recommended_same_major))
        elif not f.recommended_same_major:
            rows.append(("same major", "no clean release; this upgrade crosses a major version"))
    elif f.minimum_fix:
        rows.append(("move to", "no release is clear of every known advisory"))
    for r in f.revisions:
        if r.first_fix_now_affected and r not in f.on_revised_fix:
            text = f"{r.advisory} {revision_text(r)}"
            rows.append(("revised", text))
    for n in f.notes:
        rows.append(("note", n))
    return rows


def text(findings: list[Finding], skipped: list[str], checked: int) -> str:
    if not findings:
        out = [f"fixpick: {checked} dependencies checked, none covered by a known advisory."]
    else:
        out = [f"fixpick: {len(findings)} of {checked} dependencies covered by an advisory.", ""]
        for f in findings:
            d = f.dependency
            out.append(f"{d.name} {d.version} ({d.ecosystem}): {describe(f.advisories)}")
            out += [f"  {label:<12} {value}" for label, value in lines_for(f)]
            out.append("")
        out.append(summary_line(findings))
    if skipped:
        out.append(f"Skipped {len(skipped)} lines that are not exact pins (use --verbose to list).")
    return "\n".join(out).rstrip() + "\n"


def summary_line(findings: list[Finding]) -> str:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.status] = counts.get(f.status, 0) + 1
    parts = [f"{n} {STATUS_TEXT[s]}" for s, n in sorted(counts.items())]
    return "Summary: " + "; ".join(parts) + "."


def markdown(findings: list[Finding], checked: int) -> str:
    if not findings:
        return f"### fixpick\n\n{checked} dependencies checked, none covered by a known advisory.\n"
    out = [
        "### fixpick",
        "",
        f"{len(findings)} of {checked} dependencies are covered by a published advisory.",
        "",
        "| Package | Version | Advisories | Minimum fix | Move to |",
        "|---|---|---|---|---|",
    ]
    for f in findings:
        d = f.dependency
        mf = f.minimum_fix or "none"
        if f.minimum_fix_advisories:
            mf += f" ⚠ still covered by {_ids(f.minimum_fix_advisories)}"
        move = f.recommended or "no clean release"
        if f.recommended_same_major and f.recommended_same_major != f.recommended:
            move += f" (same major: {f.recommended_same_major})"
        advs = describe(f.advisories)
        out.append(f"| `{d.name}` ({d.ecosystem}) | {d.version} | {advs} | {mf} | {move} |")
    notes = [(f, w) for f in findings for w in warnings(f)]
    notes += [
        (f, f"{r.advisory} {revision_text(r)}")
        for f in findings
        for r in f.revisions
        if r.first_fix_now_affected and r not in f.on_revised_fix
    ]
    notes += [(f, f"no fix yet for {_ids(f.unfixed)}") for f in findings if f.unfixed]
    if notes:
        out += ["", "**Notes**", ""]
        out += [f"- `{f.dependency.name}`: {note}" for f, note in notes]
    out += ["", summary_line(findings)]
    return "\n".join(out) + "\n"


def _adv_json(a: Advisory) -> dict[str, Any]:
    return {
        "id": a.id,
        "aliases": a.aliases,
        "summary": a.summary,
        "severity": a.severity,
        "fixed": a.fixed(),
    }


def as_json(findings: list[Finding], skipped: list[str], checked: int) -> str:
    doc = {
        "checked": checked,
        "skipped": skipped,
        "findings": [
            {
                "ecosystem": f.dependency.ecosystem,
                "name": f.dependency.name,
                "version": f.dependency.version,
                "status": f.status,
                "severity": f.severity,
                "advisories": [_adv_json(a) for a in f.advisories],
                "minimum_fix": f.minimum_fix,
                "minimum_fix_advisories": [_adv_json(a) for a in f.minimum_fix_advisories],
                "recommended": f.recommended,
                "recommended_same_major": f.recommended_same_major,
                "unfixed": [_adv_json(a) for a in f.unfixed],
                "latest": f.latest,
                "revisions": [r.__dict__ for r in f.revisions],
                "notes": f.notes,
            }
            for f in findings
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"

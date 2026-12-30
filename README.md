# fixpick

**Pick a security upgrade that stays fixed.**

`npm audit`, `pip-audit` and `osv-scanner` tell you the lowest version that fixes the advisory in
front of you. fixpick checks that answer before you ship it:

- **Is the minimum fix already covered by another advisory?** Then you would upgrade twice.
  fixpick names the lowest release that clears *every* known advisory, and the lowest one in your
  current major version, if any.
- **Did the advisory change its fix after it was published?** fixpick compares each GitHub advisory
  with its first published revision. If you are on the version an advisory first called fixed and
  it is now listed as affected, you get a warning: your earlier upgrade did not fix the problem.
- **Is there no fix at all for one advisory?** That advisory is listed apart, so it does not hide
  the upgrade that clears the rest.

It reads `requirements*.txt`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`,
`yarn.lock`, `poetry.lock`, `uv.lock` and `pylock.toml`. It has one dependency (`packaging`), and it
runs on the command line or as a GitHub Action.

```console
$ fixpick -p unzipper@0.12.4 -p tar@6.1.0 -p django==4.2.10
fixpick: 3 of 3 dependencies covered by an advisory.

django 4.2.10 (PyPI): 51 advisories: 2 critical, 13 high, 24 moderate, 12 low
  minimum fix  5.2.19, but still covered by 7 advisories (GHSA-2q44-jvmf-fqjp, GHSA-6v66-qxmf-99r3, GHSA-863v-qwvv-xg3r, GHSA-c7wh-8726-4mmj, ...)
  move to      5.2.20, clear of every known advisory
  same major   no clean release; this upgrade crosses a major version

tar 6.1.0 (npm): 41 advisories: 1 critical, 26 high, 10 moderate, 4 low
  minimum fix  8.2.1, but still covered by GHSA-h4px-73qx-fmc4
  move to      8.2.2, clear of every known advisory
  same major   no clean release; this upgrade crosses a major version

unzipper 0.12.4 (npm): GHSA-2756-j7rr-9464 (high)
  warning      0.12.4 is the fix GHSA-2756-j7rr-9464 first published; the advisory now lists it as affected (fixed in 0.12.5)
  minimum fix  0.12.5
  move to      0.12.5 (same as the minimum fix), clear of every known advisory

Summary: 1 an advisory's first published fix was later found affected; 2 the minimum fix is covered by another advisory.
```

Output from 30 December 2026. Advisories change every day, so your output will differ.

## Why

Two studies of the npm and PyPI advisories in the GitHub Advisory Database measured both problems:

- [*After the Patch*](https://github.com/AhmadBinTahir/patch-shelf-life): a minimum fix was covered by
  a new advisory within 90 days in 24% of cases on npm and 31% on PyPI, and within a year in 41% and
  55%.
- [*When the Fix Was Not the Fix*](https://github.com/AhmadBinTahir/moving-advice): 6 to 7% of
  advisories changed the versions they cover after publication, and about 1 in 170 first named a
  fix that was later listed as affected. The median correction took about 10 days on npm and
  about 110 days on PyPI.

Neither problem is visible in a normal audit report.

## Install

Python 3.11 or later:

```console
$ python -m pip install git+https://github.com/AhmadBinTahir/fixpick
```

## Usage

```console
$ fixpick                              # lockfiles in the current directory
$ fixpick path/to/project uv.lock      # folders and files
$ fixpick -p requests==2.19.0          # one PyPI package
$ fixpick -p @babel/traverse@7.22.0    # one npm package
$ fixpick -f markdown -o report.md     # also: text (default), json
$ fixpick --fail-on fix-still-affected,fix-revised
```

Each dependency covered by an advisory gets one status:

| Status | Meaning |
|---|---|
| `fix-revised` | an advisory's first published fix was later listed as affected; you may be on that version |
| `fix-still-affected` | the minimum fix is covered by another advisory |
| `no-fix` | no release fixes the advisories that cover this version |
| `fix-clean` | the minimum fix is clear of every known advisory |

Exit status: `0` when no finding matches `--fail-on` (default `any`), `1` when one does, `2` for bad
usage, unreadable input or a failed request. `--fail-on never` always exits `0` on a successful run.

The advisory history check needs two requests to `api.github.com` per advisory. Without a token the
limit is 60 requests an hour, so set `GITHUB_TOKEN` for anything bigger than a few packages, or pass
`--no-history`.

## GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: AhmadBinTahir/fixpick@v0.1.0
  with:
    paths: |
      requirements.txt
      web/package-lock.json
    fail-on: fix-still-affected,fix-revised,no-fix
```

The step writes a Markdown table to the job summary. Inputs: `paths`, `format`, `output`,
`fail-on`, `history` (`"false"` to skip), `summary` (`"false"` to skip the job summary) and `token`
(defaults to `github.token`, used only for `api.github.com`).

## How it decides

1. One OSV `querybatch` request finds which pinned versions are covered by an advisory.
2. For each of those packages, fixpick downloads every OSV advisory for the package and every
   release from PyPI or npm. It merges records that alias each other (for example a `PYSEC` and a
   `GHSA` copy), and skips withdrawn advisories, yanked or deprecated releases, and prereleases
   unless you are on one.
3. The **minimum fix** is the lowest newer release that none of the advisories covering your
   version covers. **Move to** is the lowest newer release that no advisory covers, except
   advisories that cover every release (listed as `no fix yet`). **Same major** applies the same
   rule within your current major version (for `0.x`, within the minor version).
4. With history on, each GitHub advisory covering your version is compared with its first commit in
   [github/advisory-database](https://github.com/github/advisory-database).

Version ranges follow the [OSV schema](https://ossf.github.io/osv-schema/), with PEP 440 ordering for
PyPI and SemVer 2.0 for npm.

## Limits

- "Clear of every known advisory" means no *published* advisory covers that version. It does not
  mean the version is safe, and a new advisory can arrive tomorrow.
- Only exact pins are checked. Ranges such as `flask>=2` are skipped; use a lockfile.
- PyPI and npm only, for now.
- The history check follows each advisory file's path, so it starts when the advisory was reviewed.
- Data is fetched live from api.osv.dev, pypi.org, registry.npmjs.org, api.github.com and
  raw.githubusercontent.com. Package names and versions from your lockfile are sent to them; nothing
  else is.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). The tests run offline.

## Licence

MIT

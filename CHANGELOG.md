# Changelog

## 0.1.0 - 2026-12-30

First release.

- Reads `requirements*.txt`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`,
  `yarn.lock`, `poetry.lock`, `uv.lock` and `pylock.toml`, or single packages given with `--package`.
- For each dependency covered by an OSV advisory, reports the minimum fix, the advisories that still
  cover it, the lowest release clear of every known advisory, and the lowest such release in the
  same major version.
- Compares each GitHub advisory with its first published revision and reports a changed fix.
- Text, Markdown and JSON reports; `--fail-on` for CI; a composite GitHub Action that also writes
  the job summary.

# Security policy

## Reporting a vulnerability

Use **Report a vulnerability** on the repository's Security tab. Please do not open a public issue.
Only the latest release is supported.

In scope, for example:

- a lockfile that makes `fixpick` run code, hang, or forge its own output
- a vulnerable dependency that is reported as clean, or a recommended version that is covered by
  an advisory fixpick downloaded
- `fixpick` contacting a host other than `api.osv.dev`, `pypi.org`, `registry.npmjs.org`,
  `api.github.com` and `raw.githubusercontent.com`, or leaking the token

For a vulnerability in one of the checked packages, contact that package's maintainers. For a wrong
advisory, suggest a change in the [GitHub Advisory Database](https://github.com/github/advisory-database).

## Design notes

- Lockfiles are untrusted. They are parsed as JSON, TOML or text only, and nothing in them is run.
- `GITHUB_TOKEN` is only sent to `api.github.com`.

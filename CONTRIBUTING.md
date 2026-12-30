# Contributing

## Setup

```console
$ python -m venv .venv
$ . .venv/bin/activate          # Windows: .venv\Scripts\activate
$ python -m pip install -e ".[dev]"
$ python -m pytest
$ ruff check . && ruff format --check . && mypy
```

The tests never touch the network: `tests/conftest.py` serves OSV, registry and GitHub answers from
dictionaries. Please add a test there for any new lockfile format or version rule.

## Good first changes

- another lockfile format (`pnpm-lock.yaml`, `yarn.lock`, `Pipfile.lock`)
- another ecosystem that OSV covers and whose registry lists releases

# licence-verifier

> The program in this repository was written by an airlock worker, a model in a sandbox, from [the specification](https://github.com/floyda/licence-spec), and passed tests the worker never saw before a person reviewed and merged it as a pull request. The only commits made by hand set up the empty skeleton and added this note. It is part of the worked example for [airlock](https://github.com/floyda/airlock), a software factory on one Mac in which a model codes each ticket in a sandbox and tests it never sees decide whether the work passes. The record of how it was built, with every run and figure, is in [airlock-lab](https://github.com/floyda/airlock-lab).

The program on the device that verifies a licence file offline, using public keys it already holds, before it reads anything inside it.
The contract it meets is the licence specification, kept in the `licence-spec` repository and not here.
The code is written by airlock workers from tickets, each reviewed and merged by a person.
`PROJECT-CONTRACT.md` says what this project provides for airlock to build and test it.

`licence-verify --file <licence> --keys <keys.json> --device-id <id> [--now <time>] --state <state.json>`
prints one JSON result and exits 0 (valid), 1 (rejected) or 2 (usage error).

## Commands

Dependencies are managed with `uv` and locked in `uv.lock`.

| Task | Command |
|---|---|
| Install | `uv sync` |
| Build (program, with dependencies, into `out/`) | `sh build.sh` |
| Test | `uv run pytest` |
| Lint | `uv run ruff check .` |
| Format | `uv run ruff format .` (check only: `uv run ruff format --check .`) |
| Type check | `uv run mypy` |

The built program is `out/bin/licence-verify`; it needs only `python3` (3.12 or later) besides `out/`.

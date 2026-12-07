# Contributing to Beacon Hunter

Thanks for helping improve Beacon Hunter. It is a defensive blue-team tool; all
contributions must keep it safe and authorization-respecting.

## Development setup

```shell
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Run checks before opening a PR

```shell
ruff check .
pytest -q
pytest -q --cov=beacon_hunter --cov-report=term-missing
```

CI runs the same checks on Python 3.9–3.12.

## Adding a detection signal

1. Implement it in `beacon_hunter/detection/signals.py` as a `Signal` with a
   clear `name`, `score`, `weight`, and human-readable `evidence`.
2. Add or update tests in `tests/`.
3. Document the new option in `README.md` and `examples/beacon-hunter.yaml` if it
   is configurable.

## Adding an ingest format

1. Put a parser in `beacon_hunter/ingest/`, returning `Event` objects.
2. Reuse `to_int` / `_clean` helpers so malformed rows are tolerated.
3. Wire it into `_load_events` in `cli.py` and export it from `ingest/__init__.py`.
4. Add a test with a small sample.

## Documentation

Architecture, tuning guidance and integration recipes live in `docs/`. Update
them when you change scoring weights, add a report format or add a CLI command.

## Code style

- Keep the tool dependency-light (click, rich, pyyaml).
- No network calls at runtime.
- Escape untrusted strings in any report output.
- Every finding is a hypothesis: never present scores as proof of compromise.

## Reporting security issues

See `SECURITY.md`. Do not open public issues for exploitable problems.

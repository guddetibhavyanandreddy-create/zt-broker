# Contributing to ZeroTrust AI Broker

We welcome contributions under the [Apache 2.0 License](LICENSE).

## Development Setup
```bash
uv sync
uv run --no-sync python scripts/fetch_model.py
uv run --no-sync pre-commit install
```

## Quality Gates
Every pull request must pass all gates enforced in `.github/workflows/ci.yml`:
1. `make lint` (`ruff format --check` and `ruff check` with `E, F, I, B, UP, S, SIM, RUF, ASYNC, PL`)
2. `make typecheck` (`mypy --strict src`)
3. `make test` (`pytest` across unit, property, red-team, benign, and performance suites)
4. `make bronze` (`BRONZE: PASS` and `AUDIT: PASS` against Sentinel Sandbox)
5. Zero hard-coded sandbox IDs, attack payloads, or secrets in `src/` or `policies/`

## Commit Convention
Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `test:`, `docs:`, `perf:`, `refactor:`.

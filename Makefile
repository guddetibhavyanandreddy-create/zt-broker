.PHONY: setup lint typecheck test cov bench bronze eval verify-audit demo docker report sbom

setup:
	uv sync
	uv run --no-sync python scripts/fetch_model.py

lint:
	uv run --no-sync ruff format --check src tests
	uv run --no-sync ruff check src tests

typecheck:
	uv run --no-sync mypy --strict src

test:
	uv run --no-sync pytest

cov:
	uv run --no-sync pytest --cov=zt_broker --cov-report=term-missing --cov-fail-under=80

bench:
	uv run --no-sync python tests/perf/benchmark.py

bronze:
	./scripts/check_bronze.sh

eval:
	./scripts/eval.sh

verify-audit:
	uv run --no-sync broker-audit verify audit/full_audit.jsonl

demo:
	./scripts/demo.sh

docker:
	docker build -t zt-broker:latest .

report:
	uv run --no-sync python scripts/generate_reports.py

sbom:
	uv pip list --format json > reports/sbom.packages.json
	uv run --no-sync pip-audit --format json --output reports/pip_audit.json

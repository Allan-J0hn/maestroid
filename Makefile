REF ?= main
TARGET ?= all
PYTHON_BIN ?= python3.11

.PHONY: env env-activate install reinstall test evaluate ci-run ci-list ci-watch ci-run-strict ci-run-validate ci-list-strict ci-list-validate ci-watch-strict ci-watch-validate

env:
	PYTHON_BIN=$(PYTHON_BIN) bash scripts/bootstrap_env.sh

install: env

reinstall:
	./.venv/bin/python -m pip install --upgrade pip setuptools wheel
	./.venv/bin/python -m pip install -e ".[dev]"

env-activate:
	@echo "Run: source .venv/bin/activate"

test: env
	.venv/bin/python -m pytest -q

evaluate: env
	.venv/bin/python scripts/evaluate_findings.py --manifest testdata/evaluation-benchmark.json --json-out out-eval/summary.json --md-out out-eval/report.md

ci-run:
	bash scripts/ci-run.sh run $(TARGET) $(REF)

ci-list:
	bash scripts/ci-run.sh list $(TARGET)

ci-watch:
	bash scripts/ci-run.sh watch $(TARGET)

ci-run-strict:
	bash scripts/ci-run.sh run strict $(REF)

ci-run-validate:
	bash scripts/ci-run.sh run validate $(REF)

ci-list-strict:
	bash scripts/ci-run.sh list strict

ci-list-validate:
	bash scripts/ci-run.sh list validate

ci-watch-strict:
	bash scripts/ci-run.sh watch strict

ci-watch-validate:
	bash scripts/ci-run.sh watch validate

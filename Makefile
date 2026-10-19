REF ?= main
TARGET ?= all
PYTHON_BIN ?= python3.12

.PHONY: env env-activate install reinstall test evaluate ci-run ci-list ci-watch ci-run-strict ci-run-validate ci-list-strict ci-list-validate ci-watch-strict ci-watch-validate ci-run-tests ci-list-tests ci-watch-tests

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
	.venv/bin/python scripts/evaluate_detectors.py --manifest testdata/detectors/benchmark.json --json-out out-eval/detectors-summary.json --md-out out-eval/detectors-report.md
	.venv/bin/python scripts/evaluate_findings.py --manifest testdata/evaluation-benchmark.json --json-out out-eval/summary.json --md-out out-eval/report.md
	.venv/bin/python scripts/evaluate_dataflow.py --manifest testdata/dataflow/benchmark.json --json-out out-eval/dataflow-summary.json --md-out out-eval/dataflow-report.md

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

ci-run-tests:
	bash scripts/ci-run.sh run tests $(REF)

ci-list-strict:
	bash scripts/ci-run.sh list strict

ci-list-validate:
	bash scripts/ci-run.sh list validate

ci-list-tests:
	bash scripts/ci-run.sh list tests

ci-watch-strict:
	bash scripts/ci-run.sh watch strict

ci-watch-validate:
	bash scripts/ci-run.sh watch validate

ci-watch-tests:
	bash scripts/ci-run.sh watch tests

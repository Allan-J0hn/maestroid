#!/usr/bin/env bash
set -euo pipefail

STRICT_WORKFLOW="strict-container-scan.yml"
VALIDATE_WORKFLOW="validate-openclaw-contracts.yml"
TESTS_WORKFLOW="tests.yml"

usage() {
  cat <<'EOF'
Usage:
  scripts/ci-run.sh run [strict|validate|tests|all] [ref]
  scripts/ci-run.sh list [strict|validate|tests|all]
  scripts/ci-run.sh watch [strict|validate|tests|all]

Examples:
  scripts/ci-run.sh run all main
  scripts/ci-run.sh list strict
  scripts/ci-run.sh watch validate
  scripts/ci-run.sh watch tests
EOF
}

require_gh() {
  if ! command -v gh >/dev/null 2>&1; then
    echo "gh CLI is required. Install it first." >&2
    exit 1
  fi
}

run_one() {
  local workflow="$1"
  local ref="$2"
  gh workflow run "$workflow" --ref "$ref"
}

list_one() {
  local workflow="$1"
  gh run list --workflow "$workflow" --limit 1
}

watch_one() {
  local workflow="$1"
  local run_id
  run_id="$(gh run list --workflow "$workflow" --limit 1 --json databaseId --jq '.[0].databaseId')"
  if [[ -z "$run_id" || "$run_id" == "null" ]]; then
    echo "No runs found for $workflow" >&2
    exit 1
  fi
  gh run watch "$run_id" --exit-status
}

ACTION="${1:-}"
TARGET="${2:-all}"
REF="${3:-main}"

if [[ -z "$ACTION" ]]; then
  usage
  exit 1
fi

require_gh

case "$ACTION" in
  run)
    case "$TARGET" in
      strict) run_one "$STRICT_WORKFLOW" "$REF" ;;
      validate) run_one "$VALIDATE_WORKFLOW" "$REF" ;;
      tests) run_one "$TESTS_WORKFLOW" "$REF" ;;
      all)
        run_one "$STRICT_WORKFLOW" "$REF"
        run_one "$VALIDATE_WORKFLOW" "$REF"
        run_one "$TESTS_WORKFLOW" "$REF"
        ;;
      *) usage; exit 1 ;;
    esac
    ;;
  list)
    case "$TARGET" in
      strict) list_one "$STRICT_WORKFLOW" ;;
      validate) list_one "$VALIDATE_WORKFLOW" ;;
      tests) list_one "$TESTS_WORKFLOW" ;;
      all)
        echo "--- Strict Container Scan ---"
        list_one "$STRICT_WORKFLOW"
        echo "--- Validate OpenClaw Contracts ---"
        list_one "$VALIDATE_WORKFLOW"
        echo "--- Tests ---"
        list_one "$TESTS_WORKFLOW"
        ;;
      *) usage; exit 1 ;;
    esac
    ;;
  watch)
    case "$TARGET" in
      strict) watch_one "$STRICT_WORKFLOW" ;;
      validate) watch_one "$VALIDATE_WORKFLOW" ;;
      tests) watch_one "$TESTS_WORKFLOW" ;;
      all)
        echo "Watching latest Strict Container Scan run"
        watch_one "$STRICT_WORKFLOW"
        echo "Watching latest Validate OpenClaw Contracts run"
        watch_one "$VALIDATE_WORKFLOW"
        echo "Watching latest Tests run"
        watch_one "$TESTS_WORKFLOW"
        ;;
      *) usage; exit 1 ;;
    esac
    ;;
  *)
    usage
    exit 1
    ;;
esac

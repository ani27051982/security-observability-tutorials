#!/usr/bin/env bash
# Collect the coverage reports of one folder (Python coverage.xml and every Java jacoco.xml),
# enforce 90% line coverage and write the folder's badge to .coverage-badges/.
# Usage: tools/coverage_section.sh <folder> <badge-name>
# Author: Animesh Kumar Dubey
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SECTION="${1:?folder}"; NAME="${2:?badge name}"
cd "$ROOT"
REPORTS=()
[ -f coverage.xml ] && REPORTS+=(--report coverage.xml)
while IFS= read -r f; do REPORTS+=(--report "$f"); done < <(find "$SECTION" -path '*/target/site/jacoco/jacoco.xml' | sort)
if [ "${#REPORTS[@]}" -eq 0 ]; then echo "No coverage reports for $SECTION" >&2; exit 1; fi
python3 .github/scripts/coverage_badge.py "${REPORTS[@]}" --name "$NAME" --label "$NAME coverage" --fail-under 90 --out .coverage-badges

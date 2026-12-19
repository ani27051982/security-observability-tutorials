#!/usr/bin/env bash
# Build and test every Java lesson under one folder in a single Maven run, with the 90% coverage gate.
# Usage: tools/java_section.sh <folder> [extra mvn args]   e.g. tools/java_section.sh security/jwt
# It writes a throwaway aggregator POM listing every <lesson>/java/pom.xml it finds, so lessons stay
# independent and nobody has to keep a module list up to date.
# Author: Animesh Kumar Dubey
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SECTION="${1:?usage: tools/java_section.sh <folder> [mvn args]}"; shift || true
cd "$ROOT"
mvn -B -q -ntp -f java-parent/pom.xml install
mapfile -t POMS < <(find "$SECTION" -path '*/java/pom.xml' -not -path '*/target/*' | sort)
if [ "${#POMS[@]}" -eq 0 ]; then echo "No Java lessons under $SECTION."; exit 0; fi
AGG="$ROOT/.java-aggregator-$(echo "$SECTION" | tr '/' '-').xml"
{
  echo '<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>'
  echo '<groupId>dev.animesh.secobs</groupId><artifactId>aggregator</artifactId><version>1.0.0</version><packaging>pom</packaging><modules>'
  for p in "${POMS[@]}"; do echo "<module>$(dirname "$p")</module>"; done
  echo '</modules></project>'
} > "$AGG"
trap 'rm -f "$AGG"' EXIT
echo "Java lessons in $SECTION: ${#POMS[@]}"
mvn -B -ntp -f "$AGG" verify "$@"

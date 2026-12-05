#!/bin/sh
# SPDX-FileCopyrightText: 2026 QuantX
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Conventions that were prose: no decorative separator comments in tracked source, and, with a
# base revision as the first argument, Conventional Commits subjects (type, at most 72
# characters, no trailing period) on every non-merge commit since it.
set -eu
cd "$(dirname "$0")/../.."
status=0

separators=$(git ls-files -- '*.java' '*.kt' '*.kts' '*.sh' '*.yml' '*.yaml' '*.ts' '*.py' ':!sdks' ':!gradlew' |
  xargs grep -nE '^[[:space:]]*(//|#|/?\*+)[[:space:]]*.*(-{8,}|={8,}|~{8,}|[─━═]{3,})' || true)
if [ -n "$separators" ]; then
  echo "decorative separator comments:" >&2
  echo "$separators" >&2
  status=1
fi

if [ "${1:-}" != "" ]; then
  subjects=$(git log --no-merges --format=%s "$1..HEAD" | grep -vE '^Revert "' || true)
  bad=$(printf '%s\n' "$subjects" | grep -vE '^(feat|fix|docs|style|refactor|perf|test|chore|ci|build|revert)(\([A-Za-z0-9.,/_-]+\))?!?: [^ ].*[^.]$' || true)
  long=$(printf '%s\n' "$subjects" | grep -vE '^build\(deps' | grep -E '^.{73,}$' || true)
  if [ -n "$bad$long" ]; then
    echo "commit subjects must be \`type(scope): subject\`, at most 72 characters, no trailing period:" >&2
    printf '%s\n' "$bad" "$long" | grep -v '^$' >&2
    status=1
  fi
fi
exit $status

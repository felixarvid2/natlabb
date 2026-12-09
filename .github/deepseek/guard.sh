#!/usr/bin/env bash
# Spärren före publicering. Användaren har bett om inga ytterligare begränsningar av DeepSeek, så
# här finns bara tre saker, och de två sista är tekniska eller användarens av-knapp, inte policy:
#   (a) en tom ändring avvisas (det finns inget att publicera);
#   (b) ändringar under .github/workflows/ avvisas eftersom GitHub vägrar push av workflowfiler
#       med GITHUB_TOKEN, så publiceringen skulle misslyckas ändå;
#   (c) docs/agent/PAUSED avvisas så att användarens av-knapp fortsätter fungera: agenten får
#       inte kunna lyfta en paus (och inte heller skapa filen och pausa sig själv).
# Körs i publiceringsjobbet på en färsk utcheckning med patchen applicerad (ingen agentkod körs
# där). Användning: guard.sh <bas-sha>
set -euo pipefail
base="$1"
fail=0
reject() {
  echo "REJECTED: $*"
  fail=1
}

changed="$(git diff --cached --name-only "$base")"
if [ -z "$changed" ]; then
  reject "the change is empty"
fi

while IFS= read -r f; do
  [ -z "$f" ] && continue
  case "$f" in
    .github/workflows/*)
      reject "workflow file changed: $f (GitHub refuses pushes of workflow files with GITHUB_TOKEN, so publishing would fail anyway)"
      ;;
    docs/agent/PAUSED)
      reject "docs/agent/PAUSED changed (the owner's off switch)"
      ;;
  esac
done <<<"$changed"

if [ "$fail" -ne 0 ]; then
  exit 1
fi
echo "guard: ok ($(printf '%s\n' "$changed" | wc -l) changed files)"

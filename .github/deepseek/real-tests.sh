#!/usr/bin/env bash
# Kör de riktiga nättesterna (tests/real_*.rs) som root, som jobbet `integration` i ci.yml: bygg som
# den vanliga användaren (cargo finns bara i dess miljö) och kör testprogrammen med sudo och
# NATLABB_REAL=1. Används av checks.sh och av agenten själv medan den arbetar.
#
#   real-tests.sh                 alla testfiler under tests/
#   real-tests.sh real_services   bara testfiler vars namn innehåller "real_services"
#   real-tests.sh real_services dns   och bara tester vars namn innehåller "dns"
#
# Avslutar med fel om något test misslyckas eller om namnrymder blev kvar efteråt.
set -uo pipefail
shopt -s lastpipe
filter="${1:-}"
name_filter="${2:-}"

list="$(mktemp)"
if ! cargo test --locked --no-default-features --test '*' --no-run --message-format=json 2>/dev/null \
  | jq -r 'select(.executable != null and .profile.test == true) | .executable' >"$list"; then
  echo "Kunde inte bygga testerna:"
  cargo test --locked --no-default-features --test '*' --no-run 2>&1 | tail -n 60
  exit 1
fi

out="$(mktemp)"
before="$(ip netns list 2>/dev/null | awk '{print $1}' | sort)"
status=0
ran=0
while read -r exe; do
  [ -z "$exe" ] && continue
  base="$(basename "$exe")"
  if [ -n "$filter" ] && [[ "$base" != *"$filter"* ]]; then
    continue
  fi
  ran=$((ran + 1))
  echo "== $base"
  args=(--test-threads=1)
  [ -n "$name_filter" ] && args=("$name_filter" "${args[@]}")
  # Utskrifterna från lyckade tester döljs, men "SKIPPAR ..." syns med --nocapture.
  if ! sudo env NATLABB_REAL=1 PATH="$PATH:/usr/sbin:/sbin" "$exe" "${args[@]}" --nocapture 2>&1 \
    | tee -a "$out"; then
    status=1
  fi
done <"$list"

if [ "$ran" -eq 0 ]; then
  echo "Inga testfiler matchade \"$filter\"."
  exit 1
fi

# Sammanfattning sist, så att den syns även när bara slutet av utskriften visas.
echo
echo "== Sammanfattning"
grep -E "^test .* \.\.\. FAILED|panicked at|^SKIPPAR|SKIPPAR " "$out" | head -n 40 || true
# Felets sista rader (själva felmeddelandet står precis före "note: run with ...").
grep -B6 "note: run with" "$out" | grep -vE "^--$|note: run with|^\s*$" | cut -c1-300 | head -n 40 || true

after="$(ip netns list 2>/dev/null | awk '{print $1}' | sort)"
left="$(comm -13 <(echo "$before") <(echo "$after") | sed '/^$/d')"
if [ -n "$left" ]; then
  echo "Namnrymder blev kvar efter testerna (de ska rivas av testet):"
  echo "$left"
  status=1
fi
exit $status

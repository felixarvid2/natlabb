#!/usr/bin/env bash
# Kontrollerna som agentens ändring ska klara i agentjobbet. Hela CI (ci.yml) körs igen på den
# pushade grenen innan något mergas, bland annat de riktiga nättesterna som kräver root.
# Skriver en kort felrapport till stdout och avslutar med fel vid första misslyckade kontrollen.
set -uo pipefail

run() {
  local name="$1"
  shift
  local log
  log="$(mktemp)"
  if ! "$@" >"$log" 2>&1; then
    echo "### Check failed: $name"
    echo '```'
    tail -n 120 "$log"
    echo '```'
    return 1
  fi
  echo "ok: $name"
}

# Samma kommandon som jobbet `check` i ci.yml. De riktiga nättesterna hoppar över sig själva utan
# NATLABB_REAL=1, så de körs inte här.
run fmt cargo fmt --check &&
  run clippy cargo clippy --locked --all-targets -- -D warnings &&
  run test cargo test --locked

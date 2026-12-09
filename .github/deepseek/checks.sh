#!/usr/bin/env bash
# Kontrollerna som agentens ändring ska klara i agentjobbet: samma som jobben `check` och
# `integration` i ci.yml, så att fel i de riktiga nättesterna hittas här och kan lagas i en
# reparationsrunda i stället för att stoppa PR:en. Hela CI körs ändå igen innan något mergas.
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

here="$(dirname "${BASH_SOURCE[0]}")"
run fmt cargo fmt --check &&
  run clippy cargo clippy --locked --all-targets -- -D warnings &&
  run test cargo test --locked &&
  run "real network tests (root)" bash "$here/real-tests.sh"

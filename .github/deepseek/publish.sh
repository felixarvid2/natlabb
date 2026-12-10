#!/usr/bin/env bash
# Applicerar agentens patch på en färsk utcheckning, kör spärren, pushar en gren, öppnar en PR,
# kör hela CI på den och mergar den till main när CI är grön. Ingen agentskriven kod körs här.
#
# Förväntar sig: GH_TOKEN, BASE_SHA, AGENT_OUT (nedladdad artefakt), GUARD (kopia av guard.sh
# gjord innan patchen applicerades), RUN_URL.
set -euo pipefail

repo="$GITHUB_REPOSITORY"
branch="deepseek/run-${GITHUB_RUN_ID}"
summary() { echo "$*" >>"$GITHUB_STEP_SUMMARY"; }
# Kör ett gh-kommando igen vid tillfälliga fel hos GitHub (t.ex. "GraphQL: Something went wrong").
retry() {
  local i
  for i in 1 2 3 4 5; do
    "$@" && return 0
    echo "Attempt $i of 5 failed: $*" >&2
    sleep $((i * 15))
  done
  return 1
}
agent_name="DeepSeek agent"

git config user.name "Natlabb DeepSeek agent"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git checkout -q -b "$branch"
git apply --index --binary "$AGENT_OUT/change.patch"

if ! bash "$GUARD" "$BASE_SHA" >"$RUNNER_TEMP/guard.txt" 2>&1; then
  summary "## Rejected by the guard"
  summary '```'
  summary "$(cat "$RUNNER_TEMP/guard.txt")"
  summary '```'
  cat "$RUNNER_TEMP/guard.txt"
  exit 1
fi

title="$(head -n 1 "$AGENT_OUT/PR_TITLE.txt" 2>/dev/null | tr -d '\r' | cut -c 1-120 || true)"
[ -n "$title" ] || title="$agent_name run ${GITHUB_RUN_ID}"
status="$(cat "$AGENT_OUT/status")"

{
  cat "$AGENT_OUT/PR_BODY.md" 2>/dev/null || echo "(Agenten skrev ingen PR-text.)"
  echo
  echo "---"
  echo "Automatisk ändring av $agent_name. Körning: $RUN_URL"
  echo
  echo "Kontroller i agentjobbet: **$status**"
  echo
  cat "$AGENT_OUT/checks.md"
  echo
  echo "Guard: $(tail -n 1 "$RUNNER_TEMP/guard.txt")"
} >"$RUNNER_TEMP/body.md"

git -c core.hooksPath=/dev/null commit -q -m "$title" -m "Automated change by the $agent_name. Run: $RUN_URL"
remote="https://x-access-token:${GH_TOKEN}@github.com/${repo}.git"

# Main flyttar sig medan agenten och CI körs (andra PR:er mergas under tiden), så grenen tas upp
# till main före CI och igen före mergen. Returnerar 1, med grenen orörd, när main inte går att
# merga rent.
sync_main() {
  git -c core.hooksPath=/dev/null fetch -q "$remote" main
  git merge-base --is-ancestor FETCH_HEAD HEAD && return 0
  if ! git -c core.hooksPath=/dev/null merge -q --no-edit -m "Merge main into $branch" FETCH_HEAD; then
    git merge --abort 2>/dev/null || git reset -q --hard HEAD
    return 1
  fi
}
if ! sync_main; then
  # Utan main inmergad sitter grenen på den gamla basen, och GitHub vägrar skapa en gren vars
  # workflowfiler skiljer sig från mains (GITHUB_TOKEN saknar `workflows`-rättighet), så ingen PR
  # går att öppna. Inget publiceras; uppgiften ligger kvar för nästa körning, som utgår från nya main.
  summary "## Not published: conflicts with main"
  summary "The change (agent checks: $status) does not merge cleanly with the current main. The task stays open for the next run."
  exit 1
fi
sha="$(git rev-parse HEAD)"
git -c core.hooksPath=/dev/null push -q "$remote" "HEAD:refs/heads/$branch"

gh label create deepseek --repo "$repo" --color 1f6feb --description "Change by the DeepSeek agent" 2>/dev/null || true
url="$(gh pr create --repo "$repo" --base main --head "$branch" --title "$title" --body-file "$RUNNER_TEMP/body.md" --label deepseek)"
num="${url##*/}"
summary "PR: $url"

close() {
  retry gh pr close "$num" --repo "$repo" --delete-branch --comment "$1" || true
  summary "Closed without merging: $1"
  exit 1
}
close_conflict() {
  gh label create conflict --repo "$repo" --color d73a4a --description "Closed: conflicted with main" 2>/dev/null || true
  gh pr edit "$num" --repo "$repo" --add-label conflict || true
  close "$1"
}

[ "$status" = passed ] || close "The checks in the agent job still failed after the repair rounds (see the PR body)."

# Kör hela CI på grenens huvud ($sha) och stänger PR:en om den misslyckas. CI startas med
# workflow_dispatch eftersom en PR som GITHUB_TOKEN öppnar inte startar pull_request-körningar.
# Väntan frågar REST-API:t om körningens status (alla jobb, inklusive `integration`) och tål
# tillfälliga fel: `gh run watch` avbröts av ett enstaka GraphQL-fel och lämnade en grön PR omergad.
wait_ci() {
  local state fails=0
  while :; do
    if state="$(gh api "repos/$repo/actions/runs/$ci_run" --jq '.status + " " + (.conclusion // "")' 2>/dev/null)"; then
      fails=0
      case "$state" in
        "completed success") return 0 ;;
        completed*) return 1 ;;
      esac
    else
      fails=$((fails + 1))
      [ "$fails" -lt 20 ] || return 2
    fi
    sleep 30
  done
}
run_ci() {
  retry gh workflow run ci.yml --repo "$repo" --ref "$branch"
  ci_run=""
  for _ in $(seq 1 30); do
    ci_run="$(gh run list --repo "$repo" --workflow ci.yml --branch "$branch" --event workflow_dispatch \
      --json databaseId,headSha --jq ".[] | select(.headSha == \"$sha\") | .databaseId" | head -n 1)" || ci_run=""
    [ -n "$ci_run" ] && break
    sleep 10
  done
  [ -n "$ci_run" ] || close "CI could not be started on the branch."
  ci_url="https://github.com/${repo}/actions/runs/${ci_run}"
  local rc=0
  wait_ci || rc=$?
  case "$rc" in
    0) ;;
    1) close "CI failed: $ci_url" ;;
    *) close "The CI status could not be read from GitHub: $ci_url" ;;
  esac
}

run_ci
# Före mergen: ta in det som nått main under CI och testa resultatet igen, högst två gånger till;
# därefter gäller den sista gröna körningen och GitHubs egna mergekontroller.
for _ in 1 2; do
  sync_main || close_conflict "Main changed during CI and now conflicts with this change. The task stays open for the next run. Last CI: $ci_url"
  [ "$(git rev-parse HEAD)" = "$sha" ] && break
  sha="$(git rev-parse HEAD)"
  git -c core.hooksPath=/dev/null push -q "$remote" "HEAD:refs/heads/$branch"
  summary "Merged main into the branch during CI; running CI again."
  run_ci
done

merged() { [ "$(gh api "repos/$repo/pulls/$num" --jq .merged 2>/dev/null)" = true ]; }
retry gh pr merge "$num" --repo "$repo" --merge --delete-branch --match-head-commit "$sha" \
  || merged || { summary "Could not merge after green CI: $ci_url"; exit 1; }
summary "Merged after green CI: $ci_url"

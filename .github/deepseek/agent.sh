#!/usr/bin/env bash
# Kör en DeepSeek-session (Claude Code CLI riktad mot openscale), sedan kontrollerna, och ger
# agenten reparationsrundor om de misslyckas. Skriver allt publiceringsjobbet behöver till
# $AGENT_OUT. Jobbet har bara läsrättigheter; inget här kan pusha.
#
# Ingen tidsgräns och inget tak för antal turer: användaren har bett om att DeepSeek inte begränsas.
# Det enda taket är jobbets timeout-minutes (360, GitHub-hostade runners högsta värde). För att
# arbetet inte ska gå förlorat om jobbet når det taket avbryts agenten ca 25 minuter innan, så att
# kontrollerna hinner köras och patchen sparas (AGENT_JOB_BUDGET_MIN, standard 335 minuter räknat
# från skriptets start).
#
# Förväntar sig: BASE_SHA, AGENT_OUT, AGENT_CONTEXT, AGENT_TOOLS (kopior av PROMPT.md och
# checks.sh gjorda innan agenten körde, så att agenten inte kan ändra dem mitt i körningen) och
# NEXT_TASK (uppgiften choose.py valde).
# Valfritt: AGENT_REPAIR_ROUNDS (standard 3).
set -uo pipefail

repair_rounds="${AGENT_REPAIR_ROUNDS:-3}"
case "$repair_rounds" in '' | *[!0-9]*) repair_rounds=3 ;; esac

log="$AGENT_OUT/agent.jsonl"
mkdir -p "$AGENT_OUT"

start=$(date +%s)
budget_min="${AGENT_JOB_BUDGET_MIN:-335}"
case "$budget_min" in '' | *[!0-9]*) budget_min=335 ;; esac
# Sekunder kvar tills agenten måste sluta (minus 15 minuter för kontroller och patch).
remaining() {
  echo $((budget_min * 60 - 900 - ($(date +%s) - start)))
}

run_agent() {
  local left
  left="$(remaining)"
  if [ "$left" -lt 300 ]; then
    echo "agent skipped: less than 5 minutes left: $*" | head -c 200 >>"$AGENT_OUT/agent-exits.txt"
    echo >>"$AGENT_OUT/agent-exits.txt"
    return
  fi
  timeout "${left}s" claude "$@" \
    --permission-mode bypassPermissions \
    --output-format stream-json --verbose >>"$log" 2>&1
  echo "agent exit $?: $*" | head -c 200 >>"$AGENT_OUT/agent-exits.txt"
  echo >>"$AGENT_OUT/agent-exits.txt"
}

prompt="$(cat "$AGENT_TOOLS/PROMPT.md")

## Run context

- AGENT_OUT=$AGENT_OUT (write PR_TITLE.txt and PR_BODY.md here)
- AGENT_CONTEXT=$AGENT_CONTEXT (recent-failures.md lists recently failed agent PRs)
- AGENT_TOOLS=$AGENT_TOOLS (checks.sh and real-tests.sh: \`bash $AGENT_TOOLS/real-tests.sh real_services\`
  runs one real test file as root)
- Started $(date -u +%Y-%m-%dT%H:%MZ).

## Chosen task

The backlog chooser (\`.github/deepseek/choose.py\`) picked this task. Take it, unless
recent-failures.md shows that it failed twice (then follow step 1 of \"Your task this run\"):

$NEXT_TASK"

run_agent -p "$prompt"

status=failed
last=$((repair_rounds + 1))
for round in $(seq 1 "$last"); do
  if bash "$AGENT_TOOLS/checks.sh" >"$AGENT_OUT/checks.md"; then
    status=passed
    break
  fi
  [ "$round" -eq "$last" ] && break
  repair="The checks failed after your change. Fix the code. The advice in .github/deepseek/PROMPT.md
still applies: never weaken, skip or delete a test. Update PR_BODY.md with the real results.

$(cat "$AGENT_OUT/checks.md")"
  run_agent -c -p "$repair"
done

echo "$status" >"$AGENT_OUT/status"
git add -A
git diff --cached --binary "$BASE_SHA" >"$AGENT_OUT/change.patch"
echo "status: $status, patch bytes: $(wc -c <"$AGENT_OUT/change.patch")"

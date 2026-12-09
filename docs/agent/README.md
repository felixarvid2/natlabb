# DeepSeek-agenten

En autonom kodagent arbetar med Nätlabb dygnet runt. Den är modellen DeepSeek
(`deepseek/deepseek-v4.1-flash` genom openscale-API:t), styrd av Claude Code CLI i GitHub Actions.
CLI:t är bara verktygsramen; det pratar med openscale, inte med Anthropic.

Valen som gäller här (på användarens begäran):

- **Ingen Claude-granskning och inget Claude-API.** Inget Anthropic-nyckel behövs, och ingen
  uppgift eskaleras till Claude. Bara DeepSeek.
- **Inga tids-, tur- eller storleksgränser för DeepSeek.** Agenten körs utan `--max-turns` och utan
  tidsgräns per runda. Det enda taket är att jobbet får köra högst 360 minuter, vilket är det mesta
  GitHub tillåter. Spärren före publicering avvisar bara tre saker (se nedan).
- **CI måste vara grön före merge.** Det är så ändringar landar säkert, och det begränsar inte vad
  DeepSeek får göra.

## Så går en körning till

`.github/workflows/deepseek-agent.yml` startar vid minut 23 och 53 varje timme, eller för hand
(Actions > DeepSeek agent > Run workflow). En körning pågår i taget; nästa väntar. Eftersom GitHubs
cron kan starta sent eller utebli startar varje körning vars agent gjorde en ändring själv nästa
körning (jobbet `next`), så agenten arbetar kontinuerligt så länge det finns arbete. En körning
utan ändring kedjar inte, och schemat tar över.

1. **gate** stoppar körningen om agenten är pausad (se "Pausa eller stoppa").
2. **agent** (bara läsrättigheter):
   - `.github/deepseek/choose.py` väljer första olösta uppgiften i `docs/agent/BACKLOG.md`. Finns
     ingen hoppas allt över (ingen installation, inga tokens) och körningen slutar tyst.
   - Runnern får samma paket, kärnmoduler och Open vSwitch som CI-jobbet `integration`, så att
     agenten har root (sudo) och kan köra de riktiga nättesterna själv medan den arbetar:
     `.github/deepseek/real-tests.sh [testfil] [testnamn]` bygger testerna och kör dem som root,
     visar en sammanfattning med fel och överhoppade tester, och fallerar om namnrymder blir kvar.
   - Agenten läser `.github/deepseek/PROMPT.md`, genomför uppgiften med tester och bockar av den.
   - Sedan körs `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`,
     `cargo test --locked` och de riktiga nättesterna (`.github/deepseek/checks.sh`, samma som
     CI-jobben `check` och `integration`). Misslyckas de får agenten reparationsrundor
     (standard 3, ändras med variabeln `DEEPSEEK_REPAIR_ROUNDS`; ingen tidsgräns per runda).
   - Resultatet blir en patch som artefakt. Jobbet kan inte skriva till repot.
3. **publish** (skrivrättigheter, färsk runner; kör aldrig agentens kod):
   - `.github/deepseek/guard.sh` avvisar en ändring som är tom, som rör `.github/workflows/`
     (GitHub vägrar push av workflowfiler med `GITHUB_TOKEN`, så publiceringen skulle misslyckas
     ändå) eller som rör `docs/agent/PAUSED` (din av-knapp). Inget annat avvisas.
   - Main mergas in i grenen, `deepseek/run-<id>` pushas och en PR med etiketten `deepseek` öppnas
     (etiketten skapas automatiskt).
   - Hela CI (`ci.yml`) startas på grenen med `workflow_dispatch` och publiceringen väntar på alla
     jobb, också `integration` med de riktiga nättesterna. Grön CI: PR:en mergas till `main` (merge
     commit). Röd CI: PR:en stängs med orsaken. Ändrades main under CI tas den in och CI körs om
     (högst två gånger till). Går main inte att merga rent stängs PR:en med etiketten `conflict`
     och uppgiften ligger kvar till nästa körning.
   - Stängda PR:er visas för agenten i nästa körning (`recent-failures.md`) så att den inte
     upprepar ett misslyckat tillvägagångssätt.

Mergar som görs med `GITHUB_TOKEN` startar inte `release.yml`. Agenten gör inga releaser om
uppgiften inte ber om det.

## Uppsättning (en gång)

1. Settings > Secrets and variables > Actions > New repository secret: `OPENSCALE_API` med
   openscale-nyckeln. (Secreten `OPENSCALE_API_KEY` fungerar också.)
2. Settings > Actions > General > Workflow permissions: välj "Read and write permissions" och bocka
   i "Allow GitHub Actions to create and approve pull requests".
3. Kör workflowet **Agent keys check** för hand för att se att nyckeln läses och accepteras.
4. Valfria repository-variabler: `DEEPSEEK_MODEL` (standard `deepseek/deepseek-v4.1-flash`; listan
   finns på `GET https://api.openscale.so/v1/models`) och `DEEPSEEK_REPAIR_ROUNDS` (standard 3).

Etiketterna `deepseek` och `conflict` skapas av publiceringsjobbet vid behov.

## Lägga till uppgifter

Redigera `docs/agent/BACKLOG.md`: skriv `- [ ] Uppgift` och spara på `main`. Agenten tar den första
olösta uppgiften uppifrån, så ordningen är prioriteten. Tom backlog betyder att körningen inte gör
något. Förklaringen av formatet står överst i filen.

En uppgift märkt `(claimed: claude)` är reserverad för en Claude-session, och agenten hoppar över
den. Claude-sessioner märker en uppgift så innan de börjar på den. Ta bort märket för att lämna
tillbaka uppgiften.

## Pausa eller stoppa

- **Pausfil (standard):** lägg en tom `docs/agent/PAUSED` på `main`. `gate` läser den från senaste
  main via API:t, så redan köade körningar stoppar, och `next` startar ingen ny. Ta bort filen för
  att fortsätta. Agenten kan inte lyfta pausen: `guard.sh` avvisar varje ändring av filen.
- **Utan commit:** Settings > Secrets and variables > Actions > Variables > `DEEPSEEK_AGENT_PAUSED`
  = `true`. Ta bort variabeln för att fortsätta.
- **Stäng av helt:** Actions > DeepSeek agent > "..." > Disable workflow.

En körning som redan passerat `gate` blir klar och kan fortfarande öppna och merga sin PR; avbryt
den under Actions om den inte ska det.

## Loggar

Varje körnings artefakt `agent-out` (14 dagar) innehåller hela agentens transkript
(`agent.jsonl`), kontrollrapporten (`checks.md`), patchen (`change.patch`), PR-texten och
`status`. Körningens sammanfattning visar PR-länk, CI-länk och eventuellt skälet till att något
inte publicerades.

## Gränser och risker

- Utan tidsgräns kan en körning gå i upp till 360 minuter (jobbets tak) och kostar tokens hela
  tiden. Pausa om det blir fel.
- Agenten får ändra nästan vad som helst (inklusive `CLAUDE.md`, `README.md` och
  `.github/deepseek/`). Det som skyddar `main` är den gröna CI:n. Kontrollera att CI:n täcker det
  du bryr dig om.
- CI-jobbet `audit` (`cargo audit`) kan bli rött av en ny sårbarhetsnotis som inte har med
  ändringen att göra; då stängs PR:en och uppgiften försöks igen.

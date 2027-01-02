# Att arbeta i det här repot

Nätlabb är ett Rust-program (egui) som bygger riktiga virtuella nät i Linux. Se README.md, och handboken i
`docs/handbok/` för varje funktion.

- Kör `cargo test` och `cargo clippy --all-targets` före varje commit.
- Programmet ändrar datorns nät som root. Städa alltid efter riktiga tester (`ip netns list`, `ovs-vsctl list-br`).
- All text i programmet och dokumentationen är på svenska.
- Stående godkännande från användaren: när kontrollerna går igenom, merga pull requesten till `main`
  (merge commit) utan att fråga först.

## Release

En molnsession får inte pusha taggar eller skapa releaser via API:t. En release görs därför som en PR:
höj `version` i `Cargo.toml`, lägg till en rad i `CHANGELOG.md` och skriv `docs/releases/vX.Y.Z.md`
(releasetexten). När PR:en mergas till `main` bygger `.github/workflows/release.yml` Debianpaketet och
publicerar release `vX.Y.Z` med `.deb` och `.sha256`. Programmets uppdateringskontroll hittar den sedan.
Kontrollera resultatet med `gh api repos/felixarvid2/natlabb/releases/tags/vX.Y.Z`.

## DeepSeek-agenten

En autonom agent arbetar mot `docs/agent/BACKLOG.md` (se `docs/agent/README.md`). Märk en uppgift
`(claimed: claude)` på `main` innan du börjar på den, så att agenten hoppar över den. Ändra inte
`docs/agent/PAUSED` om du inte blir ombedd: filen är användarens av-knapp. Ändra bara de rader i
backloggen som din uppgift behöver; nya uppgifter läggs sist.

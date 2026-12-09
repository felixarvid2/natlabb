# Agentens backlog

DeepSeek-agenten (se [README.md](README.md)) tar den **första olösta uppgiften** i den här filen:
en rad som börjar med `- [ ] `. Skriv varje uppgift som en egen punkt, gärna med fortsättningsrader
indragna under. Agenten bockar av den (`- [x]`) och skriver en rad `Klart: ...` under den.

- Uppgifter tas uppifrån och ned. Ändra ordningen för att ändra prioritet.
- `(claimed: claude)` först i en uppgift reserverar den för en Claude-session; agenten hoppar över den.
  Ta bort märket för att lämna tillbaka uppgiften.
- Är backlogen tom (inga `- [ ]`-rader utanför kommentarer) gör körningen ingenting och startar
  ingen ny körning.
- Håll uppgifterna små nog för en körning. Är en uppgift för stor delar agenten upp den.

<!--
Exempel (ta bort kommentarstecknen runt raden och skriv din egen uppgift):

- [ ] Visa MTU för varje kabel i inspektorn, med test.
  - [ ] (claimed: claude) Den här uppgiften arbetar en Claude-session med.
-->

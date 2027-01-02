# Nätlabb Academy och uppdrag

## Nätlabb Academy

Här övar du nätverk i små steg. Välj **Hjälp → Nätlabb Academy (övningar)…**, eller öppna det från välkomstfönstret.

- **1. IP-adresser och subnät:** quiz och uppgifter.
- **2. VLAN och trunkar.**
- **3. Routing och default gateway.**
- **4. NAT och brandväggar:** uppgifter i nftables. Vissa kontrolleras med en riktig ping i det byggda nätet.
- **5. Felsökning:** uppdrag med avsiktliga fel.
- **6. Dynamisk routing:** OSPF (grannar, areor och kostnad), BGP mellan två AS och RIP mot OSPF. Uppgifterna kräver att rutten kommer från protokollet, inte läggs för hand.
- **Projekt: Bygg företagsnätet:** ett företagsnät i fem steg.
- **Säkerhet:** tre försvarsövningar. En andra DHCP-server delar ut fel gateway (skydd: DHCP snooping), en enhet har routerns adress (ARP-inspektion) och en dator sitter i fel port (port security). Den obehöriga enheten är en vanlig enhet i ritningen; ingenting skickar förfalskade paket. Att ta bort enheten räknas inte, porten ska skyddas. Bygg nätet för att se felet och för att få de levande målen rättade. Riktigt test: `tests/real_sakerhet.rs`.

Uppgifterna rättas automatiskt. **Ledtråd** ger en vink och **Visa lösning** visar svaret. Dina framsteg sparas. Nästa lektion låses upp när den föregående är klar.

### Bygg företagsnätet

Ett scenario i fem steg där du bygger på samma ritning hela vägen: adressplan, router med NAT mot internet, brandvägg med DMZ, DNS och webbservrar bakom en lastbalanserare och till sist VPN till filialen. Nästa steg öppnas när det förra är klart, och ritningen följer med. Uppgifterna anger vilka namn enheterna ska ha, för det är så programmet hittar dem. Framsteget sparas, liksom nätet som det såg ut när du senast klarade en uppgift. **Ladda steget i ritningen** ger en färdig startpunkt om du vill börja mitt i.

Kontrollen görs i modellen (adresser, rutter, brandväggens zoner, DNS-uppslag). Bygg nätet för att prova på riktigt.

### Provläge

Knappen **Gör ett prov…** i Academy startar ett prov: flera felsökningsuppdrag i följd med en gemensam tidsgräns. Välj ämnen (feltyper), antal uppdrag (1 till 10) och tid. Ritningen ersätts först efter den vanliga frågan, klockan startar när första uppdraget ligger i ritningen, och efteråt kan du få tillbaka din egen ritning.

- Inga ledtrådar och inga lösningar. Felsök, paketvägen, rapporten, mallar, Öppna, Ny, Läs in nätet och ångra till ett tidigare uppdrag är avstängda så länge provet pågår.
- Uppdragen rättas av sig själva. Ett löst uppdrag ger 10, 20 eller 30 poäng efter svårighet, och hälften till om det löses inom halva sin andel av tiden. Överhoppade uppdrag och de som inte hinns med ger 0.
- Fönstret kan stängas under provet; tiden går vidare. Stängs programmet avbryts provet, och det som är löst finns kvar i historiken.
- Historiken (de 50 senaste försöken) visar poäng, andel, tid och vilka försök som avbröts.

Provet hindrar inte den som vill fuska på annat sätt, till exempel med en AI-koppling (MCP) eller `natlabb troubleshoot` på en sparad fil.

### Egna uppdrag och prov

**Nät → Egna uppdrag och slumpade fel…** (eller knappen i Academy). **Uppdragsredigeraren** gör uppdrag och prov: titel, beskrivning, en eller flera uppgifter med instruktion, startnät (den aktuella ritningen), mål, ledtrådar och poäng, och vid behov en tidsgräns för hela filen. Ett **prov** visar inga ledtrådar och stänger AI:n, felsökningen och paketvägen medan det pågår. **Rätta ritningen mot målen** låter dig prova att uppgiften går att lösa.

Målen rättas av programmet:

- en enhet når (eller når inte) en annan, med ping, stora paket (MTU) eller en TCP- eller UDP-port
- ett namn ger en viss adress
- ett gränssnitt har en adress i ett nät, en port är accessport eller trunk för VLAN
- en rutt finns, en tjänst körs
- minst ett visst antal enheter av en sort, eller inga fel i ritningen

Ping, TCP-portar (`nc`), tjänsters portar (`ss`) och namn (`dig`) går också att pröva i det byggda nätet med **Pröva i det byggda nätet**. UDP-portar och inställningar rättas bara mot ritningen. I ett prov rättas allt mot ritningen.

Filen (`.natuppdrag`, JSON med version) går att dela. Den behandlas som opålitlig: storlek, antal och längder är begränsade, befintliga gränssnitt, värdar som är datorn själv, Azure, egna diskfiler, QEMU-argument och redan befintliga containrar nekas, och innan du börjar visas vad ett bygge av den kör (containrar, VM:ar, nft-regler, tjänster). Inget körs förrän du bygger. Redigeraren sparar inte en fil med egna lösenord utan att du byter ut dem eller kryssar i att de får följa med. Ledtrådarna och målen står i klartext i filen, så den som läser filen ser dem.

```
natlabb uppdrag visa FIL
natlabb uppdrag start FIL labb.json [--uppgift 2]
natlabb uppdrag check FIL labb.json [--uppgift 2] [--live]
```

Ett exempel finns i `docs/exempel/tva-datorer.natuppdrag`.

### Slumpade fel

**Slumpa ett fel** tar ett fungerande nät (en mall eller din ritning) och lägger in fel: avstängda gränssnitt, fel nätmask, gateway, rutt eller VLAN, kabel i fel port, OSPF-area, BGP-AS, brandväggsregel, DHCP, DNS, NAT, VXLAN, MTU, loop utan STP, port security, tjänst på fel port. **Lätt** har ett enkelt fel, **medel** ett svårare och **svår** två eller tre fel som bryter samma mål, så att de döljer varandra. Programmet ser till att symtomet syns (målen var uppfyllda före felet) och rättar mot målen, så alla rättningar som når dem räknas. **Fröet** visas i titeln; samma frö, svårighet och nät ger samma uppdrag i samma version av Nätlabb. **Ge upp** visar felen. Efter ett rättat DHCP-fel i ett byggt nät behåller klienterna sina lån; riv och bygg om.

```
natlabb ovning --svarighet latt|medel|svar [--fro N] [--mall ID] --ut FIL.natuppdrag
```

### Klassrumsläge (för lärare)

**Hjälp → Klassrum (lärare)…** (eller kommandopaletten, Ctrl+K) är lärarens sida. Allt sker med filer: inget skickas över nätet, och elevernas namn och svar finns bara i de filer du väljer.

**1. Gör uppdraget** i uppdragsredigeraren. **Börja från exempel** ger två färdiga uppdrag (en övning om adresser och gateway, och ett prov om VLAN) att utgå från.

1. Rita startnätet och tryck **Använd ritningen som startnät**. Rita sedan det rätta nätet och tryck **Använd ritningen som facit**.
2. **Skapa mål ur facit** föreslår mål ur skillnaden mellan startnätet och facit (adresser, VLAN, rutter, vad som når och inte når, väg, routinggrannar, DHCP-lån, namn, HTTPS); kryssa för dem du vill ha. Egna mål går att lägga till: når/når inte, namn, adress, VLAN och trunk, rutt, tjänst, antal enheter, inga fel, går genom en enhet, OSPF- eller BGP-granne, DHCP-lån i ett intervall och HTTPS med giltigt certifikat.
3. Poäng kan ges för hela uppgiften (allt eller inget) eller per mål. Ledtrådar kan kosta poäng. **Frågor** kan vara flervalsfrågor, fri text eller tal (flera godtagbara svar skiljs med `|`).
4. Välj **Övning** eller **Prov**, tidsgräns, antal försök, om resultatet visas direkt eller först efter inlämningen, och vilka hjälpmedel som är tillåtna (felsökningen, paketvägen, AI-assistenten). I ett prov är AI:n alltid avstängd och det finns inga ledtrådar.
5. Spara **lärarfilen** (med mål, svar och facit) och **elevfilen**. Dela bara ut elevfilen.

**Övning och prov.** I en övning rättas målen på elevens dator och eleven får besked direkt, så elevfilen innehåller målen och svaren: den som vill kan läsa dem. I ett prov innehåller elevfilen bara uppgiften, startnätet och frågorna utan svar, och du rättar. Antalet försök räknas på elevens dator och går att kringgå, liksom tidsgränsen.

**Eleven** öppnar elevfilen under **Egna uppdrag och slumpade fel…**, löser uppgiften och trycker **Lämna in uppgiften**. Har nätet byggts trycker eleven först **Ta med det byggda nätet**, som kör ett allmänt urval av läsande prov (ping, portar, traceroute, routinggrannar, DHCP-adresser, namn och HTTPS) och lägger resultaten i inlämningen. Sedan skriver eleven sitt namn (får utelämnas) och sparar en `.natsvar`-fil.

**2. Rätta.** Samla filerna i en mapp, ange lärarfilen och mappen och tryck **Läs in**. Varje inlämning rättas om på ritningen (och med resultaten från det byggda nätet). Tabellen visar poäng, tid, försök och varningar, de vanligaste felen listas, och per elev visas varje mål, elevens ritning, facit och en jämförelse mellan dem. Du kan justera poängen och skriva en kommentar (sparas i `klassrum-bedomning.json` i mappen). Exportera som CSV (öppnas i kalkylprogram) eller HTML (skriv ut till PDF).

**Vad det inte skyddar mot.** Filerna är inte signerade. En summa i inlämningen visar om den ändrats av misstag, och överblicken varnar, men den som vet hur kan räkna om den. Ritningen rättas alltid om hos dig, men resultaten från det byggda nätet kommer från elevens dator och kan vara påhittade. Mål om byggda nät som inte finns i inlämningen rättas bara mot ritningen, och det står i varningarna. Ritningen i en inlämning följer med som den är, även lösenord eleven skrivit in. Inlämningar behandlas som opålitliga filer: storlek och antal är begränsade, de får inte peka på datorns egna gränssnitt eller liknande, och inget i dem körs.

```
natlabb klassrum elevfil LARARFIL ELEVFIL
natlabb uppdrag lamna-in ELEVFIL labb.json --ut kim.natsvar [--namn Kim] [--svar TEXT]... [--live]
natlabb klassrum ratta LARARFIL MAPP [--json|--csv] [--html rapport.html]
```

## Felsökningsuppdrag

Välj **Nät → Felsökningsuppdrag…**. Välj ett labb och en typ av fel, eller låt programmet slumpa. Ritningen ersätts då med en trasig kopia av labbet. Hitta felet och rätta det. Det finns tre nivåer av ledtråd. Nätlabb kontrollerar svaret automatiskt och säger **Rätt! …** när nätet fungerar.

Felen som kan väljas är fel VLAN, fel nätmask, saknad default route, fel gateway, fel VXLAN, en brandväggsregel som blockerar, ett gränssnitt som är avstängt, att vidarebefordran är av, fel NAT och fel DNS. I labb med dynamisk routing finns också fel OSPF-area, fel AS-nummer och passivt gränssnitt.

- **Fel NAT:** Linux-routern maskerar ut genom fel gränssnitt, eller har ingen NAT alls, så svaren från det yttre nätet hittar inte tillbaka. Målet är en dator i internet-nätet.
- **Brandvägg blockerar:** förutom en fri nft-regel kan en zonbrandvägg ha en tillåt-regel borttagen eller en nekande regel först i listan.
- **Fel DNS:** namnet (till exempel `www.foretag.se`) går inte att nå eftersom en A-post pekar fel eller saknas, eller datorn frågar fel namnserver. Adressen i sig fungerar. Uppdraget är löst när namnet ger samma adress som i det fungerande nätet och den nås.

Mallen **foretagsnat** är den enda som har både NAT, en zonbrandvägg och en DNS-server, så alla tre uppdragen finns där.

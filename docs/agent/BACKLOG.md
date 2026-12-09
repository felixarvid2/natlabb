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

## Tjänster, nya enhetstyper och säkerhet (från användaren, december 2026)

Gemensamt för uppgifterna nedan:

- Tjänster körs med **värdens egna program inuti nodens namnrymd** (`ip netns exec NOD ...`), som
  DHCP-servern (dnsmasq) redan gör i `src/dhcp.rs`. Varje instans får egen konfiguration, pid-fil,
  data- och loggkatalog under `/run/natlabb/svc/<labb>/<nod>/<tjänst>/`, och rör aldrig värdens egna
  tjänster eller filer i `/etc`. Namnrymden har egna portar, så en tjänst på port 80 i labbet krockar
  inte med en webbserver på datorn.
- Varje nytt program läggs till i `src/allow.rs` med en strikt validator (bara de argument planen
  ger, sökvägar bara under `/run/natlabb/svc/`), med tester för tillåtna och nekade former.
- Varje nytt program läggs till i `src/deps.rs` (paketnamn för Ubuntu 24.04/Debian 13) och som
  `Suggests` i `packaging/build-deb.sh`. Saknas programmet: varning i `validate`, inte fel.
- Planen (`src/plan.rs`) startar tjänsten efter adresser och rutter, stoppar den (pid-filen) vid
  nedrivning och vid ändring, med `undo` så att transaktion, journal och återställning fungerar.
  Förhandsgranskningen (`src/preview.rs`) visar "startar TJÄNST på NOD".
- Gränssnitt: egen sektion i inspektorn, status i liveinfon (kör/kör inte, de senaste loggraderna),
  palettpost för enhetstypen med egen ikon. CLI/MCP (`src/control.rs`, `src/mcp.rs`) kan sätta
  samma fält. Svensk text, inga "→" eller emoji i egui-strängar.
- Tester: enhetstester för plan, validate och allow; ett riktigt test i `tests/real_services.rs`
  (eller en egen fil per tjänst) gated på `NATLABB_REAL=1` som hoppar över med en `eprintln!` om
  programmet saknas. CI installerar alla paketen nedan i jobbet `integration`.
- Uppdatera README.md (avsnittet om enheter) för varje ny enhetstyp.

- [ ] Tjänsteramverk och webbserver (Nginx och Apache).
  Lägg till en modell för tjänster på L3-noder (t.ex. `NsConfig.services: Vec<Service>` med
  `ServiceKind` och tjänstens inställningar, serde-standardvärden så att gamla labb laddas) och
  ett fält för enhetstyp/förinställning på noden (t.ex. `Node.appliance: Appliance`, standard
  `None`) som styr palettens namn, ikon och standardvärden men inte beteendet. Bygg ramverket
  (konfigurationskatalog, start/stopp med pid-fil, status, logg) i en ny modul `src/services.rs`
  och den första tjänsten: webbserver med motor Nginx **och** Apache (välj i inspektorn), port,
  en enkel startsida med nodens namn och IP, valfri egen HTML. Palettpost "Webbserver".
  Riktigt test: två datorer på en switch, en webbserver, `curl`/`wget` från den andra datorn
  får sidan, för båda motorerna.
- [ ] DNS-server (Bind9 och dnsmasq).
  Tjänst DNS med motor Bind9 **och** dnsmasq: zoner med A-, AAAA-, CNAME-, MX- och PTR-poster
  (tabell i inspektorn), valfri vidarebefordran till en annan DNS i labbet, och lyssnande adress.
  Datorer i labbet ska kunna få DNS-servern som namnserver (fält på noden; skriv en egen
  `resolv.conf` via `ip netns exec`, som `/etc/netns/<nod>/resolv.conf`, utan att röra värdens).
  DHCP-servern i `src/dhcp.rs` kan redan dela ut DNS; koppla ihop så att den föreslår labbets
  DNS-server. Palettpost "DNS-server". Riktigt test: `dig`/`nslookup` eller `getent hosts` från
  en dator får rätt svar, för båda motorerna.
- [ ] Lastbalanserare (HAProxy och Nginx).
  Tjänst lastbalanserare med motor HAProxy **och** Nginx (stream/http upstream): frontend-port,
  lista med backend-adresser och portar, algoritm (round robin, least connections, källa/IP-hash),
  hälsokontroll av/på. Inspektorn kan välja webbservrar i labbet som backends. Liveinfon visar
  vilka backends som är uppe. Palettpost "Lastbalanserare". Mall "Lastbalanserade webbservrar"
  (två webbservrar, en lastbalanserare, en klient). Riktigt test: upprepade anrop från klienten
  når båda webbservrarna, för båda motorerna.
- [ ] Databasserver (PostgreSQL).
  Tjänst databas med PostgreSQL: `initdb` i tjänstens datakatalog som användaren `postgres`,
  egen `postgresql.conf`/`pg_hba.conf` (lyssna på nodens adresser, tillåt valda nät), databasnamn,
  användare och lösenord, valfri SQL att köra vid start. Hitta binärerna under
  `/usr/lib/postgresql/<version>/bin`. Palettpost "Databasserver". Riktigt test: `psql` från en
  annan dator i labbet kör `SELECT 1` mot servern.
- [ ] Proxyserver (Squid och Tinyproxy).
  Tjänst proxy med motor Squid **och** Tinyproxy: port, vilka nät som får använda den, valfri
  lista med blockerade domäner, åtkomstlogg i liveinfon. Palettpost "Proxyserver". Riktigt test:
  en dator hämtar en sida från en webbserver i labbet genom proxyn (`curl -x`), och en blockerad
  domän nekas, för båda motorerna.
- [ ] Linux-router: förkonfigurerad router med routing, NAT och brandvägg.
  Enhetstypen "Linux-router" i paletten: en `Router` med förinställningar. Lägg till NAT i
  modellen: källNAT/masquerade ut genom ett valt gränssnitt och portvidarebefordran (DNAT:
  extern port till intern adress och port), byggt med nftables i routerns namnrymd. Standard-
  brandvägg för Linux-routern: tillåt etablerade förbindelser och trafik inifrån, neka in från
  WAN-gränssnittet utom vidarebefordrade portar. Visa NAT-tabellen (conntrack eller `nft list`)
  i liveinfon. Felsök (`src/pathtrace.rs`) och paketflödet (`src/packetflow.rs`) ska förstå
  NAT-reglerna (adressen byts). Riktigt test: dator bakom NAT når en server utanför, servern ser
  routerns WAN-adress, och portvidarebefordran fungerar.
- [ ] Virtuell brandvägg.
  Enhetstypen "Brandvägg" i paletten: en router med en regeltabell i stället för fri
  nft-text. Zoner (gränssnitt grupperade, t.ex. inside/outside/dmz), regler med zon/gränssnitt
  in och ut, källa, mål, protokoll, port, åtgärd (tillåt, neka, avvisa), loggning, och
  standardpolicy per zon. Tillståndsbaserad (etablerade och relaterade tillåts). Genererar
  nftables. Liveinfon visar räknare per regel och de senaste loggade paketen. Felsök och
  paketflödet ska ange vilken regel som stoppar eller släpper igenom ett paket. Mall
  "Brandvägg med DMZ". Riktigt test: tillåten trafik går fram, nekad stoppas, räknarna ökar.
- [ ] Linux-switch med VLAN och trunking.
  Enhetstypen "Linux-switch": en Linuxbrygga (`Switch`) med `vlan_filtering 1`, access-portar
  (PVID, untagged) och trunk-portar (tillåtna VLAN, valfritt native VLAN) via `bridge vlan`,
  som Open vSwitch-switchen redan kan. Återanvänd samma fält i modellen som OVS-switchens
  portar där det går. Inspektorn visar VLAN per port, och MAC-tabellen visar VLAN. Validate
  varnar för VLAN som inte finns på trunken. Riktigt test: två VLAN över en trunk mellan två
  Linux-switchar, datorer i samma VLAN når varandra, olika VLAN gör det inte.
- [ ] Port Security på switchar.
  Per switchport: högsta antal MAC-adresser, tillåtna (statiska) MAC-adresser, "sticky" inlärning
  och åtgärd vid överträdelse: skydda (släpp okända), begränsa (släpp och räkna/logga) och stäng
  av porten. Bygg det för Linuxbryggan (nftables i familjen `bridge`) och för Open vSwitch
  (flöden). Inspektorn visar inlärda adresser, överträdelser och portens läge, med knappen
  "Återställ port". Felsök ska rapportera en port som stängts av port security. Riktigt test: en
  tillåten dator når nätet, en dator med annan MAC stoppas, och avstängning stänger porten.
- [ ] VPN-gateway (WireGuard och OpenVPN).
  Enhetstypen "VPN-gateway" och en tjänst VPN med motor WireGuard **och** OpenVPN: plats-till-plats
  mellan två gateways i labbet (nycklar/certifikat skapas automatiskt och sparas i labbfilen eller
  tjänstkatalogen), tunneladresser, vilka nät som routas genom tunneln (rutter läggs till), och
  fjärråtkomst för en enskild dator. WireGuard finns redan för Azure i `src/azure.rs` (även i
  användarläge med wireguard-go); återanvänd det. Kabeln mellan gateways ritas som tunnel i
  ritytan. Felsök och paketflödet visar inkapslingen. Riktigt test: datorer bakom var sin gateway
  når varandra genom tunneln, för båda motorerna.
- [ ] IPsec VPN.
  IPsec plats-till-plats mellan två routrar, brandväggar eller VPN-gateways: IKEv2 med strongSwan
  (`charon` med en egen `strongswan.conf` och `swanctl`-konfiguration i tjänstkatalogen, egen
  vici-socket per namnrymd), förhandsdelad nyckel eller certifikat, lokala och fjärrnät,
  krypteringsförslag med säkra standardvärden. Liveinfon visar SA:er (`swanctl --list-sas`) och
  räknare. Felsök och paketflödet visar ESP-inkapsling. Riktigt test: datorer bakom var sin
  router når varandra, och en fångst på länken mellan routrarna visar ESP i stället för ICMP.
- [ ] IDS/IPS (Suricata och Snort).
  Tjänst IDS/IPS med motor Suricata **och** Snort, och enhetstypen "IDS/IPS". IDS-läge: lyssnar på
  ett gränssnitt (af-packet/pcap) i noden eller på en kabel via spegling, och skriver larm.
  IPS-läge: inline i en router eller brandvägg via NFQUEUE (nftables-regel `queue`), och stoppar
  trafik som matchar en droppregel. En liten uppsättning egna regler (t.ex. ICMP, port 23, ett
  enkelt HTTP-mönster) som användaren kan redigera och slå av och på. Larmen visas i liveinfon
  (Suricatas `eve.json`, Snorts `alert`). Riktigt test: en ping eller ett HTTP-anrop som matchar
  en regel ger ett larm i IDS-läge och stoppas i IPS-läge, för båda motorerna.
- [ ] Mall och dokumentation för de nya enheterna.
  En mall "Företagsnät" som använder de nya enhetstyperna tillsammans (Linux-router med NAT,
  brandvägg med DMZ, webbserver bakom lastbalanserare, DNS, databas, proxy, VPN till ett
  filialkontor, IDS). README-avsnitt per enhetstyp, och nya felsökningsuppdrag i
  `src/scenario.rs` för NAT-, brandväggs- och DNS-fel.

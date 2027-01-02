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

- [x] Tjänsteramverk och webbserver (Nginx och Apache).
  Delad i tre mindre uppgifter nedan: först modellen, ramverket `src/services.rs` och
  webbservern i planen, sedan gränssnittet och sist CLI/MCP och dokumentationen.
- [x] Tjänster i planen: modell, ramverk och webbserver (Nginx och Apache).
  Modell: `NsConfig.services: Vec<Service>` med `ServiceKind`, motor (`ServiceEngine`), port
  och egen HTML, samt `Node.appliance: Appliance` (standard `None`) med serde-standardvärden
  så att gamla labb laddas. Ramverk i `src/services.rs`: katalog, konfiguration, startsida,
  pid-fil, loggar och start/stopp inuti nodens namnrymd, med tillstånd i `allow.rs`, program i
  `deps.rs` och `Suggests` i paketet. Planen skriver filerna och startar tjänsten efter
  adresserna och rutterna, stoppar den vid nedrivning och ändring (med `undo`), och
  förhandsgranskningen visar "startar webbservern (Nginx) på NOD". Riktigt test i
  `tests/real_services.rs` för båda motorerna. Inspektorn, paletten och liveinfon kommer i
  nästa uppgift.
  Klart: `Service`, `ServiceEngine`, `Appliance` och `NsConfig.services` i `src/model.rs`,
  `src/services.rs` med Nginx- och Apache-konfiguration, startsida, base64-skript och
  pid-fil, planens "Tjänster"-steg, kontroll av att motorn finns (varning), förhandsgranskning
  och `tests/real_services.rs` där `curl` hämtar sidan för båda motorerna.
- [x] Tjänster i gränssnittet: palettpost, inspektor och liveinfo.
  Palettposten "Webbserver" skapar en dator med `Appliance::Webbserver` och en egen ikon;
  inspektorn får en sektion för nodens tjänster (motor Nginx/Apache, port, egen HTML) och
  liveinfon visar om tjänsten kör (pid-filen), de senaste loggraderna (`access.log`/`error.log`
  via hjälpprocessen) och en knapp som startar om den. Läs loggarna genom `allow.rs` (bara
  under `/run/natlabb/svc`). README får ett avsnitt om tjänster.
  Klart: Palettposten "Webbserver" placerar en dator med `Appliance::Webbserver` och en egen
  ikon (en dator med en jordglob). Inspektorn har en "Tjänster"-sektion med motor, port, egen
  HTML, körläge från pid-filen, de senaste raderna ur `access.log` och `error.log` samt knappen
  "Starta om". Loggar och läget läses genom hjälpprocessen, och `allow.rs` tillåter `cat`,
  `tail -n` och `pkill -0 -F` under `/run/natlabb/svc`. README har ett avsnitt om tjänster.
- [x] Tjänster i CLI och MCP samt mall och dokumentation.
  `Edit::SetDevice` får tjänstefälten (motor, port, egen HTML) så att CLI:t och MCP:n kan
  sätta dem som inspektorn, med tester. En mall "Webbserver" med två datorer på en switch.
  README:s avsnitt om enheter och kommandon uppdateras.
  Klart: `Edit::SetDevice` har fått `service_engine`, `service_port` och `service_page` med
  validering och tester; MCP-schemat och AI-anvisningarna beskriver dem. Mallen "webbserver"
  har en webbserver (Nginx) och en klient på en switch i nätet 10.30.0.0/24, med test.
  README beskriver tjänstefälten, mallen och den uppdaterade mallistan.
- [x] DNS-server (Bind9 och dnsmasq).
  Delad i fyra mindre uppgifter nedan: modellen och konfigurationen, planen och säkerheten,
  gränssnittet, och nodernas namnserver med CLI/MCP. Den första görs först.
- [x] DNS i modellen och konfigurationen (Bind9 och dnsmasq).
  `ServiceKind::Dns`, `ServiceEngine::{Bind9, Dnsmasq}`, `DnsRecord`, `DnsRecordKind` och `Zone`
  i `src/model.rs`. `Service` får `zones`, `forwarders` och `listen` med serde-standardvärden, så
  gamla labbfiler laddas som förut. Motorerna filtreras per tjänsteslag med
  `ServiceEngine::for_kind`, och standardporten är 80 för webbservern och 53 för DNS-servern.
  `src/dns.rs` skriver named.conf och en zonfil per zon för Bind9, samt dnsmasq.conf för dnsmasq.
  Bind9:s zonfil får SOA och NS, och posterna blir A, AAAA, CNAME, MX och PTR; dnsmasq svarar
  med samma poster. Vidarebefordran och lyssnande adress stöds. Namn, adresser och poster som
  inte är välformade lämnas bort, så en labbfil kan inte smyga in egna rader i konfigurationen.
  Enhetstester för filerna, posterna och filtreringen.
  Klart: Modellen har `ServiceKind::Dns` och motorerna Bind9 och dnsmasq med `for_kind`, samt
  `Zone`, `DnsRecord` och `DnsRecordKind`; `Service` har `zones`, `forwarders` och `listen` med
  serde-standardvärden. `src/dns.rs` skriver named.conf med SOA/NS och en zonfil per zon för
  Bind9 (med en adress till namnservern så att zonen laddas), och dnsmasq.conf med samma poster.
  `services.rs` skickar DNS-tjänsterna dit, känner igen Bind9-kopian i förhandsgranskningen och
  hittar pid-filen för båda motorerna. Enhetstester täcker poster, filtrering, filer och kommandon.
- [x] DNS i planen och säkerheten (Bind9 och dnsmasq).
  Planen startar och stoppar DNS-tjänsterna som andra tjänster (de gemensamma kommandona finns
  redan), och `annotate` ger `undo` för både filerna och processen. `src/allow.rs` får regler för
  Bind9-kopian i tjänstekatalogen, DNS-formen av `dnsmasq` och det fasta DNS-skriptet.
  `src/deps.rs` och paketets `Suggests` får `bind9`. `validate` varnar för fel i zoner, poster,
  vidarebefordran och lyssnande adress. Riktigt test i `tests/real_dns.rs`: `dig` från en dator i
  labbet frågar A, AAAA, CNAME, MX och PTR för båda motorerna.
  Klart: `annotate` känner igen DNS-skriptet och ger `undo` för filerna, och starten av
  Bind9-kopian får `pkill` mot pid-filen. Stoppet är ett fast skript som väntar tills
  processen har gått, så att en omstart behåller den nya pid-filen. `allow.rs` tillåter bara kopian
  `KATALOG/named -c KATALOG/service.conf -u root`, `dnsmasq -C KATALOG/service.conf -x
  KATALOG/service.pid` och det fasta DNS-skriptet med `service.conf` eller
  `zones/NAMN.zone` som base64. `deps.rs` har `named`/`bind9` och paketets `Suggests` har
  `bind9`. `validate` varnar för ogiltiga zoner, poster, vidarebefordrare och lyssnaradress
  via `dns::problems`. `tests/real_dns.rs` frågar A, AAAA, CNAME, MX och PTR med `dig`
  för båda motorerna, startar om efter en ändrad post och kontrollerar nedrivningen.
- [x] DNS i gränssnittet: palett, inspektor och liveinfo.
  Palettposten "DNS-server" skapar en dator med en DNS-tjänst (Bind9) och en egen ikon;
  inspektorn får en tabell med zonerna och posterna, fält för vidarebefordran och lyssnande
  adress, och liveinfon visar om servern kör, de senaste loggraderna och en knapp som startar
  om den. Förhandsgranskningen visar "startar DNS-servern (Bind9) på NOD". README får ett
  avsnitt om DNS-tjänster.
  Klart: `Appliance::Dns` ("DNS-server") är en egen palettpost som skapar en dator med en
  DNS-tjänst (Bind9), och ikonen är en dator med ett förstoringsglas. Inspektorns
  "Tjänster"-sektion har en ruta per zon med zonnamn, namnserver och e-post samt en tabell med
  posterna (typ, namn, värde och prioritet), knappar för att lägga till och ta bort zoner och
  poster, fält för vidarebefordran och lyssnande adress, och varningar från `dns::problems`.
  Liveinfon visar om servern kör, loggraderna ur `error.log` (Bind9) eller `dnsmasq.log`
  (dnsmasq) och knappen "Starta om"; `services::log_paths` väljer rätt loggfil per motor.
  Förhandsgranskningen visar "startar DNS-servern (Bind9) på NOD". README beskriver
  palettposten, inspektorns fält och loggfilerna.
- [x] DNS på noderna, i DHCP och i CLI/MCP.
  En nod kan få labbets DNS-server som namnserver (fält på noden); planen skriver en egen
  `resolv.conf` som `/etc/netns/<nod>/resolv.conf` via `ip netns exec`, utan att röra värdens.
  DHCP-servern i `src/dhcp.rs` föreslår labbets DNS-server när den egna listan är tom.
  `Edit::SetDevice` får DNS-fälten (zoner, poster, vidarebefordran, lyssnande adress,
  namnserver) så att CLI:t och MCP:n kan sätta dem, med tester och uppdaterad dokumentation.
  Klart: `NsConfig` har `nameservers`, och planen skriver `/etc/netns/<nod>/resolv.conf`
  med ett fast skript (bara välformade adresser), tar bort filen och den tomma mappen vid
  nedrivning samt ger `undo` i `annotate`; `allow` tillåter skriptet och bara nodens egen
  `resolv.conf`. DHCP-servern föreslår labbets DNS-server (den första DNS-tjänstens
  lyssnande adress, annars nodens första adress) när serverns `dns`-lista är tom.
  `Edit::SetDevice` har `service_zones`, `service_records`, `service_forwarders`,
  `service_listen` och `nameservers`, sätter tjänsteslaget från motorn och gör en tjänst
  till DNS (Bind9) när DNS-fälten anges utan motor. Enhetstester, riktigt test i
  `tests/real_dns.rs` och README:s avsnitt om namnserver på noderna.
- [x] Lastbalanserare (HAProxy och Nginx).
  Delad i fem mindre uppgifter nedan: modellen, konfigurationen, planen och säkerheten,
  gränssnittet, och CLI/MCP med mallen och dokumentationen. Den första görs först.
- [x] Lastbalanseraren i modellen: tjänsteslag, motor, backends och algoritm.
  `ServiceKind::Balancer` ("lastbalanseraren", standardport 80), `ServiceEngine::Haproxy` och
  `BalanceAlgorithm` (varvtur, minst antal anslutningar och samma klientadress) samt `Backend`
  med adress och port (0 = 80) i `src/model.rs`. `Service` får `backends`, `algorithm` och
  `health_check` med serde-standardvärden, så att gamla labbfiler laddas som förut; standard är
  inga backends, varvtur och hälsokontroll på. `ServiceEngine::suits` låter Nginx passa både
  webbservern och lastbalanseraren, och `for_kind` filtrerar med den.
  Klart: `ServiceKind::Balancer` (standardport 80), `ServiceEngine::Haproxy` (program, paket och
  etikett som `haproxy`/`HAProxy`) och `BalanceAlgorithm` med etiketterna "varvtur", "minst antal
  anslutningar" och "samma klientadress", samt `Backend` med `port()` som ger 80 när porten är 0.
  `Service` har `backends`, `algorithm` och `health_check` (standard på) med serde-standardvärden,
  och `ServiceEngine::suits`/`for_kind` låter Nginx passa både webbservern och lastbalanseraren.
  Enhetstester i `src/model.rs` täcker motorerna, backends, standardvärdena och en JSON-runda.
- [x] Rätta Bind9-starten: kör `/usr/sbin/named` direkt, inte en kopia i `/run`.
  Testet `dns_server_answers_for_both_engines` fallerar ibland i CI med
  `exec of "/run/natlabb/svc/dns0s/s0/named" failed: Permission denied` (PR #21 och #22, där
  ändringen själv inte rörde DNS). Kopian av `named` i tjänstekatalogen
  (`cp /usr/sbin/named "$d/named"` i `src/dns.rs`) och undantaget i `src/allow.rs` som låter root
  köra en fil i `/run/natlabb/svc/` ska bort. Ubuntus AppArmor-profil för named
  (`/etc/apparmor.d/usr.sbin.named`) tillåter läsning och skrivning under `/var/cache/bind/**`:
  lägg Bind9-tjänstens konfiguration, zoner, pid-fil, session-nyckel och logg i
  `/var/cache/bind/natlabb/<nod>/<index>/` (eller en annan plats profilen tillåter), kör
  `ip netns exec NOD /usr/sbin/named -c .../named.conf -u bind` (eller `-u root` om det krävs),
  ta bort katalogen vid nedrivning, och uppdatera `allow.rs` (bara de sökvägarna) med tester.
  Kontrollera med `sudo aa-status` och `sudo dmesg | grep -i apparmor` på runnern att inget nekas.
  Kör `real-tests.sh real_dns` flera gånger i rad (minst 5) och alla riktiga tester en gång.
  Klart: Bind9 körs direkt som `/usr/sbin/named -c KATALOG/service.conf -u root` inuti nodens
  namnrymd; kopian och undantaget i `allow.rs` är borta, och `allow.rs` tillåter bara just den
  sökvägen. Tjänsten skriver konfiguration, zoner, pid-fil, session-nyckel och logg i
  `/var/cache/bind/natlabb/<nod>/s<nummer>/` (`services::BIND_DIR`, `bind_dir`, `bind_path_ok`),
  och nedrivningen tar bort katalogen och `rmdir`-ar mappen. `allow.rs` läser, stoppar och tar bort
  bara under den mappen, med tester för tillåtna och nekade former. `real-tests.sh real_dns` gick
  igenom fem gånger i rad utan `SKIPPAR`, och `dmesg` visar inga nekade öppningar av tjänstens
  filer (bara named:s egna prober av `/proc/version_signature` och `capability sys_admin`).
- [x] Lastbalanserarens konfiguration (HAProxy och Nginx).
  `src/balance.rs` skriver HAProxy:s konfiguration (`defaults`, `frontend` med `bind *:PORT`,
  `backend` med `balance roundrobin|leastconn|source` och `server ... check`) och Nginx
  `upstream` (samma algoritmer via `least_conn`/`ip_hash`, och `max_fails=0` när hälsokontrollen
  är av). Adresser som inte är välformade lämnas bort, och IPv6 skrivs med hakparenteser.
  Enhetstester för båda motorernas filer och filtreringen.
  Klart: `src/balance.rs` skriver HAProxy:s konfiguration (`global` med pidfil, `defaults`,
  `frontend` med `bind *:PORT` och `backend servers` med `balance roundrobin|leastconn|source`
  och `server ... check`; `check` lämnas bort när hälsokontrollen är av) och Nginx:s
  konfiguration med `upstream backend` (`least_conn`/`ip_hash`, `max_fails=0` när hälsokontrollen
  är av) och `proxy_pass`. Backend-adresser som inte är välformade lämnas bort, och IPv6 skrivs
  inom hakparenteser. Enhetstester täcker båda motorernas filer, portar, algoritmer och
  filtreringen; båda konfigurationerna kontrollerades dessutom med `haproxy -c` och `nginx -t`.
- [x] Lastbalanseraren i planen och säkerheten.
  `services.rs` skickar lastbalanseraren till `balance.rs` och startar HAProxy med
  `-f service.conf -p service.pid -D`; stoppet hittar pid-filen och `annotate` ger starten ett
  `pkill -F`. `start_line` hämtar tjänsteslaget från topologin, så att Nginx som lastbalanserare
  visas som lastbalanseraren i förhandsgranskningen. `allow.rs` tillåter bara
  `haproxy -f KATALOG/service.conf -p KATALOG/service.pid -D` i en tjänstekatalog under
  `/run/natlabb/svc`, och `deps.rs` och paketets `Suggests` har `haproxy`. `validate` varnar för
  en lastbalanserare utan backends eller med felformade adresser, och för en motor som inte passar
  tjänsteslaget.
  Klart: `services::config` skickar `ServiceKind::Balancer` till `balance::config`, och
  `services::start_argv` startar HAProxy med `haproxy -f KATALOG/service.conf -p
  KATALOG/service.pid -D`. Stoppet hittar pid-filen med `pkill -F` (även den nya formen av
  `pid_in_argv`, så att `annotate` ger starten ett ångra-kommando), och `start_line` tar
  topologin och hämtar tjänsteslaget ur nodens tjänst, så att Nginx som lastbalanserare visas som
  lastbalanseraren i förhandsgranskningen. `allow.rs` tillåter bara den fasta HAProxy-formen i en
  tjänstekatalog under `/run/natlabb/svc`, och `deps.rs` och paketets `Suggests` har `haproxy`.
  `validate` varnar för en lastbalanserare utan backends, för en backend med felformad adress och
  för en motor som inte passar tjänsteslaget. Enhetstester i `src/balance.rs`, `src/services.rs`,
  `src/plan.rs`, `src/preview.rs`, `src/allow.rs`, `src/deps.rs` och `src/validate.rs`, samt ett
  riktigt test i `tests/real_services.rs` där `curl` når båda webbservrarna genom HAProxy och
  Nginx och lastbalanseraren startas om med en ny port. README har ett avsnitt om lastbalanserare.
- [x] Lastbalanseraren i gränssnittet: palett, inspektor och liveinfo.
  Palettposten "Lastbalanserare" skapar en dator med `Appliance::Lastbalanserare` och en egen
  ikon. Inspektorn får en sektion med motor, frontend-port, backends (adress och port), algoritm
  och hälsokontroll, där webbservrarna i labbet kan väljas som backends. Liveinfon visar om
  lastbalanseraren kör och vilka backends som svarar (via `check_argv`/hjälpprocessen). README får
  ett avsnitt om lastbalanserare.
  Klart: `Appliance::Lastbalanserare` ("Lastbalanserare") är en egen palettpost som skapar en dator
  med en lastbalanserare (HAProxy), och ikonen är en dator med en förgrening. Inspektorn har
  en "Tjänster"-sektion med motor, frontend-port, algoritm, hälsokontroll och en lista med backends
  (adress och port), där `balance::candidates` listar labbets webbservrar med adress och port så att
  de läggs till med ett klick. Liveinfon visar om lastbalanseraren kör och om varje backend svarar;
  `balance::check_argv` kör `curl` mot backendens adress i lastbalanserarens namnrymd genom
  hjälpprocessen. Enhetstester i `src/model.rs` och `src/balance.rs` täcker förinställningen,
  förslagen, tillägget av en backend och kontrollkommandot. README beskriver palettposten,
  inspektorns fält och liveinfon.
- [x] Lastbalanseraren i CLI/MCP, mall och dokumentation.
  `Edit::SetDevice` får lastbalanserarfälten (backends, algoritm och hälsokontroll) med tester.
  En mall "Lastbalanserade webbservrar" (två webbservrar, en lastbalanserare och en klient).
  README:s avsnitt om enheter, kommandon och mallistan uppdateras.
  Klart: `Edit::SetDevice` tar `service_backends`, `service_algorithm` och `service_health_check`.
  Fälten gör nodens första tjänst till en lastbalanserare (HAProxy om ingen motor anges, Nginx
  passar också), trimmar adresserna, nekar felformade adresser och en motor som inte passar.
  MCP-schemat och instruktionerna har fälten, och enhetenstesterna i `src/control.rs` och
  `src/mcp.rs` täcker dem. Mallen "Lastbalanserade webbservrar" (`lastbalanserare`) har två
  webbservrar, en lastbalanserare med båda som backends och en klient, nät 10.40.0.0/24, med ett
  enhetstest. README beskriver fälten, mallen och kommandoraden, och mallistan har en ny rad.
- [x] Databasserver (PostgreSQL).
  Tjänst databas med PostgreSQL: `initdb` i tjänstens datakatalog som användaren `postgres`,
  egen `postgresql.conf`/`pg_hba.conf` (lyssna på nodens adresser, tillåt valda nät), databasnamn,
  användare och lösenord, valfri SQL att köra vid start. Hitta binärerna under
  `/usr/lib/postgresql/<version>/bin`. Palettpost "Databasserver". Riktigt test: `psql` från en
  annan dator i labbet kör `SELECT 1` mot servern.
  Klart: `ServiceKind::Database` och `ServiceEngine::Postgres` med fälten `database`, `db_user`,
  `db_password`, `allowed_networks` och `sql`. `src/postgres.rs` hittar den nyaste versionen under
  `/usr/lib/postgresql/<version>/bin`, skapar klustret med `initdb` som `postgres`, skriver egen
  `postgresql.conf` (lyssnar på `*` i nodens namnrymd), `pg_hba.conf` (lokal socket och localhost
  utan lösenord, valda nät med scram-sha-256), `init.sql` och `start.sql`, startar servern med
  `setpriv --reuid=postgres` och kör SQL:en vid start. Planen skriver och startar tjänsten efter
  adresserna, stoppar den vid nedrivning och ändring (med `undo`), `allow.rs` tillåter bara de fasta
  skripten och deras filer, `deps.rs` och paketets `Suggests` har `postgresql`, och `validate`
  varnar för felformade namn, lösenord, nät, en nod utan adress och en motor som inte passar.
  Palettposten "Databasserver", inspektorns fält och liveinfon är på plats, och `Edit::SetDevice`
  har `service_database`, `service_db_user`, `service_db_password`, `service_allowed_networks` och
  `service_sql` (även i MCP-schemat). `tests/real_services.rs` kör `SELECT 1` och tabellen från
  SQL:en med `psql` från en annan dator, nekar ett fel lösenord och kontrollerar nedrivningen.
  README har ett avsnitt om databasserver.
- [x] Proxyserver (Squid och Tinyproxy).
  Delad i fyra mindre uppgifter nedan: modellen och konfigurationen, planen och säkerheten,
  gränssnittet, och CLI/MCP med mallen och dokumentationen. Den första görs först.
- [x] Proxyservern i modellen och konfigurationen (Squid och Tinyproxy).
  `ServiceKind::Proxy` ("proxyservern", standardport 3128) och `ServiceEngine::Squid` och
  `ServiceEngine::Tinyproxy` i `src/model.rs`, med `ServiceEngine::suits` och `for_kind`.
  `Service` får `blocked_domains` med serde-standardvärde, och den befintliga
  `allowed_networks`-listan gäller proxyns klienter (tomt = alla nät).
  `src/proxy.rs` skriver Squid:s `squid.conf` (`http_port`, `visible_hostname`,
  `pid_filename`, `access_log`, `cache deny all`, `acl allowed src`, `acl blocked dstdomain`
  och `http_access deny blocked` före `http_access allow allowed` och `deny all`) och
  Tinyproxy:s `tinyproxy.conf` (`Port`, `Timeout`, `PidFile`, `LogFile`, `LogLevel Connect`,
  `Allow` och `Filter` med `FilterType ere`), samt `blocked.txt` med ett reguljärt uttryck per
  domän för Tinyproxy. Nät och domäner kontrolleras, och det som inte är välformat lämnas bort.
  Enhetstester för båda motorernas filer, filtreringen och standardvärdena. Modulen är
  registrerad i `src/lib.rs`. Inkopplingen i `services.rs`, planen, `allow.rs`, `deps.rs` och
  `validate.rs` kommer i nästa uppgift, så inget beteende ändras än.
  Klart: Modellen har `ServiceKind::Proxy`, motorerna Squid och Tinyproxy med `suits`/`for_kind`
  och `Service::blocked_domains` (serde-standard). `src/proxy.rs` skriver båda motorernas
  konfiguration och Tinyproxy:s filterfil, kontrollerar nät och domäner och ger varningar via
  `problems`. Enhetstester i `src/model.rs` och `src/proxy.rs` täcker motorerna, standardvärdena,
  båda filerna, filtreringen, porten och en JSON-runda.
- [x] Proxyservern i planen och säkerheten (Squid och Tinyproxy).
  `services.rs` skickar proxyservern till `proxy.rs`, skriver filerna med ett fast skript och
  startar Squid eller Tinyproxy i nodens namnrymd; stoppet hittar pid-filen och `annotate` ger
  starten ett `undo`. `allow.rs` tillåter bara de fasta kommandona och filerna under
  `/run/natlabb/svc`, `deps.rs` och paketets `Suggests` har `squid` och `tinyproxy`, och
  `validate` varnar för en motor som inte passar och felformade nät och domäner. Loggfilerna
  visas i liveinfon. Riktigt test i `tests/real_proxy.rs`: en dator hämtar en sida från en
  webbserver i labbet genom proxyn (`curl -x`), och en blockerad domän nekas, för båda
  motorerna.
  Klart: `services.rs` skickar proxyservern till `proxy.rs`, som skriver `service.conf` och
  `blocked.txt` med ett fast skript och startar Squid eller Tinyproxy i nodens namnrymd med
  `natlabb-proxy-start` (Squid utan daemon, Tinyproxy daemoniserar) och väntar på pid-filen.
  Stoppet är tjänsternas vanliga stoppskript, `annotate` ger starten ett `pkill -F` och
  skriptet ett `rm -rf`, och `allow.rs` tillåter bara de fasta skripten, filnamnen och
  användarna `proxy` och `tinyproxy`. `deps.rs` och paketets `Suggests` har `squid` och
  `tinyproxy`, `validate` varnar för felformade nät, domäner och en motor som inte passar, och
  liveinfon läser `access.log` och `error.log` som förut. `tests/real_proxy.rs` hämtar en sida
  genom proxyn från en annan dator och nekar en blockerad domän för båda motorerna, och provar
  en ändrad port och nedrivningen. Squid stänger snabbt (`shutdown_lifetime 1 seconds`), så att
  en omstart inte fastnar.
- [x] Proxyservern i gränssnittet: palett, inspektor och liveinfo.
  Palettposten "Proxyserver" skapar en dator med en proxytjänst (Squid) och en egen ikon;
  inspektorn får motor, port, näten som får använda proxyn och de blockerade domänerna, och
  liveinfon visar om proxyn kör, de senaste raderna ur åtkomstloggen och en knapp som startar
  om den. README får ett avsnitt om proxyservern.
  Klart: `Appliance::Proxyserver` skapar en dator med `ServiceKind::Proxy` och Squid, och
  paletten visar den med en egen sköldikon. Inspektorn har motor, port, tillåtna nät och
  blockerade domäner, och en knapp lägger till en proxyserver på en nod. Liveinfon visar om
  proxyn kör, `access.log`, `error.log` och Starta om som för de andra tjänsterna. README har
  ett avsnitt om proxyservern, och ett enhetstest täcker förinställningen och JSON-rundan.
- [x] Proxyservern i CLI/MCP, mall och dokumentation.
  `Edit::SetDevice` får fälten för proxyn (motor, port, nät och blockerade domäner) med
  tester, och MCP-schemat och AI-anvisningarna beskriver dem. En mall "Proxyserver" (en
  proxyserver, en webbserver och en klient) med ett enhetstest. README:s avsnitt om enheter,
  kommandon och mallistan uppdateras.
  Klart: `Edit::SetDevice` har `service_blocked_domains`, och `service_allowed_networks` gäller
  både databasservrar och proxyservrar. Motorn eller den befintliga tjänsten avgör vilket, och
  proxyns fält gör tjänsten till en proxyserver med Squid som standard. Nät och domäner
  kontrolleras, och domänerna blir gemener utan dubbletter (`proxy::clean_blocked`). MCP-schemat
  har `squid` och `tinyproxy` bland motorerna och beskriver `service_blocked_domains`;
  AI-anvisningarna och README (proxyservern, assistenten, mallistan och kommandot `template`)
  beskriver fälten och den nya mallen `proxyserver` (proxy1, web1 och pc1 på en switch, nät
  10.55.0.0/24, med en blockerad domän). Enhetstester i `src/control.rs`, `src/mcp.rs` och
  `src/templates.rs` täcker fälten, felen och mallen.
- [x] Linux-router: förkonfigurerad router med routing, NAT och brandvägg.
  Delad i fyra mindre uppgifter nedan: modellen, konfigurationen och planen, NAT-tabellen i
  liveinfon, NAT i felsökning och paketflöde, och CLI/MCP med dokumentationen. Den första
  görs först. Riktigt test för både NAT och portvidarebefordran ligger i den första.
- [x] Linux-routern i modellen, konfigurationen och planen (nftables).
  Enhetstypen "Linux-router" i paletten skapar en `Router` med vidarebefordran, WAN `eth1`
  och standardbrandvägg. `NsConfig` får `nat_iface`, `forwards` (`ForwardPort` med protokoll,
  WAN-port, intern adress och port) och `firewall`, med serde-standardvärden så att gamla
  labbfiler laddas. `src/nat.rs` skriver nftables-reglerna: `postrouting` masquerade ut genom
  WAN, `prerouting` DNAT för portvidarebefordran och `forward` med standardbrandväggen
  (etablerade och trafik inifrån släpps, bara DNAT:ad trafik släpps in från WAN). Adresser och
  gränssnittsnamn kontrolleras. Planen läser in skriptet i routerns namnrymd, och valideringen
  varnar för fel. Inspektorn får fälten, och ett riktigt test i `tests/real_nat.rs` visar NAT
  och portvidarebefordran.
  Klart: `Appliance::Linuxrouter` skapar en `Router` med `forwarding`, `nat_iface` (`eth1`) och
  `firewall`. `NsConfig` har `nat_iface`, `forwards` och `firewall` samt `ForwardPort` och
  `ForwardProto` med serde-standardvärden och tester för gamla labbfiler. `src/nat.rs` skriver
  tabellen `natlabb` (masquerade, DNAT och standardbrandväggen med `ct status dnat`),
  kontrollerar adresser och namn och töms före den skrivs, så att reglerna inte dubbleras. Planen
  har steget "Brandvägg och NAT", `validate` varnar för fel, inspektorn har "NAT och brandvägg"
  med WAN, kryssruta och porttabell, och `tests/real_nat.rs` visar att servern ser routerns
  WAN-adress, att portvidarebefordran når webbservern och att brandväggen nekar annat in från
  WAN.
- [x] Linux-routerns NAT-tabell i liveinfon.
  Liveinfon får en sektion med tabellen `natlabb` (`nft list table ip natlabb`) och de aktiva
  förbindelserna (`conntrack -L` eller `/proc/net/nf_conntrack`), lästa genom hjälpprocessen
  med regler i `allow.rs`. NAT-reglerna syns per kedja, och förbindelserna visar den privata
  adressen och den maskerade adressen. Enhetstester för läsningen och ett riktigt test som
  kontrollerar raderna i liveinfon.
  Klart: Liveinfon har en sektion "NAT-tabell" med reglerna per kedja
  (`nat::rules_argv`, `nat::parse_table`) och de aktiva förbindelserna
  (`nat::conntrack_argv`, `nat::parse_conntrack`), lästa genom hjälpprocessen.
  `allow.rs` tillåter `conntrack -L` bara inuti en namnrymd. Förbindelserna
  visar protokoll, tillstånd, den första riktningen, den privata adressen och den
  maskerade adressen; DNAT och icke-NAT:ade förbindelser hanteras också.
  `conntrack` lades till i `deps.rs` och som Suggests i paketet. Enhetstester
  täcker tolkningen och tillåtelsereglerna, och `tests/real_nat.rs` kontrollerar
  raderna i en byggd labb.
- [x] NAT i felsökning och paketflöde.
  `src/pathtrace.rs` och `src/packetflow.rs` förstår `nat_iface` och `forwards`: källadressen
  byts mot WAN-adressen ut genom routern (masquerade), och en vidarebefordrad port byts om
  (DNAT) innan paketet går vidare till den interna adressen. Stegen visar den nya adressen, och
  felsökningen pekar på en port som inte är vidarebefordrad eller en brandvägg som nekar.
  Enhetstester för både NAT-varianterna.
  Klart: `Hop` har `nat` med den nya käll- eller måladressen, och `trace` maskerar
  källadressen ut genom WAN (`Nat.src`) och skriver om målet för en vidarebefordrad port
  (`Nat.dst`). Ett fynd `NotForwarded` pekar på en WAN-adress som ingen port
  vidarebefordran når, och standardbrandväggen stoppar direkt trafik från WAN med ett
  verifierat brandväggsfynd. `packetflow` har steget `Nat`, visar den nya adressen i
  rubrikerna och skickar svaret tillbaka via källNAT. Enhetstester täcker båda
  NAT-varianterna, brandväggen och fyndet; README beskriver dem.
- [x] Linux-routern i CLI/MCP och dokumentationen.
  `Edit::SetDevice` får `nat_iface`, `firewall` och `forward_ports` (t.ex. "8080:tcp:10.0.0.10:80"),
  med tester för tillåtna och nekade former, och MCP-schemat och AI-anvisningarna beskriver dem.
  README:s avsnitt om Linux-routern kompletteras med liveinfon, felsökningen och kommandoraden.
  Klart: `Edit::SetDevice` har `nat_iface`, `firewall` och `forward_ports`.
  `nat::parse_forward` tolkar "8080:tcp:10.0.0.10:80" (protokoll, IPv4 och portar
  1-65535), och kontrollen nekar felformade gränssnittsnamn och rader innan något
  ändras. En tom sträng tar bort WAN, och en tom lista tömmer portvidarebefordran.
  Enhetstester i `src/nat.rs`, `src/control.rs` och `src/mcp.rs` täcker tillåtna och
  nekade former, schemat och AI-anvisningarna. README beskriver fälten och
  kommandoraden.
- [x] Virtuell brandvägg.
  Delad i fem mindre uppgifter nedan: modellen och konfigurationen, planen och säkerheten,
  gränssnittet, felsökningen och paketflödet, och CLI/MCP med mallen och dokumentationen.
  Den första görs först.
- [x] Brandväggen i modellen och konfigurationen (nftables).
  `FirewallZone` (namn, gränssnitt och standardpolicy), `FirewallRule` (zon eller gränssnitt
  in och ut, källa, mål, protokoll, port, åtgärd och loggning) samt `FirewallAction` och
  `FirewallProto` i `src/model.rs`; `NsConfig` får `firewall_zones` och `firewall_rules` med
  serde-standardvärden, så att gamla labbfiler laddas. `src/firewall.rs` skriver tabellen
  `natlabb_fw` för en nod med zoner: etablerade och relaterade släpps igenom, reglerna i
  ordning med räknare och valfri loggning, zonens standardpolicy sist och tabellens policy
  neka. Zoner, gränssnitt, adresser och portar kontrolleras, och det som inte är välformat
  lämnas bort. Enhetstester för filen, standardvärdena och filtreringen. Modulen registreras
  i `src/lib.rs`; inkopplingen i planen kommer i nästa uppgift, så inget beteende ändras än.
  Klart: `FirewallAction` (tillåt, neka, avvisa med `program`) och `FirewallProto` (alla,
  TCP, UDP och ICMP) finns med standardvärden, och `FirewallZone` och `FirewallRule` täcker
  zonens namn, gränssnitt och policy samt regelns zoner eller gränssnitt in och ut, källa,
  mål, protokoll, port, åtgärd och loggning. `NsConfig` har `firewall_zones` och
  `firewall_rules` som inte skrivs ut när de är tomma. `src/firewall.rs` skriver
  `natlabb_fw` med etablerade och relaterade, reglerna i ordning med `counter`, valfri
  `log prefix`, åtgärden och `comment`, zonernas standardpolicy sist och `policy drop`.
  Enhetstester i `src/firewall.rs` och `src/model.rs` täcker filen, ordningen, gränssnitt
  och adresser, felformade fält, varningarna, gamla labbfiler och en JSON-runda.
- [x] Brandväggen i planen och säkerheten.
  Planen kör `firewall::script` med `nft` i nodens namnrymd och `annotate` ger tabellen ett
  `undo`. `allow.rs` tillåter bara det fasta `nft`-anropet, `deps.rs` och paketets `Suggests`
  har `nftables`, och `validate` varnar via `firewall::problems`. Riktigt test i
  `tests/real_firewall.rs`: tillåten trafik går fram, nekad stoppas och räknarna ökar.
  Klart: Planen skriver brandväggstabellen `natlabb_fw` med `nft` i nodens namnrymd, i samma
  steg som NAT:en, och `annotate` ger tabellen `nft delete table ip natlabb_fw` som `undo`.
  `allow.rs` tillåter för en ändring bara ett helt regelverk i en namnrymd (`nft REGELVERK`
  eller `nft -f -`) och för läsning `nft [-a -n -s -j] list ...`. `deps.rs` har `nftables`
  sedan Linux-routern, och paketet har det i `Recommends` (starkare än `Suggests`), så inget
  mer behövdes där. `validate` varnar genom `firewall::problems`. `tests/real_firewall.rs`
  visar att en tillåten ping går fram, att en nekad ping stoppas och att räknarna för båda
  reglerna ökar. README beskriver tabellen och valideringen.
- [x] Brandväggen i gränssnittet: palett, inspektor och liveinfo.
  Palettposten "Brandvägg" skapar en router med zoner och regler och en egen ikon.
  Inspektorn får en tabell med zonerna (namn, gränssnitt och standardpolicy) och reglerna
  (zon eller gränssnitt in och ut, källa, mål, protokoll, port, åtgärd och loggning), och
  liveinfon visar räknare per regel och de senaste loggade paketen. README får ett avsnitt
  om brandväggen.
  Klart: `Appliance::Brandvagg` ("Brandvägg") skapar en router med vidarebefordran, zonerna
  `inside` (eth0, tillåt) och `outside` (eth1, neka) samt reglerna inifrån och ut (tillåt)
  och utifrån och in (neka, logga), och paletten ritar en egen ikon med en tegelmur.
  Inspektorn har sektionen "Brandvägg (zoner och regler)" med zonernas namn, gränssnitt och
  standardpolicy samt reglernas in och ut (zon eller gränssnitt), källa, mål, protokoll,
  port, åtgärd och loggning, med knappar för att lägga till och ta bort. Liveinfon har
  "Brandväggens regler" med räknarna per regel ur `nft list table ip natlabb_fw` och de
  senaste loggade paketen ur kärnloggen (`dmesg`, tillåtet utan argument i `allow.rs` och i
  `deps.rs` som `util-linux`). Enhetstester täcker förinställningen, tolkningen av räknarna
  och loggen, beskrivningen och tillåtelsereglerna, och `tests/real_firewall.rs` jämför
  liveinfons räknare med de riktiga. README har avsnittet "Brandvägg".
- [x] Brandväggen i felsökning och paketflöde.
  `src/pathtrace.rs` och `src/packetflow.rs` anger vilken regel som stoppar eller släpper
  igenom ett paket, och felsökningen pekar på regeln. Enhetstester för båda.
  Klart: `firewall::decide` prövar paketet mot `firewall_zones` och `firewall_rules` i
  ordning (zon eller gränssnitt in och ut, källa, mål, protokoll och port) och ger
  `Verdict` med regelns nummer eller zonens standardpolicy; `Hop::firewall` bär
  avgörandet, vägens not visar "brandväggsregel N tillåter/nekar" och ett nekande fynd är
  verifierat och pekar på regeln eller zonen. `trace_reply` räknar svaret som etablerat,
  så `ct state established` släpps igenom, och `packetflow` får steget `Firewall` före
  stoppet. Enhetstester i `src/firewall.rs`, `src/pathtrace.rs` och `src/packetflow.rs`.
- [x] Brandväggen i CLI/MCP, mall och dokumentation.
  `Edit::SetDevice` får zoner och regler (t.ex. `"inside:eth0:neka"` och
  `"inside:outside:tcp:443:tillåt:logga"`) med tester, och MCP-schemat och
  AI-anvisningarna beskriver dem. En mall "Brandvägg med DMZ" med en brandvägg, en
  webbserver i DMZ och en klient. README:s avsnitt om enheter, kommandon och mallistan
  uppdateras.
  Klart: `Edit::SetDevice` har fått `firewall_zones` (som `"namn:gränssnitt:policy"`,
  t.ex. `"inside:eth0:neka"`) och `firewall_rules` (som
  `"zon in:zon ut:protokoll:port:åtgärd[:logga]"`, t.ex.
  `"inside:outside:tcp:443:tillåt:logga"`). Tolkningen ligger i `src/firewall.rs` och
  kontrolleras före något ändras; enheter utan egen namnrymd nekas. Enhetstester finns i
  `src/firewall.rs`, `src/control.rs` och `src/mcp.rs`, och MCP-schemat och
  AI-anvisningarna beskriver fälten. Mallen "Brandvägg med DMZ" bygger en brandvägg mellan
  innernätet 10.70.0.0/24 och DMZ 10.71.0.0/24, med webbservern web1 i DMZ och klienten
  pc1; bara HTTP in i DMZ släpps igenom. Riktigt test i `tests/real_firewall.rs` hämtar
  sidan genom brandväggen, visar att en ping in i DMZ stoppas och att DMZ inte når
  innernätet. README beskriver fälten, mallen och mallistan.
- [x] Linux-switch med VLAN och trunking.
  Enhetstypen "Linux-switch": en Linuxbrygga (`Switch`) med `vlan_filtering 1`, access-portar
  (PVID, untagged) och trunk-portar (tillåtna VLAN, valfritt native VLAN) via `bridge vlan`,
  som Open vSwitch-switchen redan kan. Återanvänd samma fält i modellen som OVS-switchens
  portar där det går. Inspektorn visar VLAN per port, och MAC-tabellen visar VLAN. Validate
  varnar för VLAN som inte finns på trunken. Riktigt test: två VLAN över en trunk mellan två
  Linux-switchar, datorer i samma VLAN når varandra, olika VLAN gör det inte.
  Klart: `Iface.vlan` används nu även på portar i en Linuxbrygga: `None` = otaggad,
  `Access(vid)` = PVID otaggad och `Trunk(ids)` = tillåtna VLAN. Det nya fältet
  `Iface.native_vlan` ger trunken ett otaggat (native) VLAN. Planen slår på
  `vlan_filtering 1` på bryggan när en port har VLAN och lägger in `bridge vlan add/del`
  (standard-VLAN 1 tas bort när det inte används). Inspektorn har en VLAN-redigerare för
  Linuxbryggan, kabelns etikett visar VLAN, MAC-tabellen visar VLAN:et och
  `packetflow` taggar och otaggar på samma sätt som för Open vSwitch. `validate` varnar
  för ett VLAN som en accessport använder men som saknas på trunken, och för ett
  native-VLAN på fel sorts port. Automatiska adresser och VLAN-vyn i översikten delar
  segment per VLAN även för Linuxbryggan, och `allow.rs` släpper igenom
  `bridge vlan add|del` för labbets portar. Enhetstester i `plan.rs`, `validate.rs`,
  `packetflow.rs`, `control.rs`, `allow.rs`, `addressing.rs` och `overview.rs`; riktigt
  test i `tests/real_l2_l3.rs` (`linux_switches_carry_vlans_over_a_trunk`). README har
  avsnittet "VLAN och trunkar".
- [x] Port Security på switchar.
  Per switchport: högsta antal MAC-adresser, tillåtna (statiska) MAC-adresser, "sticky" inlärning
  och åtgärd vid överträdelse: skydda (släpp okända), begränsa (släpp och räkna/logga) och stäng
  av porten. Bygg det för Linuxbryggan (nftables i familjen `bridge`) och för Open vSwitch
  (flöden). Inspektorn visar inlärda adresser, överträdelser och portens läge, med knappen
  "Återställ port". Felsök ska rapportera en port som stängts av port security. Riktigt test: en
  tillåten dator når nätet, en dator med annan MAC stoppas, och avstängning stänger porten.
  Delad i fyra mindre uppgifter nedan; den första är klar.
- [x] Port Security på switchar: modell, validering och Linuxbryggan.
  `Iface::port_security` med `PortSecurity` (högsta antal MAC-adresser, statiska adresser,
  sticky och åtgärden skydda/begränsa/stäng av) och kontroller i `validate.rs` (felformade
  adresser, för många adresser, port security utanför en switch, Open vSwitch tills vidare).
  Planen skriver en nftables-tabell per switch i familjen `bridge`
  (`natlabb_ps_<nodens id>`): statiska adresser, en dynamisk mängd som lär sig adresser upp
  till högsta antalet, timeout för icke-sticky, och släpp med räkning/loggning vid överträdelse.
  `allow.rs` släpper bara igenom Nätlabbs port security-tabeller i värdens namnrymd, rad för
  rad. Enhetstester i `portsecurity.rs`, `plan.rs`, `validate.rs` och `allow.rs`; riktigt test i
  `tests/real_l2_l3.rs` (`port_security_stoppar_en_annan_mac`) där en inlärd dator når nätet och
  en annan MAC stoppas.
  Klart: `PortSecurity` och `PortSecurityAction` i `src/model.rs` med MAC-kontroll,
  `src/portsecurity.rs` som skriver nftables-regelverket, planens "Port Security"-steg före
  routing och nedrivningens borttagning av tabellen, diffen som bara skriver om reglerna när
  port security ändras, kontrollerna i `validate.rs`, den radvisa kontrollen i `allow.rs` samt
  enhetstester och ett riktigt test för Linuxbryggan.
- [x] Port Security på switchar: Open vSwitch.
  Samma fält på en OVS-port, byggda som flöden (`ovs-ofctl`): statiska adresser släpps
  igenom, en inlärningsregel med `learn` och `limit` för högsta antalet, timeout för
  icke-sticky och släpp (med räkning) vid överträdelse. `allow.rs` får bara lägga till och ta
  bort Nätlabbs flöden i labbets egna bryggor. Enhetstester för flödestexten och ett riktigt
  test i `tests/real_l2_l3.rs` för båda fallen (tillåten och främmande MAC).
  Klart: `src/portsecurity.rs` skriver OpenFlow-flöden (`ovs_argv`) i tabell 0, 200 och 201:
  ett ingressflöde per port, statiska adresser, `learn` med `limit` (platsen efter de
  statiska), `idle_timeout` för icke-sticky och en släppregel per port som räknar
  överträdelsen. Alla flöden har Nätlabbs kaka (`OVS_COOKIE`), och ombygge och nedrivning tar
  bort bara dem (`cookie`/mask). `allow.rs` släpper bara igenom `add-flow` och `del-flows` med
  Nätlabbs kaka i en brygga som inte är skyddad (och `dump-flows` för läsning), med tester för
  tillåtna och nekade former. Planens "Port Security"-steg bygger flödena efter gränssnitten och
  före routing; en ändrad port security skriver bara om flödena, inte bryggan. Valideringen
  varnar inte längre för port security i Open vSwitch. Enhetstester i `portsecurity.rs`,
  `plan.rs`, `allow.rs`, `validate.rs` och `deps.rs`; riktigt test
  `port_security_pa_en_open_vswitch` i `tests/real_l2_l3.rs` visar både en tillåten och en
  främmande MAC.
- [x] Port Security på switchar: inspektor, liveinfo och "Återställ port".
  Inspektorn får en sektion per switchport med inlärda adresser (statiska, sticky och
  dynamiska), antalet överträdelser och portens läge, samt knappen "Återställ port" som
  tömmer de inlärda adresserna och slår på porten igen. `shutdown` stänger av porten på
  riktigt (en vakt som ser överträdelsen i kärnloggen och stänger porten), och liveinfon visar
  läget och de senaste överträdelserna. Riktigt test: avstängning stänger porten och
  "Återställ port" öppnar den igen.
  Klart: Inspektorn har en "Port security"-sektion per switchport med högsta antal,
  tillåtna adresser, sticky och åtgärden skydda/begränsa/stäng av, samt liveuppgifterna
  statiska, sticky och dynamiska adresser, antal överträdelser, portens läge och knappen
  "Återställ port". Vakten (`guard_script`) startas av planen för portar med "stäng av",
  kopplas loss med `setsid`, läser kärnloggen (`dmesg -W`) respektive OpenFlow-räknaren
  och stänger bara en port som verkligen hör till labbets switch. `allow.rs` tillåter de
  två fasta skripten, `nft reset rules`/`flush set` och pid-filerna under `/run/natlabb/ps`.
  Återställningen nollställer räknarna, tömmer portens mängd (eller bygger om OVS-flödena)
  och slår på porten. Riktiga tester `port_security_shutdown_och_aterstall` och
  `port_security_shutdown_pa_en_open_vswitch` i `tests/real_l2_l3.rs` visar att vakten
  stänger porten och att "Återställ port" öppnar den igen.
- [x] Port Security på switchar: felsök, CLI/MCP och dokumentation.
  Felsök rapporterar en port som stängts av port security och vad som orsakade det; CLI:t och
  MCP:n kan sätta samma fält som inspektorn (högsta antal, adresser, sticky, åtgärd) och
  återställa en port. README får ett avsnitt om port security, och en mall visar en switch med
  port security.
  Klart: `inspect::collect` läser port security i byggda switchar (nftables-tabellen eller
  OpenFlow-flödena och kärnloggen) och värdens gränssnitt, så `pathtrace::troubleshoot` kan
  rapportera en port som stängts av (med den främmande MAC-adressen ur loggen) och föreslå att
  lägga den bland de tillåtna. `Edit::SetInterface` har `port_security`,
  `port_security_max_macs`, `port_security_allowed`, `port_security_sticky` och
  `port_security_action` med validering och tester, och MCP-schemat och AI-anvisningarna
  beskriver dem. `Request::ResetPort`, MCP-verktyget `natlabb_reset_port` och
  `sudo natlabb port-reset FIL SWITCH PORT` återställer en port. README har avsnittet
  "Port security på switchar" och mallen `portsecurity` har två datorer på en switch med port
  security. Riktiga tester i `tests/real_l2_l3.rs` (felsökningen efter en avstängning) och
  `tests/real_cli.rs` (kommandoraden återställer porten).
- [x] VPN-gateway (WireGuard och OpenVPN).
  Delad i sex mindre uppgifter nedan: modellen och konfigurationen, planen (WireGuard och
  sedan OpenVPN), gränssnittet, felsökningen och paketflödet, samt CLI/MCP med mallen och
  dokumentationen. Den första görs först.
- [x] VPN-gatewayn i modellen och konfigurationen (WireGuard och OpenVPN).
  Enhetstypen "VPN-gateway" (`Appliance::Vpn`) och tjänsteslaget `ServiceKind::Vpn` med
  motorerna `ServiceEngine::Wireguard` och `ServiceEngine::Openvpn`. `Service` får
  `vpn_mode` (plats-till-plats eller fjärråtkomst), `vpn_address` (tunneladress med prefix),
  `vpn_networks` (nät som routas genom tunneln) och `vpn_gateway` (för fjärråtkomst), med
  serde-standardvärden så att gamla labbfiler laddas. `src/vpn.rs` skriver WireGuard:s
  `[Interface]`/`[Peer]`-konfiguration och OpenVPN:s delade nyckel-konfiguration, formaterar
  en OpenVPN-nyckel, kontrollerar tunneladresser och nät och tar bort det som inte är
  välformat. Enhetstester för filerna, filtreringen, standardvärdena och en JSON-runda.
  Klart: `Appliance::Vpn` ("VPN-gateway") skapar en router med vidarebefordran och en
  VPN-tjänst (WireGuard som standard); `ServiceKind::Vpn` har motorerna
  `ServiceEngine::Wireguard` (`wg`, 51820) och `ServiceEngine::Openvpn`
  (`openvpn`, 1194) med `for_kind`/`suits`/`kind`. `Service` har `vpn_mode`
  (`VpnMode::SiteToSite`/`RemoteAccess`), `vpn_address`, `vpn_networks` och `vpn_gateway`
  med serde-standardvärden, så att gamla labbfiler laddas och fälten inte skrivs när de
  är tomma. `src/vpn.rs` skriver WireGuard:s `wg0.conf` (Address, ListenPort, PrivateKey,
  Peer med PublicKey, Endpoint, AllowedIPs och PersistentKeepalive) och OpenVPN:s
  `service.conf` (dev tun, proto udp, port, secret, remote/local, ifconfig, route,
  keepalive), formaterar och kontrollerar OpenVPN:s 2048-bitarsnyckel, nollar
  värdbitarna i nät, och lämnar bort nycklar, adresser, ändpunkter och peers som inte är
  välformade. Nio enhetstester täcker motorerna, portarna, tunneladresserna, näten,
  nycklarna, båda konfigurationerna, förinställningen och en JSON-runda.
- [x] VPN-gatewayn i planen och säkerheten.
  Delad i två mindre uppgifter nedan: WireGuard-tunneln först, sedan OpenVPN-tunneln.
  Klart: delad, eftersom nycklar, tunnel, plan, säkerhet och riktigt test inte får plats
  för båda motorerna i en körning.
- [x] VPN-gatewayn i planen: WireGuard-tunnlar mellan två gateways.
  Planen skapar WireGuard-nycklar automatiskt (`wg genkey`/`wg pubkey`), sparar dem i
  tjänstekatalogen (`wg0.conf`), skriver konfigurationen och startar `wg-quick` i nodens
  namnrymd efter adresserna och rutterna. En kabel mellan två VPN-gateways blir en tunnel:
  den ena sidans publika nyckel, tunneladress och `vpn_networks` hamnar som peer hos den
  andra, och `wg-quick` lägger till rutter för `vpn_networks`. Stoppet är `wg-quick down`
  och `annotate` ger starten ett `undo`, så att transaktion, journal och återställning
  fungerar. `allow.rs` tillåter bara det fasta skriptet och `wg-quick up|down
  KATALOG/wg0.conf`; `deps.rs` har `wireguard-tools` och `wireguard-go`, och paketets
  `Suggests` får `wireguard-go` och `openvpn`. `validate` varnar för fel (felformad
  tunneladress, felformat nät, ingen kabel till en annan gateway, kabel utan adress och två
  gateways med samma tunneladress). Förhandsgranskningen visar "startar VPN-gatewayn
  (WireGuard) på NOD". Riktigt test i `tests/real_vpn.rs`: datorer bakom var sin gateway
  når varandra genom tunneln.
  Klart: `src/vpn.rs` skapar ett nyckelpar per gateway (`wg genkey`/`wg pubkey`), hittar
  tunnelns andra ände i topologin och skriver `wg0.conf` med den andra sidans nyckel,
  tunneladress och nät. Planens "Tjänster"-steg skriver filen med det fasta skriptet
  `natlabb-vpn` och startar `wg-quick up KATALOG/wg0.conf`; `wg-quick` lägger till
  adressen och rutterna för `vpn_networks`, stoppet är `ip netns exec NOD wg-quick down`
  och `annotate` ger starten ett `undo`. En ändring i en VPN-gateway skriver om alla
  gateways, så att båda sidorna får de nya nycklarna. `allow.rs` tillåter bara det fasta
  skriptet och `wg-quick up|down KATALOG/wg0.conf` i en tjänstekatalog under
  `/run/natlabb/svc`, paketet har `wireguard-go` och `openvpn` i `Suggests`, och
  `validate` varnar för felformade adresser och nät, en gateway utan tunnel, en kabel utan
  adress och samma tunneladress på två gateways. Liveinfon frågar om `wg0` finns i
  namnrymden i stället för en pid-fil, och `tests/real_vpn.rs` pingar mellan datorerna
  bakom var sin gateway genom tunneln, ser trafiken i `wg show transfer` och visar att en
  ändrad tunneladress skrivs på båda sidorna. Åtta enhetstester i `vpn.rs`, `services.rs`,
  `plan.rs`, `allow.rs` och `validate.rs` täcker nycklarna, peeren, skriptet, start och
  stopp, ångringen, differentiella planer, reglerna och varningarna.
- [x] VPN-gatewayn i planen: OpenVPN-tunnlar med delad nyckel.
  Planen skapar den delade nyckeln (`openvpn --genkey` eller `/dev/urandom`), skriver
  `secret.key` och `service.conf` i båda ändarnas tjänstekataloger och startar OpenVPN i
  nodens namnrymd efter adresserna och rutterna. Rutter läggs till för den andra sidans
  `vpn_networks`, och stopp och `undo` fungerar som för de andra tjänsterna. `allow.rs`
  tillåter bara det fasta skriptet och det fasta startskriptet, och förhandsgranskningen
  visar "startar VPN-gatewayn (OpenVPN) på NOD". Riktigt test i `tests/real_vpn.rs` för
  OpenVPN, med en fångst som visar att trafiken går genom tunneln.
  Klart: `vpn::new_static_key` hämtar en 2048-bitarsnyckel ur `/dev/urandom`, och planen
  skapar den en gång per bygge så att båda sidorna får samma nyckel.
  `vpn::openvpn_options` hittar den andra OpenVPN-gatewayn på kabeln, `vpn::openvpn_config`
  skriver `service.conf` med `remote ADRESS PORT`/`local ADRESS`, `ifconfig`,
  `cipher AES-256-CBC` och en `route` för varje nät bakom den andra sidan, och
  `vpn::openvpn_setup_argv`/`openvpn_start_argv` skriver `secret.key` och `service.conf`
  med det fasta skriptet och startar OpenVPN med det fasta startskriptet i nodens
  namnrymd. Stoppet är tjänsternas vanliga stoppskript med `service.pid`, och `annotate`
  ger skriptet `rm -rf` och starten `pkill -F` som `undo`. `allow.rs` tillåter bara de två
  fasta skripten med rätt skriptnamn och en katalog under `/run/natlabb/svc`.
  `services::start_line` och `pid_in_argv` känner igen startskriptet, så
  förhandsgranskningen visar "startar VPN-gatewayn (OpenVPN) på NOD", och
  `vpn::problems` kontrollerar OpenVPN som WireGuard. `openvpn` finns i `deps.rs`.
  Fyra enhetstester i `src/vpn.rs` täcker nyckeln, konfigurationen, kommandona och
  varningarna, med enhetstester i `services.rs`, `plan.rs`, `preview.rs`, `allow.rs` och
  `deps.rs`; `tests/real_vpn.rs` pingar mellan datorerna genom tunneln och fångar UDP-paketen
  på kabeln, även efter en ändrad tunneladress. README beskriver OpenVPN-tunneln.
- [x] VPN-gatewayn i gränssnittet: palett, inspektor, liveinfo och tunnel i ritytan.
  Palettposten "VPN-gateway" skapar en router med en VPN-tjänst och en egen ikon;
  inspektorn får läge, tunneladress, nät, gateway för fjärråtkomst och motor, och
  liveinfon visar om tunneln kör, handskakningen (`wg show`/`swanctl`-motsvarande) och
  de senaste loggraderna. Kabeln mellan två gateways ritas som en tunnel. README får ett
  avsnitt om VPN-gatewayn.
  Klart: Palettposten "VPN-gateway" fanns redan med en egen ikon, och inspektorns
  tjänstesektion har fått fälten Läge, Tunneladress, Nät genom tunneln och (för
  fjärråtkomst) Gateway, vid sidan av motorväljaren. Liveinfon visar handskakningen med
  `ip netns exec NOD wg show wg0 latest-handshakes` (som "senast för N s sedan") och
  "Tunneln är inte uppe" när tunneln inte kör; OpenVPN hänvisar till `error.log`, och en
  tjänst utan loggfil säger det. Ritytan ritar kabeln mellan två VPN-gateways för
  plats-till-plats som en streckad, lila tunnel (`vpn::link_is_tunnel`). Enhetstester
  täcker `link_is_tunnel`, `handshake_argv` och `handshake_text`, och README:s avsnitt om
  VPN-gatewayn beskriver inspektorn, liveinfon och den ritade tunneln.
- [x] VPN-gatewayn i felsökning och paketflöde.
  Felsökningen rapporterar en tunnel som inte är uppe, en nyckel som inte matchar och en
  rutt som saknas. Paketflödet visar inkapslingen (WireGuard:s UDP-paket respektive
  OpenVPN:s UDP-paket) och avkapslingen på andra sidan. Enhetstester för båda motorerna.
  Klart: `pathtrace` har `Problem::VpnDown` och `Problem::VpnKey`, `Hop::tunnel` och
  `Tunnel`/`TunnelAction`, samt `Ctx::vpn_links` som ger en rutt för varje nät som den
  andra gatewayn routar genom tunneln (och som läser kärnans `dev wg0`/`tun0` när nätet är
  byggt). `vpn_no_route` pekar på en tunnel som inte är uppe, en annan motor (nycklarna
  matchar inte) eller ett nät som den andra sidan inte routar genom tunneln; `vpn_findings`
  ger samma fynd för hela nätet i `troubleshoot`, och `LiveState::vpn` läser WireGuard:s
  publika nyckel och peer-nycklar med `wg show wg0 public-key`/`peers`, så att ett par
  nycklar som inte pekar på varandra också rapporteras. `packetflow` har `StepKind::VpnEncap`/
  `VpnDecap` och `VpnHdr` med UDP-rubriken (WireGuard 51820, OpenVPN 1194) och det inre
  IP-paketet, och gränssnittet visar "VPN in"/"VPN ut" med motor och portar. Enhetstester för
  båda motorerna täcker vägen, inkapslingen, avkapslingen, den saknade rutten, de olika
  motorerna, den avlästa tunneln och en tunnel som inte är uppe; README beskriver det.
- [x] VPN-gatewayn i CLI/MCP, mall och dokumentation.
  `Edit::SetDevice` får fälten (läge, tunneladress, nät och gateway) med tester, och
  MCP-schemat och AI-anvisningarna beskriver dem. En mall "VPN mellan två kontor" med två
  gateways, var sin dator och en tunnel. README:s avsnitt om enheter, kommandon och
  mallistan uppdateras.
  Klart: `Edit::SetDevice` tar `service_vpn_mode` (`site-to-site`/`remote-access`),
  `service_vpn_address`, `service_vpn_networks` och `service_vpn_gateway`, och
  `service_engine` tar `wireguard` och `openvpn`. Fälten gör nodens första tjänst till en
  VPN-gateway (WireGuard om ingen motor anges), nekar felformade adresser, nät och gatewayer,
  en motor som inte passar och fält för en annan sorts tjänst i samma ändring. MCP-schemat och
  instruktionerna beskriver fälten, och enhetstester i `src/control.rs` och `src/mcp.rs` täcker
  dem. Mallen "VPN mellan två kontor" (`vpn`) har två VPN-gateways med var sin dator bakom och
  en WireGuard-tunnel över kabeln mellan dem, med ett enhetstest som visar att den validerar och
  att tunneln finns. README:s avsnitt om VPN-gatewayn, mallistan, kommandona och MCP-listan
  är uppdaterade.
- [x] IPsec VPN.
  IPsec plats-till-plats mellan två routrar, brandväggar eller VPN-gateways: IKEv2 med strongSwan
  (`charon` med en egen `strongswan.conf` och `swanctl`-konfiguration i tjänstkatalogen, egen
  vici-socket per namnrymd), förhandsdelad nyckel eller certifikat, lokala och fjärrnät,
  krypteringsförslag med säkra standardvärden. Liveinfon visar SA:er (`swanctl --list-sas`) och
  räknare. Felsök och paketflödet visar ESP-inkapsling. Riktigt test: datorer bakom var sin
  router når varandra, och en fångst på länken mellan routrarna visar ESP i stället för ICMP.
- [x] IDS/IPS (Suricata och Snort).
  Tjänst IDS/IPS med motor Suricata **och** Snort, och enhetstypen "IDS/IPS". IDS-läge: lyssnar på
  ett gränssnitt (af-packet/pcap) i noden eller på en kabel via spegling, och skriver larm.
  IPS-läge: inline i en router eller brandvägg via NFQUEUE (nftables-regel `queue`), och stoppar
  trafik som matchar en droppregel. En liten uppsättning egna regler (t.ex. ICMP, port 23, ett
  enkelt HTTP-mönster) som användaren kan redigera och slå av och på. Larmen visas i liveinfon
  (Suricatas `eve.json`, Snorts `alert`). Riktigt test: en ping eller ett HTTP-anrop som matchar
  en regel ger ett larm i IDS-läge och stoppas i IPS-läge, för båda motorerna.
  Klart: `ServiceKind::Ids` med motorerna Suricata och Snort, `IdsMode` (IDS/IPS), `IdsRule` och
  `Appliance::Ids` (en router med vidarebefordran och en IDS med tre standardregler: ICMP-ping,
  telnet och ett HTTP-anrop mot /admin) i `src/model.rs`. `src/ids.rs` skriver reglerna (samma text
  för båda motorerna, namn och text kontrolleras), en liten `suricata.yaml` eller `snort.conf`,
  fasta skript för skrivning och start (pid-filen skrivs av skriptet, programmen körs direkt ur
  `PATH` med `/usr/sbin`) och för kö-regeln, samt tolkar larmen (`eve.json`, `alert`). IPS-läget
  lägger `queue num N bypass` i en egen nft-tabell, `natlabb_ids`, i nodens namnrymd (efter
  brandväggen, prioritet 10) och tar bort den vid ångra, ändring och nedrivning; saknar kärnan
  `nft_queue` används xtables-målet NFQUEUE via `iptables` i kedjan `NATLABB_IDS`. Båda motorerna
  kör IPS (Snort 2.9.20 har `nfq` i `--daq-list`); `validate` varnar om `daq_nfq.so` saknas.
  Tillstånd i `allow.rs`, program i `deps.rs` och `Suggests`, plan, förhandsgranskning,
  inspektor med regellista och larm i liveinfon, palettpost med ikon (en router med ett öga),
  `Edit::SetDevice` (`service_ids_mode`, `service_ids_iface`, `service_ids_rules`) och MCP-schemat,
  README. Riktigt test i `tests/real_ids.rs` för båda motorerna: ping och ett HTTP-anrop mot /admin
  ger larm i IDS-läget, stoppas i IPS-läget (diff-bygge) och går igen när läget byts tillbaka.
  Begränsning: ingen spegling av en kabel (port mirroring); en IDS lyssnar på ett gränssnitt i sin
  egen nod, så den sätts i en router som trafiken går genom.
- [x] Mall och dokumentation för de nya enheterna.
  En mall "Företagsnät" som använder de nya enhetstyperna tillsammans (Linux-router med NAT,
  brandvägg med DMZ, webbserver bakom lastbalanserare, DNS, databas, proxy, VPN till ett
  filialkontor, IDS). README-avsnitt per enhetstyp, och nya felsökningsuppdrag i
  `src/scenario.rs` för NAT-, brandväggs- och DNS-fel.
  Klart: mallen `foretagsnat` ("Företagsnät") i `src/templates.rs`: Linux-routern rt1 med NAT och
  port 80 vidare mot internet (inet1), IDS:en ids1 (IDS-läge), brandväggen fw1 med zonerna inside,
  dmz och outside, lb1 med web1 och web2 i DMZ, dns1 (zonen foretag.se), db1, proxy1, pc1 och en
  WireGuard-tunnel (vpn1 och gw2) till ett filialkontor med pc2. README har en översikt över
  enhetstyperna, ett avsnitt om Linux-switchen och mallen i mall- och kommandoradslistorna.
  `src/scenario.rs`: `NatWrong` genereras nu (fel gränssnitt eller ingen NAT i en router),
  `FirewallBlock` får zonregler (tillåt-regel borttagen, nekande regel först) och nya `DnsWrong`
  (A-post pekar fel eller saknas, fel namnserver hos klienten; målet är ett namn som `resolve_name`
  slår upp). Svarsvägen i `pathtrace` använder nu den NAT-omskrivna källadressen.

## Routing, redundans, fler tjänster och lärande (från användaren, december 2026)

Punkterna "Gemensamt för uppgifterna nedan" i avsnittet ovan gäller här också (tjänster i nodens
namnrymd, `allow.rs`, `deps.rs`, `Suggests`, plan med `undo`, förhandsgranskning, inspektor, liveinfo,
CLI/MCP, svensk text, tester och README). Dessutom:

- Nya fält i modellen får serde-standardvärden, så att gamla labbfiler laddas och byggs som förut.
- CI kör de riktiga testerna på Ubuntu 24.04 med AppArmor. Program med en AppArmor-profil når kanske
  inte `/run/natlabb`; `src/ipsec.rs` visar en lösning med ett eget monteringsnamnrum.
- Ett riktigt test som hoppar över räknas inte som provat. Skriv i `Klart:` om det kördes eller hoppades över.
- Finns redan, gör inte om: DHCP-relä (`NsConfig::dhcp_relay`), kryssrutan för STP på switchar
  (`switch.stp`) och export av ritningen till SVG och PNG (`src/export.rs`).

- [x] Dynamisk routing med FRR: OSPF i modellen och planen.
  Fält i `NsConfig` för OSPF (router-id, och per gränssnitt area, kostnad och passivt läge).
  En ny fil, `src/frr.rs`, skriver konfigurationen och startar `zebra` och `ospfd` per router, med egna
  sockets, pid-filer och loggar per nod så att flera routrar och värdens egen FRR inte krockar.
  `validate` varnar för dubbla router-id, olika area på samma länk och gränssnitt som saknas.
  Riktigt test: tre routrar i en triangel lär sig varandras nät, och trafiken går den andra vägen
  när en länk stängs av.
  Klart: `NsConfig.routing.ospf`, `src/frr.rs` (zebra och ospfd per nod under `/run/natlabb/frr/<nod>/`,
  i egen mountnamnrymd så att värdens `/run/frr` inte rörs), plan med undo, diff och nedrivning,
  `allow.rs`, varningar, förhandsgranskning, `deps.rs`, `Suggests`, CI och README. Ändrade
  OSPF-inställningar startar bara om demonerna. `tests/real_frr.rs` kördes i VM (FRR 8.4, inte hoppat
  över). Begränsningar: bara OSPFv2, inget lösenord på grannskapen, ingen omfördelning av statiska
  rutter utöver standardrutten; inte provat med FRR 10. Gränssnitt i ritningen kommer i nästa uppgift.
- [x] OSPF i gränssnittet, CLI/MCP och mall.
  Inspektorn får fälten. Liveinfon visar grannar med tillstånd och de rutter som OSPF gett, och
  routingtabellen märker dem. `Edit::SetDevice` och MCP-schemat får samma fält. Mall "OSPF med tre
  routrar" och ett README-avsnitt.
  Klart: inspektorns sektion **Dynamisk routing** och **OSPF-grannar** (`src/gui/inspector_routing.rs`),
  rutter märkta OSPF i routingtabellen och `natlabb routes`, `Edit::SetDevice` och MCP-schemat
  (`ospf`, `ospf_router_id`, `ospf_ifaces`, `ospf_default_originate`, `ospf_hello`), mallen `ospf`
  och README. Riktigt test av mallen, grannskriptet och `inspect::collect` i `tests/real_frr.rs`
  kördes i VM. Gränssnittet är inte provat för hand. Någon egen CLI-kommandorad för att ändra
  OSPF finns inte (CLI:t ändrar inga enheter); felsökning och `pathtrace` hör till en senare uppgift.
- [x] BGP och RIP med FRR.
  BGP: eget AS-nummer, grannar (adress och AS) och annonserade nät. RIP version 2: vilka gränssnitt
  som deltar. Samma ramverk som OSPF. Validering, inspektor, liveinfo (sessionernas tillstånd),
  CLI/MCP, mall "BGP mellan två AS" och README. Riktigt test för båda protokollen.
  Klart: `routing.bgp` och `routing.rip` (`src/frr.rs`, bgpd och ripd bredvid zebra, bara de demoner
  noden behöver startas), plan, `allow.rs`, varningar, inspektor, liveinfo (BGP-sessioner och
  RIP-grannar), `Edit::SetDevice`, MCP, mallen `bgp` och README. `tests/real_frr.rs` kördes i VM
  (FRR 8.4, inte hoppat över): eBGP och iBGP, fel AS-nummer, RIP med länkbortfall och mallen.
  Begränsningar: inga route-maps, filter eller eBGP multihop, inget lösenord på grannar, RIP utan
  omfördelning; gränssnittet är inte provat för hand och FRR 10 inte provat.
- [x] Dynamisk routing i felsökning, uppdrag och Academy.
  `pathtrace` räknar med rutter från OSPF, BGP och RIP i ritningen. Nya fel i `src/scenario.rs`: fel area,
  fel AS-nummer och passivt gränssnitt. Kursen "OSPF (kommer senare)" i `src/academy.rs` låses upp med
  riktiga lektioner som rättas automatiskt.
  Klart: `src/routing.rs` (SPF per area med ECMP och vägar mellan areor, RIP, BGP) som `pathtrace`
  använder när nätet inte är avläst; felsökningen visar routingens varningar (ny: passivt gränssnitt
  mot en granne). Uppdragen `OspfArea`, `BgpAs` och `PassiveIface`, bara i nät med routing. Academy-
  kursen "6. Dynamisk routing" med fem lektioner och målet `Goal::Learns`. `tests/real_frr.rs`
  jämför modellens nästa hopp med FRR i VM (OSPF, BGP, RIP, även med en länk nere), kört och inte
  hoppat över. Begränsningar: kärnan hade i testet ibland bara en av två lika bra OSPF-vägar fast
  FRR:s tabell hade båda (modellen följer FRR:s tabell); brandvägg, filter och timers modelleras
  inte; Academy-lektionerna är provade i modellen, inte för hand i gränssnittet.
- [x] Kabelegenskaper med netem: fördröjning, jitter, paketförlust och bandbredd per kabel.
  Fält på `Link` (samma åt båda hållen). Planen sätter dem med `tc qdisc` på kabelns ändar och
  ändrar dem utan att bygga om kabeln. Kabelns inspektor får fälten, och ritytan en liten
  etikett. `allow.rs` tillåter bara de exakta `tc`-formerna på labbets egna gränssnitt. CLI/MCP och README.
  Riktigt test: en ping visar fördröjningen, och en överföring håller sig under bandbreddsgränsen.
  Klart: `Link::netem` (`src/netem.rs`), planen och diffen (bara kön byts, med ångra), `allow.rs`, `validate`,
  kabelns inspektor med läget just nu, etikett på ritytan, `set_cable` i CLI/MCP och README.
  `tests/real_netem.rs` kördes i en VM med kärna 6.8 (Linuxbrygga och Open vSwitch), utan överhoppningar.
  Gränser: VM och Azure bara i riktning mot maskinen, befintliga gränssnitt aldrig, och `pathtrace` och
  paketflödet räknar inte med egenskaperna.
- [x] IPv6 i adressering, plan och validering.
  IPv6-adresser, gateway och statiska rutter på datorer och routrar, och vidarebefordran av IPv6 i routrar.
  `disable_ipv6` är på som standard och ska förbli det för gamla labb; ett labb som
  använder IPv6-adresser får en varning om den är på. Adressplanen, `pathtrace` och routingtabellen
  hanterar båda familjerna. Riktigt test: ping över två routrar med bara IPv6.
  Klart: `gateway6`, IPv6-adresser och rutter i planen, forwarding och `ip6`-brandvägg, validering,
  väg/felsökning/paketflöde (ND), avläsning, översikt, inspektor och MCP. Gränser: ingen NAT66,
  automatiska adresser bara IPv4, liveinfons regelräknare bara IPv4, fångstavläsningen tolkar inte IPv6.
  Det riktiga testet (tests/real_ipv6.rs) kördes i VM:en.
- [x] IPv6: SLAAC, router advertisements och DHCPv6.
  Routern skickar router advertisements och delar vid behov ut adresser med DHCPv6 (dnsmasq, i
  `src/dhcp.rs`). Datorernas gränssnitt kan välja SLAAC eller DHCPv6. Liveinfon visar adresserna som
  delats ut. Mall "Dual stack" (IPv4 och IPv6), CLI/MCP, README och ett riktigt test för båda sätten.
  Klart: annonser, SLAAC, DHCPv6, `auto6` per gränssnitt, liveinfo, mallen Dual stack (SLAAC),
  CLI/MCP, rapport och README. `dhclient` (v4 och v6) körs inom Ubuntus AppArmor-profil utan skript,
  och en hjälpslinga sätter adressen. Gränser: ett lån som tas tillbaka i förtid ligger kvar tills det
  går ut; `udhcpc`/`dhcpcd` kör fortfarande ett skript under /run (inte provat på `noexec`).
  De riktiga testerna (tests/real_ra.rs, tests/real_dhcp.rs) kördes i VM:en med profilen tvingande.
- [x] Redundant gateway med VRRP (keepalived).
  Två eller fler routrar delar en virtuell IP. Fält: VRRP-id, prioritet, virtuell adress och gränssnitt.
  Liveinfon visar vilken router som är MASTER och BACKUP. Validering, CLI/MCP, mall och README.
  Riktigt test: klienten når målet även efter att den aktiva routern stängts av.
  Klart: `NsConfig.vrrp` och `src/vrrp.rs` (keepalived per nod under `/run/natlabb/vrrp/<nod>/`), plan med
  undo, diff och nedrivning, `allow.rs`, varningar, inspektor med MASTER/BACKUP/FAULT, vägspårning och
  paketflöde, CLI/MCP (`set_device vrrp`), mallen `vrrp`, rapport och README. `tests/real_vrrp.rs` kördes i VM
  (keepalived 2.2.8, inte hoppat över). Begränsningar: bara IPv4 och VRRPv2 utan lösenord, inga
  synkgrupper eller delade NAT-tabeller, ritningen visar inte vem som är MASTER. Gränssnittet är inte
  provat för hand.
- [x] Länkaggregering (bonding och LACP).
  Flera kablar mellan två switchar, eller mellan en dator och en switch, slås ihop till ett bond-gränssnitt
  (lägena `802.3ad` och `active-backup`); för Open vSwitch används dess egna bond-portar. Validering,
  inspektor, liveinfo (vilka länkar som är aktiva), CLI/MCP, mall och README. Riktigt test: trafiken
  fortsätter när en av kablarna stängs av.
  Klart: bond per par av enheter (`Link::bond`, src/bond.rs) med LACP eller aktiv/reserv, kärnans bond och Open vSwitchs
  bond-portar, inspektor, liveinfo, CLI/MCP (`set_bond`), mall och README. Begränsningar: ett bond går bara mellan två
  enheter (ingen MLAG), inga VM:ar, befintliga gränssnitt eller port security på bondets portar. Riktiga testet
  (tests/real_bond.rs) kördes och gick igenom på Ubuntus 6.8-kärna i en VM; inte i CI ännu.
- [x] Spanning Tree: status, inställningar och loopuppdrag.
  Kryssrutan för STP finns redan. Lägg till bryggprioritet och portkostnad, RSTP för Open
  vSwitch, och visa rotbrygga och varje ports tillstånd i liveinfon och på ritytan. `validate`
  varnar för en loop utan STP. Nytt felsökningsuppdrag med en loop; det riktiga testet får inte
  dränka datorn i trafik, så begränsa stormen och riv alltid nätet. CLI/MCP och README.
  Klart: bryggprioritet, forward delay, portkostnad och portprioritet, RSTP för Open vSwitch, rotbrygga och porttillstånd i inspektorn, spärrade portar på ritytan, varning och spårningsfynd för oskyddad loop, felsökningsuppdraget Loop utan STP, mallen stp, `set_switch` i CLI/MCP. Kablar i en oskyddad loop stryps till 1 Mbit/s vid bygge (kräver sch_netem). Gränser: Linuxbryggor har bara STP (ingen mstpd), ingen PVST per VLAN, liveinfon är bara i programfönstret. `tests/real_stp.rs` har körts i VM (Ubuntu 6.8), inte i CI ännu; panelen och ritytan är inte sedda i ett fönster.
- [x] E-postserver (Postfix och Dovecot).
  Tjänst och enhetstyp "E-postserver" med domän och brevlådor. Den samspelar med DNS-serverns
  MX-poster. Lösenord loggas aldrig och visas inte i förhandsgranskningen. Mall med två domäner, CLI/MCP
  och README. Riktigt test: ett brev skickas mellan domänerna och läses med IMAP. Servern får aldrig
  skicka post ut från labbet via datorns egen e-post.
  Klart: `ServiceKind::Mail`, `src/mail.rs`, palettposten "E-postserver" och mallen `epost`.
  Postfix och Dovecot körs i en egen mountnamnrymd (tjänstekatalogen över `/etc/postfix`,
  `/var/spool/postfix`, `/var/lib/postfix`, `/var/lib/dovecot` och `/etc/resolv.conf`). Brev går
  bara till e-postservrarnas domäner och adresser i ritningen. Begränsningar: SMTP 25 och IMAP
  143 kan inte ändras, ingen TLS, högst 20 brevlådor, brevlådorna töms vid ombyggnad.
  `tests/real_mail.rs` kördes i VM:en (Ubuntu 24.04) utan `SKIPPAR`.
- [x] Katalogtjänst (OpenLDAP).
  Tjänst och enhetstyp "Katalogserver" med bas-DN, användare och grupper som redigeras i inspektorn.
  Lösenord hanteras som i databasservern. CLI/MCP, README och ett riktigt test som loggar in och söker
  från en annan dator.
  Klart: `ServiceKind::Ldap`, `src/ldap.rs` och palettposten "Katalogserver". slapd körs i en egen
  mountnamnrymd (tjänstens filer över `/var/lib/ldap`), så AppArmor-profilen gäller.
  Begränsningar: ingen TLS, inget administratörskonto, högst 20 användare och 10 grupper,
  katalogen byggs om från labbfilen vid varje start. `tests/real_ldap.rs` kördes i VM:en
  (Ubuntu 24.04, slapd under AppArmor) utan `SKIPPAR`.
- [x] RADIUS och 802.1X på switchportar.
  Tjänst "RADIUS-server" (FreeRADIUS) med användare, och 802.1X på portar i en Linux-brygga
  (hostapd med wired-drivrutinen, wpa_supplicant på klienten). Porten släpper trafik först efter
  godkänd inloggning. Ska fungera ihop med port security. Liveinfo, CLI/MCP, mall och README.
  Riktigt test: rätt lösenord släpps in och fel nekas.
  Klart: tjänsten RADIUS-server (FreeRADIUS, PEAP med MSCHAPv2), 802.1X på portar i en
  Linuxbrygga (hostapd i en egen managementnamnrymd, nftables-spärr per port), inloggning med
  wpa_supplicant, mall, palett, inspektor, liveinfo, CLI/MCP och README. Fungerar med port
  security. Gränser: inte Open vSwitch; en ändring av 802.1X bygger om hela 802.1X-delen (alla
  loggar in igen); certifikatet kontrolleras inte; bara MAC-adresser som själva har loggat in
  släpps igenom; grafiska gränssnittet är inte provat för hand. Det riktiga
  testet (`tests/real_dot1x.rs`) är kört i VM:en utan SKIPPAR.
- [x] Tidsserver (NTP med chrony).
  Tjänst "Tidsserver", och en klientinställning på datorer. En namnrymd har inte en egen klocka, så
  varken server eller klient får ändra datorns tid (`chronyd -x`); liveinfon visar
  i stället källan och den uppmätta skillnaden. CLI/MCP, README och riktigt test.
  Klart: `src/ntp.rs` (tjänsten Tidsserver, `ntp_servers` per nod, `chronyd -x` i egen mountnamnrymd,
  källa och uppmätt skillnad i inspektorn). Bara IPv4-adresser till servrar. Riktiga testet
  `tests/real_ntp.rs` körde och gick igenom (kärna 6.8 med AppArmor).
- [x] Syslog-server.
  Tjänst "Loggserver" (rsyslog) som samlar loggar från noderna, och en inställning per nod för vart den
  skickar. Tjänsternas egna loggar kan skickas dit. Liveinfon visar raderna med filter på nod.
  CLI/MCP, README och riktigt test.
  Klart: `src/syslog.rs` (tjänsten Loggserver på UDP/TCP 514, `syslog_server`/`syslog_tcp` per nod,
  tjänsteloggar och `ip monitor link` märkta med nodens namn, filter på nod, serverloggen högst 1 MB).
  Bind9- och DHCP-loggar skickas inte. Riktiga testet `tests/real_syslog.rs` körde och gick igenom;
  AppArmor nekar rsyslogd att lista kataloger (ofarliga rader i kärnloggen).
- [x] Övervakning med SNMP och larm.
  Tjänst SNMP-agent (snmpd) på noder, och enhetstypen "Övervakning" som frågar dem och larmar när en
  nod slutar svara eller en länk går ner. Larmen visas i Nätverksöversikten och på ritytan. CLI/MCP, mall,
  README och riktigt test: en avstängd länk ger ett larm.
  Klart: `src/monitor.rs` (SNMP-agent och Övervakning, v2c bara läsning, community dold i
  förhandsgranskning, logg och rapport), enhetstypen och mallen `overvakning`, larm på ritytan och i
  Nätverksöversikten. Larmar bara om just nu (ingen larmhistorik), bara IPv4-mål och en community per
  övervakning. Riktiga testet `tests/real_monitor.rs` körde och gick igenom. Gränssnittet är inte
  provat för hand.
- [x] Filserver (Samba och NFS).
  Tjänst och enhetstyp "Filserver" med utdelningar, användare och tillåtna nät. Kontrollera först om
  NFS går att köra isolerat i en namnrymd; går det inte, använd en NFS-server i användarläge eller
  gör bara Samba och skriv varför. Bara kataloger under `/run/natlabb/svc/` delas ut. CLI/MCP, README
  och riktigt test som skriver och läser en fil från en annan dator.
  Klart: `src/fileserver.rs` med motorerna Samba (SMB) och NFS-Ganesha (NFSv4 i användarläge, eftersom
  kärnans nfsd inte går att hålla inne i en namnrymd), egen mountnamnrymd (för Samba även
  pid-namnrymd), inspektor, ikon, CLI/MCP, rapport och README. `tests/real_fileserver.rs` kördes i VM
  (Samba 4.19, Ganesha 4.3, båda protokollen, inget `SKIPPAR`). Begränsningar: filerna försvinner när
  tjänsten byggs om, NFS har ingen inloggning, ingen mall, gränssnittet inte provat för hand.
- [x] Provläge i Academy.
  Ett prov är flera felsökningsuppdrag i följd med tidsgräns, utan ledtrådar och lösning.
  Rättas automatiskt och ger poäng per uppgift och ett resultat som sparas och kan jämföras med tidigare
  försök. Val av ämnen, antal uppgifter och tid. Enhetstester för tid, poäng och sparning.
  Klart: `src/exam.rs` (val, frön, tid, poäng, historik i Academys framsteg) och knappen Gör ett prov i
  Academy. Felsök, paketväg, mallar, filer och ångra är spärrade under provet; AI-kopplingen (MCP)
  och CLI:t spärras inte. Ett avslutat programs prov står kvar som avbrutet. Enhetstester; inget
  riktigt test behövs (inget i kärnan).
- [x] Steg-för-steg-scenarier: "Bygg företagsnätet".
  En lektionstyp i flera steg där nästa steg öppnas när det förra är rätt och ritningen följer med
  mellan stegen: adressplan, router med NAT, brandvägg med DMZ, DNS och webb bakom lastbalanserare, VPN till
  filialen. Framsteget sparas. Enhetstest: lösningen för varje steg godkänns och leder till nästa.
  Klart: kursen "Projekt: Bygg företagsnätet" (`src/company.rs`), fem steg på samma ritning, nya måltyper
  i `src/academy.rs`, sparat nät i framstegen. Målen kontrolleras i modellen, inte i ett byggt nät;
  lösningarna är enhetstestade men har inte byggts på riktigt.
- [x] Labbrapport.
  "Arkiv → Exportera rapport…" och `natlabb report FIL` skriver en fristående HTML-fil som kan skrivas ut
  till PDF: bilden från `src/export.rs`, adressplan, VLAN, rutter, brandväggsregler, tjänster och
  resultatet från felsökningen. Lösenord och nycklar tas aldrig med. Enhetstester och README.
  Klart: `src/report.rs`, `natlabb report FIL [--ut UTFIL]` och menyvalet. Tillåtlista av fält; nya
  tjänsteslag visas med slag, program och port tills deras fält läggs till i `service_details`.
  Felsökningen körs på ritningen, inte på ett byggt nät. Enhetstester; inget riktigt test behövs.
- [x] IPv6 i routingprotokollen och VRRP.
  OSPFv3 (`ospf6d`), IPv6 i BGP, RIPng (`ripngd`) och VRRPv3 med IPv6-adresser i keepalived, bredvid IPv4 på samma
  gränssnitt. Modell, plan, kontroll, vägspårning, inspektor, liveinfo, CLI/MCP, rapport, README och riktiga tester.
  Klart: OSPFv3 (`ospf6d`) och RIPng (`ripngd`) startas av sig själva för deltagande gränssnitt med IPv6,
  BGP tar IPv6-grannar och IPv6-nät i IPv6-familjen, och VRRPv3 med länklokal adress som läggs till
  automatiskt. Vägspårning, validering, inspektor, liveinfo, CLI/MCP, rapport och README. En labb med bara
  IPv4 får samma plan som förut. Riktiga tester kördes i VM (inget hoppat över): `real_routing6` (4),
  `real_vrrp` (2), `real_frr` (5), `real_ipv6` (3) och `real_ra` (3). Begränsningar: länklokala
  BGP-grannar går inte, modellen räknar bara adresser som står i ritningen (inte SLAAC/DHCPv6 på routern),
  Academy och uppdragens koll av att målet nås gäller bara IPv4, ingen mall för IPv6-routing, och inte
  provat med FRR 10.
- [x] 802.1X på Open vSwitch.
  Samma funktion som på Linuxbryggor: porten släpper bara fram EAPOL tills hostapd har godkänt datorn, och bara den
  datorns MAC-adress efteråt. Riktigt test med rätt och fel lösenord.
  Klart: spärren ligger i en nftables-tabell i familjen `netdev` på portens eget gränssnitt (in och
  ut, samma 30 s livstid som på Linuxbryggan), med OpenFlow-flöden som andra lager; i användarläge
  `fail_mode=secure`. Gränser: inte på bond i Open vSwitch; i användarläge bygger av/på av 802.1X om
  hela bryggan, och efter en omstart av `ovs-vswitchd` måste den byggas om. `tests/real_dot1x.rs`
  körde och gick igenom i båda datavägarna.
- [x] Filer och brev blir kvar när tjänsten byggs om.
  Filservern och e-postservern sparar sina data utanför `/run`, så att de finns kvar efter ombyggnad, rivning och
  omstart. Data tas bara bort när användaren ber om det.
  Klart: `src/svcdata.rs`. Data ligger under `/var/lib/natlabb/data/<data-id>/` och binds in i
  tjänstens mountnamnrymd; töms med knappen i inspektorn eller `natlabb data clear`, inte av AI:n.
  `tests/real_fileserver.rs` och `tests/real_mail.rs` kördes i VM (inget `SKIPPAR`). Begränsningar:
  omstart av datorn inte provad, en kopia av en labbfil delar data med originalet, NFS kräver ett
  filsystem med filhandtag (VM:ens överlagrade `/var` ersätts i testet med `tmpfs`).
- [x] AI-assistent i appen.
  En panel där man ber AI:n rita, bygga, förklara och felsöka. Den använder systemets agent i LFS-bygget (goose över
  ACP), en lokal modell eller en egen API-nyckel, och samma verktyg som MCP-kopplingen. Ändringar går att ångra.
  Klart: motor i `src/assistant/` (goose över ACP med egen MCP-server, direkt mot OpenAI-kompatibla tjänster,
  maskering, `natlabb ai`) och panelen (`src/gui/assistant_panel.rs`, `src/gui/app/assistant.rs`). Provat mot goose
  1.62.0 med en låtsasmodell i lägena approve och smart_approve, mot en riktig modell via OpenScale på
  kommandoraden och i panelen: ritade, byggde efter godkännande och testade ett riktigt nät under Xvfb. Inte
  provat: systemagenten i ett riktigt LFS-bygge, andra tjänster än OpenScale.
- [x] NAT för IPv6 i Linux-routern.
  Maskering av IPv6 ut genom WAN och portvidarebefordran till en intern IPv6-adress. Avstängt från början. Spårningen,
  paketvyn, standardbrandväggen och liveinfon räknar med översättningen. Riktigt test där servern ser routerns adress.
  Klart: `NsConfig::nat66` och IPv6-adresser i `forwards` (`src/nat.rs`, tabellen `ip6 natlabb`), inspektor, CLI/MCP
  (`nat66`, `[adress]:port`), validering, spårning, paketflöde, liveinfo och rapport. Gränser: ingen hairpin (som för
  IPv4), IPv6-vidarebefordran gäller bara paket till routerns egen adress, länklokala mål går inte, path MTU genom
  routern är inte provat. `tests/real_nat6.rs` körde och gick igenom i VM.
- [x] 802.1X på ett bond i Open vSwitch.
  Alla kablar i bondet är spärrade tills datorn har loggat in, och öppnas och stängs tillsammans. LACP måste gå fram
  före inloggningen. Riktigt test med rätt och fel lösenord och en kabel som dras ur efter inloggningen.
  Klart: varje kabel i bondet får egna `netdev`-kedjor och OpenFlow-flöden med gemensamma mängder, ett
  veth-par och en `hostapd` per bond, och LACP släpps fram före inloggningen. Linuxbryggan spärrar bondet
  självt. `tests/real_dot1x_bond.rs` (LACP och aktiv/reserv i båda slagen av switch, LACP i användarläge),
  `real_dot1x` och `real_bond` kördes i VM utan `SKIPPAR`. Begränsningar: MLAG-grupper ingår inte.
- [x] Länkaggregering mot två switchar (MLAG).
  En enhet kopplas med LACP eller aktiv/reserv till två switchar som uppträder som en. Trafiken fortsätter när en kabel
  eller en hel switch går ner, utan loop och utan dubbla ramar. Riktigt test av båda fallen.
  Klart: en enhet mot två switchar med LACP (Linux-switchar) eller aktiv/reserv, via `Link::mlag`, `src/mlag.rs`,
  inspektorn, MCP `set_mlag`, mallen `mlag` och rapporten. `tests/real_mlag.rs` har körts i VM (6.8 och 7.3.10). Gränser: inte
  LACP mot Open vSwitch, inte STP/RSTP, 802.1X eller port security på de portarna, ingen split-brain-hantering, en
  brygga som stängs av med länkarna kvar märks inte, och dubbla ramar kan komma när en kabel just kopplats in.
- [x] RSTP på Linuxbryggor.
  Kärnan har bara STP. En egen RSTP-tjänst i Nätlabb styr portarna, samarbetar med RSTP i Open vSwitch och låter
  spärrade portar vara stängda även om tjänsten dör. Riktigt test där en länk dras ur och trafiken är tillbaka inom
  några sekunder.
  Klart: tillståndsmaskinen i `src/rstp.rs` (802.1D-2004, simulerade nät) och tjänsten `natlabb rstpd` i
  `src/rstpd.rs`, spärr i nftables, övergång till STP mot STP-grannar, liveinfo, CLI/MCP, README.
  Avsteg: öppna portar har 3 s livstid, så att en död tjänst stänger bryggan mot andra switchar i stället
  för att bli en loop. Begränsningar: ingen inställbar kantport, kort loop möjlig om roten helt försvinner
  (som i RSTP i allmänhet), ingen MSTP/PVST. `tests/real_rstp.rs` (4 test, även mot Open vSwitch och kärnans
  STP) kördes i VM utan `SKIPPAR`; avbrottet efter en urdragen kabel var 1 till 1,5 s. GUI inte sett i ett fönster.
- [x] Lösenord och route-maps för BGP.
  Ett lösenord per granne (TCP MD5) och route-maps med prefixlistor in och ut per granne: tillåt eller neka, sätt local
  preference, MED, AS-path prepend och community. Modellen i `src/routing.rs` räknar med dem. Riktigt test mot FRR.
  Klart: `src/bgppol.rs` (lösenord, regler med prefix/ge/le, community, local preference, MED, prepend),
  `src/frr.rs`, modellen i `src/routing.rs`, inspektor, liveinfo (lösenord ja/nej och antal regler),
  CLI/MCP, maskering, rapport och journal, README och `tests/real_bgp_policy.rs` (kördes i VM).
  Begränsningar: live-vyn har ingen BGP-tabell, så communities, local preference och MED visas inte där;
  liveinfons lösenord och regler kommer ur ritningen. Lösenordet står i labbfilen och det exporterade
  skriptet. Gränssnittet är inte provat för hand och FRR 10 inte provat.

## Avbrott, mätning, säkerhet och större nät (från användaren, december 2026)

"Gemensamt för uppgifterna nedan" i avsnitten ovan gäller här också: modell, plan med `undo` och diff, `allow.rs`,
validering, förhandsgranskning, `deps.rs`, `Suggests`, inspektor, liveinfo, CLI/MCP, rapport, README, enhetstester och
ett riktigt test. Gamla labbfiler laddas och byggs som förut.

- [x] Dölj lösenord för externa AI-klienter (MCP).
  `natlabb_get_network` och alla andra verktygssvar till en extern klient maskerar hemligheter på samma sätt som den
  inbyggda assistenten. Skickar klienten tillbaka en maskerad ritning behålls de riktiga värdena. Test som går igenom
  varje verktyg med hemligheter i alla fält som `report::secrets()` känner till.
  Klart: samma maskering (`assistant::mask`) för assistenten, externa klienter (i styrsocketen) och rapporten.
  `[dold]` i en extern klients ändring blir det sparade värdet, annars fel. Även webbsida, IPsec-förslag och
  IDS-mönster döljs. OpenVPN-nyckeln syns inte längre i kommandorader. Test som går igenom varje verktyg genom
  MCP-servern och socketen, och en kontroll av att nya hemliga fält inte glöms. Begränsning: värden kortare än
  4 tecken och standardlösenordet `natlabb` töms i fälten men stryks inte ur löpande text.
- [x] AI:n som handledare.
  Ett läge i AI-panelen, **Handledare**: ledtrådar i stegrande grad i stället för svar, frågor tillbaka och rättning av
  lösningen med Academys och uppdragens egna kontroller. Den får läsa och testa men inte ändra ritningen. Verktygssvaren
  får inte avslöja vilket fel ett uppdrag har lagt in, och läget är avstängt under ett prov.
  Klart: kryssrutan **Handledare** i panelen med **Ge mig en ledtråd** och **Rätta min lösning**, och
  `natlabb ai --handledare FIL ["FRÅGA"] [--lektion ID]`. Bara läsande och prövande verktyg (spärrat i koden),
  `natlabb_grade` med Academys och uppdragens kontroller, avstängt under prov. Kontroll och vägspårning svarar utan
  förklaringar. Begränsning: modellen ser ritningen och kan själv räkna ut felet; att den inte säger det bygger på
  instruktionen. Inte provat för hand i fönstret eller mot en riktig AI.
- [x] Aktiv/reserv med fler än två kablar.
  Ändarna får inte fastna på olika kablar när den aktiva går ner, i Linuxbryggor och Open vSwitch, med och utan 802.1X.
  Riktigt test som drar ur varje kabel i tur och ordning med tre kablar.
  Klart: Linux-ändar tar emot på alla kablar (`all_slaves_active`), och med minst tre kablar och en Open vSwitch i
  någon ände pekar en vaktslinga (`src/bondwatch.rs`) ut samma kabel i båda ändar. Riktiga testen i
  `tests/real_bond.rs` (Linux, Open vSwitch och blandat) och backup-fallen i `tests/real_dot1x_bond.rs` kördes i VM.
  Begränsningar: dör vakten kan ändarna välja olika kabel vid nästa fel tills nätet byggs om.
- [x] MLAG när kabeln mellan switcharna går av.
  Lever båda switcharna stänger den med högst id sina MLAG-portar tills kabeln är tillbaka, så att nätet inte delas.
  Är den andra switchen död ska portarna vara kvar. Riktigt test av båda fallen.
  Klart: vaktslingan i `src/mlag.rs` (LACP och aktiv/reserv, per enhet) stänger efter en sekund och öppnar när
  kabeln är tillbaka och filtret ligger på plats; riktiga testen i `tests/real_mlag.rs` kördes i VM.
  Begränsningar: datorer som bara sitter på den stängda switchen når inte enheten så länge; dödas vakten med
  `kill -9` ligger portarna nere tills en ny vakt eller rivningen öppnar dem.
- [x] MLAG med LACP mot två Open vSwitch.
  Samma LACP-identitet på båda, och filtret mot dubbla ramar som OpenFlow. Riktigt test som för Linuxbryggor.
  Klart: LACP mot två Open vSwitch, eller en ihop med en Linux-switch. Filtret blev `netdev`-tabeller i nftables
  (märke in från den andra switchen, kastas ut mot enheten), inte OpenFlow: Open vSwitch kan inte sålla utportar i
  sina flöden. Inlärningen hålls emot med en fast `fdb`-post för enhetens (fasta) MAC-adress, så enheten måste ha en
  enda adress (dator eller router), och kärnmodulen `openvswitch` behövs. Riktiga testen i `tests/real_mlag.rs`
  kördes i VM.
- [x] Feltest med ett klick.
  Välj ett fel (dra ur en kabel, stäng av en switch eller router, döda en tjänst) och vilka enheter som ska nå varandra.
  Nätlabb mäter avbrottet åt båda hållen, visar en tidslinje och återställer alltid felet, även om programmet avbryts.
  Fönster, `natlabb faulttest` och MCP. Riktigt test med RSTP eller VRRP.
  Klart: fönstret Feltest (Nät-menyn och högerklick på kabel, switch eller router) med tidslinje, jämförelse och
  labbrapport, `natlabb faulttest` och `natlabb_faulttest` (frågar som bygge). En vakt som root återställer felet även
  om programmet eller hjälpprocessen dödas (då först när feltiden gått ut). Stoppade eller valda tjänster provas med
  TCP-anslutningar eller DNS-frågor på egna rader. keepalived och routingdemoner kan kraschas (SIGKILL, förval för
  keepalived). För spanning tree namnges porten som tog över. Riktiga test (VRRP, utan redundans, dödat program,
  ospfd, tjänster, RSTP i Open vSwitch) gick igenom på kärna 6.8 och 7.0; bond och MLAG har bara enhetstester.
  Gränser: en kraschad keepalived lämnar adresserna kvar, så ping märker ofta inget; DHCP-server erbjuds inte som fel;
  VPN, NTP, SNMP, syslog, IDS och RADIUS mäts bara med ping; fönstret är inte provat för hand.
- [x] Hastighetstest mellan två enheter.
  `iperf3` i namnrymderna, från högerklicksmenyn, `natlabb speedtest` och MCP: TCP eller UDP, riktning, antal strömmar och
  tid. Graf över bandbredd, fördröjning under last och förlust. Riktigt test mot en kabel med begränsad bandbredd.
  Klart: `src/speedtest.rs` och fönstret Mät hastighet (högerklick och Nät-menyn), `natlabb speedtest` och
  `natlabb_speedtest`. TCP eller UDP, framåt, bakåt eller båda (två körningar), 1-16 strömmar, 3-60 s, ping
  utan och under last, smalaste kabeln enligt ritningen. `tests/real_speedtest.rs` kördes i VM (kärna 6.8 och
  7.0). Begränsningar: grafen ritas när körningen är klar, inte medan den pågår; den smalaste gränsen räknar
  bara kablarnas `rate_kbit`; `iperf3` tillåts som förut även för egna kommandon i konsolen.
- [x] Ögonblicksbilder och jämförelse.
  Spara ritningen och nätets läge (gränssnitt, adresser, rutter, grannar, MAC-tabeller, regler) med ett namn. Jämför två
  bilder, eller en bild med läget nu, som en lista på svenska. Återställ ritningen (går att ångra) och bygg om skillnaden.
  Klart: `src/snapshot.rs` (format med version, katalogen `<labbfil>.ogonblick/` med 0700/0600, jämförelse per enhet),
  fönstret `src/gui/snapshot_win.rs`, `natlabb snapshot save|list|diff|restore|delete`, fyra MCP-verktyg (återställning
  godkänns av användaren) och README. Gränser: osparade ritningar måste sparas först; grannar och dynamiska MAC-poster
  redovisas bara när de bytt värde; återställning rättar inte ändringar gjorda direkt i det byggda nätet (riv och bygg
  om). `tests/real_snapshot.rs` körd i VM med kärna 6.8 och 7.0 (Linuxbrygga och Open vSwitch).
- [x] Portspegling (SPAN).
  En switch kopierar trafik från valda portar (in, ut eller båda) till en målport, i Linuxbryggor och Open vSwitch. En
  IDS-enhet kan lyssna på en speglad port. Riktigt test där Suricata larmar på trafik som inte går genom den.
  Klart: `src/span.rs` och `switch.mirrors` (flera sessioner, in/ut/båda, bond som en port). Linuxbrygga:
  `tc clsact` med `matchall`/`mirred mirror` och en nft-spärr av målporten; Open vSwitch: `Mirror`-poster.
  IDS i IDS-läge kan lyssna på en speglad port. Inspektor, rapport, MCP (`mirrors`), mallen `span`, README.
  Gränser: ingen RSPAN; trafik mellan två källportar kommer fram två gånger; Open vSwitch reserverar alltid
  målporten. Riktigt test `tests/real_span.rs` (6 tester) körde utan SKIPPAR på 6.8 och 7.0. Suricata kräver
  `-cpu max` i den emulerade VM:en (annars SIGILL i DPDK-biblioteket).
- [x] DHCP snooping och ARP-inspektion.
  Betrodda portar per switch. DHCP-svar från andra portar kastas, och ARP från dem måste stämma med en tabell från
  DHCP-svaren och ritningens fasta adresser. Räknare i liveinfon. Riktigt test med en falsk DHCP-server och en
  förfalskad ARP, i Linuxbryggor och Open vSwitch.
  Klart: `src/snoop.rs` med `switch.snooping` (betrodda portar, takbegränsning) och tjänsten `natlabb snoopd`
  (rå socket per port, bindningar ur ACK på betrodda portar). Linuxbrygga: nftables; Open vSwitch:
  OpenFlow med egen kaka (tabell 210), även användarläge. Inspektor med bindningar och kastade paket,
  rapport, MCP (`snooping`, `snooping_trusted`, `snooping_rate_limit`, bindningar i `natlabb_mac_table`), README.
  Gränser: bara IPv4 (ingen DHCPv6/ND-inspektion), ingen IP source guard, fasta adresser kontrolleras på
  port och IP (inte MAC), VXLAN räknas som betrott, takbegränsning bara på Linuxbrygga. Ihop med port
  security, VLAN (trunk/undergränssnitt) och relä nu riktigt provat (`tests/real_snoop_combo.rs`, en
  klient i VLAN bakom en trunk, relä till en annan router, port security på klientens port, en angripare i
  samma VLAN), i Linuxbrygga och Open vSwitch. 802.1X med port security på samma port är också provat.
  Riktigt test `tests/real_snooping.rs` (3 tester) och `tests/real_snoop_combo.rs` (4 tester) körde utan
  SKIPPAR på 6.8 och 7.0.
- [x] Attackövningar.
  Uppdrag där en angripare i labbet kör en falsk DHCP-server, förfalskar ARP eller översvämmar MAC-tabellen, och
  användaren ska upptäcka och stoppa det. Bara fasta skript i labbets egna namnrymder, aldrig i ett nät som når ut ur
  datorn. Rättas automatiskt.
  Klart (ändrad omfattning): försvarsövningar i stället för attacker. Academy-kursen "Säkerhet"
  (`src/academy_sakerhet.rs`): falsk DHCP-server (skydd: DHCP snooping), två enheter med gatewayens adress
  (ARP-inspektion) och obehörig dator på en port (port security). Den obehöriga enheten är bara en felinställd
  enhet i ritningen; att ta bort den räknas inte. Nya mål `SnoopingOn`, `PortLocked`, `LiveGateway`, `LiveArp`.
  Snoopingen binder inte längre en adress på en obetrodd port om den finns bakom en betrodd.
  Medvetet inte med: ARP-förfalskning med påhittade paket, MAC-översvämning, angriparskript och VRRP-övertagande.
  Riktigt test `tests/real_sakerhet.rs` (3 tester) körde utan SKIPPAR på 6.8 och 7.0. Fönstret är inte provkört.
- [x] Egna uppdrag och prov, och slumpade fel.
  Skapa ett uppdrag eller prov i programmet (text, startnät, mål, tid) och dela det som en fil. Slumpade
  felsökningsuppdrag med svårighetsgrad, som går att spela om med samma frö.
  Klart: uppdragsredigerare, filformatet `.natuppdrag` (versionerat, strikt kontrollerat vid läsning, visar vad ett bygge
  kör, frågar om lösenord), rättning mot ritningen och (ping, TCP-port, namn, tjänsteport) mot det byggda nätet,
  slumpade fel i tre svårigheter med frö, CLI `natlabb uppdrag` och `natlabb ovning`, exempel i `docs/exempel/`.
  Begränsningar: UDP-portar och inställningsmål rättas bara mot ritningen; mål mot en DHCP-klient prövas inte i det byggda
  nätet; klienter behåller sitt lån när en DHCP-server rättas (bygg om); prov rättas mot ritningen; ingen
  MCP-funktion för att skapa uppdrag; fönstret är inte provkört för hand. `tests/real_uppdrag.rs` är körd i VM
  med kärna 6.8 och 7.0.
- [x] VRF.
  Flera skilda routingtabeller i en router: VRF per gränssnitt, statiska rutter och OSPF/BGP per VRF. Spårning och
  routingtabell visar VRF. Riktigt test med överlappande adresser.
  Klart: VRF:er på noden (tabell 1000-1999), VRF per gränssnitt och VLAN, rutter, OSPF och BGP per VRF i FRR,
  diff, validering, Följ vägen, tabeller, rapport, ögonblicksbild, styrning/MCP och gränssnitt. Saknar VRF:
  NAT, brandvägg, zoner, VRRP, DHCP, RA, RIP, VXLAN, tjänster, containrar och Ansible/containerlab-export
  (valideringen och exporten säger det). `set_interface vrf` gäller inte VLAN-undergränssnitt. Riktigt test
  `tests/real_vrf.rs` kört och godkänt på kärna 6.8 och 7.0 (kärnmodul `vrf`).
- [x] Policybaserad routing och två internetleverantörer.
  Regler (källa, mål, port) som väljer nästa hopp, och två WAN med hälsokontroll och automatisk växling. Riktigt test.
  Klart: `src/wan.rs` (regler med `ip rule` i tabell 2000+, länkar i 3000+, vakt som pingar genom varje länk, växling eller lastdelning, `ct mark`, NAT), mallen "Två internetleverantörer", inspektor, `set_device wan/policy`, ögonblicksbild och rapport. Begränsningar: varje länk kräver en IPv4-gateway (IPv6 provas för sig), inga VRF:er, ingen brandvägg eller portvidarebefordran på länkarna, vägspårningen tar inte med port och protokoll, inte med i Ansible/containerlab. Riktigt test `tests/real_multiwan.rs` (IPv4, IPv6 med egen hälsokontroll och regel, lastdelning av många förbindelser) har gått i VM med kärna 6.8 och 7.0.
- [x] EVPN med VXLAN.
  BGP EVPN i FRR mellan switchar som lär ut MAC-adresser och utsändningar, utan fasta grannlistor. Mall "spine och leaf".
  Klart: `src/evpn.rs` (leaf och spine är routrar, loopback som VTEP, brygga och VXLAN utan inlärning per VNI, iBGP l2vpn evpn med route reflector, underlag med OSPF eller IS-IS), inspektor, live och ögonblicksbild, rapport, `set_device evpn`, mallen "Spine och leaf med EVPN". Finns inte: distribuerad gateway (IRB, L3VNI, typ 5), ARP-undertryckning, eBGP-överlägg, EVPN i switchenheterna, Ansible/containerlab-export. Riktigt test `tests/real_evpn.rs` har gått i VM med kärna 6.8 och 7.0.
- [x] IS-IS.
  `isisd` i samma ramverk som OSPF, för IPv4 och IPv6, med nivå 1 och 2.
  Klart: `src/isis.rs` (area, system-id, nivå per router och gränssnitt, metrik, passivt, MD5-lösenord, omfördelning), inspektor, grannar live och i ögonblicksbilden, vägspårning, rapport, `set_device isis`, Ansible, mallen "IS-IS med två areor" och en lektion. Begränsningar: inte i VRF:er, och FRR 8 för inte nivå 1-nät till nivå 2 (ritningen varnar). Riktigt test `tests/real_isis.rs` har gått i VM med kärna 6.8 och 7.0.
- [x] QoS.
  Klasser per gränssnitt med garanterad och högsta bandbredd och prioritet, efter DSCP, port eller adress. Riktigt test
  där en prioriterad ström behåller sin fördröjning under last.
  Klart: `Iface::qos` och `src/qos.rs` (HTB, `fq_codel` eller kabelns `netem` i löven, `flower`-filter,
  DSCP-märkning), plan med undo och diff utan ombyggnad, validering, inspektor med räknare, `natlabb qos`,
  MCP, rapport och mallen `qos`. `tests/real_qos.rs` kördes i VM (kärna 6.8 och 7.0). Begränsningar: inte
  på bond eller switchportar; VLAN-taggad trafik på en trunk är inte provad; DSCP sätts bara på IPv4.
- [x] IPsec med certifikat.
  En egen certifikatutfärdare i labbet och certifikat per gateway, som val i stället för delad nyckel. Nycklarna
  stannar på datorn och syns aldrig i logg, rapport eller verktygssvar. Riktigt test med rätt och fel certifikat.
  Klart: `ipsec_auth`/`ipsec_cert` och `src/ipsec_cert.rs` (ett fast rootskript med `openssl`, ECDSA P-256,
  identitet `<enhet>.natlabb`), tillstånden utgånget, annan CA, spärrat och fel identitet, validering,
  spårning och felsökning, inspektor med certifikatuppgifter, `natlabb ipsec-ca`, MCP och mallen
  `ipsec-certifikat`. CA och nycklar skapas om vid varje bygge (CA-nyckeln sparas inte), alltid för båda
  sidor. Begränsningar: CA:n går inte att återanvända mellan byggen, och inga mellanliggande CA:er eller
  hämtning av spärrlistan över nätet. `tests/real_ipsec_cert.rs` kördes i VM (kärna 6.8 och 7.0).
- [x] Trådlöst nät.
  Accesspunkt och klienter med WPA2 eller WPA3 på `mac80211_hwsim`. Datorns egna wifi-kort får aldrig röras. Riktigt
  test med rätt och fel lösenord.
  Klart: accesspunkten är en värd med `NsConfig::ap` (palett, ikon), datorns länk blir trådlös (`Iface::wifi`, prickad),
  WPA2, WPA3 med PMF och öppet, kanal, VLAN, `natlabb wifi-radio` (generiskt netlink) som skapar korten i
  accesspunktens namnrymd, plan med undo och diff, inspektor med anslutna och signal, MCP, rapport, mallen "Trådlöst
  nät" och README. `tests/real_wifi.rs` (WPA2, sedan WPA3 i VLAN 30, rätt och fel lösenord) kördes i VM (kärna 6.8
  och 7.0), liksom ett öppet nät med en trådlös router. Gränser: ett trådlöst gränssnitt per dator och ett SSID per
  accesspunkt; alla trådlösa ändringar bygger om alla radiokort; inget länkaggregat, VLAN-undergränssnitt, 802.1X
  eller kabelegenskaper på en trådlös länk; containerlab- och Ansible-exporten tar inte med det.
- [x] Multicast.
  IGMP snooping på switchar och PIM-SM i FRR. Riktigt test där en grupp går genom två routrar bara till dem som är med.
  Klart: `src/mcast.rs` (snooping i Linuxbrygga med querier, fast leave och fasta grupper; OVS av/på), `src/pim.rs` (pimd, statisk RP, IGMP), `src/stream.rs` (`natlabb multicast`, fönster och MCP), mallen "Multicast med PIM". Finns inte: IPv6-PIM, SSM mellan routrar, querier i OVS, spårning av multicast. Riktigt test `tests/real_multicast.rs` har gått i VM med kärna 6.8 och 7.0.
- [x] PPPoE.
  En leverantörsrouter med inloggning och en kundrouter som ringer upp och får adress och NAT. Riktigt test.
  Klart: `NsConfig::pppoe` och `pppoe_server`, `src/pppoe.rs` (pppoe-server och pppd i egen mountnamnrymd med eget
  `/etc/ppp` och `/run`, CHAP, fast adress eller pool, MTU 1492, NAT och MSS-klämning), plan med undo och diff,
  inspektor med status och upptid, MCP, rapport och README. `tests/real_pppoe.rs` kördes i VM (kärna 6.8 och 7.0).
  Vägspårning och paketflöde följer sessionen; mallen "PPPoE mot en leverantör".
  Gränser: bara IPv4 och ett gränssnitt per sida; lösenorden går
  som i övriga tjänster base64-kodade i argumentet till det fasta skriptet som skriver filerna (maskade i logg,
  journal och förhandsgranskning), aldrig till `pppd` eller `pppoe-server`.
- [x] Import och export mot containerlab, och export till Ansible.
  `.clab.yml` åt båda hållen för det som har en motsvarighet, med en lista över det som inte följde med. Ansible:
  inventory och en playbook utan lösenord i klartext.
  Klart: src/clab.rs (import och export, opålitliga filer, inget körs) och src/ansible.rs (inventory, playbook, hemligheter som
  variabler), Arkiv-menyn, `natlabb export|import` och MCP-verktyget natlabb_export. Testat med tur och retur, egna
  exempelfiler, alla mallar och läckagetest. Varken containerlab eller ansible-playbook finns här: exporten är inte körd mot
  dem (--syntax-check körs i testet om ansible-playbook finns). Inget kärnberoende, så inget riktigt test.
- [x] Cisco-lik kommandorad.
  Terminal på routrar och switchar med lägena user, privileged och config, förkortningar, `?` och Tab. `show` läser det byggda
  nätet, och `configure` ändrar ritningen (går att ångra). Kommandon som inte stöds säger det.
  Klart: Kommandorad (IOS-lik) på routrar och switchar: motorn i `src/ios/` (en kommandotabell för hjälp, Tab, körning och README), `show` mot det byggda nätet, `configure` som ändrar ritningen (ett ångra-steg per session), fönster i programmet och `natlabb kommandorad FIL ENHET`. Gränser: access-listor, VLAN-namn, `description`, SVI, `standby`/`vrrp` (bara `show`), VRF-routing, DHCP-klient och linjelösenord svarar "Stöds inte"; skalet utgår från att ett befintligt nät stämmer med filen. `tests/real_ios.rs` har körts med `NATLABB_REAL=1` på kärna 6.8 och 7.0 (router på en pinne, show, ändring byggd som diff och via skalet); OSPF/BGP/RIP-, NAT-, bond- och DHCP-visningarna är bara enhetstestade. Fönstret är provat under Xvfb (högerklick, show, konfiguration, Tab, Ctrl+Z); inklistring är bara enhetstestad.

## Operatörsnät, start över nätet, flera datorer och engelska (från användaren, december 2026)

"Gemensamt för uppgifterna nedan" i avsnitten ovan gäller här också. Gamla labbfiler laddas och byggs som förut.

- [x] BFD för OSPF och BGP.
  FRR:s `bfdd`. Kryssruta per OSPF-gränssnitt och per BGP-granne, och IS-IS om det är enkelt. Tider i en profil per router
  (standard 300 ms och 3 missade). Liveinfon visar sessionen, tiden den varit uppe och senaste orsak. Feltestet visar skillnaden
  mot utan BFD. Riktigt test: länken bryts så att gränssnittet är kvar uppe (en switch emellan), och rutten byts på under två
  sekunder på en vanlig maskin.
  Klart: kryssruta per OSPF-, IS-IS-gränssnitt och BGP-granne, en tidsprofil per router, liveinfo med orsak,
  ögonblicksbilder, feltestets jämförelse och MCP. Det riktiga testet (`tests/real_bfd.rs`) gick på kärna 6.8 och 7.0:
  rutten byttes efter 1,1 till 2,0 s för OSPF och BGP i en emulerad VM utan KVM. Testet kräver under 10 s, så gränsen
  två sekunder är mätt men inte hårt testad. Begränsningar: inga ekopaket eller multihop, en profil per router, och
  IS-IS med BFD har bara enhetstest.
- [x] MPLS med L3VPN.
  P- och PE-routrar med LDP (`ldpd`) över OSPF eller IS-IS, kundens VRF i PE med RD och RT, och VPNv4 mellan PE med iBGP.
  Samma adresser hos två kunder. Paketflödet visar etiketterna, liveinfon LFIB och VPN-rutter. Mall `l3vpn`.
  Klart: LDP över OSPF eller IS-IS, VRF med RD och RT, VPNv4 i iBGP, etiketter i paketflödet, LFIB och VPN-rutter
  i liveinfon, inspektör, MCP och mallen `l3vpn`. Det riktiga testet (`tests/real_mpls.rs`) gick på kärna 6.8 och 7.0.
  Begränsningar: inte tillsammans med vanlig BGP eller EVPN i samma router, ingen BGP mellan PE och kund, bara IPv4,
  vägberäkningen räknar inte kundrutter som PE lär med OSPF, och Ansible-exporten hoppar över MPLS.
- [x] LLDP.
  Programmet `lldpd`, ett per nod i nodens namnrymd med egen socket och egna filer. Kryssruta per nod. Liveinfon visar grannar,
  och Nätlabb jämför dem med ritningens kablar: saknad, oväntad och fel port. `show lldp neighbors` i kommandoraden.
  Klart: kryssrutan LLDP, `natlabb lldp` med en `lldpd` per nod, grannar och avvikelser (saknad, oväntad, fel port) i panelen
  och `show lldp neighbors`, ögonblicksbilden, `tests/real_lldp.rs` (körd i VM på 6.8 och 7.0). Begränsningar: inte på VM:ar;
  ingen markering på ritytan; en egen lldpd på datorn hörs på switcharnas portar men räknas inte som avvikelse.
- [x] MSTP.
  Byggs ut ur den egna RSTP-tjänsten (`src/rstpd.rs`) för Linuxbryggor: IST och ett antal instanser med VLAN, region (namn och
  revision), prioritet per instans, och kärnans `mst_enabled`. Fungerar mot en brygga med vanlig RSTP. Open vSwitch stöder inte
  MSTP: valideringen säger det. Liveinfon visar roll och läge per port och instans. Mall med två VLAN på var sin väg.
  Klart: `src/mstp.rs` (CIST och instanser, MST BPDU, summan, netlink för `mst_enabled`, VLAN-mappning och tillstånd),
  körs av `natlabb rstpd`; validering, inspektor, liveinfo, `show spanning-tree mst`, MCP, mallen `mstp`,
  `tests/real_mstp.rs` (körd i VM på 6.8 och 7.0). Begränsningar: ingen portkostnad eller portprioritet per instans
  (samma som i CIST), inga `spanning-tree mst`-inställningar i kommandoraden, testat mot sin egen RSTP, inte mot
  andra tillverkares switchar.
- [x] QinQ (802.1ad).
  En kundport lägger på en yttre tagg och släpper igenom kundens egna VLAN, i Linuxbryggor (`vlan_protocol 802.1ad`) och Open
  vSwitch (`dot1q-tunnel`). MTU-varning. Paketflödet visar båda taggarna. Mall med två kunder som använder samma VLAN-nummer.
  Klart: kryssrutan Operatörsswitch (QinQ) gör accessportarna till kundportar (Linuxbrygga `vlan_protocol 802.1ad`, OVS
  `dot1q-tunnel`), validering och MTU-varning, paketflödet visar båda taggarna, mallen `qinq`, `tests/real_qinq.rs` (körd i VM på
  6.8 och 7.0). Begränsningar: inte ihop med RSTP, MLAG eller DHCP snooping; kundens BPDU:er tunnlas inte särskilt.
- [x] EVPN med distribuerad gateway.
  Samma gatewayadress och MAC i varje leaf, symmetrisk routing med ett L3VNI per VRF, och ARP-dämpning (`neigh_suppress`).
  En flyttad dator behåller sin gateway. Bygger på `src/evpn.rs`. Mall eller ett val i mallen `spineleaf`.
  Klart: gateway per VNI i `routing.evpn` och `src/evpn_gw.rs` (samma adress och MAC i varje leaf, VRF och L3VNI,
  symmetrisk IRB, `neigh_suppress`), vägspårning, paketflöde, validering, inspektor, rapport, MCP och mallen
  `spineleaf-gateway`. Begränsningar: vägspårningen visar bara ingångsleafens routinghopp (TTL ett för högt när
  utgångsleafen också routar), inga egna VRF:er i samma router, ett förvalt L3VNI bara för `tenant`, inspektorn
  visar inte VRF:ens routingtabell. Riktigt test `tests/real_evpn_gw.rs` (och `real_evpn.rs`) kördes i VM.
- [x] NAT64 och DNS64.
  NAT64 i en router med `tayga` (inga egna kärnmoduler) och DNS64 i Bind9 (`dns64`). Prefix `64:ff9b::/96` eller ett eget.
  En dator med bara IPv6 når en server med bara IPv4 på namn. Paketflödet visar översättningen. Mall `nat64`.
  Klart: `ns.nat64` och `src/nat64.rs` (`tayga` i routerns namnrymd, maskering av poolen bakom routern), `dns64` på
  Bind9, vägspårning och paketflöde med översättningen, inspektor med status, rapport, ögonblicksbild, MCP
  (`nat64`, `service_dns64`) och mallen `nat64`. Förvalt prefix är `fd64:ff9b::/96`: `tayga` nekar `64:ff9b::/96` för
  privata adresser (RFC 6052), och ritningen varnar. Begränsningar: bara /96, en översättare per router,
  brandväggszonerna gäller inte gränssnittet `nat64`, adresstabellen i liveinfon skrivs av `tayga` då och då.
  Riktigt test `tests/real_nat64.rs` kördes i VM (kärna 6.8 och 7.0).
- [x] Nätverksstart (PXE) för virtuella maskiner.
  DHCP-servern får startfil och TFTP-rot (`dnsmasq`), med iPXE och ett val av avbild. En VM kan sättas att starta från nätet, med
  kärna och initrd från värddatorn eller en liten inbyggd testavbild. Inget laddas ner utan att användaren väljer det. Riktigt
  test: en VM hämtar en liten kärna över nätet och skriver en känd rad på serieporten.
  Klart: `src/pxe.rs`, `pxe` på DHCP-pooler och "Starta från nätet" på en VM (`tests/real_pxe.rs`: testavbilden och datorns
  egen kärna över TFTP, kört i VM utan KVM). Gränser: kräver iPXE (QEMU:s virtio-ROM), BIOS-start, en initrd.
- [x] Certifikat för webbservrar från labbets CA, och DNSSEC.
  HTTPS i nginx, Apache och HAProxy med certifikat ur samma CA som IPsec (`src/ipsec_cert.rs`), med valen giltigt, utgånget,
  fel namn och okänd CA. Labbets datorer litar på CA:n i sin egen namnrymd, aldrig värddatorn. DNSSEC: signerad zon och en
  resolver som validerar i Bind9, med ett val för trasig signatur. Nycklarna är hemligheter.
  Klart: HTTPS i Nginx, Apache och HAProxy (`src/webcert.rs`) och DNSSEC i Bind9 (`src/dnssec.rs`), med `tests/real_webcert.rs`
  och `tests/real_dnssec.rs` körda i VM. Gränser: ingen DS-kedja mellan förälder och barn (ett ankare per signerad zon),
  zonerna signeras vid bygget med `dnssec-signzone` (inte `dnssec-policy`), och noder med andra tjänster än webb,
  lastbalanserare och DNS får inte CA:n i sin `/etc/ssl`.
- [x] Ett labb över flera datorer.
  Ritningen har en lista med datorer (namn, adress, ssh-mål) och varje nod kan höra till en av dem. En kabel mellan två datorer
  blir en VXLAN-tunnel med eget VNI. Nätlabb startar `natlabb helper` på den andra datorn genom användarens egen `ssh` och `sudo`,
  samma protokoll som lokalt. Aldrig sparade lösenord, och samma version krävs. Går en dator ner visas det, och resten går att
  riva. Ritytan visar vilken dator en nod ligger på. Valideringen säger vad som inte går att dela.
- [x] Import av konfiguration från Cisco.
  En eller flera `show running-config` (IOS och IOS-XE) blir en ritning: gränssnitt, VLAN, trunkar, SVI, statiska rutter, OSPF,
  BGP, HSRP som VRRP, NAT och port security. Kablarna tas ur gemensamma nät, `description` och `show cdp`/`lldp neighbors` om de
  finns. En rapport visar vad som inte togs med, rad för rad. Lösenord och hashar tas aldrig med. Återanvänder `src/ios/`.
  Klart: Arkiv → Importera Cisco-konfiguration…, `natlabb import-cisco FILER -o lab.json` och AI-verktyget
  `natlabb_import_cisco`. L3-switchar blir en switch och routern `namn-l3`. Kommandoraden har fått `description` och
  `ip ospf hello-interval`, och kabeländar ett fält för beskrivning. Gränser: inga ACL:er, route-maps, VRF:er ur filen,
  VLAN-namn eller HSRP-autentisering; bara IPv4 i BGP. Riktigt test (`tests/real_cisco_import.rs`, HSRP-exemplet byggt och
  ping mellan VLAN) har körts på kärnorna 6.8 och 7.0.
- [x] Kortkommandon och en kommandopalett.
  Ctrl+K öppnar en sökruta med allt i menyerna, noder att hoppa till och mallar, med otydlig sökning och senast använda. En lista
  över alla kortkommandon under Hjälp. En gemensam tabell för meny, palett och hjälp, så att de aldrig säger olika.
  Klart: tabellen i `src/actions.rs` ger menyerna, kortkommandona, paletten och listan under Hjälp. Ctrl+K söker i menyerna,
  mallarna och enheterna, senast valda först. Gränser: verktygen i vänsterpanelen och högerklicksmenyerna finns inte i
  paletten. Inget riktigt test behövs (bara gränssnittet); enhetstester kör hela programmet i torrkörning.
  Klart: fönstret Datorer, val per enhet, märken på ritytan, `natlabb machines`, en kabel mellan datorer som VXLAN, bygge,
  uppdatering, rivning, status och konsol på enhetens dator. AI kan lista datorer och flytta enheter, inte lägga till dem.
  Gränser: se README (bland annat ingen trådlös kabel, bond eller MLAG mellan datorer, VM och Azure bara på den här datorn,
  fångst till fil bara här, ingen skriptexport, program och kärnfunktioner läses av på den här datorn). Riktigt test
  `tests/real_flerdator.rs` med två namnrymder som datorer, både med utbytt ssh och med riktig sshd. Inte provat mellan två
  fysiska datorer.

- [x] Engelska som andra språk.
  Byggs sist. Val under Visa, följer systemets språk första gången. Text i programmet, valideringen, CLI och mallarna.
  En text utan översättning visas på svenska, och ett test hittar dem.

## Access-listor, tunnlar, Segment Routing, trafik och Kubernetes (från användaren, december 2026)

"Gemensamt för uppgifterna nedan" i avsnitten ovan gäller här också. Gamla labbfiler laddas och byggs som förut.
Ny text översätts till engelska i samma ändring (`lang/en/`).

- [x] Access-listor (ACL).
  Numrerade och namngivna, standard och extended, tillståndslösa som på riktig utrustning: wildcard-mask, `host`, `any`,
  protokoll, portar (`eq`, `range`, `gt`, `lt`), `established`, ICMP-typ, `log`, anmärkning och det dolda `deny any` sist. En lista
  per gränssnitt och riktning på routrar. Den nekar med ICMP som en router. Träffräknare. Vägspårning, paketflöde och feltest
  säger vilken rad som stoppade paketet. Kommandoraden: `access-list`, `ip access-list`, `ip access-group`, radnummer och
  `show access-lists`. `ip nat inside source list` följer listan. Cisco-importen tar med listorna. Mall och riktigt test.
  Klart: `src/acl.rs` (nft-tabellen `natlabb_acl`), kommandoraden (`src/ios/acl.rs`), inspektorn, kontrollen, skillnadsbygge,
  vägspårning/paketflöde/feltest, Cisco-import, MCP, rapport, mall `acl`, `tests/real_acl.rs` (körd i VM). Gränser: bara IPv4
  (ingen `ipv6 access-list`), tyst kast utan ICMP för `out` när NAT-adressen inte är känd, NAT-listan bara för WAN-gränssnittet.
- [x] Policybaserad routing: mer att välja på, och riktigare Cisco-kommandon.
  Reglerna finns redan (`src/wan.rs`). Nytt: källport, portintervall, DSCP, regler som säger "vanlig routing" eller "kasta",
  spårning av nästa hopp och träffräknare. Kommandoraden: `route-map` med `match ip address` och `set ip next-hop`,
  `ip policy route-map` och `show route-map`, namn på VLAN, `interface vlan` på en switch (samma `namn-l3` som importen gör),
  `standby`/`vrrp`, `ip domain-lookup`, `show cdp`/`show clock`/`show users` och annat som i dag svarar "Stöds inte".
  Klart: reglerna har källport, portintervall, DSCP, undantag/kasta, namn, av/på, spårning av nästa hopp och räknare
  (mall `policyrouting`). Kommandoraden har `route-map`, `ip policy`, `show route-map`/`show ip policy`, VLAN-namn,
  `interface vlan` på en switch (routern `namn-l3`), `standby`/`vrrp`, `ip domain-name`, `speed` och flera `show`.
  `match ip address` läser access-listorna. Gränser: `match length`, `duplex`, `bandwidth`, `clock set`, `ip address dhcp`,
  `router isis`/`eigrp` och `address-family` stöds inte. Riktiga tester `real_policy` och `real_ios` körda i VM.
- [x] GRE och DMVPN.
  GRE mellan två routrar (nyckel, MTU, keepalive genom routingen) med OSPF eller statiska rutter genom tunneln, och DMVPN fas 3:
  ett nav och flera kontor med mGRE och FRR:s `nhrpd`, där två kontor hittar varandra direkt. Kryptering med IPsec som val.
  Liveinfo, vägspårning, paketflödets inkapsling, kommandoraden, mallarna `gre` och `dmvpn` och riktigt test som visar genvägen.
  Klart: `ns.gre` och `ns.dmvpn` (`src/gre.rs`, `src/dmvpn.rs`) med OSPF, statiska rutter och BGP genom tunneln, IPsec i
  transportläge, vägspårning, paketflöde, liveinfo, kommandorad, mallarna `gre` och `dmvpn`. Riktiga test `real_gre` och
  `real_dmvpn` gick på kärna 6.8 och 7.0 (FRR 8.4.4, OSPF; BGP och statiska rutter är inte riktigt provade). Gränser: ett nav per nät, bara IPv4 utan VRF; NHRP-lösenord kräver
  FRR 10 (provat mot 10.7.1 på 7.0, OSPF); IPsec med fälla mot vem som helst, inte vici/`tunnel protection`, och inte ihop med
  GRE-tunnlar eller IPsec-gateway på samma router; ingen Cisco-import av tunnlar; ingen GRE-keepalive.
- [x] Segment Routing (SR-MPLS).
  OSPF och IS-IS delar ut etiketter med SRGB och nod-SID i stället för LDP. L3VPN fungerar över det. En egen väg genom nätet
  (segmentlista) per mål. Snabb omväg (TI-LFA) om FRR klarar det. Paketflödet visar etikettstacken, liveinfon SID och väg.
  Mall `segmentrouting` och riktigt test. SRv6 bara om FRR i Ubuntu 24.04 klarar det.
  Klart: `src/sr.rs`, valet LDP eller Segment Routing i MPLS (OSPF eller IS-IS), SR-policyer med `pathd` för VPN-rutter,
  statiska nät och binding-SID, etikettstacken i vägspårning och paketflöde, liveinfo, kommandoraden och mallen
  `segmentrouting`. Gränser: ingen TI-LFA (FRR räknar ut reservvägen men kärnan använder den inte, mätt i VM), ingen
  SRv6 (`isisd` i FRR 8.4 saknar det), bara IPv4. Riktigt test `tests/real_sr.rs` kört i VM.
- [x] Trafikgenerator.
  Webbtrafik, samtal, nedladdningar, DNS och säkerhetskopiering samtidigt mellan labbets egna enheter, med profiler (kontor,
  skola, hemma, eget), start och stopp, taktgräns och mätvärden per ström: takt, svarstid, förlust, jitter och
  samtalskvalitet (MOS). Mätarna visar vad QoS gör. Bara vanliga uttag mot labbets enheter. Riktigt test.
  Klart: `src/trafik.rs` + `src/trafik/`, fönstret Trafik, `natlabb trafik`, MCP (start, stopp, läsning), mallen
  `trafik`. `natlabb trafik-svar`/`trafik-klient` körs som nobody i namnrymderna med JSON på stdin. Begränsningar:
  MOS är en uppskattning, förlust och svarstid mäts tur och retur, webb mot en egen tjänst hämtar bara startsidan,
  VM:ar är bara mål för webb och DNS, kommandoraden går inte med flera datorer (fönstret gör det, oprovat).
  `tests/real_trafik.rs` går på 6.8 och 7.0.
- [x] Kubernetes-kluster (k3s).
  Noder som containrar med k3s i Docker eller Podman, inkopplade i ritningens nät: en eller flera servernoder och agenter. Bygger
  utan internet i labbet: avbilderna hämtas på datorn när användaren väljer det. Appar ur en lista eller en egen avbild, med antal
  repliker och port. Liveinfo med noder, poddar och tjänster, poddnätet synligt på ritytan, paketflöde genom VXLAN
  mellan noderna, `kubectl` i en konsol, mall `kubernetes` och riktigt test.
  Klart: Kubernetes-nod (k3s v1.33.6 i privilegierad container, godkänns i bygget), en server och agenter, appar,
  avbilder utan internet i labbet, fönster och ritytan, paketflöde genom VXLAN och NodePort, mall, CLI och MCP.
  Begränsningar: en server per kluster, ingen egen YAML, Ingress eller lagring, bara samma dator i delade labb,
  inget eget nodfel i feltestet (dra ur kabeln). Riktigt test (tests/real_kubernetes.rs) gick igenom med Podman
  på kärna 6.8 och 7.0; Docker och flytten av poddar vid nodfel är inte provade.

## Trafikinsyn, telefoni, klassrum, SD-WAN och andra system (från användaren, december 2026)

"Gemensamt för uppgifterna nedan" i avsnitten ovan gäller här också. Gamla labbfiler laddas och byggs som förut.
Ny text översätts till engelska i samma ändring (`lang/en/`).

- [x] NetFlow och sFlow med grafer över tid.
  Routrar skickar NetFlow v9/IPFIX och switchar sFlow till en insamlare i labbet. Fönstret visar vem som pratar med vem, topplistor
  per enhet, port och DSCP, och tidslinjer. `show flow`-kommandon, mall och riktigt test.
  Klart: routrar, datorer och Linuxbryggor exporterar NetFlow v9 eller IPFIX med en egen exportör i Rust (softflowd 1.1.0 i
  Ubuntu 24.04 behandlade inga paket vid låg trafik), Open vSwitch skickar sFlow som förs in i insamlarens namnrymd. Tjänsten
  Flödesinsamlare, fönstret Flöden, `natlabb flode`, `ip flow-export`/`show ip cache flow`, MCP (`natlabb_flows`, `flow_export`),
  kontroller och mallen `flode`. Begränsningar: bara inkommande trafik; switch och insamlare på samma dator; exporten är inte
  inloggad; en insamlare per enhet och den första läses; VM, containrar och Kubernetes exporterar inte. `tests/real_flode.rs`
  är kört och godkänt i VM med kärna 6.8 och 7.0.
- [x] IP-telefoni.
  En växel (Asterisk) och telefoner som registrerar sig och ringer varandra på riktigt, med röst-VLAN och QoS. Samtalets kvalitet mäts,
  och ljudet som kom fram går att spara och lyssna på. Mall och riktigt test.
  Klart: enhetstyperna Telefonväxel (Asterisk) och IP-telefon (baresip), röst-VLAN på Linux-brygga och Open vSwitch med dator bakom
  telefonen, DSCP EF/CS3, fönstret Telefoni, `natlabb ring`, MCP `natlabb_call_start`/`natlabb_get_calls`, förlust, jitter, tur och
  retur, MOS och inspelning, mallen `telefoni`. Begränsningar: bara IPv4 och en dator, ingen LLDP-MED, ingen DHCP på röst-VLAN, samtal
  högst 60 s, ingen röstbrevlåda, NAT mellan telefon och växel är inte provat, vägspårningen visar datorn bakom en telefon som
  ansluten till switchen. Det riktiga testet `tests/real_telefoni.rs` har körts i VM med kärna 6.8 och 7.0.
- [x] Klassrumsläge.
  Läraren gör ett uppdrag med rätta svar och poäng, eleven löser det, Nätlabb rättar och skriver en inlämning. Läraren läser in alla
  inlämningar och får en översikt med poäng, vanliga fel och en rapport.
  Klart: redigeraren har facit, mål ur facit, poäng per mål, ledtrådar som kostar, frågor, hjälpmedel, försök, Övning och Prov;
  nya mål för väg, OSPF/BGP-granne, DHCP-lån och HTTPS; inlämning `.natsvar` med summor; Hjälp, Klassrum rättar en mapp med översikt,
  vanliga fel, jämförelse, bedömning, CSV och HTML; `natlabb klassrum ratta|elevfil`, `uppdrag lamna-in`; två exempel.
  Gränser: inget signeras (byggda nätets resultat kommer från elevens dator), ingen PDF (skriv ut HTML:en), inget MCP-verktyg för att
  göra uppdrag, DHCP-klienters adress saknas i ritningen så regler med avsändare prövas bara i det byggda nätet.
  Riktiga testet: `tests/real_klassrum.rs`, godkänt på kärna 6.8 och 7.0 (FRR 8.4.4). OSPF-grannen prövas där,
  BGP-grannen och klassrumsfönstret på en riktig skärm är inte prövade.
- [x] SD-WAN.
  Kontor med flera förbindelser väljer väg per program efter uppmätt fördröjning, jitter och förlust, genom krypterade tunnlar.
  Klart: SD-WAN mellan 2-8 routrar (nav eller fullt nät) med WireGuard per underlag, agenten `natlabb sdwan-agent` (förlust, fördröjning, jitter, MOS), klasser med krav, hysteres och lastdelning, inspektör, fönstret SD-WAN, `show sdwan`, `natlabb sdwan`, MCP (`natlabb_sdwan`, `set_sdwan`), ögonblicksbild, rapport, vägspårning och mall. Gränser: bara IPv4; bara näten bakom kontoren går i tunnlarna (ingen valbar lokal utgång per klass); inte i delade labb eller med VRF, EVPN eller MPLS; vägen ritas inte särskilt på ritytan; spårningen känner inte DSCP. `tests/real_sdwan.rs` har körts och gått igenom på 6.8 och 7.0, men inte på 7.3.
- [x] RPKI.
  Ursprungskontroll av BGP-rutter mot en egen RPKI-server i labbet, med en mall som visar en felaktig annonsering med och utan skydd.
  Klart: tjänsten RPKI-server (stayrtr) med ROA:er ur ritningen, per router bara markera, neka ogiltiga eller föredra giltiga, ritningens modell, live, CLI, MCP och mallen `rpki`. Gränser: bara eBGP i den vanliga tabellen (inte iBGP, VRF, VPNv4, EVPN). `tests/real_rpki.rs` har körts med FRR 8.4.4 på kärna 6.8 och 7.0 och med FRR 10.7.1 på 7.0.
- [x] RA Guard och DHCPv6 Guard på switchar, i både Linuxbrygga och Open vSwitch.
  Klart: två nya skydd per switch med snoopingens betrodda portar, i Linuxbryggan (nftables) och Open vSwitch (tabell 211, fragmentläget nx-match), räknare, CLI, MCP, vägspårning och mallen `raguard`. Gränser: redan hämtade adresser ligger kvar, inga syslog-rader, inte med QinQ, egenbyggda fragment och utökningshuvuden är inte provade. `tests/real_raguard.rs` har körts på kärna 6.8 och 7.0.
- [x] Trådlöst: roaming mellan accesspunkter och flera nätnamn (SSID) per accesspunkt, var och en i sitt VLAN.
  Klart: upp till fyra SSID per accesspunkt (skydd, lösenord, VLAN, dolt, klientisolering), roaminggrupper (alla radiokort i gruppen skapas i samma namnrymd), "Flytta till" med mätt avbrott och förlorade ping, byte av sig själv när accesspunkten stängs, feltest "accesspunkt", 802.11r, `show wlan summary`, mallen `tradlost-kontor`, riktigt test i `tests/real_wifi_roaming.rs`, som gick igenom på 6.8 och 7.0 (liksom `tests/real_wifi.rs`).
  Gränser: datorn kopplas till en accesspunkt i ritningen (når gruppens övriga av sig själv); signalen styrs inte av läget på ritytan (byten görs med wpa_cli roam); att dra datorn på ritytan flyttar den inte; 802.11r nekas ibland en gång i den emulerade VM:en (ANonce-fel vid omsänd autentisering) och görs om; en dator har bara en trådlös länk, så man kan inte koppla den till flera accesspunkter eller till själva gruppen.
- [x] IPv6 för access-listor, DMVPN och Segment Routing.
  Klart: `ipv6 access-list` och `ipv6 traffic-filter` (nftables, kommandorad, import från Cisco, spårning); IPv6
  med etiketter i MPLS (IPv6-loopback med IS-IS: LDP för IPv6 eller IPv6-SID, VPNv6/6VPE, SR-policyer); inre IPv6
  i GRE och DMVPN. Riktiga test i `tests/real_acl.rs`, `tests/real_sr.rs` och `tests/real_dmvpn.rs` körda på
  kärna 6.8 och 7.0 med FRR 8.4. Gränser: inget SRv6; OSPFv3 delar inte ut etiketter; IPv6 mellan två
  DMVPN-kontor går via navet (nhrpd bildar inga IPv6-genvägar); inget IPv6-underlag för GRE eller DMVPN.
- [x] Import av konfiguration från Juniper (Junos) och MikroTik (RouterOS).
  Klart: `src/import/` (tidigare `cisco_import`) med en gemensam enhetsbeskrivning; `natlabb import FIL... --fran`,
  verktyget `natlabb_import_config` och importfönstret med klistrad text och format per fil. Cisco ger samma
  resultat som förut. Riktigt test `tests/real_import.rs` (Cisco, Junos och RouterOS i samma nät: OSPF, VLAN-trunk,
  ping) körd på kärna 6.8 och 7.0 med FRR 8.4 och på 7.0 med FRR 10.7.1. Gränser: inte provad med inställningar från
  riktiga enheter; ingen route reflector eller ruttfilter för BGP, inga fasta DHCP-adresser, en brygga per MikroTik,
  inget WireGuard, EoIP eller trådlöst.
- [x] Zero trust.
  En åtkomstgateway som släpper in användare efter certifikat och grupp per tjänst, i stället för efter plats i nätet.
  Klart: tjänsten Åtkomstgateway (nginx med mTLS mot labbets CA), program och användare med grupper och villkor, spärrning utan ombyggnad, skydd av backenden (nftables), beslutslogg (även till loggservern), fönstret Zero trust, `natlabb zerotrust`, MCP, spårning, mallen `zerotrust` och `tests/real_zerotrust.rs` (körd på 6.8 och 7.0). Begränsningar: bara HTTP/HTTPS, inget andra inloggningssteg mot LDAP, inte i delade labb, ny användare eller nytt DNS-namn utfärdar om certifikaten, ingen Ansible/containerlab-export av gatewayen.
- [x] SIEM: samlad logganalys.
  Loggar från brandväggar, IDS, servrar och switchar tolkas till händelser i samma vy, med regler och larm.
  Klart: tjänsten SIEM (egen insamlare, syslog UDP/TCP 514), nflog för brandvägg och access-listor, portskydd på
  Linuxbrygga, regler med larm och utredning, fönster, `natlabb siem`, `natlabb_siem` och mallen `siem`.
  `tests/real_siem.rs` körd på kärna 6.8 och 7.0. Gränser: portskydd och DHCP-loggkällan inte riktigt provade,
  ingen OVS-portsäkerhet, inga SSH-inloggningar, syslog utan skydd, fönstret inte provat på skärm.
- [x] Prometheus och Grafana som tjänster, med färdiga paneler för labbet.
  Klart: en exportör per enhet (`natlabb`), tjänsten Prometheus med larmregler, fönstret Mätvärden med färdiga frågor
  och PromQL, larm på ritytan, och Grafana i en container med färdiga paneler. Riktiga testet
  `tests/real_matvarden.rs` är godkänt i CI. Gränser: Grafana kräver Docker eller Podman på samma dator.
- [x] IoT-nät med MQTT: mäklare, sensorer och styrdon i ett avskilt nät.
  Klart: MQTT-mäklare (Mosquitto, TLS, användare, ACL), sensorer och styrdon med egen MQTT-klient, regler, fönstret IoT,
  `natlabb iot`, `natlabb_iot` och mallen `iot`. Riktiga testet `tests/real_iot.rs`.
  Gränser: bara IPv4 och en dator, QoS 0 och 1, enheter i samma VLAN når varandra, fönstret inte provat på skärm.
- [x] Mer Kubernetes: Ingress, NetworkPolicy, lagring och flera servernoder.
  Klart: Ingress med värdnamn, regler för vem som når en app med **Prova**, volymer, och kluster med tre eller fem
  servrar (etcd), mallarna `kubernetes-appar` och `kubernetes-ha`. Riktiga testet `tests/real_kubernetes_mer.rs`
  (en server och tre servrar där en stannar) är godkänt i CI. Gränser: volymens filer försvinner när noden byggs om.
- [x] Riktiga nätverkssystem som enheter: VyOS, OPNsense och MikroTik i virtuella maskiner.
  Klart: en VM kan köra MikroTik RouterOS CHR 7.16, OPNsense 26.7 eller VyOS (egen fil) med en port per kabel. Avbilderna hämtas
  med kontrollerad SHA-256, grundinställningen skrivs genom serieporten av `natlabb vmsys-kor`, mallen `mikrotik`. Det riktiga
  testet `real_vm_system` (CHR) går på 6.8 och 7.0. OPNsense provad för hand i QEMU (utan nät), inte av något test. VyOS inte provad.
  Kvar: hämta inställningen från enheten; OPNsense bara LAN och WAN med IPv4; liveinfon syns inte i ögonblicksbilden.
- [x] NetBox: hämta och lämna adressplanen.
      Klart: fönstret Arkiv, NetBox, `natlabb netbox testa|hamta|lamna|glom` och MCP-verktyget `natlabb_netbox` (bara läsning
      och torrkörning). Prövat mot riktiga NetBox 3.7.8, 4.2.9 och 4.7.8 (tests/real_netbox.rs, i containern på 127.0.0.1,
      inte i CI). Fönstret är bara prövat i enhetstest, inte sett på skärm. Gränser: ingen VRF, inga virtuella maskiner,
      inga kablar eller VRRP-adresser lämnas; se README.
- [x] Flera personer i samma ritning samtidigt.
  Klart: Dela ritningen / Anslut till en delad ritning (ssh, `natlabb samtid-bro`, `samtid lista`), värden släpper in
  och väljer roll, deltagarpanel, markeringar och muspekare, ångra bara för egna ändringar, återanslutning.
  Gränser: högst 8 gäster, samma användarkonto på värddatorn, gästen ser inte byggets liveinfo, listor räknas som ett
  värde, provat med två fönster på samma skärmdator men inte mellan två datorer.
  Riktiga testet (`tests/real_samtid.rs`, bro och riktig sshd) körda i VM på kärna 6.8 och 7.0.
- [x] Uppspelning: spela in ett byggt labb och spola fram och tillbaka.
  Klart: `src/inspelning/`, knapp och kommandopalett, uppspelningsläge med tidslinje, bokmärken,
  `natlabb spela-in` och `natlabb inspelning lista|visa`, MCP-verktyg och händelser i rapporten
  (`--inspelning`). Högst 2 timmar och 50 MB. MAC-tabeller, OVS-flöden och brandväggsräknare spelas
  inte in; grannar och rutter läses var tredje sekund eller glesare. Riktigt test
  `tests/real_inspelning.rs` är kört i VM.

## Labbtester, SSH till enheterna och nätåtkomst efter användare

- [x] Labbtester: skriv vad som ska gälla i labbet och prova allt med ett klick eller `natlabb test`.
  Krav av samma slag som uppdragens mål (når, når inte, port, namn, rutt, väg, granne, HTTPS). Sparas i labbfilen, provas mot
  ritningen och det byggda nätet, visar vad som gick sönder sedan förra gången och går att köra i ett skript.
  Klart: fönstret Labbtester, `natlabb test` (utgångskod 0/1/2, JSON, JUnit), `natlabb_test` och `set_test`/`remove_test`,
  förslag, rapport och tester i mallarna brandvagg, acl och ospf. Riktigt test `tests/real_labbtest.rs` kört i VM på 6.8 och
  7.0. Gränser: UDP-portar, adresser, VLAN och rutter provas bara mot ritningen; inget går att köra inne i en VM; `natlabb test`
  provar inte nätet för labb på flera datorer; "når inte" på en port blir godkänt också när tjänsten inte kör.
- [x] SSH till routrar och switchar: samma kommandorad som i fönstret, så att Netmiko och Ansible kan öva mot labbet.
  Egna användare per enhet, inget standardlösenord, avstängt från början. SSH-servern körs i Nätlabb som vanlig användare, och
  bara ett litet relä i enhetens namnrymd kör som root.
  Klart: egen SSH-server (russh) med relä per enhet, `natlabb ssh-server FIL`, användare och `enable secret`, kommandon,
  inspektorn, godkännande för ändringar mot datorns nät; statiska rutter på en router bygger inte längre om den. Netmiko
  och Ansible (`ios_command`, `ios_config`, `ios_facts`) provade för hand i en VM; `tests/real_ssh.rs` körd på kärnorna 6.8
  och 7.0. Gränser: bara lösenord; andra ändringar som bygger om enheten bryter sessionen; `ios_facts` får inga IPv6-adresser;
  inga enheter på andra datorer; utelämnas i containerlab- och Ansible-exporten; fönstrets server är provad med OpenSSH
  mot ett byggt nät.
- [x] Nätåtkomst efter användare: 802.1X som lägger datorn i användarens VLAN, inloggning på MAC-adress och gäst-VLAN.
  Klart: VLAN per konto ur RADIUS-svaret (signaturen kontrolleras av tjänsten `nac-vakt`), MAC-inloggning, gäst- och nekad-VLAN
  per port, fast MAC-adress, kommandorad, import, inspektor, rapport, ögonblicksbild och mallen `natatkomst`. Gränser: trunk,
  röst-VLAN och QinQ går inte, bara IPv4-DHCP börjar om när porten öppnas, inloggningarna skickas inte till loggserver eller SIEM.
  Riktigt test `tests/real_natatkomst.rs` (Linuxbrygga och Open vSwitch) och de gamla 802.1X-testerna körda på 6.8 och 7.0.
- [x] Gästportal: besökare får en webbsida att godkänna eller logga in på innan de släpps ut på nätet.
  Klart: portal per routergränssnitt (villkor, besökskod, konto), egen nftables-tabell med adress+MAC och livstid, webbserver utan rättigheter, inspektor, fönster, CLI, `show ip admission`, mallen `gastnat` och `tests/real_gastportal.rs` (kört på 6.8 och 7.0). Inte gjort: RADIUS/LDAP, DHCP 114/RFC 8908 (kräver https), namn i undantagen, delade labb, export till Ansible/containerlab.

## Hemligheter, automation, industrinät och adressplan (från användaren, januari 2027)

- [x] Skyddade lösenord i labbfiler: kryptera filen med ett lösenord, och "Spara utan hemligheter".
      Klart: Arkiv, Skydda med lösenord (Argon2id, XChaCha20-Poly1305) och Spara utan hemligheter,
      kommandona skydda, oppna-skydd, utan-hemligheter och --losenordsfil. Ögonblicksbilder och det
      byggda nätets sparade tillstånd krypteras. Gränser: skyddet gäller inte det byggda nätet,
      processernas argument, loggen, exporterade skript, uppdragsfiler eller cloud-init.
- [x] SSH-nycklar, filkopiering med `scp` och inloggning för administratörer mot TACACS+ eller RADIUS, med logg
  över vem som körde vad.
  Klart: publika nycklar per användare, `ip scp server enable` (bara running-config och startup-config),
  egen TACACS+-server (RFC 8907) och RADIUS för administratörer, `aaa`-kommandon, kommandologg och mallen `aaa`.
  Riktigt test i `tests/real_aaa.rs`.
- [x] NETCONF, RESTCONF och gNMI till routrar och switchar, med en Terraform-koppling.
  Klart: `netconf-yang`, `restconf` och `gnxi` per enhet, en gemensam datamodell (`src/prognat/`) för värdnamn,
  gränssnitt, VLAN och statiska rutter, mallen `automation` och export av `main.tf` (`magodo/restful`).
  Gränser: bara datalagret running, inga SVI:er eller delgränssnitt, gNMI utan ON_CHANGE, POLL och PROTO,
  egensignerade certifikat. Riktigt test i `tests/real_netconf.rs` (ncclient, curl, grpcio) på 6.8 och 7.0;
  pygnmi och Terraform 1.17.3 är provade för hand, inte i CI.
- [x] Labbtester mot det byggda nätet för UDP-portar, adresser, VLAN och rutter.
  Klart: adress, VLAN/trunk och rutt läses av i det byggda nätet, UDP mäts (DNS- och NTP-svar, syslograd i loggen, annars märkt
  datagram som räknas i målet), och "når inte" kräver att tjänsten lyssnar. Gränser: andra UDP-tjänster än DNS och NTP svarar inte
  i mätningen, kommandon går inte att köra i VM, det finns inget testslag för "samma VLAN". Riktigt test i `tests/real_labbtest.rs`
  kört på 6.8 och 7.0.
- [x] EIGRP. FRR:s eigrpd klarar inte omkoppling (provat med 8.4 och 10.7), så Nätlabb får en egen tjänst (RFC 7868).
  Klart: egen tjänst (`natlabb eigrp-vakt`, IPv4, klassisk metrik, DUAL) med `router eigrp` i kommandoraden och
  Cisco-importen, inspektor med status, offlinerutter, feltest, mallen `eigrp`. Riktigt test `tests/real_eigrp.rs`
  kört på 6.8 och 7.0. Gränser: ingen autentisering, summering, stub, bred metrik, VRF eller IPv6; provat mot
  FRR:s eigrpd 8.4.4, inte mot Cisco.
- [x] HSRP: redundant gateway som på Cisco.
  Klart: egen tjänst (`natlabb hsrp-vakt`, HSRP v1 och v2, IPv4, klartextlösenord) med macvlan för den virtuella MAC-adressen,
  `standby` i kommandoraden och Cisco-importen, inspektor med status, feltest, vägspårning, mallen `hsrp`.
  Riktigt test `tests/real_hsrp.rs` kört på 6.8 och 7.0. Gränser: ingen MD5, ingen IPv6, visas inte på ritningen.
- [x] SRv6: Segment Routing över IPv6.
  Klart: locator per router, End, End.X och End.DT46 statiskt i kärnan (inget FRR, för 8.4 kan inte SRv6 i IS-IS), styrda vägar, L3VPN per VRF, mall, uppdrag och `tests/real_srv6.rs`.
- [x] IPv6-prefix från leverantören (DHCPv6-PD).
  Klart: kea-dhcp6 hos leverantören, dhclient -P hos kunden, /64 per LAN med SLAAC, rutt och leasar, byte av prefix, mall, uppdrag och `tests/real_dhcpv6pd.rs`. Inte över PPPoE.
- [x] MACsec: krypterade länkar mellan switchar och routrar.
  Klart: kabelinställning (CAK/CKN, kryptera eller signera, GCM-AES-128 med MKA, 256 med fasta nycklar,
  replay-skydd), kommandorad, MCP, inspektor, mallen `macsec`. Inte på bond, trådlöst, VM, container,
  befintligt gränssnitt, delade datorer eller 802.1X-portar. `tests/real_macsec.rs` körd på 6.8 och 7.0.
- [x] WPA2- och WPA3-Enterprise mot labbets RADIUS-server.
  Klart: skydd per SSID, PEAP-MSCHAPv2, datorn kontrollerar serverns certifikat från labbets CA, VLAN
  per konto, inloggade i inspektorn och `show wireless client summary`, roaming med ny inloggning,
  mallen `wifi-foretag`. Inte EAP-TLS, 192-bitarsläget, 802.11r eller server på annan dator.
  `tests/real_wifi_enterprise.rs` körd på 6.8 och 7.0.
- [x] Webbrandvägg (WAF) framför en webbserver.
  Klart: tjänsten Webbrandvägg (nginx med ModSecurity och CRS) med lägena Upptäck och Blockera, egna regler ur en fast lista, händelselogg till syslog och SIEM, Prova, mallen waf och övningen sak-4. Begränsningar: HTTP mot servrarna bakom, ändrad inställning startar om tjänsten, regel 920350 alltid av, händelselistan och provtabellen är inte sedda med data på skärm. tests/real_waf.rs körd på 6.8 och 7.0.
- [x] Krypterad DNS (DoT och DoH), och hur ett företag upptäcker och styr den.
  Klart: DoT och DoH på Bind9 med certifikat från labbets CA, dnsdist som vidarebefordrare i datorn, DNS-regler på routern (spärr, omstyrning, vem som försökt), kanariedomänen, mallen doh. Begränsningar: DoH spärras bara mot kända adresser, omstyrningen är IPv4, paketflödet visar inga DNS-uppslag (skillnaden syns i fångst), försöken är inte sedda med data på skärm. tests/real_kryptdns.rs körd på 6.8 och 7.0.
- [x] Industrinät med Modbus: styrsystem som hålls åtskilt från kontoret.
  Klart: styrenhet (egen Modbus TCP-server, tank, transportband, värme), operatörspanel, fönstret Industrinät, zoner, Modbusfilter, CLI, MCP, mallen industri och Academy-kursen. Riktigt test tests/real_modbus.rs godkänt på 6.8 och 7.0. Gränser: bara IPv4, inget registerkrav i Labbtest, paketflödet visar inte Modbus för sig, inte över flera datorer eller i Ansible/containerlab-exporten.
- [x] Active Directory med Samba: domän, inloggning och grupper.
  Klart: tjänsten och enhetstypen Domänkontrollant (Samba AD DC med egen DNS), användare, grupper och OU:er utan ombyggd domän, datorer som
  medlemmar med krb5.conf och Prova inloggning (biljett och grupper), Samba-filservern som medlemsserver med winbind och utdelningar styrda av
  domängrupper, mallen `ad`. Gränser: en domän per dator, bara IPv4, inga grupprinciper, förtroenden eller flera DC, ingen PAM-inloggning eller
  maskinkonto för datorerna, ingen Windows-klient provad, gruppmedlemskapet i provet läses med NTLM (biljetten med Kerberos).
  Riktigt test `tests/real_ad.rs` kört och grönt i VM med kärna 6.8 och 7.0.
- [x] AWS: koppla en EC2-maskin till ritningen på samma sätt som en Azure-VM.
  Klart: enhet AWS EC2, fönster, inspektor, `natlabb aws`, MCP och assistenten (ändringar kräver
  godkännande), delad kod i `src/cloud.rs`. Gränser: bara Linux med publik IPv4 och SSM; UDP-porten
  öppnas för 0.0.0.0/0 (som `az vm open-port`); instanser i samma säkerhetsgrupp delar regeln.
  Provat mot `tests/fake-aws` (`tests/real_aws.rs`), aldrig mot ett riktigt AWS-konto.
- [x] Paket för arm64, till exempel för Raspberry Pi.
  Klart: releasen bygger `.deb` för amd64 och arm64 och publicerar båda samtidigt, uppdateringskontrollen väljer rätt, och CI-jobbet
  `arm64` kör enhetstester, installerar paketet och kör ett urval av nättesterna. Gränser: virtuella maskiner är x86 och emuleras;
  inte provat på en riktig Raspberry Pi.
- [x] Adressplanerare: dela upp ett nät efter antal datorer och lägg ut adresserna i ritningen.
  Klart: fönstret, `natlabb adressplan`, MCP-förslag, CSV och rapportavsnitt. Fri text och det som inte säkert går att översätta listas som "Se över själv". IPv6 får adresser men inga rutter. Publika nät är låsta från början. Testat mot alla mallar i vägspårningen, inte i ett byggt nät.
- [x] "Vad händer om?": se vad som slutar fungera om en länk eller enhet försvinner, utan att bygga.
  Klart: fönstret med högerklick och svaga punkter, `natlabb vad-hander-om`, MCP, rapportavsnitt. Räknar inte spanning trees portval, omställningstid, hälsokontroll mot leverantören, SD-WAN-mätningar eller multicast (sägs i resultatet). `tests/real_vadhanderom.rs` (OSPF och VRRP) körd i VM och stämmer med feltestet.
- [x] Import från GNS3 och EVE-NG.
  Klart: `.gns3`, `.gns3project`, `.unl` och EVE-NG:s zip i fönstret och `natlabb import`, med inställningarna genom de befintliga
  importörerna, VLAN, adresser, placering och rapport; opålitliga filer med gränser, XML utan DTD. Gränser: provad mot ett
  projekt från GNS3-server 2.2 med VPCS, switch och hubb, inte med routrar och inte mot en riktig EVE-NG; ingen dra-och-släpp
  (finns inte för andra importer heller).

## Tryggare, lättare att använda och mer i det som finns (från användaren, januari 2027)

- [ ] (claimed: claude) FRR 10 i CI: kör de riktiga testerna som använder FRR även mot FRR 10, och rätta det som faller.
- [ ] (claimed: claude) Säkerhetsgranska det som inte är granskat fält för fält: IoT, telefoni, SD-WAN, resten av routingen,
  delad ritning och maskeringen inför AI. Varje hittat fel får en rättning och ett test.
- [ ] (claimed: claude) Kubernetes-klustrets token ska inte synas i datorns processlista.
- [ ] (claimed: claude) Gå igenom statusvyerna i fönstret med riktigt byggda nät och rätta det som ser fel ut.
- [ ] (claimed: claude) Handboken i programmet: sök, bläddra och öppna rätt sida från enheten eller fönstret man står i.
- [ ] (claimed: claude) Filer i enheternas `flash:` som går att kopiera in och ut med `scp`, och `copy`, `dir` och `delete`.
- [ ] (claimed: claude) Ansible- och containerlab-exporten tar med de nyare funktionerna där det går, och säger vad som inte går.
- [ ] (claimed: claude) IPv6 i IP-telefoni och IoT (MQTT).
- [ ] (claimed: claude) Active Directory: två domänkontrollanter, grupprinciper och IPv6.
- [ ] (claimed: claude) Trådlöst: inloggning med certifikat (EAP-TLS) och snabbt byte mellan accesspunkter (802.11r).
- [ ] (claimed: claude) EIGRP med autentisering.

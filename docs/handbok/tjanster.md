# Servrar och tjänster

## Webbserver (tjänster)

Palettposten **Webbserver** skapar en dator med en webbserver. Koppla den till en switch, ge den en adress och bygg nätet. Då startar Nätlabb värdens egen webbserver inuti datorns namnrymd och skriver startsidan. Öppna den från en annan dator med `curl http://ADRESS/` eller i en webbläsare.

Inspektorn för en nod med tjänster visar **Tjänster**:

- **Motor:** Nginx eller Apache.
- **Port:** vilken port servern lyssnar på. 0 betyder standardporten 80.
- **Egen HTML:** startsidans innehåll. Lämnas det tomt blir det en enkel sida med nodens namn och adress.
- **Läge:** om tjänsten kör, alltså om pid-filen svarar.
- **Senaste loggraderna:** de sista raderna ur `access.log` och `error.log`.
- **Starta om** stoppar och startar tjänsten igen.

Varje tjänst får en egen katalog under `/run/natlabb/svc/<nod>/s<nummer>/` med konfiguration, pid-fil, loggar och startsida. Därför krockar en webbserver i labbet aldrig med en webbserver på datorn, och Nätlabb rör aldrig datorns `/etc`. Loggarna läses genom hjälpprocessen, som bara får läsa under `/run/natlabb/svc` och `/var/cache/bind/natlabb`.

En AI-assistent kan sätta samma fält med `natlabb_edit` och `set_device`: `service_engine` (Nginx, Apache, Bind9 eller Dnsmasq), `service_port` (0 = tjänstens standardport), `service_page` (egen HTML) och för en DNS-tjänst `service_zones`, `service_records`, `service_forwarders` och `service_listen`. Motorn sätter tjänsteslaget, så att Bind9 och Dnsmasq ger en DNS-tjänst. Fälten gäller nodens första tjänst och skapar den om den saknas. Mallen **Webbserver** visar två datorer på en switch: web1 med Nginx och pc1 som hämtar sidan.

Valideringen före bygget varnar om motorn inte är installerad, om två tjänster vill ha samma port och om noden saknar en adress att visa på startsidan.

### HTTPS med certifikat från labbets CA

Kryssa i **HTTPS (port 443)** på en webbserver (Nginx eller Apache) eller en lastbalanserare (HAProxy eller Nginx). Tjänsten svarar då både på sin vanliga port och på 443. Nätlabb skapar en certifikatutfärdare (CA) för labbet vid varje bygge, samma som IPsec-gatewayerna använder, och utfärdar ett certifikat per tjänst. Namnen i certifikatet är serverns adresser, `<enhet>.natlabb` och de namn i labbets DNS-zoner (A, AAAA och CNAME) som pekar på adresserna.

Labbets datorer litar på CA:n: Nätlabb lägger en egen `/etc/ssl` för noden i `/etc/netns/<nod>/`, som `ip netns exec` monterar i nodens mountnamnrymd. Det gäller allt som körs i noden, även konsolen, så `curl https://www.labb.test/` fungerar direkt. Datorns egen `/etc/ssl` och webbläsarnas certifikatlager rörs aldrig. Noder med andra tjänster än webb, lastbalanserare och DNS får inte ankaret, eftersom de kan behöva datorns egna filer under `/etc/ssl`.

Med **Certifikat** väljer du ett avsiktligt fel och ser klienten neka: *utgånget*, *fel namn* (certifikatet gäller ett namn ingen använder) eller *okänd CA*. `curl -k` går då fortfarande igenom. De privata nycklarna ligger bara i tjänstens katalog (`tls/`, 0700 och 0600), och CA:ns nyckel sparas inte alls. Därför utfärdas alla certifikat om, och HTTPS- och IPsec-tjänsterna startas om, när något av dem ändras. Kräver `openssl`. AI-fälten heter `service_https` och `service_web_cert`.

### Zero trust med åtkomstgateway

Att sitta på rätt nät räcker inte: åtkomstgatewayen (tjänsten Åtkomstgateway, nginx på port 443) släpper in
efter **certifikat** och **grupp**. Lägg tjänsten på en server, öppna fönstret **Zero trust** och lägg till
användare (med datorer) och program (DNS-namn, backend, grupper). Allt som inte är tillåtet nekas. Villkor
per program: timmar, avsändarnät och bara hanterade datorer. Mallen `zerotrust` har en anställd, en gäst och
en administratör i samma VLAN.

- Certifikaten utfärdas vid bygget av labbets CA. Nycklarna hamnar i `/run/natlabb/zt/<dator>/`, bara läsbara
  för root, och sparas aldrig i labbfilen.
- Spärrade och utgångna certifikat, grupper och villkor slår igenom när du tillämpar ändringen: gatewayen läser
  om, datorn byggs inte om.
- "Skydda bakom gatewayen" (nftables på backenden) gör att programmet bara nås genom gatewayen. Utan det
  varnar kontrollen.
- Backenden får veta vem som kommer i rubriken `X-Forwarded-User`. Klientens egna rubriker ignoreras.
- Varje anrop loggas som en JSON-rad (roteras vid 512 kB) och skickas till enhetens loggserver. Fönstret visar
  senaste besluten och en tabell över vem som får vad.
- Prova: knappen **Prova** eller `sudo natlabb zerotrust labb.json --prova anna Lön [--dator pc] [--json]`.
  Spårning till programmets namn visar vägen klient, gateway, backend och vilken regel som nekar.

Begränsningar: bara webbprogram (HTTP och HTTPS, inte ren TCP), inget andra inloggningssteg (LDAP), inte i
labb som är delade på flera datorer, en ny användare eller ett nytt DNS-namn utfärdar om alla certifikat,
timmarna räknas i värddatorns lokala tid, och Ansible- och containerlab-exporten tar inte med gatewayen.

### Webbrandvägg

Tjänsten **Webbrandvägg** (nginx med ModSecurity och OWASP CRS) står framför en eller flera webbservrar i
ritningen, med HTTP och vid behov HTTPS från labbets CA. Välj servrarna i egenskapspanelen, eller öppna
mallen `waf`.

- Läget **Blockera** svarar 403 med en svensk sida och ett id. **Upptäck** släpper allt men loggar det som
  skulle ha stoppats. Paranoianivå 1-4, tröskel för poäng, avstängda regler (bara nummer) och egna regler ur
  en fast lista: tillåtna metoder, största begäran, spärrade sökvägar, vilka nät som får öppna `/admin` och
  takt per klient. Fri regeltext går inte att skriva.
- Fönstret **Webbrandvägg** visar händelser (tid, klient, sökväg, regel, allvar), träffar per regel och
  **Stäng av regeln här** för falsklarm. Varje händelse är en JSON-rad (högst 512 kB, en äldre fil sparas)
  och går till enhetens loggserver och SIEM.
- **Prova** skickar fyra ofarliga begäranden till labbets egen webbrandvägg och jämför med det väntade:
  `sudo natlabb waf labb.json --prova [--fran pc] [--json]`.
- "Skydda servrarna" gör att de bara nås genom webbrandväggen. Utan det varnar kontrollen.
- Övningen "Webbrandvägg: ett falsklarm" finns i kursen Säkerhet.

Kräver paketen `libnginx-mod-http-modsecurity` och `modsecurity-crs`. Begränsningar: mot servrarna bakom går
trafiken med HTTP, en ändrad inställning startar om webbrandväggen (händelserna börjar om), regeln 920350
(adress i Host-rubriken) är alltid av eftersom labbet nås med IP-adresser, och Ansible- och
containerlab-exporten tar inte med den.

## DNS-server

Palettposten **DNS-server** skapar en dator med en DNS-server (Bind9). Koppla den till en switch, ge den en adress och bygg nätet, och fråga den sedan från en annan dator med `dig @ADRESS www.exempel.se`.

En nod med egen namnrymd kan köra en DNS-server med **Bind9** eller **dnsmasq**. Tjänsten har samma katalog och samma start och stopp som webbservern, och motorerna passar bara till sitt eget tjänsteslag. En labbfil kan till exempel innehålla:

```json
"services": [{
  "kind": "dns",
  "engine": "bind9",
  "port": 0,
  "zones": [{
    "name": "exempel.se",
    "primary": "ns1.exempel.se",
    "email": "admin@exempel.se",
    "records": [
      {"kind": "a", "name": "www", "value": "10.0.0.2"},
      {"kind": "aaaa", "name": "www", "value": "fd00::2"},
      {"kind": "cname", "name": "alias", "value": "www"},
      {"kind": "mx", "name": "@", "value": "mail", "priority": 10},
      {"kind": "ptr", "name": "2.0.0.10", "value": "www"}
    ]
  }],
  "forwarders": ["10.0.0.1"],
  "listen": "10.0.0.53"
}]
```

- **Zoner** svarar servern för. Servern blir zonen SOA och NS, och posterna blir A, AAAA, CNAME, MX och PTR. `@` är zonen själv, och ett namn utan avslutande punkt läggs i zonen.
- **Vidarebefordran** skickar frågor som zonerna inte svarar på till en annan DNS-server. Bara välformade adresser används.
- **Lyssna** är adressen servern svarar på. Tomt betyder alla nodens adresser.
- **Port** 0 betyder standardporten 53.

Inspektorn för en nod med tjänster visar **Tjänster** med samma fält som webbservern. För en DNS-tjänst visar den dessutom:

- **Zoner:** en ruta per zon med zonnamn, namnserver och e-post, och en tabell med posterna (typ, namn, värde och prioritet). **Lägg till zon** och **Lägg till post** fyller på, och krysset tar bort.
- **Vidarebefordran och Lyssna:** samma fält som beskrivs ovan.
- **Läge:** om servern kör, alltså om pid-filen svarar.
- **Senaste loggraderna:** de sista raderna ur `error.log` för Bind9 och `dnsmasq.log` för dnsmasq.
- **Starta om** stoppar och startar servern igen.

Det som inte är välformat visas som en varning i inspektorn redan innan nätet byggs.

Bind9 skriver `named.conf` och en zonfil per zon. Nätlabb startar `/usr/sbin/named` direkt som root inuti nodens namnrymd. Ubuntus AppArmor-profil för `named` tillåter bara filer under `/etc/bind`, `/var/lib/bind` och `/var/cache/bind`, så Bind9:s konfiguration, zoner, pid-fil, session-nyckel och logg ligger under `/var/cache/bind/natlabb/<nod>/s<nummer>/`. Inget på datorn ändras, och nedrivningen tar bort katalogen. dnsmasq har ingen profil och skriver `dnsmasq.conf` med samma zoner och poster under `/run/natlabb/svc`.

Zonnamn, postnamn och adresser kontrolleras innan konfigurationen skrivs. En post som inte är välformad lämnas bort, så en labbfil kan inte smyga in egna rader i konfigurationen. Valideringen före bygget varnar för zoner, poster, vidarebefordran och en lyssnande adress som inte är välformade.

Bind9 kräver paketet `bind9` och dnsmasq följer med `dnsmasq-base`. Riktigt test i `tests/real_dns.rs` frågar A, AAAA, CNAME, MX och PTR med `dig` för båda motorerna och kontrollerar att nedrivningen städar.

### DNSSEC

På en DNS-server med Bind9 finns **Signera zonerna** och **Validera DNSSEC**. Gör det på två olika servrar: en auktoritativ server med zonen och en resolver, och sätt resolvern som namnserver på datorerna.

- Zonerna signeras vid varje bygge (ECDSA P-256, signaturer i tio år). Den privata nyckeln tas bort direkt efter signeringen och sparas aldrig. Därför byggs alla signerande och validerande servrar om när en av dem ändras.
- Resolvern får automatiskt ett tillitsankare för varje signerad zon i labbet och skickar frågor om zonen till servern som har den. `dig +dnssec www.labb.test` visar flaggan `ad` (validerat).
- **Trasig signatur** signerar zonen med signaturer som redan gått ut. Resolvern svarar då `SERVFAIL`, men `dig +cd` (utan validering) svarar fortfarande.
- Det finns ingen kedja från förälder till barn (inga DS-poster): varje signerad zon har sitt eget ankare. En server validerar inte zoner den själv svarar för.

Kräver `dnssec-keygen` och `dnssec-signzone` (paketet `bind9-utils`, som följer med `bind9`). AI-fälten heter `service_dnssec_sign`, `service_dnssec_validate` och `service_dnssec_broken`.

### Krypterad DNS (DoT och DoH)

En DNS-server med Bind9 kan även svara på **DoT** (port 853) och **DoH** (`/dns-query`, port 443 eller egen),
med certifikat från labbets CA. En dator väljer under **DNS-klient** hur den frågar: vanlig DNS, DoT eller DoH.
Då startas en liten vidarebefordrare (`dnsdist`) i datorns namnrymd, som lyssnar på 127.0.0.1 och kontrollerar
serverns certifikat mot labbets CA. Alla program i datorn går därmed krypterat, och med fel certifikat blir
det inget svar alls (aldrig vanlig DNS i stället).

På en router finns **DNS-regler**: *Spärra krypterad DNS utåt* (port 853 och DoH till kända servrar i
ritningen), *Styr om vanlig DNS hit* (NAT av port 53 till den egna servern) och en lista över vem som försökt
(inspektorn, `show dns policy`, `natlabb kryptdns labb.json --forsok` och `natlabb_dns_attempts`). DNS-serverns
**Be webbläsare avstå från DoH** ger NXDOMAIN för kanariedomänen `use-application-dns.net`.

Skillnaden syns i en fångst på datorns kabel: i vanlig DNS står namnet, i DoT och DoH bara TLS. Mallen `doh`
har en företagsdator, en intern DNS-server, en extern DoH-server och routern med reglerna.

Kräver paketet `dnsdist`. Begränsningar: spärren känner bara igen DoH på de adresser den får (DoH ser annars
ut som vanlig HTTPS), omstyrningen gäller IPv4 och den egna servern ser då routerns adress, försöken nollas
när reglerna skrivs om, och Ansible- och containerlab-exporten tar inte med DoT, DoH eller reglerna.

### Namnserver på noderna

En nod med egen namnrymd kan få **namnservrar** (fältet `nameservers` i labbfilen). Nätlabb skriver dem till `/etc/netns/<nod>/resolv.conf`. `ip netns exec` monterar den filen över `/etc/resolv.conf` inuti nodens namnrymd, så programmen i noden frågar labbets DNS-server. Datorns egen `/etc/resolv.conf` rörs aldrig, och nedrivningen tar bort filen igen.

```json
"ns": {"nameservers": ["10.50.0.53", "fd00::53"]}
```

Bara välformade IP-adresser skrivs; det som inte är en adress visas som en varning i valideringen och lämnas bort. Med `natlabb_edit` och `set_device` sätts fältet som `nameservers`; en tom lista tar bort filen.

En DHCP-server som saknar egen DNS-lista (`dns`) föreslår labbets DNS-server till klienterna (DHCP-option 6). Labbets DNS-server är den första noden med en DNS-tjänst: tjänstens lyssnande adress, annars nodens första adress. Finns ingen DNS-server i labbet får klienterna ingen DNS-server alls, precis som förut.

## Lastbalanserare

Palettposten **Lastbalanserare** skapar en dator med en lastbalanserare (HAProxy). Koppla den till samma switch som webbservrarna, ge den en adress och bygg nätet, och öppna sedan sidan från en annan dator med `curl http://ADRESS/`. Trafiken går då till webbservrarna i tur och ordning.

En nod med egen namnrymd kan köra en lastbalanserare med **HAProxy** eller **Nginx**. Tjänsten har samma katalog och samma start och stopp som webbservern, och den delar trafiken mellan **backends** (adress och port). En labbfil kan till exempel innehålla:

```json
"services": [{
  "kind": "balancer",
  "engine": "haproxy",
  "port": 80,
  "backends": [
    {"address": "10.0.0.2", "port": 0},
    {"address": "10.0.0.3", "port": 80}
  ],
  "algorithm": "roundrobin",
  "health_check": true
}]
```

- **Algoritm** är `roundrobin` (varvtur), `leastconn` (minst antal anslutningar) eller `source` (samma klientadress hamnar på samma backend).
- **Hälsokontroll** slår på HAProxy:s `check` för backends. Med den av skriver Nginx `max_fails=0`, så att en backend inte tas ur rullningen efter ett fel.
- **Port** 0 betyder standardporten 80, både för lastbalanseraren och för en backend.

Inspektorn har en sektion för lastbalanseraren med **Motor**, **Frontend-port**, **Algoritm**, **Hälsokontroll** och en lista med **Backends**. Där skriver du backendens adress och port, eller väljer en webbserver som redan finns i labbet ur listan, så läggs den till med sin adress och port. Liveinfon visar om lastbalanseraren kör och om varje backend svarar; kontrollen körs med `curl` i lastbalanserarens namnrymd genom hjälpprocessen.

En AI-assistent kan sätta samma fält med `natlabb_edit` och `set_device`: `service_backends` (lista med adress och port, som ersätter listan), `service_algorithm` (`roundrobin`, `leastconn` eller `source`) och `service_health_check`. Fälten gäller nodens första tjänst och gör den till en lastbalanserare när ingen motor anges; HAProxy är standard, och Nginx passar också. Mallen **Lastbalanserade webbservrar** visar två webbservrar bakom en lastbalanserare och en klient på samma switch, nät 10.40.0.0/24.

Nginx passar både webbservern och lastbalanseraren, och de andra motorerna passar bara sitt eget tjänsteslag. En backend-adress som inte är välformad lämnas bort, så en labbfil kan inte smyga in egna rader i konfigurationen. IPv6 skrivs inom hakparenteser. Valideringen före bygget varnar för en lastbalanserare utan backends, för en backend med felformad adress och för en motor som inte passar tjänsteslaget.

HAProxy startas med `-f service.conf -p service.pid -D` i tjänstens namnrymd och skriver sin pid-fil i tjänstens katalog under `/run/natlabb/svc`. Lastbalanseraren kräver paketet `haproxy`. Riktigt test i `tests/real_services.rs` hämtar en sida genom lastbalanseraren för båda motorerna, kontrollerar att varvturen når båda webbservrarna och att en ändrad port startar om den.

## Databasserver

Palettposten **Databasserver** skapar en dator med en databasserver (PostgreSQL). Koppla den till en switch, ge den en adress och bygg nätet. Då skapar Nätlabb en egen databaskluster i tjänstens katalog med `initdb`, skriver en egen `postgresql.conf` och `pg_hba.conf` och startar PostgreSQL inuti nodens namnrymd. Sedan kan en annan dator i labbet fråga den med `psql`:

```
psql "postgresql://lisa:hemlig@10.0.0.10:5432/skolan" -c "SELECT 1"
```

Tjänsten har samma katalog, samma start och stopp och samma liveinfo som de andra tjänsterna. Servern lyssnar på alla adresser i nodens namnrymd, alltså nodens egna adresser, och aldrig på datorns. En labbfil kan till exempel innehålla:

```json
{
  "kind": "database",
  "engine": "postgres",
  "port": 5432,
  "database": "skolan",
  "db_user": "lisa",
  "db_password": "hemlig",
  "allowed_networks": ["10.50.0.0/24"],
  "sql": "CREATE TABLE IF NOT EXISTS t (id int);"
}
```

- **Motor** är PostgreSQL. Tjänsteslaget databas passar bara den.
- **Port** 0 betyder standardporten 5432.
- **Databas** och **användare** skapas om de inte finns. Bara gemener, siffror och `_` används, och `postgres` (superanvändaren) tillåts inte, annars gäller standardnamnet `natlabb`.
- **Lösenord** sätts vid varje start, så ett ändrat lösenord gäller efter en omstart. Ett tomt lösenord betyder `natlabb`.
- **Tillåtna nät** är de nät (CIDR) som får ansluta med användarens lösenord. Utan nät får bara noden själv ansluta. Den lokala socketen och `localhost` används av skriptet.
- **SQL vid start** körs mot databasen som användaren varje gång servern startar, så skriv den gärna så att den tål att köras igen (`IF NOT EXISTS`). Allt körs i en enda transaktion om du inte skriver egna `BEGIN` och `COMMIT`. Bara SQL körs: `psql`:s egna kommandon (`\!`, `\copy`, `\i`) och `COPY … FROM stdin` med data i texten fungerar inte, eftersom de annars kunde köra program på datorn.

Inspektorn har en sektion för databasservern med **Motor**, **Port**, **Databas**, **Användare**, **Lösenord**, **Tillåtna nät** och **SQL vid start**, och liveinfon visar om servern kör, de senaste raderna ur `error.log` och knappen **Starta om**. En AI-assistent kan sätta samma fält med `natlabb_edit` och `set_device`: `service_engine` (`postgres`), `service_database`, `service_db_user`, `service_db_password`, `service_allowed_networks` och `service_sql`. Fälten gäller nodens första tjänst och gör den till en databasserver när ingen motor anges.

PostgreSQL får inte köras som root, så Nätlabb startar servern med `setpriv --reuid=postgres`, och pid-filen pekar på själva serverprocessen. Databasnamn, användare och nät kontrolleras innan de skrivs, och ett lösenord skrivs som en SQL-sträng med `'` fördubblat. Valideringen före bygget varnar för felformade namn, lösenord och nät, för en nod utan adress och för en motor som inte passar. Riktigt test i `tests/real_services.rs` kör `SELECT 1` och en tabell från SQL:en med `psql` från en annan dator, kontrollerar att ett fel lösenord nekas och att nedrivningen stoppar servern och tar bort filerna.

## E-postserver

Palettposten **E-postserver** skapar en dator med en e-postserver: Postfix tar emot och skickar brev med SMTP (port 25) och Dovecot lämnar ut dem med IMAP (port 143). Inspektorn har fälten **Domän** (tom = `natlabb.lab`) och **Brevlådor** (namn och lösenord, högst 20; tomt lösenord = `natlabb`). I labbfilen:

```json
"services": [{
  "kind": "mail",
  "engine": "postfix",
  "mail_domain": "norr.lab",
  "accounts": [{ "name": "anna", "password": "hemlig" }]
}]
```

För att två domäner ska nå varandra:

1. Ge varje e-postserver en fast IPv4-adress.
2. Lägg i labbets DNS-server en zon per domän med en MX-post för `@` (t.ex. `mail.norr.lab`) och en A-post för det namnet.
3. Ange DNS-serverns adress som namnserver på e-postservrarna.

Mallen **E-post mellan två domäner** (`epost`) har allt det förberett. Från klienten skickas och läses brev med till exempel curl:

```sh
curl smtp://10.45.0.25 --mail-from anna@norr.lab --mail-rcpt bo@syd.lab \
     --user anna@norr.lab:natlabb -T brev.txt
curl 'imap://10.45.0.26/INBOX;UID=1' --user bo@syd.lab:natlabb
```

Inloggningsnamnet är hela adressen. För att skicka till en annan domän måste klienten logga in; utan inloggning tar servern bara emot brev till sina egna brevlådor.

**Ingen post lämnar labbet.** Postfix får bara skicka till de domäner som e-postservrarna i ritningen har, det finns ingen vidareskickande server (relayhost), och ur DNS-svaren används bara e-postservrarnas egna adresser. Allt annat nekas direkt.

Programmen körs i nodens namnrymd och dessutom i en egen mountnamnrymd, där tjänstekatalogen ligger över `/etc/postfix`, `/var/spool/postfix`, `/var/lib/postfix`, `/var/lib/dovecot` och `/etc/resolv.conf`. Datorns egen e-postserver och dess filer rörs därför inte. Lösenorden skrivs bara som saltade hashar, och förbindelserna är okrypterade (ett labb, ingen TLS). Breven och Dovecots index, och brev som väntar i Postfix kö, finns kvar när e-postservern byggs om, när nätet rivs och efter omstart (se [Sparade filer och brev](#sparade-filer-och-brev)). En AI-assistent sätter fälten med `service_mail_domain` och `service_accounts`. Kräver paketen `postfix` och `dovecot-imapd`. Riktigt test i `tests/real_mail.rs`.

## Filserver (Samba och NFS)

Palettposten **Filserver** skapar en dator med Samba (`smbd`) på port 445, en utdelning (`delad`) och användaren `anna`. Inspektorn har **Användare** (högst 20), **Utdelningar** (högst 10, med namn, bara läsning och vilka användare som får komma in; ingen ikryssad betyder alla) och **Tillåtna nät** (tomt = alla). I labbfilen:

```json
{
  "kind": "fileserver",
  "engine": "samba",
  "accounts": [{"name": "anna", "password": "natlabb"}],
  "shares": [{"name": "delad", "users": ["anna"]}, {"name": "arkiv", "read_only": true}],
  "allowed_networks": ["10.0.0.0/24"]
}
```

Från en annan dator: `smbclient //10.0.0.1/delad -U anna`. Det finns ingen gäståtkomst, och utskrift och NetBIOS är avstängda. Med motorn **NFS-Ganesha** (`ganesha`, port 2049, bara NFS version 4) delas samma utdelningar ut utan inloggning: `mount -t nfs4 10.0.0.1:/delad /mnt`. Där gäller bara tillåtna nät och bara läsning, och alla skriver som `nobody`.

Programmen körs i en egen mountnamnrymd. Labbets användare finns bara i en egen `passwd` för `smbd`, så inga användare skapas på datorn och datorns Samba, D-Bus och `rpcbind` rörs inte. Filerna finns kvar när tjänsten byggs om, när nätet rivs och efter omstart (se [Sparade filer och brev](#sparade-filer-och-brev)). Lösenorden skrivs som NT-hashar. En AI-assistent sätter fälten med `service_shares`, `service_accounts` och `service_allowed_networks`. Kräver `samba` och `smbclient`, eller `nfs-ganesha` och `nfs-ganesha-vfs`. Riktigt test i `tests/real_fileserver.rs`.

## Sparade filer och brev

Filserverns utdelningar och e-postserverns brevlådor och kö ligger under `/var/lib/natlabb/data/<data-id>/` (bara läsbart för root), inte under `/run`. Bara konfiguration, loggar och pid-filer tas bort när tjänsten byggs om eller nätet rivs.

- Varje ny filserver och e-postserver får ett slumpmässigt `data_id` i labbfilen, så datan följer med när labbet sparas under ett annat namn eller enheten döps om, och två labb med likadana enhetsnamn ser inte varandras filer. En **kopia av labbfilen** har samma `data_id` och delar därför data med originalet. En tjänst utan `data_id` (äldre fil) får mappen efter labbets fil och enhetens namn; programmet skriver in det när filen sparas. Flyttar eller döper du om en sådan fil utanför programmet hittas datan inte, men den ligger kvar och syns i listan.
- En borttagen utdelning eller brevlåda ligger kvar på disken utan att delas ut, och kommer tillbaka om du lägger till den igen. Byte mellan Samba och NFS behåller filerna. Byter e-postservern domän visas den nya domänens brevlådor; de gamla ligger kvar.
- Data tas bara bort när du ber om det: **Töm filerna…** eller **Töm brevlådorna…** på tjänsten i inspektorn (som också visar sökväg och storlek), eller i terminalen. AI-kopplingen (MCP) kan inte ta bort data.

```
sudo natlabb data list                    # labb/enhet, data-id, slag och storlek
sudo natlabb data clear LABB/ENHET [...]  # frågar först; --yes hoppar över frågan
```

- Avinstalleras paketet ligger `/var/lib/natlabb` kvar (även efter `apt purge`); töm först, eller ta bort mappen själv.
- NFS-servern kräver att `/var/lib` ligger på ett filsystem med filhandtag (ext4, btrfs, xfs, tmpfs). På ett överlagrat filsystem, som i ett live-system, fungerar den troligen inte (inte provat).

## Proxyserver

Palettposten **Proxyserver** skapar en dator med en proxyserver (Squid). Koppla den till en switch, ge den en adress och bygg nätet. Sedan kan en annan dator i labbet hämta en sida genom den med `curl -x`:

```
curl -x http://10.0.0.20:3128 http://10.0.0.10/
```

Tjänsten har samma katalog, samma start och stopp och samma liveinfo som de andra tjänsterna. Proxyn lyssnar på nodens adresser i nodens namnrymd, aldrig på datorns. En labbfil kan till exempel innehålla:

```json
{
  "kind": "proxy",
  "engine": "squid",
  "port": 3128,
  "allowed_networks": ["10.60.0.0/24"],
  "blocked_domains": ["exempel.se"]
}
```

- **Motor** är Squid eller Tinyproxy.
- **Port** 0 betyder standardporten 3128.
- **Tillåtna nät** är de nät (CIDR) som får använda proxyn. Utan nät får alla nät använda den, eftersom en proxy utan klienter inte gör någon nytta. En klient vars adress inte ligger i näten nekas.
- **Blockerade domäner** nekas före tillåtelsen, så en klient når aldrig fram till dem genom proxyn. En domän gäller också dess underdomäner.

Inspektorn har en sektion för proxyn med **Motor**, **Port**, **Tillåtna nät** och **Blockerade domäner**, och liveinfon visar om proxyn kör, de senaste raderna ur `access.log` och `error.log` och knappen **Starta om**. En AI-assistent kan sätta samma fält med `natlabb_edit` och `set_device`: `service_engine` (`squid` eller `tinyproxy`), `service_port`, `service_allowed_networks` och `service_blocked_domains`. Fälten gäller nodens första tjänst och gör den till en proxyserver när ingen motor anges. Mallen **Proxyserver** visar en proxyserver, en webbserver och en klient på samma switch, nät 10.55.0.0/24. Nät och domännamn kontrolleras innan de skrivs, och valideringen före bygget varnar för det som inte är välformat. Riktigt test i `tests/real_proxy.rs` hämtar en sida genom proxyn från en annan dator och nekar en blockerad domän, för båda motorerna.

## Tidsserver och tidssynk (NTP)

**+ Lägg till tjänst → Tidsserver** på en dator eller router startar en NTP-server med chrony
(`"ntp"` med motorn `"chrony"` i labbfilen). **Tillåtna nät** begränsar vilka som får fråga den; utan
nät får alla fråga. Under **Tidssynk** i inspektorn anger du på övriga datorer vilka tidsservrar de ska
synka mot (`ntp_servers`). Liveinfon visar den valda källan, `chronyc sources` och den uppmätta
skillnaden.

En namnrymd har ingen egen klocka, så `chronyd` körs alltid med `-x`: **datorns tid ändras aldrig**,
varken av servern eller klienten. Varje instans får egna filer under `/run/natlabb/svc/<nod>/` och körs
i en egen mountnamnrymd, så att chronys AppArmor-profil gäller utan ändringar i `/etc`.

Via CLI och MCP sätter `set_device` fälten `service_engine: "chrony"`, `service_allowed_networks` och
`ntp_servers`. Paketet heter `chrony`.

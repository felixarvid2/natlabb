# Router, NAT och brandvägg

## Linux-router (NAT och brandvägg)

Palettposten **Linux-router** skapar en router med vidarebefordran, källNAT och en
standardbrandvägg. Dra kabeln till datorerna bakom den till ett gränssnitt och kabeln ut mot
resten av nätet till ett annat, välj det senare som **WAN-gränssnitt** i panelen och bygg.
Förinställningen föreslår `eth1` som WAN, alltså den andra kabeln.

När nätet är byggt maskerar routern (masquerade) trafiken som går ut genom WAN. Servrarna
utanför ser då routerns WAN-adress i stället för datorernas privata adresser, och svaren hittar
tillbaka. Utan NAT syns de privata adresserna utåt, och ett nät som saknar rutt tillbaka kan
inte svara.

**IPv6** har en egen tabell (`table ip6 natlabb`). IPv6 behöver normalt ingen NAT; maskeringen är
till för labbar och för när leverantören inte ger något prefix. Kryssrutan **Maskera IPv6 (NAT66)**
är avstängd från början och maskerar IPv6 ut genom samma WAN-gränssnitt, så att servrarna utanför
ser routerns IPv6-adress. Den fungerar också i ett nät med bara IPv6. Routern behöver en IPv6-adress
på WAN-gränssnittet, och IPv6 ska vara på i routern.

**Standardbrandväggen** släpper igenom etablerade förbindelser och trafik inifrån och nekar allt
annat in från WAN. Vill du nå en dator bakom routern utifrån lägger du till en
**portvidarebefordran**: en port på WAN-sidan skickas (DNAT) till en intern adress och port.
Bara trafik som portvidarebefordran har skrivit om släpps in från WAN; en direkt anslutning till
den interna adressen nekas. Adressen får vara IPv6 (inte länklokal). Då skrivs regeln i
`ip6`-tabellen, gäller bara paket till routerns egen adress och fungerar även utan NAT66. ICMPv6
om för stora paket (path MTU) släpps igenom som relaterad trafik, och grannupptäckten påverkas inte.
Samma port kan vidarebefordras en gång för IPv4 och en gång för IPv6. Varken IPv4 eller IPv6 har
hairpin (en dator bakom routern når inte tjänsten genom routerns WAN-adress).

Felsökningen (**Följ vägen**) och **Paketflöde** räknar med NAT. När en dator bakom routern
pingar utåt visar stegen att källadressen byts mot WAN-adressen (masquerade), och svaret hittar
tillbaka till datorns privata adress. När någon utifrån pingar en vidarebefordrad port skrivs
måladressen om (DNAT) innan paketet går vidare till den interna adressen. En ping till
routerns WAN-adress utan portvidarebefordran får ett fynd om att ingen port vidarebefordras, och en
direkt anslutning till en intern adress från WAN stannar vid standardbrandväggen. Detsamma gäller
IPv6 med NAT66 och IPv6-portvidarebefordran.

Panelen har **WAN-gränssnitt**, kryssrutan **Standardbrandvägg** och en tabell
**Portvidarebefordran** med protokoll (TCP eller UDP), WAN-port, adressen bakom routern och
intern port. Port 0 som intern port betyder samma port som på WAN-sidan. Nodens `ns` kan till
exempel se ut så här:

```json
{
  "forwarding": true,
  "nat_iface": "eth1",
  "firewall": true,
  "forwards": [
    { "proto": "tcp", "external": 8080, "to": "10.91.1.10", "internal": 80 }
  ]
}
```

En AI-assistent kan sätta samma fält med `natlabb_edit` och `set_device`: `nat_iface`
(WAN-gränssnittet; en tom sträng tar bort det), `firewall` (standardbrandväggen),
`nat66` (maskering av IPv6) och `forward_ports` (portvidarebefordran, som ersätter listan). En portvidarebefordran skrivs som
`"WAN-port:protokoll:intern adress:intern port"`, t.ex. `"8080:tcp:10.0.0.10:80"` eller
`"8080:tcp:[fd00:10::10]:80"` (IPv6 inom hakparenteser). Formen
kontrolleras innan något ändras: protokollet är `tcp` eller `udp`, adressen en IPv4- eller IPv6-adress och
portarna 1-65535, så att en felformad rad lämnar ändringen orörd. Fälten gäller en nod med egen
namnrymd, som Linux-routern.

Reglerna skrivs med nftables i routerns namnrymd, i tabellen `natlabb`, och läses in när nätet
byggs. Tabellen töms före den skrivs, så en omstart inte dubblerar reglerna. Nodens egen
**Brandvägg (nftables)**-text ligger kvar i egna tabeller och rörs inte. Valideringen före
bygget varnar för ett WAN-gränssnitt som inte finns på noden, för en brandvägg utan WAN, för en
port utan WAN-port, för ett mål som inte är en giltig IPv4- eller IPv6-adress, för NAT66 utan
IPv6-adress på WAN och för en IPv6-vidarebefordran till ett nät som inte ligger bakom routern.
Riktigt test i
`tests/real_nat.rs`: en dator bakom NAT når en server utanför, servern ser routerns WAN-adress,
portvidarebefordran når webbservern bakom routern och brandväggen nekar annan trafik in från WAN.
`tests/real_nat6.rs` gör detsamma för IPv6, i dual stack och med bara IPv6.

Den virtuella brandväggens zoner och regler (nodens `firewall_zones` och `firewall_rules`) skrivs
i en egen tabell `natlabb_fw` i samma namnrymd. Etablerade och relaterade förbindelser släpps
igenom först, sedan gäller reglerna i ordning med räknare och valfri loggning, och sist zonen
standardpolicy. Tabellen töms före den skrivs, så en omstart inte dubblerar reglerna. Valideringen
varnar för en zon utan namn eller giltigt gränssnitt, för samma gränssnitt i flera zoner, för en
regel med okänd zon, källa eller mål och för en port utan portprotokoll. Riktigt test i
`tests/real_firewall.rs`: en ping som en regel tillåter går fram, en ping som en regel nekar
stoppas, och räknarna för båda reglerna ökar.

Liveinfon för en Linux-router har **NAT-tabell** med reglerna per kedja, lästa ur
`nft list table ip natlabb`, och **Aktiva förbindelser**, lästa ur `conntrack -L` i routerns
namnrymd. Förbindelserna visar den privata adressen bakom routern och den maskerade adressen som
andra sidan ser. Har routern en `ip6`-tabell visas även den (`nft list table ip6 natlabb`) och
IPv6-förbindelserna (`conntrack -L -f ipv6`). Förbindelserna kräver paketet `conntrack`; utan det visar liveinfon att
avläsningen inte gick.

## Brandvägg

Palettposten **Brandvägg** skapar en router med vidarebefordran och en brandvägg med zoner och
regler. Förinställningen föreslår två zoner: `inside` på `eth0` med standardpolicyn tillåt och
`outside` på `eth1` med standardpolicyn neka, och två regler: allt inifrån får gå ut, och allt
utifrån loggas och nekas. Dra kablarna till var sitt gränssnitt och ändra zonerna och reglerna i
panelen.

**Zoner** har ett namn, gränssnitten som hör dit och en standardpolicy (tillåt, neka eller avvisa).
Trafik inifrån en zon som ingen regel matchar får zonens policy. Ett gränssnitt som inte hör till
någon zon nekas av tabellens policy.

**Reglerna** gäller i den ordning de står, och den första som matchar avgör. En regel matchar zonen
eller gränssnittet trafiken kommer in ifrån och går ut genom, käll- och måladress, protokoll (alla,
TCP, UDP eller ICMP), målport och väljer åtgärden tillåt, neka eller avvisa. Med **Logga** skriver
nftables paketet till kärnloggen. Zoner, gränssnitt, adresser och portar kontrolleras innan de
skrivs, och valideringen varnar för det som inte är välformat.

Felsökningen (**Följ vägen**) och **Paketflöde** visar vilken regel eller zon som avgör paketet:
regeln som släpper igenom eller stoppar det i `forward`-kedjan, eller zonens standardpolicy när
ingen regel matchar. Ett svar på en etablerad förbindelse släpps igenom av `ct state established`.

En AI-assistent kan sätta samma zoner och regler med `natlabb_edit` och `set_device`:
`firewall_zones` (en lista med `"namn:gränssnitt:policy"`, t.ex. `"inside:eth0:neka"`; flera
gränssnitt skiljs med kommatecken) och `firewall_rules` (en lista med
`"zon in:zon ut:protokoll:port:åtgärd[:logga]"`, t.ex. `"inside:outside:tcp:443:tillåt:logga"`).
Protokollet är `alla`, `tcp`, `udp` eller `icmp`, porten 0 gäller alla portar och `logga` skriver
paketet till kärnloggen. Listorna ersätter de befintliga, och en tom lista tömmer dem. Formerna
kontrolleras innan något ändras, så en felformad rad lämnar brandväggen orörd. Mallen
**Brandvägg med DMZ** visar en brandvägg mellan ett innernät (`10.70.0.0/24`) och en DMZ
(`10.71.0.0/24`), med webbservern `web1` i DMZ och klienten `pc1` i innernätet; bara HTTP in i
DMZ släpps igenom.

Reglerna skrivs i tabellen `natlabb_fw` i routerns namnrymd, i samma steg som NAT:en, med en
räknare per regel. Liveinfon har **Brandväggens regler** med räknarna per regel, lästa ur
`nft list table ip natlabb_fw`, och de senaste loggade paketen ur kärnloggen (`dmesg`). Kärnan
skriver bara nft-loggar från en namnrymd när `net.netfilter.nf_log_all_netns` är 1 på datorn; annars
visar liveinfon att inga paket har loggats, och du slår på det med
`sudo sysctl -w net.netfilter.nf_log_all_netns=1`.

## Access-listor (ACL)

Tillståndslösa listor på routrar, som på riktig utrustning. De är inte brandväggen: ett paket prövas för sig, så svaren måste också tillåtas (`established` för TCP, `echo-reply` för ping). En lista har ett nummer (1-99 och 1300-1999 standard, 100-199 och 2000-2699 extended) eller ett namn. Raderna prövas i tur och ordning, den första som matchar avgör, och sist finns ett dolt `deny any`. En lista utan rader, eller ett gränssnitt som pekar på en lista som inte finns, släpper igenom allt.

```
ip access-list extended TILL-WEBB
 permit tcp 10.60.1.0 0.0.0.255 host 10.60.2.10 eq 80 443
 deny ip any any log
interface eth1
 ip access-group TILL-WEBB out
```

- Wildcard-mask (även osammanhängande), `host`, `any`, protokoll, portar (`eq`, `neq`, `gt`, `lt`, `range`) för avsändare och mål, `established`, ICMP-typ, `dscp`, `log` och `remark`. Radnummer, `no <nummer>` och `ip access-list resequence`.
- `in` prövas före NAT och routing, även för paket till routern själv. `out` prövas på vidarebefordrade paket efter källNAT, inte på dem routern själv skickar.
- Ett nekat paket besvaras med ICMP "administratively prohibited".
- `show access-lists` och `show ip access-lists` visar träffarna, `clear access-list counters` nollställer dem. Inspektorn redigerar listorna med samma radsyntax.
- `ip nat inside source list X` översätter bara det listan X tillåter.
- Vägspårningen, paketflödet och feltestet säger vilken lista och rad som stoppade paketet, också på vägen tillbaka. Cisco-importen tar med listorna. Mallen "Access-listor: bara webben släpps fram" visar ett exempel.

Listorna ligger i nft-tabellen `natlabb_acl` i routerns namnrymd. Listorna för IPv6 ligger i tabellen `ip6 natlabb_acl`. Begränsningar: om adressen efter NAT inte är känd (DHCP, PPPoE eller egna nft-regler), eller för svar till portvidarebefordringar, kastar en `out`-lista paketet utan ICMP-svar; NAT-listan gäller källNAT ut genom WAN-gränssnittet, inte två internetleverantörer eller PPPoE.

### IPv6-access-listor

Som på IOS är de alltid namngivna och läggs på med `ipv6 traffic-filter`. Ett gränssnitt kan ha en IPv4- och en IPv6-lista åt varje håll.

```
ipv6 access-list TILL-WEBB6
 permit tcp any host 2001:db8:2::10 eq 80
 permit icmp any any echo-request
 deny ipv6 any any log
interface Gi0/1
 ipv6 traffic-filter TILL-WEBB6 out
```

- Före det dolda `deny ipv6 any any` släpps `nd-na` och `nd-ns`, så att grannfrågorna fungerar. En egen `deny ipv6 any any` går före dem, precis som på en router. Annonser och förfrågningar om routrar (RA/RS), MLD och OSPFv3 släpps inte av sig själva.
- Adresser skrivs `any`, `host X` eller `PREFIX/LÄNGD`. Radnumret kan stå först eller som `sequence N`.
- Protokollet känns igen även efter utökningshuvuden. Nekade paket får ICMPv6 "administratively prohibited".
- `show ipv6 access-list` visar träffarna, `clear ipv6 access-list` nollställer dem.
- Listorna följer med i vägspårningen, paketflödet, feltestet, rapporten, MCP (`set_acl` och `set_access_group` med `ipv6`) och Cisco-importen. Junos `family inet6 filter` importeras inte.
- Med NAT66 på gränssnittet kastas paket som en `out`-lista nekar utan ICMP-svar.

## Gästportal

En router kan ha en inloggningsportal (captive portal) på gränssnittet mot gästnätet, även på ett VLAN-undergränssnitt. Gästen får adress av DHCP och kan slå upp namn, men kommer ingenstans förrän den har godkänt villkoren, skrivit en besökskod eller loggat in med ett konto på en webbsida på routern. Markera routern, välj **+ Gästportal** och ställ in gränssnitt, sätt, rubrik, villkor, giltighetstid, tak på samtidiga gäster och koder (**Skapa 5 koder**, engångs eller flergångs, med valfritt slutdatum) eller konton. **Nås utan inloggning** är en lista med adresser och nät (inte namn). Mallen **Gästnät med inloggningsportal** har allt inkopplat: koden `KAFFE2345` och engångskoden `ENGANG77`.

Portalen lyssnar på port 8880 på gästgränssnittet:

- Vanlig HTTP (port 80) styrs om till portalen. HTTPS kan inte styras om utan certifikatfel, så port 443 och annan trafik nekas direkt (TCP reset eller ICMP). En gäst som bara surfar med HTTPS får därför öppna `http://` på valfri adress, eller portalens adress (`http://ROUTERNS_ADRESS:8880/`).
- En inloggad gäst är adress **och** MAC-adress i en mängd i nftables med livstid. Tiden går ut även om portalens process har dött, och spärren sätts innan routern börjar vidarebefordra trafik.
- En inloggad gäst når inte privata nät (kontoret) om inte **Även lokala nät** är ikryssat. Gäster når aldrig routerns andra tjänster, och IPv6 är helt stängt på gästgränssnittet.
- Spärren ligger i en egen tabell (`inet natlabb_portal`). Brandväggens, NAT:ens och access-listornas regler gäller fortfarande: det som de nekar är nekat även för en inloggad gäst.
- Webbservern kör som `nobody` utan några rättigheter. En liten root-process lägger till och tar bort i mängden och hämtar MAC-adressen ur kärnans granntabell. Fel kod fördröjs och ger paus efter fem försök. Koder och lösenord loggas aldrig.

**Inloggade gäster** i egenskapspanelen visar vem som är inne och har **Koppla från**. Från terminalen:

```bash
sudo natlabb gastportal lista labb.json [--json]
sudo natlabb gastportal koppla-fran labb.json r1 192.168.20.101
natlabb gastportal koder labb.json r1 --antal 5 --engangs --giltig-till 2030-01-31
```

`koder` ändrar labbfilen; bygg om efteråt. På kommandoraden visar `show ip admission` samma lista, och portalens logg följer med till enhetens loggserver.

Begränsningar: adress och MAC kan förfalskas av någon annan på samma nät, gäster på samma switch ser varandra (spärren gäller det som går genom routern), det finns ingen DHCP-annonsering av portalen (RFC 8910/8908 kräver HTTPS med betrott certifikat, så upptäckten sker genom HTTP-omstyrningen), konton kan inte prövas mot RADIUS eller LDAP, och borttagna koder loggar inte ut dem som redan är inne. En förbrukad engångskod går att använda igen om routern byggs om från grunden. Portalen går inte i delade labb över flera datorer och följer inte med i export till Ansible eller containerlab. Behöver `nft` och kärnans `nft_redir` och `nft_reject_inet`.

## IDS/IPS (Suricata och Snort)

Palettposten **IDS/IPS** skapar en router med vidarebefordran och en IDS/IPS-tjänst (Suricata)
med tre färdiga regler: ICMP-ping, telnet (port 23) och ett HTTP-anrop mot `/admin`. Sätt den
mellan två nät (till exempel som routern mellan en klient och en webbserver) och bygg nätet.
Tjänsten körs med värdens eget `suricata` eller `snort` i nodens namnrymd och finns i två lägen:

- **IDS** lyssnar på ett gränssnitt i noden (Suricata med af-packet, Snort med pcap) och skriver
  larm. Trafiken påverkas inte, och en regel med åtgärden "stoppa" blir ett larm. På en router
  ser motorn allt som passerar gränssnittet, och gränssnittet väljer du i **Lyssnar på** (tomt
  är `eth0`).
- **IPS** sitter inline. En nft-regel `queue num N bypass` i en egen tabell, `natlabb_ids`, i
  nodens namnrymd skickar paketen genom NFQUEUE till motorn, som släpper igenom dem eller
  stoppar dem när en regel med åtgärden "stoppa" matchar. På en router ligger regeln i
  `forward` (efter brandväggens `natlabb_fw`, så motorn bara ser trafik som brandväggen släpper
  igenom), på en dator i `input` och `output`. `bypass` släpper igenom trafiken om motorn inte
  kör. Tabellen läggs sist i planen, när motorn är igång, och tas bort före stoppet och vid
  ångra. Båda motorerna kan köra IPS-läget (Snort med `--daq nfq`).

Saknar kärnan `nft_queue` (en del kärnor har bara xtables-målet NFQUEUE) lägger skriptet i
stället regeln i en egen kedja, `NATLABB_IDS`, med `iptables`, och tar bort den på samma sätt.

Reglerna är en liten uppsättning som skrivs till `local.rules` med samma text för båda
motorerna: ett **namn** (visas i larmet), **på/av**, **åtgärd** (larma eller stoppa),
**protokoll** (ICMP, TCP, UDP eller IP), **målport** (0 = alla) och en **text** som ska finnas
i paketets innehåll (till exempel `GET /admin`). Namn och text får bara ha vanliga ASCII-tecken
utan `"`, `;`, `\` och `|`, och en regel som inte är välformad skrivs inte. En regel som är
avslagen skrivs inte heller, men de andra behåller sina nummer. Så här ser en labbfil ut:

```json
{
  "kind": "ids",
  "engine": "snort",
  "ids_mode": "ips",
  "ids_iface": "eth0",
  "ids_rules": [
    {"name": "ICMP-ping", "action": "drop", "proto": "icmp"},
    {"name": "Telnet", "action": "drop", "proto": "tcp", "port": 23},
    {"name": "HTTP-anrop mot /admin", "action": "alert", "proto": "tcp", "port": 80,
     "pattern": "GET /admin", "enabled": false}
  ]
}
```

Filerna ligger i `/run/natlabb/svc/<nod>/s<nummer>/`: `service.conf` (en liten
`suricata.yaml` eller `snort.conf`), `local.rules`, `service.pid` (skrivs av startskriptet, så
stoppet och liveinfon hittar processen), `eve.json` (Suricatas larm), `alert` (Snorts larm)
och `error.log`. Startskriptet väntar tills motorn säger att den är igång, så trafik som
skickas direkt efter bygget missas inte.

Inspektorn har en sektion för IDS/IPS:en med **Motor**, **Läge**, **Lyssnar på** och en lista med
regler (på/av, namn, åtgärd, protokoll, port och text) samt knapparna **+ Lägg till regel** och
**Standardregler**. Liveinfon visar om tjänsten kör, **Larm** (de senaste överst, ur `eve.json`
eller `alert`, med stoppade paket markerade) och de senaste raderna ur larmfilen och
`error.log`, med knappen **Starta om**. En AI-assistent kan sätta samma fält med `natlabb_edit`
och `set_device`: `service_engine` (`suricata` eller `snort`), `service_ids_mode` (`ids` eller
`ips`), `service_ids_iface` och `service_ids_rules`. Fälten gäller nodens första tjänst och gör
den till en IDS/IPS när ingen motor anges; en ny IDS/IPS utan regler får standardreglerna.

Valideringen före bygget varnar för en IDS/IPS utan påslagna regler, en regel som inte är
välformad, ett gränssnitt som enheten inte har, IPS-läge på en enhet som inte vidarebefordrar
trafik och att programmet saknas. Riktigt test i `tests/real_ids.rs` bygger en klient, en router
med IDS/IPS och en webbserver, och visar för båda motorerna att en ping och ett HTTP-anrop mot
`/admin` ger ett larm i IDS-läget och går fram, att samma trafik stoppas i IPS-läget (en vanlig
sida går fram), och att kö-regeln tas bort igen när läget byts tillbaka.

En IDS ser trafiken som passerar ett gränssnitt i sin egen nod. Sätt den i en router som trafiken
går genom, eller lyssna på en speglad port i en switch, se [Portspegling](switchar.md#portspegling-span).

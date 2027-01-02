# Routing

## Dynamisk routing (OSPF, BGP och RIP med FRR)

En router (eller en annan nod med egen namnrymd) kan köra OSPF, BGP eller RIP så att den lär sig de andras nät i stället för att du skriver statiska rutter. Det kräver paketet `frr` (`/usr/lib/frr/zebra`, `ospfd`, `bgpd` och `ripd`, för IPv6 även `ospf6d` och `ripngd`). Installerar du det kan din distribution också starta datorns egen FRR-tjänst; Nätlabb använder den inte.

I labbfilen ligger inställningarna i nodens `ns.routing.ospf`:

```json
"routing": { "ospf": {
  "router_id": "1.1.1.1",
  "ifaces": [ { "iface": "eth0", "area": "0", "cost": 10 }, { "iface": "eth1", "passive": true } ],
  "default_originate": false,
  "hello": 1
} }
```

- `ifaces` är gränssnitten som deltar. `area` är 0 om inget annat sägs, `cost` 0 betyder att OSPF räknar ut kostnaden och `passive` annonserar nätet utan att söka grannar.
- `router_id` tomt betyder nodens högsta IPv4-adress. Har noden bara IPv6 härleds `10.255.x.y` ur nodens nummer i ritningen; inspektorn och rapporten visar det.
- `default_originate` annonserar nodens egen standardrutt till grannarna.
- `hello` är sekunder mellan hello-paketen (dead-tiden blir fyra gånger så lång). 0 är OSPF:s standard, 10 och 40 sekunder, och då tar det omkring 40 sekunder innan två routrar blir grannar.

Nätlabb startar `zebra` och `ospfd` direkt i nodens namnrymd, med konfiguration, pid-filer, loggar och sockets under `/run/natlabb/frr/<nod>/`. Demonerna körs i en egen mountnamnrymd, så datorns `/etc/frr` och `/run/frr` rörs inte. Statiska rutter ligger kvar och går före OSPF-rutterna (`proto ospf`, metrik 20). Ändras bara OSPF-inställningarna startas demonerna om, inte routern. Mallen **OSPF med tre routrar** har tre routrar i en triangel och en dator bakom två av dem.

I inspektorn kryssar du i **OSPF** under **Dynamisk routing** på en router. Då deltar alla gränssnitt med adress, och du kan ändra router-id, hello-tid, standardrutten och per gränssnitt area, kostnad och passivt läge. **OSPF-grannar** visar varje granne med tillstånd (`Full` betyder att de utbytt sina tabeller) och rutterna som OSPF gett. Routingtabellen märker dem med **OSPF**, även i `natlabb routes`. Med `natlabb mcp` sätts samma saker med `set_device`: `ospf`, `ospf_router_id`, `ospf_ifaces`, `ospf_default_originate` och `ospf_hello`.

Har ett deltagande gränssnitt en IPv6-adress (inte länklokal) körs också **OSPFv3** (`ospf6d`) för det, med samma area, kostnad, hello-tid, passiva läge och standardrutt. Det behövs inga egna fält, och en labb med bara IPv4 byggs exakt som förut. **OSPFv3-grannar (IPv6)** visar grannarna.

### BGP

```json
"routing": { "bgp": {
  "asn": 65001,
  "router_id": "1.1.1.1",
  "neighbors": [ { "address": "10.0.12.2", "remote_as": 65002, "next_hop_self": false } ],
  "networks": [ "10.1.0.0/24" ],
  "redistribute_connected": false,
  "redistribute_ospf": false
} }
```

Båda sidor måste ange varandra som granne med rätt AS-nummer. Samma AS som det egna ger iBGP, annars eBGP mellan direkt anslutna routrar. eBGP kräver ingen route-map i labbet (`no bgp ebgp-requires-policy`), och näten under `networks` annonseras även utan egen rutt (`no bgp network import-check`). Mot iBGP-grannar behöver du oftast `next_hop_self`, annars pekar de inlärda rutterna på en adress de inte når.

Grannens adress får vara IPv6 (inte länklokal). En IPv4-granne bär bara IPv4-nät och en IPv6-granne bara IPv6-nät, så för dual stack anger du en granne av varje sort. IPv6-nät under `networks` (`fd00:1::/64`) och omfördelningen av anslutna nät och OSPF(v3) gäller då i IPv6-familjen.

#### Lösenord och regler per granne

```json
{ "address": "10.0.12.2", "remote_as": 65002, "password": "hemligt-123",
  "rules_in": [
    { "action": "deny", "prefixes": [ { "prefix": "10.9.0.0/16", "le": 24 } ] },
    { "community": "65002:1", "local_pref": 200 },
    {}
  ],
  "rules_out": [ { "prepend": 2, "med": 50, "set_communities": [ "65001:7" ], "additive": true } ] }
```

- **Lösenord** (TCP MD5) är högst 80 synliga ASCII-tecken utan mellanslag och citattecken, och måste vara samma på båda sidor, annars kommer sessionen inte upp. Kärnan behöver `CONFIG_TCP_MD5SIG`. Lösenordet visas inte i förhandsgranskningen, journalen, loggar, rapporten eller för AI-assistenten, och FRR:s konfiguration får bara läsas av root och `frr`. Som andra lösenord står det i labbfilen och i det exporterade skriptet.
- **Regler** för det som tas emot (`rules_in`) och skickas (`rules_out`) prövas i ordning; den första som matchar avgör. **Har en lista regler nekas allt som ingen regel tillåter** (`{}` tillåter allt). En tom lista ger ingen route-map, och då blir konfigurationen som förut.
- En regel matchar prefix (IPv4 eller IPv6, med `ge` och `le` för längden; utan dem exakt längd) och eventuellt en community (`AA:NN`, `no-export` eller `no-advertise`). Den kan sätta local preference, MED, lägga till det egna AS-numret 1-10 gånger i AS-vägen och sätta communities (`additive` behåller de gamla). En regel med IPv6-prefix gäller bara IPv6-grannar och tvärtom, en utan prefix gäller båda.
- Nätlabb skapar namnen på route-maps, prefixlistor och community-listor (`NL-1-IN`, `NL-1-OUT` för första grannen).

I inspektorn finns **Lösenord och regler** under grannarna, och **BGP-sessioner** visar om grannen har lösenord och hur många regler den har enligt ritningen. Modellen för det obyggda nätet följer reglerna, `no-export` och `no-advertise` och jämför local preference, AS-vägens längd och MED (mellan vägar från samma AS).

### RPKI (ursprungskontroll)

Vem får annonsera ett nät? En **ROA** säger vilket AS och hur små delar av nätet det får annonsera. En rutt blir **giltig** (en ROA har rätt AS och längd), **ogiltig** (en ROA täcker nätet men säger något annat) eller **okänd** (ingen ROA täcker nätet).

- **Servern** är tjänsten **RPKI-server** på en dator. Den kör `stayrtr` som användaren nobody i datorns namnrymd och svarar routrarna på TCP 8282 ur en fil som skapas av ROA:erna i ritningen. **Föreslå ROA:er** gör en för varje nät BGP-routrarna annonserar (ett nät som ligger inom ett annat AS:s nät lämnas utanför). Ändras ROA:erna läser servern in dem utan att startas om. Inget hämtas från internet eller de riktiga RPKI-förråden.
- **Routern** väljer i BGP-inställningarna under **RPKI** vilka servrar den frågar, i turordning, och vad den gör: **bara markera**, **neka ogiltiga** eller **föredra giltiga** (local preference 200 för giltiga, 50 för ogiltiga). Kontrollen ligger först i grannens in-regler, och en local preference i en egen regel går före. Ändras ROA:erna ber routern grannarna skicka rutterna igen.
- **Kräver** paketen `frr-rpki-rtrlib` och `stayrtr`. Installera dem med `sudo apt-get install --no-install-recommends stayrtr frr-rpki-rtrlib`, annars följer `rpki-client` med, som hämtar de riktiga förråden från internet med en tidtagare.

Panelen visar kontakten med servern, antalet ROA:er och varje rutts läge. Kommandoraden har `show rpki prefix-table`, `show rpki cache-connection`, `show bgp ipv4 unicast rpki invalid|valid|notfound` och i `router bgp` `bgp rpki server <nod>` och `bgp rpki mark|reject|prefer`. Med `natlabb mcp`: `service_roas`, `suggest_roas`, `bgp_rpki` och `bgp_rpki_servers`. Mallen **RPKI: en felaktig BGP-annonsering** har ett AS som annonserar en del av ett annat AS:s nät: utan kontroll går trafiken fel, eftersom det längre prefixet går före, och med **neka ogiltiga** går den rätt. Ritningens modell räknar på samma sätt före bygget.

Begränsningar:

- Bara rutter från grannar i andra AS (eBGP), IPv4 och IPv6 unicast i den vanliga tabellen. Inte iBGP, VRF, VPNv4 eller EVPN.
- **Föredra giltiga** skyddar inte mot ett längre prefix: det går före oavsett local preference.
- Nås ingen server blir alla rutter okända och släpps fram. Har routern redan fått ROA:erna behåller FRR dem i upp till tio minuter efter att servern försvunnit.
- Med **neka ogiltiga** sparar FRR inte de nekade rutterna, så de syns inte i `rpki invalid`.
- Ingen ASPA eller BGPsec, och inget krypterat RTR.

Riktigt test: `tests/real_rpki.rs`.

### RIP

```json
"routing": { "rip": {
  "ifaces": [ { "iface": "eth0", "passive": true }, { "iface": "eth1" } ],
  "update": 5
} }
```

RIP version 2 räknar antalet routrar (högst 15). `update` är sekunder mellan uppdateringarna; 0 är standarden 30 s. Gränssnitt med IPv6 kör dessutom **RIPng** (`ripngd`) med samma passiva läge och tider.

Varje nod startar bara de demoner den behöver, och protokollen kan köras bredvid varandra. Vid samma nät vinner statiska rutter, sedan eBGP, OSPF, RIP och iBGP. I inspektorn visar **BGP-sessioner** tillstånd (`Established` är uppe) och **RIP-grannar** vilka routrar som hörts av. Med `natlabb mcp` sätts fälten med `bgp`, `bgp_asn`, `bgp_router_id`, `bgp_neighbors`, `bgp_networks`, `bgp_redistribute_connected`, `bgp_redistribute_ospf`, `rip`, `rip_ifaces` och `rip_update`. Mallen **BGP mellan två AS** har två routrar i var sitt AS.

Validatorn varnar för delade router-id, olika area eller hello-tid på samma nät, gränssnitt som inte finns, avstängd vidarebefordran och BGP-grannar som inte kan komma upp.

**Innan nätet är byggt** räknar Felsök, Följ vägen, Academy och uppdragen ut vad protokollen skulle ge: OSPF med kostnader och areor, RIP med antalet routrar och BGP med AS-vägar, för IPv4 och IPv6 var för sig (nästa hopp visas som grannens vanliga adress, medan kärnan använder den länklokala). Statiska rutter går före, och är nätet byggt och avläst gäller kärnans rutter. Modellen räknar inte med brandväggsregler som stoppar protokollen. Den jämför inte origin, och utan regler som skiljer vägarna åt kan FRR välja den äldsta av två lika bra eBGP-vägar medan modellen väljer lägst router-id.

Riktigt test (`tests/real_frr.rs`, som också jämför modellen med FRR): tre routrar i en triangel lär sig varandras nät med OSPF och med RIP, och trafiken går den andra vägen när en länk stängs av. Ett BGP-test kopplar eBGP och iBGP och kontrollerar att fel AS-nummer fäller sessionen. `tests/real_routing6.rs` gör motsvarande för OSPFv3, RIPng och BGP över IPv6, i dual stack och med bara IPv6. `tests/real_bgp_policy.rs` provar lösenord (rätt och fel), nekade prefix in och ut, local preference, prepend, MED och `no-export` mot FRR, även över IPv6, och jämför med modellen.

Begränsningar för IPv6: länklokala BGP-grannar och eget IPv6-router-id går inte, och rutter räknas för adresser som står i ritningen (inte för adresser från SLAAC eller DHCPv6 på routern).

### BFD

Utan hjälp märker OSPF inte förrän efter dead-tiden (40 s) och BGP inte förrän efter hold-tiden (180 s) att en granne har slutat svara, om gränssnittet ändå är uppe, till exempel när vägen går genom en switch. BFD (FRR:s `bfdd`) skickar små paket tätt och säger till protokollet på under en sekund. Kryssa i **BFD** på ett OSPF- eller IS-IS-gränssnitt eller en BGP-granne (båda ändar måste ha det). **BFD-tider** ställs per router: standard är 300 ms mellan paketen och 3 missade, alltså ungefär 0,9 s. Live-läget visar sessionerna, hur länge de varit uppe och varför de senast gick ner, ögonblicksbilder jämför dem, och feltestet säger hur lång tid protokollen hade tagit utan BFD. Med `natlabb mcp`: `bfd: true` i `ospf_ifaces`, `bgp_neighbors` eller `isis`, och `bfd` (`interval`, `multiplier`) för tiderna.

Riktigt test (`tests/real_bfd.rs`): porten mot den ena routern spärras i switchen. Utan BFD ligger rutten kvar, med BFD går trafiken genom en tredje router, för OSPF och för BGP. Begränsningar: inga ekopaket eller multihop-BFD, och bara en profil per router.

### MPLS med L3VPN

Så här håller en operatör sina kunder isär. **P**-routrarna inne i nätet och **PE**-routrarna i kanten delar ut etiketter till varandra med LDP (FRR:s `ldpd`) ovanpå OSPF eller IS-IS. Varje PE har kundens VRF med en RD och route targets, och PE-routrarna byter kundernas rutter med VPNv4 i iBGP. Ett paket får två etiketter: den yttre tar det till den andra PE:n och den inre säger vilken kund det hör till, så två kunder kan ha samma adresser.

Kryssa i **MPLS** i routerns routingdel och ange en loopback-adress och kärnnätets gränssnitt. I en PE anger du också de andra PE-routrarnas loopbackar och en rad per kund (VRF, RD och vid behov import och export). Sätt MTU 1508 på kärnnätets länkar, annars får kundens paket på 1500 byte inte plats. Paketflödet visar var etiketterna sätts på, byts och tas bort, och en observerad ping visar numren. Live-läget visar LDP-grannarna, etikettabellen (LFIB) och VPN-rutterna. Med `natlabb mcp`: fältet `mpls`. Mallen **MPLS L3VPN för två kunder** har två kunder med samma adresser.

Kärnan behöver modulerna `mpls_router` och `mpls_iptunnel`. Riktigt test i `tests/real_mpls.rs`. Begränsningar: MPLS kan inte kombineras med vanlig BGP eller EVPN i samma router, det finns ingen BGP mellan PE och kunden (anslutna nät, statiska rutter och OSPF i VRF:en), kärnans BGP-sessioner och PE-grannar är IPv4 (IPv6 se nedan), ingen RSVP-TE (se Segment Routing nedan), ritningens vägberäkning räknar inte in rutter som kunden lär PE:n med OSPF, och Ansible-exporten hoppar över MPLS.

**IPv6 (6VPE).** Ge varje MPLS-router även en **Loopback IPv6** (t.ex. `2001:db8:ff::1`) och kör IS-IS som underlag: då får IPv6 egna etiketter i kärnan (LDP för IPv6, eller IPv6-SID med Segment Routing), PE-routrarna byter även kundernas IPv6-rutter med VPNv6 och kunderna kan ha IPv6-adresser. Kärnans länkar behöver inga egna IPv6-adresser. Med OSPF säger valideringen ifrån, för OSPFv3 delar inte ut etiketter i FRR, och med bara IPv4-kärna läggs VPNv6-rutterna inte in i kärnan (mätt med FRR 8.4 och 10.7). Vägspårningen visar stacken även för IPv6.

Vägar skrivna som IPv6-adresser finns i stället i [SRv6](#srv6).

### Segment Routing

I stället för LDP kan OSPF eller IS-IS dela ut etiketterna själva. Välj **Segment Routing** vid **Etiketter** i routerns MPLS-del (i alla MPLS-routrar: en blandning med LDP-grannar är ett fel). Varje router får ett **nod-SID**: ett index i etikettblocket SRGB (16000-23999 om inget annat anges). Etiketten till routern med index 3 är då 16003 i hela nätet. Utan angivet index väljs det ur ritningen. L3VPN fungerar som med LDP, utan `ldpd`.

Med **Loopback IPv6** får routern dessutom ett IPv6-SID med index 1000 högre än IPv4-SID:et (index 3 ger 16003 för IPv4 och 17003 för IPv6 med SRGB från 16000). En SR-policy gäller då även IPv6-rutterna i sina VRF:er och statiska IPv6-nät.

En **SR-policy** skickar trafik en egen väg i stället för den kortaste. Den har ett namn, ett mål (en annan router), en färg, en segmentlista (routernamn eller etikettnummer, t.ex. `p2 p3 pe2`) och eventuellt en preferens: flera rader med samma mål och färg är kandidater, och den högsta vinner. Den används av VPN-rutterna i de VRF:er du anger, av statiska nät och av ett **binding-SID**, en etikett som leder in i policyn. Går första steget inte att nå är policyn nere och trafiken går den vanliga vägen. FRR 8.4 räknar inte om en policy när vägen till första steget byts, så Nätlabb lägger om policyerna när IGP:ns etiketter har ändrats och sedan stått stilla några sekunder. Med FRR 10 startas då också routerns BGP-sessioner om, för annars kan en färgad VPN-rutt bli kvar utanför policyn. Ett kort avbrott i trafiken kan märkas.

Vägspårningen och paketflödet visar etikettstacken hopp för hopp. Live-läget visar nod-SID:en, LFIB och policyerna med läge och orsak. Kommandoraden har `show segment-routing mpls`, `show segment-routing traffic-eng policy`, `show mpls forwarding-table` och `segment-routing mpls` under `router ospf`. Med `natlabb mcp`: fältet `mpls.sr`. Mallen **Segment Routing med L3VPN** har en kort och en lång väg, och en policy som skickar kunden bla den långa.

Kräver FRR:s `pathd` och `staticd` (ingår i paketet `frr` i Ubuntu). Riktigt test i `tests/real_sr.rs`. Begränsningar: IPv6 kräver IS-IS, för FRR:s OSPFv3 delar inte ut etiketter; ingen snabb omväg (TI-LFA), för FRR räknar ut reservvägar men Linuxkärnan använder dem inte, så avbrottet blir lika långt; ingen SRv6 genom IS-IS, för `isisd` i Ubuntu 24.04:s FRR 8.4 kan inte dela ut SRv6-lokatorer (statisk SRv6 finns nedan); adjacency-SID:en väljs av FRR och går bara att ange som nummer; `pathd` prövar bara det första steget i listan, så ett fel längre fram märks inte.

### SRv6

Segment Routing över IPv6 skriver vägen som en lista av IPv6-adresser i paketet, utan etiketter och utan FRR. Kryssa i **SRv6** i routerns routingdel. Varje SRv6-router har en **locator** (/48 eller /64, annars väljs `fc00:0:N::/48`) som dess **SID** tas ur: `::1` skickar vidare (End), `::e00`, `::e01` ... skickar till en viss granne (End.X), `::d000` och uppåt packar upp i en VRF (End.DT46) och `::d4`, `::d6` packar upp i den vanliga tabellen. Grannar är SRv6-routrar med globala IPv6-adresser i samma nät på en gemensam länk.

Nätlabb räknar ut kortaste vägen ur ritningen och lägger in allt i kärnan med `ip -6 route ... encap seg6local` och `encap seg6`. **L3VPN**: kryssa i VRF:er, så delas de med VRF:en med samma namn i de andra SRv6-routrarna, IPv4 och IPv6 (anslutna nät och statiska rutter). **Styrda vägar** har ett namn, ett mål, en lista med routrar (`p2`) eller grannlänkar (`p2>p3`) att gå genom, och vilka VRF:er eller nät de gäller. Högst 6 segment.

Bara grannlänkarna är betrodda: på andra gränssnitt kastas paket till routerns locator och paket som redan har en segmentlista. Brandväggen gäller paketet efter att det packats upp. Det yttre huvudet tar 40 byte plus 8 och 16 byte per segment, så sätt MTU 1600 på länkarna mellan SRv6-routrarna.

Vägspårningen och paketflödet visar segmentlistan, routerns inspektor och rapporten visar SID och vägar, och ögonblicksbilder visar skillnader i det byggda nätet. `natlabb srv6 labb.json` skriver tabellen, och i `natlabb mcp` finns fälten `srv6` och `srv6_off`. Mallen **SRv6: styrd väg och L3VPN** har en kort och en lång väg och en kund i två VRF:er.

Kärnan behöver `CONFIG_IPV6_SEG6_LWTUNNEL` (och `CONFIG_NET_VRF` för L3VPN). Riktigt test i `tests/real_srv6.rs`. Begränsningar: inget routingprotokoll delar ut SID:en (FRR 8.4 kan inte, och FRR 10 används inte för det), så en bruten länk läggs inte om förrän nätet byggs om med länken borttagen; ingen komprimerad SID (uSID); ingen HMAC; Ansible- och containerlab-exporten utelämnar SRv6; delade labb på flera datorer är inte provade.

## EIGRP

Routrarna kan köra EIGRP (RFC 7868) för IPv4 med den klassiska metriken. FRR:s `eigrpd` går inte att lita på vid omkoppling, så Nätlabb kör en egen liten tjänst (`natlabb eigrp-vakt`) i routerns namnrymd. Den öppnar uttagen för IP-protokoll 88 som root, byter sedan till `nobody` och behåller bara rätten att ändra nät (CAP_NET_ADMIN). Konfiguration, läge och logg ligger i `/run/natlabb/eigrp/<nod>/`.

Det som stöds: AS-nummer, `network` med jokertecken, router-id, passiva gränssnitt, `bandwidth` och `delay` per gränssnitt, hello och hold, K-värden, omfördelning av anslutna nät och statiska rutter (externa, AD 170), lika dyra vägar (`maximum-paths`, 4 som förval) och `variance`. DUAL har feasible successor, frågor och svar samt stuck-in-active. Rutterna läggs i kärnan med `proto eigrp` och tas bort när tjänsten stoppas.

EIGRP sätts i inspektorn under **EIGRP**, med `router eigrp` i kommandoraden eller med `set_device` och `eigrp` i `natlabb mcp`. **EIGRP-status** visar grannar och topologi, och kommandoraden har `show ip eigrp neighbors`, `topology` och `interfaces` (`D` och `D EX` i `show ip route`). Vägspårningen och ”Vad händer om?” räknar ut rutterna utan att nätet är byggt. Feltest kan stoppa tjänsten (grannarna får veta det direkt) eller krascha den (de väntar ut hold-tiden). Mallen `eigrp` har tre routrar i en triangel och två datorer. Riktigt test i `tests/real_eigrp.rs`.

**Gränser:**

- Bara IPv4, ingen autentisering (MD5 går inte att kontrollera mot RFC 7868, så den finns inte alls), ingen summering, ingen stub, ingen bred metrik, ingen VRF och ingen namngiven konfiguration. En annonserad tredje parts next hop används inte.
- Alla på ett nät kan bli grannar. Släpp bara in EIGRP på gränssnitt du litar på, och gör övriga passiva.
- Rutterna får metriken 19 (interna) och 21 (externa) i kärnan. Anslutna och statiska rutter vinner alltid, interna EIGRP-rutter går före OSPF, RIP och BGP och externa efter dem. På Cisco vinner eBGP (AD 20) över interna EIGRP-rutter; här gör EIGRP det.
- Provat mot FRR:s `eigrpd` 8.4.4, inte mot riktig Cisco-utrustning. Omkoppling med `eigrpd` i grannskapet går inte att lita på: den kan svara med en väg den just förlorat, och då blir ett borttaget nät kvar som en slinga hos grannarna.
- Exporten till Ansible och containerlab tar inte med EIGRP, och säger det.

## IS-IS

Kryssa i **IS-IS** under Dynamisk routing (FRR:s `isisd`, i samma ramverk som OSPF). Varje router har en **area** (t.ex. `49.0001`), ett **system-id** (tomt = ur enhetens nummer), en **nivå** (1, 2 eller båda) och gränssnitt med egen nivå, **metrik** (10) och **passivt** läge. Samma instans bär IPv4 och IPv6. **Lösenord** skyddar hello och LSP:er med MD5 och visas aldrig i förhandsgranskningen eller för AI:n. Anslutna och statiska rutter och standardrutten kan annonseras.

Grannar på nivå 1 kräver samma area. En router på bara nivå 1 får en standardrutt mot närmaste router på båda nivåerna. FRR 8 för **inte** nivå 1-nät till nivå 2: andra areor lär sig bara de nät som nivå 1-2-routrarna själva sitter i, och ritningen varnar när det gör att ett nät inte nås. IS-IS körs inte i VRF:er. Inspektorn och ögonblicksbilderna visar grannarna, och vägspårningen räknar IS-IS-vägarna (avstånd 115, efter OSPF). Med `natlabb mcp` sätts det med `set_device` och `isis`. Mallen **IS-IS med två areor** och en lektion i kursen om dynamisk routing visar det, och `tests/real_isis.rs` provar det på riktigt.

## VRF (flera routingtabeller)

En router (eller en dator eller värd med egen namnrymd) kan ha flera skilda routingtabeller, en VRF per kund eller nät. Skriv namnen under **VRF** i inspektorn (`kund-a, kund-b`) och välj sedan **VRF** på varje gränssnitt, även VLAN-undergränssnitt, genom att markera kabeln. Varje VRF får ett tabellnummer (1000-1999) som ligger kvar även om listan ändras. Samma adresser får användas i olika VRF:er men inte två gånger i samma.

Kärnan får `ip link add NAMN type vrf table N`, och gränssnittet läggs under VRF:en innan adresserna sätts. En standardrutt av typen `unreachable` hindrar att trafik utan rutt läcker ut i den vanliga tabellen. Statiska rutter har en VRF-kolumn, och **Routing i VRF** ger OSPF och BGP per VRF (`router ospf vrf X`, `router bgp AS vrf X` i FRR). Routingtabellen, rutterna i FRR:s statusvyer, Följ vägen, rapporten och ögonblicksbilder visar VRF:en.

Med `natlabb mcp` sätts VRF:erna med `set_device` och `vrfs`, `vrf_routes` och `vrf_routing`, och gränssnitten med `set_interface` och `vrf`.

Det här fungerar bara i den vanliga tabellen, och validatorn varnar om det används på ett gränssnitt i en VRF: NAT, portvidarebefordran, standardbrandväggen och zoner, VRRP, HSRP, DHCP (server och relä), router advertisements, RIP, VXLAN och alla tjänster (VPN, IPsec, webb, DNS med flera). Containrar kan inte ha VRF:er. Ansible- och containerlab-exporten utelämnar VRF:erna och säger det. Riktigt test i `tests/real_vrf.rs` (kräver kärnmodulen `vrf`).

## Multicast

**IGMP snooping på switchar.** Kryssa i **Multicast (IGMP snooping)** på en switch. Då går en grupp bara till portarna som har anmält sig. En **Linuxbrygga** har dessutom **querier** (skickar IGMP-frågor; utan någon querier på nätet översvämmas grupperna), **fast leave** och **fasta grupper** per port, och MLD (IPv6) styrs av samma val. **Open vSwitch** har bara av och på: den kan inte vara querier, så ta med en router med PIM. Utan egna inställningar gäller plattformens standard (Linux: snooping utan querier, alltså i praktiken översvämning; OVS: av).

**PIM-SM mellan routrar.** Kryssa i **PIM** under Dynamisk routing och ange samma **RP** (en adress på någon av routrarna) i alla. Gruppområdet är `224.0.0.0/4` om inget annat anges, och PIM och IGMP läggs på alla gränssnitt om du inte väljer. PIM behöver unicastrutter (OSPF, IS-IS, RIP eller statiska). Inspektorn visar PIM-grannar, RP, IGMP-grupper och multicastrutter. Kräver `pimd` ur paketet `frr`; saknas den startar resten av routingen ändå. **Bara IPv4** (pim6d används inte), och grupper i `232.0.0.0/8` går inte mellan routrar (SSM stöds inte).

**Prova.** Nät, **Prova multicast**, eller `sudo natlabb multicast labb.json --fran sandare --till pc1,pc2 --grupp 239.1.1.1 --takt 50 --tid 10` (MCP: `natlabb_multicast`). Programmet sänder en numrerad ström och visar mottagna och förlorade paket per mottagare. Grupper: `239.0.0.0/8`, `232.0.0.0/8` och `224.0.1.0/24`, högst 1000 paket per sekund i 60 s. Testet vägras om nätet har en väg ut ur datorn (befintligt gränssnitt, Azure eller switch med VXLAN-tunnel), och går inte med containrar. Vägspårningen följer inte multicast. Mallen **Multicast med PIM** visar det, och `tests/real_multicast.rs` provar det på riktigt.

## EVPN med VXLAN (spine och leaf)

Kryssa i **EVPN** under Dynamisk routing på de routrar som ska vara leaf och spine (Nätlabbs switchar har ingen egen FRR, så en leaf är en router). Varje router får en **loopback**-adress (VTEP och BGP-adress), sina **grannar** (spine-routrarnas loopbackar på en leaf, leafernas på en spine) och, på en spine, **route reflector**. En leaf får **VNI:er** med portar: gränssnitt (även VLAN-undergränssnitt, t.ex. `eth2.10`) utan egen adress. Programmet skapar en brygga och en VXLAN-enhet utan inlärning per VNI, och FRR lär ut MAC-adresserna (typ 2) och VTEP:arna (typ 3) med iBGP, utan fasta grannlistor för VXLAN.

Underlaget ska nå loopbackarna: OSPF eller IS-IS (loopbacken annonseras av sig själv) eller statiska rutter. Höj underlagets MTU till minst 1550, annars fragmenteras stora ramar. Inte stött: eBGP som överlägg; vanlig BGP i samma router som EVPN; egna VRF:er i samma router som en gateway; Ansible- och containerlab-export. Inspektorn och ögonblicksbilderna visar VNI:er, VTEP:ar och MAC-adresser. Mallen **Spine och leaf med EVPN** visar det, och `tests/real_evpn.rs` provar det på riktigt.

### Distribuerad gateway

Fyll i **Gateway** under ett VNI (t.ex. `192.168.10.254/24`, IPv6 går också) på varje leaf som har VNI:t. Alla leafs får samma adress och MAC (**Gateway-MAC**, förvalt `02:00:00:00:00:fe`), så en dator behåller sin gateway när den flyttar. Programmet lägger adressen på VNI:ts brygga, sätter bryggan i en VRF (**VRF**, förvalt `tenant`), skapar en brygga och en VXLAN-enhet för VRF:ens **L3VNI** (förvalt 50000) och slår på ARP-dämpning (`neigh_suppress`) på VXLAN-portarna: leafen svarar själv på ARP för datorer den känner till. FRR annonserar datorernas adresser (typ 2) och näten (typ 5), så att trafik mellan två VNI:er routas i leafarna (symmetrisk IRB) utan central router. Datorer i det gatewayade nätet ska ha gatewayadressen som gateway och får inte använda den själva. Vägspårningen och paketflödet visar bara ingångsleafens routinghopp, så TTL blir ett högre än i verkligheten när utgångsleafen också routar. Utan gateway byggs inget av detta. Mallen **EVPN med distribuerad gateway** visar det, och `tests/real_evpn_gw.rs` provar det på riktigt.

## Två internetleverantörer och policybaserad routing

En router (eller en dator eller värd med egen namnrymd) kan ha flera internetlänkar, den föredragna först, och regler som väljer nästa hopp för viss trafik. Båda ställs in under **Internetlänkar och regler** i inspektorn, och mallen **Två internetleverantörer** visar ett färdigt labb.

**Internetlänkar.** Varje länk har ett gränssnitt, leverantörens gateway (IPv4, och gärna IPv6) och ett provmål bortom leverantören. Ett fast skript i routerns namnrymd pingar målet genom varje länk (`ping -m` till länkens egen tabell). Efter ett antal missade svar (3) räknas länken som nere, och efter lika många svar som uppe igen. Standardrutten går genom den första länken som svarar, eller delas mellan alla som svarar med **Dela lasten** (vikter). Förbindelser märks med `ct mark` och ligger kvar på sin länk, och NAT:en maskerar ut genom alla länkarna. En förbindelse som går genom en länk som dör får byggas om av programmet (adressen utåt ändras). Har länken en IPv6-gateway provas IPv6 för sig (eget provmål), och de två familjerna byter länk oberoende av varandra; en länk måste alltid ha en IPv4-gateway, och en länklokal IPv6-gateway kräver ett eget provmål. Vid lastdelning väljs länk efter adresser och portar (`fib_multipath_hash_policy=1`). Ange ingen vanlig gateway eller WAN-NAT samtidigt.

Samma sak går att skriva i kommandoraden med `route-map` och `ip policy` (se avsnittet om den).

**Regler** provas uppifrån och väljer efter källa, mål, protokoll, mål- och källport (även intervall), DSCP och inkommande gränssnitt. En regel kan ha ett namn, stängas av, och göra ett av tre: skicka till **nästa hopp** (en internetlänk eller en egen adress), **vanlig routing** (ett undantag: inga senare regler gäller) eller **kasta**. De blir `ip rule` med egna tabeller (2000 och uppåt, länkarnas 3000 och uppåt), efter `table main suppress_prefixlength 0`, så nästa hopp och undantag gäller bara trafik som saknar en mer specifik rutt. Går regelns länk ner töms tabellen och trafiken följer standardrutten.

- **Spåra** (bara en egen adress): routern pingar nästa hopp och låter regeln vila medan det inte svarar. En senare regel får då träffa.
- **Träffar**: varje regel har en räknare (nft-tabellen `natlabb_policy`) som syns i inspektorn och i ögonblicksbilder. En router räknar det den skickar vidare, en dator det den själv skickar.
- **Kasta** görs i samma tabell, så den gäller oavsett rutt. Gäller regelns trafik en förbindelse som redan går genom en internetlänk, ligger den kvar tills den börjar om.
- **DSCP**: `ip rule` i IPv4 kan inte välja på DSCP, så paketen märks först med `meta mark` 4000 + värdet.

Mallen **Policybaserad routing på kontoret** har en snabb och en långsam länk: webben går den snabba, säkerhetskopiorna den långsamma och telnet kastas. Riktigt test i `tests/real_policy.rs`.

**Internetlänkarnas tillstånd** visar vilka som svarar och de senaste bytena, och ögonblicksbilder jämför det. Med `natlabb mcp` sätts fälten med `set_device` och `wan` och `policy`. Vägspårningen följer den föredragna länken och reglerna; den räknar inte på hälsokontrollen. Skriv trafiken efter målet (`server tcp/80`) för att pröva regler med protokoll och port; utan den nämner spårningen vilka regler som kan gälla. Regler och länkar gäller inte i VRF:er, och standardbrandväggen och portvidarebefordran hör till det vanliga WAN-gränssnittet, inte till länkarna. Ansible- och containerlab-exporten utelämnar dem och säger det. Riktigt test i `tests/real_multiwan.rs`.

## Redundant gateway (VRRP med keepalived)

Två eller fler routrar kan dela en virtuell IP-adress. Datorerna har den som gateway, routern med högst prioritet svarar på den (MASTER), och går den ner tar nästa (BACKUP) över inom några sekunder. Det kräver paketet `keepalived`.

Varje virtuell adress har ett gränssnitt (även ett VLAN-undergränssnitt som `eth0.10`), ett VRRP-id (1-255, samma i hela gruppen), en prioritet (1-254), adressen med prefix, och valfritt:

- **Ta tillbaka rollen** (på som förval, `nopreempt` i filen): routern med högst prioritet blir MASTER igen när den kommer tillbaka.
- **Annonsering**: sekunder mellan VRRP-paketen (1 om inget anges). Samma i hela gruppen.
- **Bevaka**: ett annat gränssnitt, oftast upplänken. Går det ner blir routern FAULT och lämnar ifrån sig adressen. Utan bevakning stannar gatewayen kvar hos en router som inte längre når ut.

Nätlabb startar `keepalived` i routerns namnrymd, bara med VRRP-delen och utan skript, syslog eller mejl. Konfiguration, pid-filer och logg ligger i `/run/natlabb/vrrp/<nod>/`, och datorns egen keepalived rörs inte. Ändras bara VRRP-inställningarna startas keepalived om, inte routern.

I inspektorn lägger du till adresser under **Redundant gateway (VRRP)**, och **VRRP-status** visar MASTER, BACKUP eller FAULT och de sista loggraderna. Ritningen visar inte vem som är MASTER. Vägspårning och felsökning skickar paket till den virtuella adressen till den MASTER som ritningen (eller det byggda nätet) ger. Med `natlabb mcp` sätts adresserna med `set_device` och `vrrp`, en lista med `iface`, `vrid`, `priority`, `address`, `nopreempt`, `advert` och `track`.

Den virtuella adressen får vara IPv6 (`fd00:10::254/64`). Då blir instansen VRRPv3, och den länklokala adressen `fe80::200:5eff:fe00:2<vrid>` (samma på alla i gruppen) läggs först, som VRRPv3 kräver. Datorerna anger den vanliga virtuella adressen som **IPv6-gateway**. keepalived lägger adresserna utan grannkontroll (DAD) och annonserar dem direkt vid ett byte. IPv4 och IPv6 är egna instanser (med samma VRRP-id om du vill), så dual stack har två poster. Slå på IPv6 i routrarna och datorerna. Riktigt test i `tests/real_vrrp.rs`.

Mallen **Redundant gateway** har två Linux-routrar med NAT mot en uppströmsrouter. Stäng av `eth0` på r1 (`ip link set eth0 down`) medan pc1 pingar 203.0.113.10. För att bryta upplänken stänger du i stället av `eth0` på isp, som när en kabel dras ur. Stänger du av `eth1` på r1 själv tar Linux bort standardrutten där, och den måste läggas tillbaka för hand (`ip route add default via 100.64.1.1`) eller genom att bygga om nätet. Routrarna delar inte sina NAT-tabeller, så TCP-förbindelser som redan är öppna bryts vid bytet.

## Redundant gateway (HSRP)

HSRP fungerar som på Cisco: routrarna i en grupp väljer en **Active** och en **Standby**, och den aktiva svarar för den virtuella adressen med en virtuell MAC-adress (`0000.0c07.acXX` i version 1, `0000.0c9f.fXXX` i version 2). FRR och keepalived har inget HSRP, så Nätlabb kör en egen liten tjänst (`natlabb hsrp-vakt`) i routerns namnrymd. Den talar HSRP version 1 och 2 för IPv4 med vanliga UDP-uttag (port 1985, 224.0.0.2 respektive 224.0.0.102) och tillstånden i RFC 2281. Den virtuella MAC-adressen sitter på ett macvlan-gränssnitt (`hsrp0`, `hsrp1` ...) som bygget skapar. Det är nere tills routern blir Active, och då lägger tjänsten dit adressen och kärnan annonserar den.

Varje grupp har ett gränssnitt (även `eth0.10`), ett gruppnummer, en version, en virtuell adress med prefix, prioritet (0-255, 100 om inget sägs), **preempt** (med valfritt dröjsmål), hello- och holdtid (3 och 10 s), ett lösenord i klartext (`cisco` om inget sägs) och gränssnitt att bevaka. När ett bevakat gränssnitt går ner sänks prioriteten. Den andra routern behöver preempt för att då ta över. Flera grupper på samma gränssnitt ger lastdelning. VRRP och HSRP går inte att köra på samma gränssnitt.

Grupperna sätts i inspektorn under **Redundant gateway (HSRP)**, med `standby`-kommandona i kommandoraden, vid import av Cisco-konfigurationer eller med `set_device` och `hsrp` i `natlabb mcp`. **HSRP-status** visar tillstånd, prioritet just nu och virtuell MAC. Feltest kan stoppa tjänsten (den lämnar över direkt) eller krascha den (standby väntar ut holdtiden). Mallen `hsrp` har två NAT-routrar och två datorer. Riktigt test i `tests/real_hsrp.rs` (kräver kärnmodulen `macvlan`).

Tjänsten öppnar uttagen som root, byter sedan till `nobody` och behåller bara rätten att ändra nät (CAP_NET_ADMIN). Konfiguration, läge och logg ligger i `/run/natlabb/hsrp/<nod>/`.

**Gränser:**

- Bara IPv4, och bara klartextlösenord (ingen MD5). HSRP-lösenordet skyddar mot felkonfiguration, inte mot en angripare.
- Den virtuella adressen ska anges. Tillståndet Learn (att lära adressen från den aktiva) används inte.
- Version 2 har inte testats mot riktig Cisco-utrustning.
- IP-trafik till den virtuella MAC-adressen skickas in på det riktiga gränssnittet (`tc`), så att access-listor, brandväggens zoner och policyregler gäller som vanligt. ARP för den virtuella adressen kommer in på `hsrp0`.
- Ritningen visar inte vem som är Active, precis som för VRRP: titta i inspektorn.

## QoS

Ett gränssnitt på en router, dator, värd eller tjänst kan ha **QoS** för det som skickas ut genom det (under gränssnittet i inspektorn). Varje klass har:

- **Garanterat** och **Högst**: bandbredd i kbit/s.
- **Prioritet** 0-7: 0 går först när klasserna delar på det som blir över.
- **Villkor**: DSCP, protokoll (TCP, UDP, ICMP), port (käll- eller målport) och käll- eller måladress. Något av villkoren ska stämma, och den första klassen i listan som passar väljs.
- **Märk DSCP**: sätter värdet på matchande IPv4-trafik.

En klass utan villkor är standardklassen. Finns ingen får övrig trafik lägst prioritet. Prioritet märks bara där det bildas kö: har kabeln en bandbredd (se ovan) används den, annars anger du **Hastighet** på gränssnittet.

Köerna byggs med HTB och `fq_codel`, och `flower`-filter väljer klass. Har kabeln fördröjning eller förlust läggs `netem` under varje klass i stället för `fq_codel`. Ändrar du klasserna byts bara köerna; varken kabeln eller enheten byggs om. Liveinfon visar byte och tappade paket per klass, liksom `sudo natlabb qos LAB.json`. En AI-klient sätter samma sak med `natlabb_edit` och `set_interface` (`qos`). QoS byggs inte på gränssnitt i ett bond eller på switchportar.

Mallen **QoS: telefoni före nedladdning** (`natlabb template qos`) visar skillnaden.

## PPPoE (uppringning mot en leverantör)

En router kan spela internetleverantör och en annan kunden som ringer upp, precis som med fiber eller DSL. Det kräver paketen `ppp` och `pppoe` (rp-pppoe) och kärnans modul `pppoe`.

- **Leverantören** (**Tar emot** under **PPPoE** i inspektorn) får ett gränssnitt mot kunderna, routerns adress i sessionerna (`10.64.0.1`), en adresspool (`10.64.0.100`, 50 adresser) och konton med namn, lösenord och eventuellt en fast adress utanför poolen. Inloggningen är CHAP. `pppoe-server` startas i nodens namnrymd.
- **Kunden** (**Ringer upp**) får ett WAN-gränssnitt utan egen adress, användarnamn och lösenord. `pppd` ringer upp med kärnans PPPoE-modul och ger `ppp0` adressen, standardrutten och MTU 1492. Trafiken från LAN:et maskeras ut genom `ppp0` (går att stänga av) och TCP:s MSS kläms till 1452. Försvinner länken ringer `pppd` upp igen av sig själv.

Ta inte med någon standardgateway på kunden. Lösenord tomma i ritningen blir `natlabb`, och de får inte börja med `@` eller innehålla citattecken eller bakstreck. De står bara i `/run/natlabb/pppoe/<nod>/` (filer med rättigheterna 0600), aldrig på `pppd`:s kommandorad, och visas inte i förhandsgranskningen, loggen eller rapporten.

`pppd` läser alltid `/etc/ppp` (där datorns egna skript startar om tjänster) och skriver pid-filer i `/run`. Nätlabb kör därför programmen i en egen mountnamnrymd, där `/etc/ppp` är nodens egen katalog och `/run` ett eget tmpfs, så att datorns filer och PPPoE-anslutning inte berörs.

**PPPoE-status** visar läget (ansluten, kopplar upp, inloggningen nekades), adressen, upptiden och loggen, och hos leverantören sessionerna. Med `natlabb mcp` sätts det med `set_device` och `pppoe` respektive `pppoe_server`.

Vägspårningen och paketflödet följer sessionen och säger varför den inte kommer upp (fel lösenord, okänt konto, ingen leverantör). Mallen **PPPoE mot en leverantör** (`natlabb template pppoe`) visar det.

Gränser: bara IPv4, ett gränssnitt per sida, och NAT på `ppp0` går inte att kombinera med brandväggszonerna. Riktigt test i `tests/real_pppoe.rs`.

## Routingstabell, ARP och MAC-tabell

Inspektorn för routrar och datorer visar **Routingtabell** och **ARP-tabell**. Routingtabellen har mål, nästa hopp, gränssnitt och källa: ansluten, statisk eller dynamisk. Innan nätet är byggt visas tabellen som ritningen ger, "enligt ritningen".

Inspektorn för en switch visar **MAC-tabellen**: MAC-adress, VLAN, port, typ (dynamisk, statisk eller lokal) och ålder. Du kan filtrera på VLAN, port eller MAC. Tryck **Uppdatera**, eller låt tabellen uppdateras av sig själv. En adress som har bytt port markeras. Fungerar för Linux-bryggor och Open vSwitch.

I terminalen: `sudo natlabb mac FIL SWITCH` och `natlabb routes FIL ENHET`. Som root visar `routes` den riktiga tabellen om nätet är byggt.

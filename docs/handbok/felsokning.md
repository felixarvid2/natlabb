# Testa och felsöka

## Se vad som händer

**Logg.** Varje riktigt kommando visas i fliken Logg. Här ser du vad en dragen kabel blev i Linux, till exempel `ip netns add`, `ip link add … type veth` och `ovs-vsctl add-port … tag=110`.

**Konsol.** Högerklicka på en enhet och välj **Konsol** för att köra kommandon i enhetens namnrymd, till exempel `ping` eller `ip route`. Dubbelklick på en enhet öppnar också konsolen.

**Öppna terminal** startar en riktig terminal i namnrymden.

**Pinga härifrån** testar anslutningen från enheten.

**Fångst.** Högerklicka på en kabel och välj **Fånga trafik**. Det startar tcpdump. Paketen visas i fliken Fångst, med färger för ICMP, ARP och VXLAN.

**Statusprickar.** Vid varje kabelände sitter en prick, som i Packet Tracer. Grön betyder att gränssnittet är uppe, röd att det är nere och grå att nätet inte är byggt. En kabel är grön när båda ändarna är uppe och lyser gult när trafik går.

## Nätverksöversikt

Välj **Visa → Nätverksöversikt**. Fönstret visar nätet i siffror:

- Antal enheter, kablar, routrar, switchar, VM:ar, namnrymder, nät och VLAN, och antal enheter per typ.
- En tabell över näten med subnät, VLAN, gateway och medlemmar, och en över VLAN.
- Vilka gränssnitt som är uppe och vilka som är nere.
- En lista över problem. Klicka på ett problem för att markera enheten på ritningen.
- För en startad VM visas processorns och minnets användning.
- För ett byggt nät kan du välja gränssnitt och se trafikgrafer: mottaget och skickat per sekund.

**Placera automatiskt** (Redigera → **Ordna automatiskt**, Ctrl+Shift+L) ordnar ritningen. Ctrl+Z ångrar.

Ett nät kan visas som en färgad grupp på ritningen. IP-adresser kan visas som etiketter vid kabeländarna, och du slår av och på dem. Prickarna vid gränssnitten är gröna när de är uppe, röda när de är nere och grå när nätet inte är byggt.

Välj tema: **Mörkt**, **Ljust** eller **Hög kontrast**. Enhetstyperna har tydligt olika färger.

Bilden exporteras med **Arkiv → Exportera bild (SVG/PNG)…**.

## Paketflöde

Välj **Nät → Visa paketets väg (animering)…**, eller högerklicka på en enhet och välj **Animera en ping härifrån…**. Välj **Från** och **Till** och tryck på **Simulera ping**. Paketet rör sig längs kablarna, ett steg i taget:

- ARP-förfrågan och ARP-svar.
- Ethernet-ramar med MAC-adresser.
- Switchens MAC-inlärning: när adressen är okänd skickas ramen till alla portar (flooding), annars bara till rätt port.
- VLAN-taggar på trunkar.
- Routing: TTL minskar och MAC-adresserna skrivs om.
- NAT: källadressen byts mot WAN-adressen ut genom en Linux-router, och en vidarebefordrad port (DNAT) skrivs om till den interna adressen.
- Brandvägg: regeln eller zonen i `forward`-kedjan som släpper igenom eller stoppar paketet.
- VXLAN-inkapsling.
- ICMP Echo Request och Echo Reply.
- Var paketet stannar, om det gör det, och varför.

Använd **Spela** och **Pausa**, **Framåt**, **Bakåt** och **Till början**, och välj hastighet. Klicka på ett steg för att se dess rubrikfält, ungefär som i Wireshark: Ethernet, 802.1Q, ARP, IPv4, ICMP och VXLAN. Steg på lager 2 och lager 3 har olika färger.

**Observera riktig ping** skickar en riktig ping i det byggda nätet och fångar den med tcpdump på varje kabel. Resultatet visas på samma sätt. En banderoll säger **PEDAGOGISK SIMULERING** (det är en simulering) eller **OBSERVERAT** (det är riktig trafik).

## Labbtester

Skriv vad som ska gälla i labbet och prova allt på en gång: "pc1 ska nå webben på port 443", "gästnätet ska INTE nå servern", "trafiken ska gå genom r2". Fönstret **Labbtester** öppnas från menyn eller med Ctrl+K. Där lägger du till, ändrar, stänger av och kör tester, ett i taget eller alla. **Föreslå tester** ger förslag som beskriver hur nätet är nu (dator till gateway och tjänster, det som access-listor och brandvägg stoppar, routinggrannar), och du kryssar i vilka som ska läggas till. Med **Kör efter varje bygge** (avstängt från början) körs testerna några sekunder efter att ett bygge lyckats.

Testerna har samma slag av mål som [uppdragen](academy.md#egna-uppdrag-och-prov): når och når inte (ping, TCP- eller UDP-port), namn, väg, grannar, tjänst, rutt, adress, VLAN, DHCP-lån och HTTPS. De sparas i labbfilen (högst 200) och påverkar aldrig bygget. Byter en enhet namn följer testerna med. Tas en enhet bort står testet kvar och går inte att prova.

Varje test provas mot ritningen och, när nätet är byggt, mot det byggda nätet. Utfallet är **godkänt**, **underkänt** (med en förklaring) eller **gick inte att prova**. Ritningen och nätet redovisas var för sig när något inte stämmer, eftersom skillnaden ofta är felet. Ett underkänt test provas en gång till efter tre sekunder. "Når inte" blir bara godkänt om båda ändarna finns, har sina adresser och har kortet uppe, och om kommandot gick att köra. Annars är det "gick inte att prova". Programmet visar också vad som **gick sönder sedan sist** och vad som **fungerar igen**. Senaste utfallet sparas i Nätlabbs tillståndskatalog, inte i labbfilen, och kommer med i [labbrapporten](#labbrapport). Ett underkänt test med avsändare och mål har knappen **Visa vägen**.

I ett skript:

```sh
sudo natlabb apply labb.json --yes &&
sudo natlabb test labb.json --junit resultat.xml
```

`natlabb test FIL [--ritning] [--json] [--junit UTFIL] [--bara NAMN]`. Utgångskoden är 0 när allt är godkänt, 1 när något är underkänt och 2 när något inte gick att prova (till exempel att nätet inte är byggt) eller vid fel. `--ritning` provar bara mot ritningen och behöver inte sudo. `--bara` tar ett nummer, ett namn eller en del av texten. Kör du som en annan användare än den som kör programmet sparas "sedan sist" för sig.

I det byggda nätet läses eller mäts det som verkligen gäller, och texten vid testet säger vad som mättes:

| Test | Det byggda nätet |
|---|---|
| Adress | `ip -j addr` i enhetens namnrymd, också adresser som kommit av DHCP |
| VLAN och trunk | `bridge vlan` eller `ovs-vsctl` för porten, också VLAN som delats ut vid 802.1X. Frågar testet om en dator läses porten i switchen i andra änden |
| Rutt | `ip -j route show` i enheten, i rätt VRF, med nästa hopp och protokoll (OSPF, BGP, statisk). Bara rutten med lägst metrik räknas |
| UDP-port | DNS (53) och NTP (123) får tjänstens egen fråga och ska svara. För andra portar skickas ett märkt datagram från källans namnrymd, och en tillfällig nftables-räknare i målet (som alltid tas bort) visar att det kom fram förbi brandväggen. För syslog (514) letas raden upp i serverns logg. ICMP port unreachable betyder att porten är stängd |

Kan det inte avgöras blir utfallet "gick inte att prova" med skälet, aldrig godkänt. För SNMP, RADIUS, WireGuard och andra UDP-tjänster mäts alltså bara att datagrammet kom fram och att något lyssnar, inte att tjänsten svarar. Proven är enstaka datagram till den port testet nämner, ingen portskanning.

"Når inte" på en port är bara godkänt när en tjänst i labbet lyssnar på porten och anslutningen ändå inte kom fram. Kör tjänsten inte, eller ligger målet utanför labbet, blir det "gick inte att prova", eftersom tystnaden då inte säger något om vad som spärras.

Gränser: Kommandon går inte att köra inne i en VM, en Azure-VM eller ett befintligt gränssnitt, så tester därifrån provas bara mot ritningen och säger det. För ett labb på flera datorer provas nätet i programmets fönster, inte med `natlabb test`. Exporten till containerlab och Ansible tar inte med testerna.

En AI-klient kör testerna med `natlabb_test` och lägger till och ändrar dem med `natlabb_edit` (`set_test`, `remove_test`), med samma godkännande som andra ändringar.

## Felsök nätet

Välj **Nät → Felsök nätet…**, eller högerklicka på en enhet och välj **Följ vägen härifrån…**.

1. Välj **Från** och **Till**. Det kan vara en enhet eller en IP-adress.
2. **Följ vägen** markerar vägen på ritningen med gröna, numrerade hopp. Stannar paketet någonstans markeras det i rött, med orsaken. Vägen följer NAT: källadressen blir WAN-adressen ut genom en Linux-router, och en vidarebefordrad port skrivs om (DNAT) till den interna adressen.
3. **Sök fel i hela nätet** letar efter vanliga fel: saknad adress, saknad route, fel default gateway, gränssnitt som är nere, fel nätmask, VLAN- och trunkproblem, att vidarebefordran av routern är av, saknad returroute, brandväggsregler, en port som port security har stängt av (med den främmande MAC-adressen) och att nätet inte är byggt.

Varje fynd märks **VERIFIERAT** eller **HYPOTES**, och visar underlaget och ett förslag på åtgärd. Fyndet pekar också på en port som inte vidarebefordras och på standardbrandväggens nej till direkt trafik från WAN. Brandväggens zoner och regler känner Nätlabb till, så vägen visar vilken regel eller zon som släpper igenom eller stoppar paketet och fyndet är verifierat. En fri `nft`-text går inte att tolka, så den är alltid en hypotes. **Tillämpa…** visar ändringen och frågar först.

**Läs av det byggda nätet** jämför ritningen med det som finns i datorns kärna just nu. **Kopiera rapporten** lägger texten på urklipp, så du kan klistra in den i en AI.

I terminalen: `natlabb trace FIL FRÅN TILL [--live]` och `natlabb troubleshoot FIL [--live]`. Kommandona ändrar ingenting.

## Vad händer om?

**Nät → Vad händer om?…**, eller högerklicka på en enhet eller kabel, visar utan att bygga vad som slutar fungera om kablar, enheter eller VLAN-gränssnitt försvinner: vilka par och tjänster som inte längre når varandra, vilka som byter väg (före och efter), vilka labbtester som går sönder och vad som inte räknas med. Det tappade märks på ritytan. **Hitta svaga punkter** går igenom varje kabel och enhet och listar de enda felpunkterna.

Vägspårningen räknar om VRRP-master och OSPF-, IS-IS-, RIP- och BGP-rutter. Den räknar inte med hur lång tid omställningen tar, vilka portar spanning tree spärrar, hälsokontrollen mot en leverantör, SD-WAN-agentens mätningar eller multicast, och säger det i resultatet.

```
natlabb vad-hander-om lab.json --utan r1
natlabb vad-hander-om lab.json --utan "r1 eth0" --utan sw1-sw2
natlabb vad-hander-om lab.json --svaga-punkter --json
```

`natlabb report lab.json --adressplan --svaga-punkter` tar med båda i rapporten. AI:n har verktyget `natlabb_what_if`.

## Feltest

**Nät, Feltest** (eller högerklick på en kabel, switch eller router) provar vad som händer när något går sönder i det **byggda** nätet. Välj ett eller flera fel, vilka enheter som ska nå varandra och hur länge felet ska vara kvar. Nätlabb pingar var tjugondels sekund åt båda hållen före, under och efter felet och visar en tidslinje per riktning: grönt när paketen kom fram, rött när de tappades, med streck för felet och återställningen. Under den står hur länge det dröjde till första förlusten, hur långt avbrottet var, hur många paket som försvann eller kom dubbelt, om trafiken gick igen medan felet var kvar, om det blev ett nytt avbrott när felet togs bort och, när det går att avgöra ur ritningen, vad som tog över (RSTP eller STP, bond, MLAG, VRRP, OSPF, BGP, RIP) eller att det inte finns någon annan väg. För spanning tree läses portarna av före och under felet, så att förklaringen säger vilken port på vilken switch som gick från spärrad till att skicka vidare.

Fel som går att prova:

- **Dra ur en kabel** (en eller flera). Helst stängs switchens port; en ände i en router eller dator förlorar sina statiska rutter när den stängs, och de läggs tillbaka efteråt.
- **Stäng av en switch** (alla portar och bryggan) eller **en router** (alla gränssnitt).
- **Stoppa en tjänst.** Utöver ping provas tjänsten med en ny TCP-anslutning (för DNS en fråga över UDP) var tiondels sekund och visas på en egen rad, så en stoppad webbserver syns även när nätet är helt. Det går att prova en tjänst också vid andra fel (kryssruta i fönstret, `--tjanst srv:nginx`). Webbserver, lastbalanserare, databas, proxy, e-post, katalog, filserver och DNS kan provas; övriga (VPN, NTP, SNMP, syslog, IDS, RADIUS) har bara ping, och DHCP-servern går inte att välja som fel.
- **Krascha eller stoppa keepalived och routingdemoner** (OSPF, BGP, RIP). En krasch (SIGKILL) ger ingen avskedshälsning: grannarna måste själva märka att den är borta. keepalived kraschar som förval, och då ligger de virtuella adresserna kvar på routern tills keepalived startas om, så trafiken behöver inte märka något även om en annan router tar över. Stoppa (`stoppa r1:vrrp`, `tjanst r1:ospfd`) stänger ner snällt.

```sh
sudo natlabb faulttest lab.json                                   # lista felen
sudo natlabb faulttest lab.json --fel "kabel sw1:eth1" --mellan pc1,pc2 [--sekunder N] [--json]
sudo natlabb faulttest lab.json --fel "router r1" --mellan pc1,srv --spara före --rapport
sudo natlabb faulttest lab.json --fel "krascha r1:ospfd" --mellan pc1,srv --tjanst srv:nginx
```

Felet **återställs alltid**: en vakt som körs som root i en egen session tar bort felet när feltiden gått ut, även om programmet, hjälpprocessen eller terminalen dödas. Avbryts testet (knappen, stängt fönster, Ctrl+C) återställs det direkt. Bara det labbet har byggt rörs, och det går bara att köra ett feltest åt gången. Når motsatt riktning inte fram ens före felet (till exempel bakom NAT) mäts bara den ena.

Resultat kan sparas med ett namn bredvid labbfilen (`lab.feltest.json`), jämföras med varandra och tas med i [labbrapporten](#labbrapport). AI:n har verktyget `natlabb_faulttest`, som kräver samma godkännande som ett bygge.

Tiderna har en upplösning på ungefär 0,05 s och räknas från att Nätlabb börjar införa felet. Ett ping prövar både vägen dit och tillbaka, så "riktningen" är vem som skickar.

## Inspelning och uppspelning

Spela in vad som händer i ett byggt labb och spola sedan fram och tillbaka. Tryck på **Spela in** (verktygsfältet, menyn **Nät** eller Ctrl+K), gör vad du vill (dra ur en kabel, ändra routing, kör trafik) och tryck på **Stoppa**. Med **Bokmärke** sätter du en egen text på tidslinjen medan inspelningen pågår.

**Inspelningar och uppspelning** (menyn **Nät**) visar labbets inspelningar. I uppspelningen drar du i tidslinjen, spelar i 1x, 4x eller 16x och hoppar mellan händelser: länk ner och upp, granne tappad och tillbaka, rutt ändrad, enhet nere, bygge, larm och bokmärken. Ritytan visar kablarnas färg och trafik som de var, och panelen till höger visar den markerade enhetens gränssnitt, grannar, rutter och trafik. Inget kan ändras eller byggas i uppspelningen; **Lämna uppspelningen** går tillbaka till den riktiga ritningen, som den var.

Inspelaren använder samma avläsning som ritytan (länkar och räknare varje sekund) och en full avläsning som vid ögonblicksbilder ungefär var tredje sekund, glesare i stora labb. Kortare avbrott än så kan därför synas på länken men inte på grannar och rutter.

```
sudo natlabb spela-in labb.json --sekunder 120
natlabb inspelning lista labb.json
natlabb inspelning visa labb.json.inspelning/2026-12-27_101500.natrec --tid 42 --json
natlabb report labb.json --inspelning 2026-12-27_101500
```

AI-assistenten har `natlabb_recording_list`, `natlabb_recording_show`, `natlabb_recording_start` och `natlabb_recording_stop`.

Filerna ligger i `<labbfilen>.inspelning/` (katalogen 0700, filerna 0600, labbfilens ägare vid sudo). Lösenord och nycklar tas bort innan något skrivs, med samma lista som för AI-assistenten. En inspelning stannar efter 2 timmar eller 50 MB. En avkortad fil går att spela upp fram till felet.

Gränser: MAC-tabeller, Open vSwitch-flöden och räknare i brandväggen spelas inte in. Ritningens namn på enheterna kopplar ihop läget, så byter man namn på en enhet mitt i en inspelning syns den som borta tills nätet är byggt igen. Delade labb spelas in med en full avläsning, men utan de andra datorernas trafik. Riktigt test i `tests/real_inspelning.rs`.

## Wireshark

Högerklicka på en kabel och välj **Öppna i Wireshark vid …** eller **Fånga till PCAP-fil vid …**. Det finns också knappar för varje gränssnitt i inspektorn.

Wireshark körs som din användare. Paketen kommer från tcpdump, som hjälpprocessen kör som root, genom en FIFO. Wireshark behöver alltså inte köras som root.

Fångstfilter kontrolleras innan start, och bara BPF-uttryck godkänns. Visningsfilter är filter i Wireshark. Exempel: `icmp`, `arp`, `port 67 or port 68` (DHCP) och `vlan`.

Saknas Wireshark visar programmet en dialog som kan installera det (paketet `wireshark`). Fliken Fångst i Nätlabb fungerar utan Wireshark.

## Trafikgenerator

**Trafik** (i menyn under **Mät hastighet**, eller Ctrl+K) får ett byggt labb att bete sig som ett nät med folk i: webbhämtningar, samtal, video, nedladdningar, DNS-frågor och säkerhetskopiering samtidigt. Det är ett mät- och undervisningsverktyg, inte ett belastningsverktyg: bara vanliga TCP- och UDP-uttag, mål väljs bland ritningens enheter (aldrig en fri adress), högst 24 strömmar, 200 Mbit/s per ström och 500 Mbit/s sammanlagt.

- **Profil** (Kontor, Skola, Hemma, Eget) och **intensitet** (låg, normal, hög) väljer själva källor och mål i ritningen. Strömmarna sparas i labbfilen och går att ändra.
- **Slag:** *webb* (korta HTTP-hämtningar, mot enhetens webbtjänst om den har en), *samtal* (UDP åt båda hållen, 20 ms-paket, G.711, DSCP EF), *video* (UDP eller TCP, AF41), *nedladdning* och *säkerhetskopia* (lång TCP, säkerhetskopian CS1), *DNS* (frågor till labbets DNS-server) och *eget* (protokoll, port, takt, paketstorlek, DSCP).
- **Mätvärden** per ström varje sekund: takt, svarstid (median och 95:e percentilen), förlust, jitter (RFC 3550) och för samtal R-värde och MOS. Dessa två är en **uppskattning** med en förenklad E-modell. Svarstiden mäts tur och retur.
- **Jämför** sparar mätningen. Nästa mätning visar den gamla bredvid, så att du ser vad en ändring av QoS, kabeln eller rutterna gör.

Portarna är 47020-47024 (och 47030 för egna strömmar); en brandvägg i ritningen öppnas inte åt dig. Varje enhet som skickar eller tar emot får en process (`natlabb trafik-klient`, `natlabb trafik-svar`) i sin namnrymd som körs som användaren nobody, slutar efter tiden och försvinner när nätet rivs eller programmet stängs. Containrar går att skicka från och till; virtuella maskiner kan bara ta emot webb och DNS.

På kommandoraden: `sudo natlabb trafik labb.json --profil kontor --tid 30 [--intensitet hog] [--json]`. En AI-klient använder `natlabb_traffic_start`, `natlabb_traffic_status` och `natlabb_traffic_stop`, och flödesanalysens `natlabb_flows`. Mallen **Trafik: kontor över en smal WAN-länk** (`natlabb template trafik`) har två kontor med 2 Mbit/s emellan och QoS på routrarna: ta bort QoS och jämför samtalets MOS. `tests/real_trafik.rs` provar det på riktigt.

## Hastighetstest mellan två enheter

Högerklicka på en dator, router, värd eller tjänst och välj **Mät hastighet härifrån…** (eller **Nät → Mät hastighet…**). Nätet måste vara byggt och `iperf3` (3.12 eller nyare) installerat.

- Välj mål, TCP eller UDP (med målhastighet), riktning (framåt, bakåt eller båda, en i taget), 1-16 strömmar och 3-60 sekunder.
- Målet får en engångsserver (`iperf3 -s -1`) på port 47011 i sin namnrymd, och källan kör klienten. Servern stoppas alltid, också när du avbryter.
- Samtidigt pingas målet, så att fördröjningen utan last kan jämföras med den under last.
- Resultatet visar en graf över bandbredden per sekund, snittet, omsändningar (TCP) eller jitter och förlust (UDP), och den smalaste bandbreddsgränsen som kablarna på vägen har enligt ritningen.
- Stoppar en brandvägg i ritningen port 47011 (TCP, och för UDP även UDP) säger testet det. Brandväggen ändras inte.

I terminalen:

```sh
sudo natlabb speedtest LAB.json --fran pc1 --till pc2 [--udp --mbit 20] [--riktning fram|bak|bada] [--strommar 4] [--tid 10] [--json]
```

En AI-klient har verktyget `natlabb_speedtest`.

## Labbrapport

**Arkiv → Exportera rapport…** eller `natlabb report lab.json --ut rapport.html` skriver en fristående HTML-fil om nätet: ritningen, enheterna, adressplanen, VLAN, rutter, NAT och tunnlar, DHCP, brandväggsregler, tjänster och resultatet av kontrollen och felsökningen (på ritningen, inte på ett byggt nät). Öppna filen i webbläsaren och skriv ut till PDF. Den har inga skript och hämtar inget utifrån.

Lösenord och nycklar tas inte med. Rapporten visar bara uttryckligen valda fält; anteckningar, egna webbsidor, SQL, QEMU-argument, containerkommandon och IDS-mönster utelämnas, och nft-regler rensas på kommentarer och texter. Lägg ändå inte hemligheter i namn på enheter eller i adressfält, och titta igenom rapporten innan du delar den.

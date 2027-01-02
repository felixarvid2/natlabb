# Nätlabb

[Read in English](README.en.md)

Nätlabb är ett skrivbordsprogram i Rust (egui) för Linux. Man ritar ett nät, ungefär som i Cisco Packet Tracer, men det som ritas byggs på riktigt i Linux-kärnan. Datorer och routrar är nätverksnamnrymder (network namespaces), kablar är veth-par, switchar är Linux-bryggor eller Open vSwitch, och VXLAN-tunnlar och TAP-gränssnitt för riktiga virtuella maskiner finns också. Programmet är gjort för laborationerna 01A, 01B och 02A och för Nordvik-projektet (M-1 till M-3).

![Labb 02A i Nätlabb med två värdar, två datorer och en VXLAN-tunnel](docs/skarmbild.png)

Bilden visar labb 02A före bygget. Den streckade lila linjen visar VXLAN-tunneln mellan värdarna. När nätet är byggt blir kablarna gröna om båda ändarna är uppe. En kabel lyser gult när trafik går över den.

## Kom igång

Ladda ner `natlabb_<version>_amd64.deb` (vanliga datorer) eller `natlabb_<version>_arm64.deb` (till exempel Raspberry Pi 5) från [Releases](https://github.com/felixarvid2/natlabb/releases/latest) och installera den:

```
sudo apt install ./natlabb_*.deb
```

Paketet drar in det programmet behöver. Open vSwitch, tcpdump, nftables, QEMU, dnsmasq-base och isc-dhcp-client följer med som rekommenderade paket. Wireshark är valfritt och installeras från programmet om du vill ha det. Paketet kräver glibc 2.39, alltså Ubuntu 24.04 eller Debian 13 (trixie) och senare. Sedan finns **Nätlabb** i programmenyn, eller kör `natlabb` i en terminal.

I [välkomstfönstret](docs/valkommen.png) kan du starta en femminutersguide, öppna en färdig labb eller börja med en tom ritning. Fäll ut **Kontroll av datorn** för att se vilka verktyg som saknas och installera dem. Du kan öppna fönstret igen under **Hjälp → Välkommen och guide**.

Programmet söker efter nya versioner när det startar, högst en gång per dygn. Finns en ny version visas en rad överst med knappen **Uppdatera**, som laddar ner paketet, kontrollerar summan och installerar det. Under Hjälp finns **Sök efter uppdateringar** och en ruta för att stänga av den automatiska kontrollen. På kommandoraden: `natlabb update --check`, eller `sudo natlabb update` för att installera.

Knapparna för att installera program och uppdatera Nätlabb använder `apt`. På andra system visar de i stället vad du ska installera själv.

På [LFS-systemet med AI-agent](https://github.com/felixarvid2/LFS) installerar du Nätlabb med `sudo lpkg install natlabb`.

### Bygga från källkod

Installera Rust med [rustup](https://rustup.rs) och de paket som behövs:

```
sudo apt install iproute2 openvswitch-switch tcpdump nftables curl ca-certificates
```

```
cargo build --release
./target/release/natlabb
```

Debianpaketet byggs med `sh packaging/build-deb.sh` och hamnar i `target/debian/`, med en `.sha256` bredvid.

Du kan rita som vanlig användare. För att bygga nätet i Linux behöver hjälpprogrammet root. Välj **pkexec**, **sudo** eller **root** (om du redan är root) i menyn bredvid **Anslut**. I läget **Bygg direkt** körs väntande ändringar så snart du ansluter. Använd en labbdator eller en virtuell maskin.

Välj **torrkörning** och klicka på **Anslut** om du vill simulera ett bygge. Du kan följa kommandona i fliken **Logg**. Simuleringen sparas bara i minnet och påverkar varken det byggda nätet eller dess bygglogg.

## Rita tillsammans

Flera personer kan rita i samma ritning samtidigt, var och en från sin dator. Alla ser varandras ändringar, markeringar och muspekare med namn och färg.

1. Värden väljer **Arkiv, Dela ritningen…** och skriver sitt namn.
2. Gästen väljer **Arkiv, Anslut till en delad ritning…**, skriver värddatorn (`användare@dator`, eller ett `Host` ur `~/.ssh/config`) och sitt namn. Båda finns också i kommandopaletten (Ctrl+K).
3. Värden får frågan och väljer **Får rita**, **Bara titta** eller **Neka**. Rollen går att byta och gästen att koppla bort när som helst i rutan **Delad ritning**, där det också syns vad var och en har markerat (**Gå till**).

Ingen nätverksport öppnas. Värden lyssnar bara på ett Unix-uttag i sin körkatalog (katalogen 0700, uttaget 0600, motpartens användare kontrolleras), och gästen kommer in genom sin egen `ssh`, som på värddatorn kör `natlabb samtid-bro`. Nyckeln måste gå att använda utan att något frågas och värdnyckeln vara godkänd; Nätlabb sparar inga lösenord. `natlabb samtid lista` på värddatorn visar vilka som är med.

**Gästen har då ett konto på värddatorn**, samma användare som värden (andra konton stöds inte). Med ett vanligt skal kan gästen göra allt som värdens användare kan, vad Nätlabb än säger om roller. Lås därför gästens nyckel till bara delningen, i värdens `~/.ssh/authorized_keys`:

```
command="natlabb samtid-bro",restrict ssh-ed25519 AAAA... gunnar
```

Bara värden kan bygga, riva, köra kommandon, öppna konsoler, spela in och spara filen. En gäst kan trycka **Föreslå bygge**. Medan ritningen delas är **Bygg direkt** avstängt, och förhandsgranskningen visas alltid när gäster har ändrat något. Allt som gästen ändrar kontrolleras mot en lista över tillåtna fält. Det här nekas (hela ändringen backas med ett meddelande):

- att lägga till, ändra eller ta bort containrar, Kubernetes, Azure- och AWS-maskiner, befintliga nätverkskort och enheter i datorns egen namnrymd, och kablar till dem (de går bara att flytta), och inställningarna i virtuella maskiner,
- egna nft-regler, SQL, mappar för sparade filer, egna IDS-regler, nätverksstart (PXE), VXLAN på switchar och "värden är datorn själv",
- ritningens namn och anteckningar, datorer i delade labb och kluster,
- listor som blir orimligt långa (över 1 000 poster, 16 tjänster på en enhet eller 64 konton i en tjänst),
- namn på värddatorns egna nätverksgränssnitt, sökvägar, radbrytningar, citattecken, semikolon och klammerparenteser i inställningar.

**Det som når värdens riktiga nät är låst.** Nätlabb räknar ut vilka enheter och kablar som sitter i samma lager 2-nät som ett befintligt nätverkskort, en Azure-maskin, värden själv, en befintlig container, en virtuell maskin med egna QEMU-argument, en switchtunnel eller en VXLAN-tunnel till en adress utanför ritningen. Switchar, bryggade gränssnitt, VXLAN och EVPN med samma VNI, och allt trådlöst följs, och VLAN räknas inte som en gräns. Gästen får bara flytta det som sitter där, varken ändra eller ta bort det eller koppla något nytt dit. En router i det nätet är låst, men näten på dess andra ben går att ändra. Det som ett DHCP-relä där skickar vidare till är också låst. Varje switch ligger på värddatorn, som tar emot router advertisements, så de får en gäst inte ändra på ett nät med en switch.

Lösenord och nycklar (samma lista som för AI) visas som `[dold]` hos gästen, liksom datorerna i delade labb (ssh-mål och adresser) och Azure- och AWS-uppgifterna. Gästen kan inte kopiera QEMU-kommandon eller libvirt-XML. Ett orört `[dold]` behåller värdens värde; det går inte att flytta till ett annat fält. Har värden en hemlighet inskriven i fri text stryks den där också, även efter att den bytts eller tagits bort. Det gästen själv skriver visas som skrivet, så att det inte går att gissa hemligheter genom att se vad som blir dolt. Blir det fler än 2 000 olika hemligheter under en delning avslutas den. Det gäster ändrat minns Nätlabb tills nätet är byggt som ritningen, även efter att delningen slutat. Så länge visas förhandsgranskningen alltid, AI:n frågar före varje ändring och bygge, och knappar som kör kommandon (omstart av en tjänst, Starta VM, återställning av en port med flera) använder det byggda nätet. Värdens egen AI ändrar annars ritningen som vanligt och alla ser det; en gäst kan inte använda den, och AI-styrningen på gästens dator är avstängd.

Två som ändrar olika fält får båda sina ändringar. Ändrar de samma fält vinner den sista, och den andra får ett meddelande. Tas en enhet bort medan någon annan ändrar den vinner borttagningen. **Ångra** backar bara de egna ändringarna och lämnar det som någon annan ändrat sedan dess. Tappas anslutningen försöker gästen igen och får hela ritningen; det som ritats under avbrottet skickas om där ingen annan ändrat samma sak. Gästens egen ritning läggs undan och kommer tillbaka när gästen lämnar.

Gästen kan bara lägga tillbaka det den själv tagit bort; värden minns upp till 200 borttagna saker per person. En som väntar på att släppas in får vänta i två minuter. Ssh-anslutningen görs utan vidarebefordrad agent och utan tunnlar.

Begränsningar: högst 8 gäster och samma protokollversion (uppdatera Nätlabb hos båda). Gästen ser inte det byggda nätets läge eller trafik. En lista (t.ex. en enhets tjänster eller rutter) räknas som ett värde, så två som ändrar i samma lista samtidigt får den sistas lista. En hemlighet som värden själv skrivit i fri text döljs bara om den är minst 8 tecken. Listan över gästernas obyggda ändringar sparas inte i labbfilen: stängs programmet, eller öppnas filen igen, är den glömd, så bygg eller läs igenom ritningen först. Exporterade skript innehåller gästernas obyggda ändringar. Värddatorns egna nätprogram (NetworkManager, systemd-networkd) kan begära adress på en ny switch. Ett meddelande i en ritning med 500 enheter och 1 000 kablar tar omkring 0,1 sekund för värdens fönster. En egen virtuell maskin, som du själv kopplar till en TAP, räknas inte som en väg ut: har den fler nätverkskort, koppla den först när gästerna slutat. Inte provat mellan två datorer med skärm.

## Språk

Nätlabb finns på svenska och engelska. I fönstret väljer du under **Visa → Språk / Language**: **Som systemet**, **Svenska** eller **English**. **Som systemet** ger engelska om datorn är inställd på ett annat språk än svenska. Första gången programmet startas gäller systemets språk; den som redan har använt Nätlabb behåller svenskan.

Valet sparas i `~/.config/natlabb/language.json`, så att kommandoraden talar samma språk som fönstret. Miljövariabeln `NATLABB_LANG` (`en`, `sv` eller `system`) går före det sparade valet:

```
NATLABB_LANG=en natlabb --help
```

Utan variabel och sparat val är kommandoraden på svenska. Kommandon, flaggor, JSON, exporterade filer och kommentarerna i `show running-config` är desamma på båda språken.

## Skydda labbfilen

Labbfilen är JSON och innehåller labbets lösenord och nycklar. **Arkiv, Skydda med lösenord…**
krypterar hela labbet (Argon2id med 64 MiB och tre varv, XChaCha20-Poly1305, nytt salt och ny
nonce vid varje sparning). Samma val byter lösenordet eller tar bort skyddet. Filen sparas direkt,
och ögonblicksbilderna bredvid får samma skydd. **Glömmer du lösenordet går filen inte att öppna.**

När filen öppnas frågar fönstret om lösenordet. Det finns sedan bara i minnet, tills labbet stängs,
så att Spara fungerar utan ny fråga. Det sparade tillståndet för det byggda nätet krypteras med samma
lösenord, så vid nästa start frågar Nätlabb efter det innan något byggs. En äldre Nätlabb nekar
filen och säger att den är skyddad.

På kommandoraden frågar alla kommandon som läser en labbfil i terminalen, utan eko. Utan terminal:

```bash
natlabb check labb.json --losenordsfil hemligt.txt
pass visa labb | natlabb plan labb.json --losenordsfil -   # stdin, bara första raden
natlabb skydda labb.json                      # skydda, eller byt lösenord
natlabb skydda labb.json -o kopia.json        # en skyddad kopia
natlabb oppna-skydd labb.json                 # ta bort skyddet
natlabb utan-hemligheter labb.json -o ren.json
```

Lösenordet tas aldrig som argument eller ur miljön. `skydda` på en skyddad fil byter lösenord
(`--nytt-losenordsfil` ger det nya). `natlabb mcp` läser inga labbfiler: AI:n arbetar mot det
fönstret har öppnat, och ser aldrig lösenorden.

**Spara utan hemligheter…** (`utan-hemligheter`) skriver en kopia att dela, där alla lösenord och
nycklar är tomma, liksom fri text som kan bära dem (anteckningar, SQL, extra argument till VM och
containrar). Lösenord som står inskrivna i annan fri text stryks, och inklistrade privata nycklar
och certifikat tas bort. Namn på enheter och användare rörs inte. Nätlabb säger vilka enheter som
behöver nya lösenord.

En ny fil med egna lösenord skapas med rättigheten 0600; en befintlig fil behåller sina. Filer
skrivs till en tillfällig fil som sedan byter namn, så att ett avbrott inte förstör labbet.

Skyddet gäller labbfilen, ögonblicksbilderna och det byggda nätets sparade tillstånd. Det gäller
**inte** det byggda nätet (konfigurationen under `/run/natlabb` och processernas argument), byggets
logg, inspelningar (lösenorden är maskade), exporterade skript (`bygg.sh` och `riv.sh` innehåller
lösenorden), uppdragsfiler och inlämningar, eller cloud-init-filerna för virtuella maskiner. De som
innehåller lösenord går bara att läsa för dig, utom det som redan fanns med andra rättigheter.

## Bygga ett nät

Välj en enhet i paletten till vänster och klicka på ritytan för att placera den. Du kan söka efter både enheter och tjänster. Skriv till exempel `nginx` för att hitta **Webbserver**.

Välj **Kabel** och klicka på två enheter för att dra en kabel mellan dem. Ett gränssnitt skapas på varje sida.

Adresser, gateway, VLAN, MTU och andra inställningar ändrar du i högerpanelen, som visar den enhet eller kabel som är vald. Klicka på en tom del av ritytan för att se hela nätets inställningar och länken **Visa översikt**.

Använd **−** och **+** under ritytan för att zooma. **Visa allt** anpassar ritningen till fönstret.

Det finns två lägen. Växla dem i början av verktygsraden:

- **Bygg direkt** (standard). Varje ändring byggs på det riktiga systemet efter en kort paus. Bara det som ändrats byggs om. En ny kabel ger bara den kabelns kommandon.
- **Bygg med knappen**. Redigera fritt. Tryck på **Bygg** (F5) för att bygga allt, eller **Riv** för att ta ner allt.

I läget Bygg direkt tar knappen **Töm** ner nätet och byter till läget Bygg med knappen.

Innan bygget visar **Bygg** först **Granska ändringarna**: vad som skapas, ändras och tas bort, vilka risker det finns och vilka kommandon som körs. Se [Säkra byggen](#säkra-byggen-granska-återställning-och-märken) nedan.

## Se vad som händer

**Logg.** Varje riktigt kommando visas i fliken Logg. Här ser du vad en dragen kabel blev i Linux, till exempel `ip netns add`, `ip link add … type veth` och `ovs-vsctl add-port … tag=110`.

**Konsol.** Högerklicka på en enhet och välj **Konsol** för att köra kommandon i enhetens namnrymd, till exempel `ping` eller `ip route`. Dubbelklick på en enhet öppnar också konsolen.

**Öppna terminal** startar en riktig terminal i namnrymden.

**Pinga härifrån** testar anslutningen från enheten.

**Fångst.** Högerklicka på en kabel och välj **Fånga trafik**. Det startar tcpdump. Paketen visas i fliken Fångst, med färger för ICMP, ARP och VXLAN.

**Statusprickar.** Vid varje kabelände sitter en prick, som i Packet Tracer. Grön betyder att gränssnittet är uppe, röd att det är nere och grå att nätet inte är byggt. En kabel är grön när båda ändarna är uppe och lyser gult när trafik går.

## Kabelegenskaper (netem)

Välj en kabel för att ge den **fördröjning**, **jitter**, **paketförlust** och en **bandbreddsgräns**. Då går det att öva med lastbalanserare, VPN och felsökning på något som liknar en riktig förbindelse. En kabel med egenskaper får en liten etikett på ritytan, och i ett byggt nät visar panelen köerna som de ser ut just nu.

- Värdena gäller **åt båda hållen**: samma kö sätts på kabelns båda ändar. 20 ms fördröjning ger alltså 40 ms tur och retur, och 5 % förlust drabbar varje riktning för sig.
- Ändringar slår igenom utan att kabeln byggs om: bara kön byts (`tc qdisc replace dev X root netem ...`), och tas den bort körs `tc qdisc del`. En misslyckad uppdatering ger tillbaka det gamla värdet.
- Nätlabb lägger aldrig en kö på datorns egna gränssnitt. En kabel till ett **befintligt gränssnitt** får därför inga egenskaper, och en kabel till en **VM** eller **Azure-VM** får dem bara i riktning mot den virtuella maskinen. Kontrollen varnar för båda.
- Kräver kärnmodulen `sch_netem` (på vissa Ubuntu-kärnor i paketet `linux-modules-extra-...`). Saknas den byggs nätet utan egenskaperna och kontrollen varnar.
- **Felsök nätet** och **Paketflöde** följer ritningen och räknar inte med egenskaperna, så 100 % förlust syns bara i riktiga försök (`ping`).

För en AI (MCP) finns åtgärden `set_cable` med `delay_ms`, `jitter_ms`, `loss_percent` och `rate_kbit`; 0 tar bort ett värde.

## QoS

Ett gränssnitt på en router, dator, värd eller tjänst kan ha **QoS** för det som skickas ut genom det (under gränssnittet i inspektorn). Varje klass har:

- **Garanterat** och **Högst**: bandbredd i kbit/s.
- **Prioritet** 0-7: 0 går först när klasserna delar på det som blir över.
- **Villkor**: DSCP, protokoll (TCP, UDP, ICMP), port (käll- eller målport) och käll- eller måladress. Något av villkoren ska stämma, och den första klassen i listan som passar väljs.
- **Märk DSCP**: sätter värdet på matchande IPv4-trafik.

En klass utan villkor är standardklassen. Finns ingen får övrig trafik lägst prioritet. Prioritet märks bara där det bildas kö: har kabeln en bandbredd (se ovan) används den, annars anger du **Hastighet** på gränssnittet.

Köerna byggs med HTB och `fq_codel`, och `flower`-filter väljer klass. Har kabeln fördröjning eller förlust läggs `netem` under varje klass i stället för `fq_codel`. Ändrar du klasserna byts bara köerna; varken kabeln eller enheten byggs om. Liveinfon visar byte och tappade paket per klass, liksom `sudo natlabb qos LAB.json`. En AI-klient sätter samma sak med `natlabb_edit` och `set_interface` (`qos`). QoS byggs inte på gränssnitt i ett bond eller på switchportar.

Mallen **QoS: telefoni före nedladdning** (`natlabb template qos`) visar skillnaden.

## Trafikgenerator

**Trafik** (i menyn under **Mät hastighet**, eller Ctrl+K) får ett byggt labb att bete sig som ett nät med folk i: webbhämtningar, samtal, video, nedladdningar, DNS-frågor och säkerhetskopiering samtidigt. Det är ett mät- och undervisningsverktyg, inte ett belastningsverktyg: bara vanliga TCP- och UDP-uttag, mål väljs bland ritningens enheter (aldrig en fri adress), högst 24 strömmar, 200 Mbit/s per ström och 500 Mbit/s sammanlagt.

- **Profil** (Kontor, Skola, Hemma, Eget) och **intensitet** (låg, normal, hög) väljer själva källor och mål i ritningen. Strömmarna sparas i labbfilen och går att ändra.
- **Slag:** *webb* (korta HTTP-hämtningar, mot enhetens webbtjänst om den har en), *samtal* (UDP åt båda hållen, 20 ms-paket, G.711, DSCP EF), *video* (UDP eller TCP, AF41), *nedladdning* och *säkerhetskopia* (lång TCP, säkerhetskopian CS1), *DNS* (frågor till labbets DNS-server) och *eget* (protokoll, port, takt, paketstorlek, DSCP).
- **Mätvärden** per ström varje sekund: takt, svarstid (median och 95:e percentilen), förlust, jitter (RFC 3550) och för samtal R-värde och MOS. Dessa två är en **uppskattning** med en förenklad E-modell. Svarstiden mäts tur och retur.
- **Jämför** sparar mätningen. Nästa mätning visar den gamla bredvid, så att du ser vad en ändring av QoS, kabeln eller rutterna gör.

Portarna är 47020-47024 (och 47030 för egna strömmar); en brandvägg i ritningen öppnas inte åt dig. Varje enhet som skickar eller tar emot får en process (`natlabb trafik-klient`, `natlabb trafik-svar`) i sin namnrymd som körs som användaren nobody, slutar efter tiden och försvinner när nätet rivs eller programmet stängs. Containrar går att skicka från och till; virtuella maskiner kan bara ta emot webb och DNS.

På kommandoraden: `sudo natlabb trafik labb.json --profil kontor --tid 30 [--intensitet hog] [--json]`. En AI-klient använder `natlabb_traffic_start`, `natlabb_traffic_status` och `natlabb_traffic_stop`, och flödesanalysens `natlabb_flows`. Mallen **Trafik: kontor över en smal WAN-länk** (`natlabb template trafik`) har två kontor med 2 Mbit/s emellan och QoS på routrarna: ta bort QoS och jämför samtalets MOS. `tests/real_trafik.rs` provar det på riktigt.

## Flödesanalys (NetFlow, IPFIX och sFlow)

Routrar, datorer och Linuxbryggor kan berätta för en **flödesinsamlare** vem som pratar med vem. Lägg till tjänsten **Flödesinsamlare** på en dator, och slå på **Flödesexport** i egenskaperna för en router eller switch (insamlare, NetFlow v9 eller IPFIX, aktiv tid 10 s, tyst tid 5 s, gränssnitt). En Open vSwitch skickar sin egen sFlow och kan räkna vart N:te paket.

- Fönstret **Flöden** (menyn efter Trafik, eller Ctrl+K) visar en tidslinje över de största paren, topplistor per källa, mottagare, port och DSCP och en tabell över flödena. Välj 1, 5 eller 30 minuter och filtrera på en enhet eller på den som har sett trafiken. Källan i tabellen öppnar vägspårningen för paret.
- I kommandoraden: `ip flow-export destination ADRESS`, `ip flow-export version 9|10`, `ip flow ingress` på ett gränssnitt, `show ip flow export`, `show ip cache flow` och `show flow top`.
- `sudo natlabb flode labb.json [--minuter 5] [--nod NAMN] [--json]`, och för en AI `natlabb_flows` och fältet `flow_export`.
- Mallen **Flödesanalys med NetFlow** (`natlabb template flode`) är kontoret från trafikgeneratorn med en insamlare.

Både insamlaren och exportören är egna program i `natlabb` (som körs som nobody, med tak för minne, mallar och filstorlek); inga extra paket behövs. Tidsserien sparas i 30 minuter i tjänstens katalog och försvinner när nätet rivs.

Begränsningar:

- Bara inkommande trafik på de valda gränssnitten räknas. Ser flera enheter samma paket räknas det en gång i totalen; går ett paket två gånger genom samma enhet (router på en pinne) räknas det två gånger där.
- En switch export går utanför labbets kablar (från datorn in i insamlarens namnrymd), så den syns inte i en inspelning och stoppas inte av labbets brandväggar. Switchen och insamlaren måste ligga på samma dator.
- Exporten är inte inloggad: en enhet i labbet kan skicka påhittade flöden till insamlaren.
- En insamlare per enhet, och fönstret och kommandona läser den första i ritningen. Adresser som delats ut med DHCP visas som adresser, inte namn.
- Virtuella maskiner, containrar och Kubernetes-noder kan inte exportera.

`tests/real_flode.rs` provar det på riktigt.

## IP-telefoni

Lägg in en **Telefonväxel** (Asterisk) och **IP-telefoner** (SIP-klienten baresip) från paletten, eller öppna mallen **IP-telefoni: två kontor** (`telefoni`). Telefonerna registrerar sig hos växeln när nätet byggs. Inga ljudkort används: telefonen talar med ett ljud som Nätlabb gör själv, och det som kommer fram spelas in.

* Varje telefon har nummer, namn, SIP-lösenord (tomt = `natlabb`) och växel. Nya telefoner får numren 101, 102 och så vidare.
* På växeln kan du ange en **ringgrupp**. `*43` är ekotest och `*44` taltest. Det finns ingen röstbrevlåda.
* **Röst-VLAN** sätts på switchporten (i panelen eller `switchport voice vlan 20`). Telefonen taggar sin trafik själv och en dator bakom telefonen går otaggad i portens VLAN. Fungerar med Linux-bryggor och Open vSwitch. Växelns port är en vanlig accessport i röst-VLAN:et, och routern behöver ett underinterface för det.
* Ljudet märks DSCP EF (46) och signaleringen CS3, så att QoS kan ge samtalen företräde.

Ring med **Telefoni** (Ctrl+K eller knappen **Ring...** på en telefon) eller från kommandoraden:

```
sudo natlabb ring labb.json --fran tel1 --till tel3 --tid 10 [--json]
```

Du får förlust, jitter, tur och retur och en uppskattad MOS (förenklad E-modell) åt båda hållen, växelns samtalslista och inspelningen, som går att lyssna på (`paplay`, `aplay` eller `xdg-open`, som din vanliga användare) eller spara. Mätvärdena kommer ur RTCP och kräver ett samtal på minst 6 sekunder. Telefonerna svarar automatiskt. AI-klienter har `natlabb_call_start` och `natlabb_get_calls`.

Begränsningar: bara IPv4 och en dator (inte delade labb), ingen LLDP-MED (telefonen får röst-VLAN:et ur ritningen), ingen DHCP på röst-VLAN, samtal högst 60 sekunder, och vägspårningen visar datorn bakom en telefon som direkt ansluten till switchen. Ansible- och containerlab-exporten sätter inte upp telefonin.

Kräver paketen `asterisk`, `asterisk-core-sounds-en-gsm` och `baresip`.

## Mätvärden med Prometheus och Grafana

Slå på **Mätvärden** på en enhet (egenskapspanelen) och lägg till **Prometheus** från paletten på en dator
i samma nät. Vid bygget startar Nätlabb en egen liten exportör i varje mätt enhets namnrymd (port 9100, inte som
root): byte, paket, fel och tapp per gränssnitt, om gränssnittet är uppe, antal rutter och grannar, TCP-uttag,
om tjänsterna lyssnar, OSPF- och BGP-grannar och ping eller HTTP-prober till mål du väljer. `prometheus-node-exporter`
används inte, eftersom den visar datorns egna värden i varje namnrymd.

* Prometheus körs i enhetens namnrymd som användaren `prometheus`, med egna data under `/run/natlabb`. Hur länge
  och hur mycket som sparas är begränsat. Mållistan följer ritningen utan omstart.
* Larmregler (enhet nere, länk nere, routinggranne nere, förlust, svarstid) ställs in på tjänsten. Larmen syns på
  enheterna och i fönstret **Mätvärden**. Ingenting skickas ut ur labbet.
* Fönstret **Mätvärden** visar tidsserier med färdiga frågor och ett PromQL-fält.
* `sudo natlabb matt labb.json --fraga 'natlabb_interface_up' [--minuter N] [--json]` frågar från terminalen, och
  MCP-verktyget `natlabb_metrics` gör samma sak.
* **Grafana** (kräver Docker eller Podman) är en container med en fast version av `grafana/grafana`, två färdiga
  paneler (Nätöversikt och En enhet) och anonym läsåtkomst. Adminlösenordet slumpas vid bygget. **Öppna Grafana**
  startar en vidarekoppling som bara lyssnar på 127.0.0.1 och slutar med programmet. Utan Docker eller Podman
  fungerar allt annat. Det går bara när Grafana körs på samma dator.

Mallen **Mätvärden med Prometheus och Grafana** visar allt. Exporten till Ansible och containerlab tar inte med
mätvärdena eller Grafanas paneler och säger det.

## IoT-nät med MQTT

Mallen **IoT-nät med MQTT** har en mäklare, två sensorer och två styrdon i ett eget VLAN bakom en brandvägg.

- **Mäklaren** är Mosquitto i datorns namnrymd, körd som en vanlig användare med egna filer under tjänstens katalog. Port 1883, eller 8883 med ett certifikat från labbets CA (**TLS** på tjänsten). Användare med lösenord, ACL per användare (ämnesmönster, läsa eller skriva) och anonyma anslutningar av eller på. Lösenorden hashas hos mäklaren, filerna kan bara ägaren läsa och de visas inte i förhandsvisningen eller loggarna.
- **Sensorer** (temperatur, fukt, rörelse, effekt) skickar påhittade mätvärden som JSON till `iot/<namn>/data`. **Styrdon** (lampa, fläkt, lås, ventil) tar kommandon på `iot/<namn>/cmd` och skickar sitt läge till `iot/<namn>/state`. Båda skickar `online` till `iot/<namn>/status`, och mäklaren skickar `offline` åt en enhet som försvinner (sista viljan). Klienten är en egen liten MQTT 3.1.1 i programmet (`natlabb iot-agent`), som lämnar root innan den tolkar något paket.
- **Regler** ställs in på mäklaren: när en sensors värde är över, under eller lika med ett värde skickas ett kommando till ett styrdon. Kommandot skickas när villkoret blir sant, inte vid varje mätning.
- Fönstret **IoT** (Ctrl+K) visar enheterna med läge, senaste värdet och en kurva, knappar för kommandon och meddelandeloggen med filter på ämnet.

```
sudo natlabb iot labb.json [--json]
sudo natlabb iot labb.json --till las --kommando unlock
```

AI-klienter har `natlabb_iot` och `natlabb_iot_command`.

I mallen får kontoret nå mäklaren och enheterna, medan IoT-nätet bara når mäklarens TCP-port 8883, varken kontoret eller Internet. Kontrollen av nätet varnar för enheter utan mäklare, okända användare, ACL som stoppar enhetens eget ämne, anonyma anslutningar, avsaknad av TLS, en brandvägg eller access-lista som stoppar porten och IoT-enheter i samma nät som kontorsdatorerna.

Begränsningar: bara IPv4, en mäklare per dator och en dator (inte delade labb), bara QoS 0 och 1, inga bryggor mellan mäklare. Enheter i samma VLAN når varandra. Lösenorden skickas dolda till de fasta skripten och syns inte i processlistan medan nätet byggs. Ansible- och containerlab-exporten sätter inte upp IoT-nätet.

Kräver paketet `mosquitto`. Paketet startar en egen tjänst på datorn; Nätlabb använder den inte (`sudo systemctl disable --now mosquitto` stänger av den).

## Industrinät med Modbus

Mallen **Industrinät med Modbus** visar hur ett styrsystem (OT) hålls åtskilt från kontoret (IT): ett kontorsnät, en DMZ med historikserver och filter, ett driftnät med operatörspanelen och ett styrnät med två styrenheter. Allt är en simulering i labbet; ingenting ansluts till riktig utrustning.

**Modbus har ingen inloggning och ingen kryptering.** Den som når TCP-port 502 kan läsa och skriva. Skyddet är att bara rätt datorer når porten.

- **Styrenhet (PLC)** väljs i inspektorn under Industrinät på en dator. Det är en egen Modbus TCP-server (funktionskod 1–6, 15 och 16, felkod 01–03) med en enkel process: vattentank, transportband eller värme, med automatik eller manuellt läge, börvärde, gränser och nödstopp.
- **Operatörspanel (HMI)** läser styrenheterna med valt intervall, direkt eller genom ett filter, och kan skriva.
- Fönstret **Industrinät** (Ctrl+K) visar processbilden med värden hämtade över labbets nät genom panelen, en kurva, styrenheternas logg (vem som läste eller skrev vad och när, i UTC) och fliken **Zoner**.
- **Zoner** (kontor, DMZ, drift, styrning, enligt Purdue-modellen) märks på enheter och switchar. Nätlabb visar vilka flöden brandväggarna och access-listorna släpper och varnar när kontoret når port 502.
- **Modbusfiltret** på en router eller dator i DMZ släpper eller nekar per källa, unit id, funktionskod och registerområde. Utan regel får man bara läsa. Det nekade får felkod 01, loggas och kan skickas till loggservern.
- Academy har kursen **Industrinät**, där kontoret från början når styrenheten.

```
sudo natlabb modbus status labb.json [--json]
natlabb modbus zoner labb.json
sudo natlabb modbus las labb.json pc1 plc-tank niva
sudo natlabb modbus skriv labb.json hmi plc-tank borvarde 80
```

Kommandona använder samma vanliga klient som panelen och går bara mellan enheter i ritningen. AI-klienter har `natlabb_modbus` och `natlabb_modbus_write`.

Begränsningar: bara IPv4. Fel unit id ger felkod 0B. Ett filter på en enhet med brandvägg går förbi reglerna för vidarebefordran (nätkontrollen varnar), så lägg det på en egen dator. Labbtest kan kräva att port 502 nås eller inte, men inte ett registervärde. Paketflödet visar inte Modbus för sig. Zoner märks inte på VLAN. Industrinätet går inte i ett labb över flera datorer och följer inte med i Ansible- eller containerlab-exporten.

## Länkaggregering (bonding och LACP)

Två eller fler kablar mellan samma två enheter (switch och switch, dator och switch, router och router) kan slås ihop till ett bond. Markera en av kablarna och välj **Länkaggregering** i inspektorn:

- **LACP (802.3ad)**: båda ändarna förhandlar och trafiken delas mellan kablarna (på adresser och portar, `xmit_hash_policy layer3+4`).
- **aktiv/reserv**: en kabel i taget, nästa tar över när den går ner. Båda sidor föredrar den första kabeln. En Linux-ände tar emot på alla kablarna (`all_slaves_active`), så den bryr sig inte om vilken den andra änden valt. Open vSwitch kastar däremot det som kommer på en reservkabel och väljer reserv på måfå, så med tre kablar eller fler och en Open vSwitch i någon ände håller en fast vaktslinga (`natlabb-bond-watch`) båda ändar på samma kabel: den första i ritningens ordning som har länk, satt som `primary`. Dör vakten ligger det senaste valet kvar, och först nästa fel på den valda kabeln kan ge olika val tills nätet byggs om.

Adresser, VLAN, DHCP och undergränssnitt ligger på bondet (det tas från den första kabeln). I en namnrymd heter det `bond<n>`, på en switch `nlbond<n>a` och `nlbond<n>b`. Linux-bryggor och datorer får kärnans bond (`ip link add ... type bond`), Open vSwitch sina egna bond-portar (`ovs-vsctl add-bond`, `balance-tcp` med LACP). En ny kabel mellan två enheter med bond går med i det. Spårning, validering och automatisk adressering ser bondet som en enda kabel.

- I ett byggt nät visar kabelns panel vilka kablar som bär trafik just nu.
- Stäng av en kabel (kryssrutan på ett av gränssnitten, eller `ip link set <port> down`) så fortsätter trafiken på de andra. Att ändra bondet eller en av dess kablar bygger om hela bondet.
- CLI och MCP: `{"op":"set_bond","a":"sw1","b":"sw2","mode":"lacp"}` (`lacp`, `active-backup` eller `off`).
- Begränsningar: virtuella maskiner, Azure-VM:ar och befintliga gränssnitt kan inte ingå, inte heller switchportar med port security. Mot två olika enheter går bondet bara när de två är switchar, se nedan.
- Kräver kärnmodulen `bonding` (på vissa Ubuntu-kärnor i `linux-modules-extra-...`) utom mellan två Open vSwitch.

Mallen **Länkaggregering med LACP** har två switchar med ett LACP-bond och en server i aktiv/reserv. Riktigt test i `tests/real_bond.rs` bygger båda lägena i Linux-bryggor och Open vSwitch, drar ur kablarna en i taget och kontrollerar att pingen går fram, också med tre kablar i aktiv/reserv (var och en och två i taget, utan dubbla ramar).

### Mot två switchar (MLAG)

En dator, router eller switch kan bonda kablar till **två** switchar som uppträder som en, så att trafiken fortsätter när en kabel eller en hel switch går ner. Markera en av kablarna och välj i **Mot två switchar** vilken kabel den ska slås ihop med. De två switcharna behöver en kabel (eller ett bond) direkt mellan sig. Mallen **Länkaggregering mot två switchar** har en server med LACP och en dator på varje switch.

- **LACP**: enheten får ett bond av alla kablarna och varje switch ett eget med sina. Switcharnas bond har samma LACP-identitet (`ad_actor_system`, `ad_user_port_key`), porten mellan switcharna lär sig inga MAC-adresser, och en nftables-tabell (`bridge natlabb_mlag_<id>`) kastar ramar som kommit från den andra switchen så länge den själv når enheten. En fast vaktslinga per switch följer den andra switchens bond fem gånger i sekunden. Går inte med STP eller RSTP.
- **LACP med Open vSwitch** (två eller en ihop med en Linux-switch): porten mot enheten (bondet, eller med en enda kabel gränssnittet självt) kör LACP med samma `lacp-system-id`, `lacp-system-priority` och `lacp-aggregation-key` (räknad så att den blir samma som Linuxbryggans) och ett eget `lacp-port-id` per kabel. Open vSwitch kan inte sålla bort utportar i sina flöden, så filtret är en nftables-tabell (`netdev natlabb_mlag_<id>`): ramar märks när de kommer från den andra switchen och kastas på väg ut till enheten. Inlärningen kan inte heller stängas av per port, så vakten lägger in enhetens MAC-adress som fast post på switchens egen port (`ovs-appctl fdb/add`) så länge den bär trafik. Därför får enhetens bond en fast MAC-adress, och enheten måste vara en dator eller router (inte en switch eller en värd med bryggad nätport). Kräver kärnmodulen `openvswitch` (inte användarläget).
- **aktiv/reserv**: bara enheten har ett bond, switcharna har vanliga portar (Linux-switch eller Open vSwitch). Inga filter behövs, eftersom enheten kastar allt på reservkabeln. Switchen med högst id har samma vakt för avbrott på kabeln mellan switcharna.
- Panelen för en av kablarna visar vilka kablar som bär trafik på enheten och på switcharna.
- CLI och MCP: `{"op":"set_mlag","device":"srv1","switch_a":"sw1","switch_b":"sw2","mode":"lacp"}` (`lacp`, `active-backup` eller `off`).

Går kabeln mellan switcharna av men båda lever stänger switchen med högst id sina portar mot enheten, så att den bara använder den andra och nätet inte delas. Portarna öppnas när kabeln är tillbaka och filtret ligger på plats. Är den andra switchen död (bryggan nere, eller dess bond eller port utan länk) blir portarna kvar, och det avgörs per enhet. Datorer som bara sitter på den stängda switchen når inte enheten så länge kabeln är av. Vakten skriver stängda portar i en fil (`closed`): den öppnar dem när den avslutas, stoppskriptet (rivning och ombyggnad) gör det om den dödats, och en ny vakt tar över filen. Dödas vakten med `kill -9` och inget görs ligger portarna kvar nere.

Vid fel väljer filtret hellre att släppa fram: dör vaktslingan går posterna ut efter tio sekunder. Då, och under bråkdelen av en sekund när en kabel just kommit tillbaka, kan enheten få dubbla ramar. En loop kan det aldrig bli, eftersom enheten inte skickar vidare mellan sina egna bondkablar.

Stöds inte:

- Fler än två switchar i en grupp, eller två switchpar mot varandra.
- LACP med Open vSwitch i användarläge, eller med en switch eller bryggad värd som enhet.
- STP eller RSTP på de två switcharna tillsammans med LACP.
- 802.1X och port security på switcharnas portar i gruppen eller mellan dem.
- Går kabeln mellan switcharna sönder når datorer på var sin switch inte varandra.
- En switch räknas som nere när dess länk eller bond går ner. Stängs bara bryggan av (`ip link set sw1 down`) med länkarna kvar märker enheten ingenting.
- Mellan datorer på var sin switch flödas trafiken (porten mellan switcharna lär sig inget).

Riktigt test i `tests/real_mlag.rs`: båda lägena, utsändningar som kommer fram exakt en gång, urdragen kabel, en hel switch nere, en död vaktslinga och avbruten kabel mellan switcharna (också med vakten dödad medan portarna är stängda), och LACP med två Open vSwitch och en blandning med Linux.

## Spanning tree

Kryssa i **Spanning tree (STP)** på en switch. Då går det också att sätta:

- **Bryggprioritet** (0 till 61440 i steg om 4096). Switchen med lägst prioritet blir rot.
- **Forward delay** (4 till 30 sekunder, standard 15). Med 4 sekunder öppnar portarna snabbt i ett labb.
- **Rapid spanning tree (RSTP)**, i Open vSwitch och på Linuxbryggor. En ny väg tar några sekunder i stället för en halv minut.
- Per port: **STP-kostnad** och **STP-prioritet**.

I ett byggt nät visar switchens panel rotbryggan och varje ports tillstånd, och spärrade portar markeras på ritytan.

En ring av switchar utan spanning tree ger en broadcaststorm på din egen dator. Nätlabb varnar för den, spårningen säger att inget kommer fram och kablarna i ringen stryps till 1 Mbit/s när nätet byggs (kräver kärnmodulen `sch_netem`). En Open vSwitch utan STP skickar inte vidare de andras BPDU:er, så en ring med en sådan i räknas också som oskyddad.

### RSTP på Linuxbryggor

Kärnans brygga har bara STP, så med RSTP ikryssat kör Nätlabb en egen tjänst per brygga (`natlabb rstpd`, som root). Den talar 802.1w med de andra switcharna, också med Open vSwitch, och går över till STP mot en granne som bara kan det. Spärren är en nftables-tabell (`bridge natlabb_rstp_<id>`): bara portar i tabellens mängd får ta emot och skicka ramar, och `bridge link` visar en spärrad port som `listening`. Ett träd delas av alla VLAN.

Dör tjänsten förblir spärrade portar stängda, och efter tre sekunder stängs även bryggans portar mot andra switchar, så att grannarna kan räkna om utan att det blir en loop. Portar mot datorer ligger kvar. Bygg om switchen för att starta tjänsten igen.

Begränsningar: en tyst port blir kantport och öppnar efter tre sekunder bara om den aldrig har hört en BPDU sedan länken kom upp; det går inte att ställa in kantport för hand. Försvinner rotbryggan helt kan RSTP, som i riktiga switchar, ge en kort loop medan gammal information om roten går runt. Ingen PVST eller MSTP. Ändrad portkostnad startar om tjänsten, och portarna är stängda några sekunder.

CLI och MCP: `{"op":"set_switch","name":"sw1","stp":true,"priority":4096,"forward_delay":4}` (och `rstp`), samt `stp_cost` och `stp_priority` i `set_interface`.

Mallen **Spanning tree i en triangel** visar det, och felsökningsuppdraget **Loop utan STP** stänger av STP eller kopplar in en kabel för mycket. Riktiga tester i `tests/real_stp.rs` och `tests/real_rstp.rs`.

## Enhetstyper

Paletten har vanliga enheter (dator, router, switch) och färdiga enhetstyper med förinställda tjänster. Varje typ har ett eget avsnitt nedan:

| Enhetstyp | Vad den är | Avsnitt |
|---|---|---|
| Linux-router | Router med vidarebefordran, källNAT och standardbrandvägg | [Linux-router](#linux-router-nat-och-brandvägg) |
| Brandvägg | Router med zoner och regler i nftables | [Brandvägg](#brandvägg) |
| Linux-switch | Switch (brygga) med VLAN på portarna | [Linux-switch](#linux-switch-brygga) |
| Port security | MAC-begränsning per switchport | [Port security](#port-security-på-switchar) |
| Portspegling | Kopior av portarnas trafik till en målport | [Portspegling](#portspegling-span) |
| DHCP snooping och ARP-inspektion | Skydd mot falska DHCP-servrar och ARP-förgiftning | [Snooping](#dhcp-snooping-och-arp-inspektion) |
| Lastbalanserare | HAProxy eller Nginx framför flera webbservrar | [Lastbalanserare](#lastbalanserare) |
| DNS-server | Bind9 eller dnsmasq med zoner och poster | [DNS-server](#dns-server) |
| Webbserver | Nginx eller Apache | [Webbserver](#webbserver-tjänster) |
| Databasserver | PostgreSQL | [Databasserver](#databasserver) |
| E-postserver | Postfix och Dovecot | [E-postserver](#e-postserver) |
| Katalogserver | OpenLDAP | [Katalogserver](#katalogserver) |
| Domänkontrollant | Active Directory med Samba | [Active Directory](#active-directory-samba) |
| Proxyserver | Squid eller Tinyproxy | [Proxyserver](#proxyserver) |
| VPN-gateway | WireGuard eller OpenVPN | [VPN-gateway](#vpn-gateway-wireguard-och-openvpn) |
| IPsec | IKEv2 med strongSwan mellan två gateways | [IPsec](#ipsec-strongswan-ikev2) |
| IDS/IPS | Suricata eller Snort, larm eller inline | [IDS/IPS](#idsips-suricata-och-snort) |
| Övervakning | Frågar SNMP-agenter och larmar | [Övervakning](#övervakning-med-snmp-och-larm) |

Mallen **foretagsnat** använder dem tillsammans, se [Mallar](#mallar).

## Linux-switch (brygga)

Palettposten **Switch (brygga)** är en Linuxbrygga i datorns egen namnrymd. Dra en kabel från varje dator, router eller annan switch till den, så får varje kabel en port (`v-<enhet>`) på bryggan. Bryggan lär sig MAC-adresserna och skickar ramarna bara dit de ska, och den bygger ingen IP-adress själv: adresserna sitter på enheterna bakom portarna. Välj kabeln för att ställa in portens VLAN (access eller trunk, se nedan) och port security. Inspektorn och liveinfon visar portarna och MAC-tabellen, och `natlabb mac FIL SWITCH` skriver ut den i terminalen. Två switchar kopplas ihop med en kabel, ofta som trunk. Mallarna **webbserver**, **lastbalanserare**, **proxyserver** och **brandvagg** bygger på en eller flera Linux-switchar.

## VLAN och trunkar

Både **Switch (brygga)** och **Switch (Open vSwitch)** har VLAN på portarna. Markera kabeln och välj VLAN i högerpanelen:

- **Ingen (otaggad):** porten släpper igenom trafik utan tagg. I Open vSwitch betyder det i stället trunk för alla VLAN.
- **Access:** ett VLAN. Ramar utan tagg hör till det, som `bridge vlan add dev PORT vid 110 pvid untagged`.
- **Trunk:** en lista med tillåtna VLAN, som bärs taggade över kabeln. I en Linuxbrygga kan ett av dem anges som **otaggat (native)**, och då hör ramar utan tagg till det VLAN:et.

En Linuxbrygga får `vlan_filtering 1` när någon port har VLAN, och standardportens VLAN 1 tas bort när det inte används. Inspektorn visar VLAN per port på båda switchtyperna, och MAC-tabellen visar VLAN:et adressen lärdes i. Valideringen varnar för ett VLAN som en accessport använder men som saknas på trunken.

Mallen **01b** och **nordvik** visar VLAN i Open vSwitch. På samma sätt fungerar VLAN mellan två Linux-switchar: `tests/real_l2_l3.rs` bygger två VLAN över en trunk och kontrollerar att datorer i samma VLAN når varandra och att olika VLAN är isolerade.

## QinQ (802.1ad)

En operatör kan bära flera kunders nät genom samma switchar, också när kunderna använder samma VLAN-nummer. Kryssa i **Operatörsswitch (QinQ)** på switchen. Då blir varje accessport en **kundport**: allt som kommer in, också kundens egna taggade ramar, får en yttre tagg (S-VLAN) med portens VLAN, och taggen tas bort när ramen går ut på kundens port på andra sidan. Trunkarna mellan operatörens switchar har den yttre taggen (typ 0x88a8) och ska lista de yttre VLAN:en.

- **Linuxbrygga:** `vlan_protocol 802.1ad`. **Open vSwitch:** kundporten får `vlan_mode=dot1q-tunnel` med `qinq-ethtype=802.1ad`. De två går att blanda.
- **MTU:** den yttre taggen tar 4 byte. Sätt MTU 1504 eller mer på trunkarna mellan operatörsswitcharna; Nätlabb varnar annars. I Open vSwitch kastas kundens fulla ramar utan det, också i labbet.
- **Paketflödet** visar båda taggarna på trunken, och en kund når aldrig en annan.
- **Går inte ihop med:** RSTP, MLAG och DHCP snooping på samma operatörsswitch, och en trunk från en operatörsswitch till en switch utan QinQ.
- Kundens BPDU:er och andra lokala protokoll tunnlas inte särskilt.

CLI och MCP: `{"op":"set_switch","name":"p1","qinq":true}`. Mallen **qinq** har två kunder med VLAN 10. Riktigt test i `tests/real_qinq.rs`.

## LLDP

Kryssa i **LLDP (grannupptäckt)** på en dator, router, värd, container eller switch. Nätlabb kör då `lldpd`, ett per nod i nodens namnrymd (switchar i datorns egen, bara på sina egna portar), med egen socket och egna filer i `/run/natlabb/lldp/`. Datorns egen `lldpd` påverkas inte.

I ett byggt nät visar panelen **LLDP-grannar**, och kommandot `show lldp neighbors` i kommandoraden. Grannarna jämförs med ritningens kablar mellan noder som båda kör LLDP:

- **Saknad:** kabeln finns i ritningen men grannen hörs inte.
- **Oväntad:** en granne hörs på en port där ritningen inte har någon sådan kabel.
- **Fel port:** rätt granne, men på en annan av dess portar.

En brygga skickar inte LLDP vidare, så en switch måste ha LLDP påslaget för att synas. Sändningen är var femte sekund. Kräver paketet `lldpd`. Riktigt test i `tests/real_lldp.rs`.

## MSTP

Med RSTP delar alla VLAN på ett träd. **MSTP** (802.1s) ger grupper av VLAN var sitt träd, så att parallella länkar används. Slå på RSTP på en Linuxswitch och kryssa i **Flera instanser (MSTP)**. Ange region, revision och instanser (nummer, VLAN och prioritet). Switchar hör till samma region bara när namnet, revisionen och tabellen VLAN till instans är lika. Mot andra regioner och vanliga RSTP- eller STP-switchar gäller ett gemensamt träd (CIST).

Instanserna körs av samma tjänst som RSTP (`natlabb rstpd`). Bryggan får `mst_enabled`, VLAN:en mappas och porttillstånden sätts per instans i kärnan (Linux 5.18 eller nyare). Panelen och `show spanning-tree mst` visar rot, roll och läge per port och instans. Mallen **mstp** visar två VLAN på var sin väg.

Open vSwitch stöder inte MSTP, och det går inte ihop med MLAG eller QinQ. Riktigt test i `tests/real_mstp.rs`.

## Port security på switchar

Både **Switch (brygga)** och **Switch (Open vSwitch)** har port security på portarna. Markera kabeln till switchen och slå på **Port security på porten** i högerpanelen:

- **Högsta antal MAC-adresser:** statiska och inlärda adresser räknas tillsammans. En ny adress får inte plats när porten redan är full.
- **Tillåtna MAC-adresser:** adresser som alltid släpps igenom, utöver dem porten lär sig.
- **Sticky:** inlärda adresser ligger kvar. Annars glöms de efter en stund utan trafik.
- **Vid överträdelse:** **skydda** släpper paketet utan att räkna det, **begränsa** släpper och räknar/loggar det, och **stäng av porten** stänger porten tills den återställs.

En Linuxbrygga bygger reglerna med nftables i familjen `bridge`, en tabell per switch (`natlabb_ps_<nodens id>`), och en främmande adress loggas i kärnloggen. Open vSwitch bygger reglerna som OpenFlow-flöden med `ovs-ofctl`, och överträdelserna räknas i släppregeln.

Inspektorn visar portens läge, de statiska, sticky och dynamiska adresserna, antalet överträdelser och de senaste överträdelserna, och knappen **Återställ port** tömmer de inlärda adresserna, nollställer räknarna och slår på porten igen. När åtgärden är **stäng av porten** stänger en vakt porten när en överträdelse syns, och **Återställ port** startar också vakten på nytt.

**Felsök nätet** rapporterar en port som port security har stängt av, med den främmande MAC-adressen som orsak och ett förslag att lägga den bland de tillåtna. En AI-assistent kan sätta samma fält med `natlabb_edit` och `set_interface`: `port_security`, `port_security_max_macs`, `port_security_allowed`, `port_security_sticky` och `port_security_action`, och återställa en port med `natlabb_reset_port`. I terminalen gör `sudo natlabb port-reset FIL SWITCH PORT` samma sak.

Mallen **Port security på en switch** har två datorer på en switch där varje port bara får använda en MAC-adress. Riktigt test i `tests/real_l2_l3.rs` visar att en inlärd dator når nätet, att en annan MAC stoppas och att avstängning stänger porten.

## Portspegling (SPAN)

En switch kan kopiera trafiken på valda portar till en målport, till exempel till en IDS eller en dator som fångar paket. Markera switchen och välj **+ Spegling** i högerpanelen:

- **Källportar:** en eller flera portar, var för sig **in** (det switchen tar emot), **ut** (det den skickar) eller **in och ut**. Ett bond speglas som en port, och det räcker att ange en av kablarna.
- **Målport:** bär bara kopiorna. På en Linuxbrygga kan **Vanlig trafik också** slås på; Open vSwitch reserverar alltid målporten.
- Flera sessioner kan finnas på samma switch, och en källport kan speglas till flera mål.

En Linuxbrygga bygger speglingen med `tc` (`matchall` och `mirred mirror` på portens `clsact`-kö) och spärrar målporten med nftables (`bridge natlabb_span_<id>`). Open vSwitch får en `Mirror`-post per session. Speglingen går att ha samtidigt med 802.1X (samma `clsact`-kö, EAPOL flyttas före kopieringen) och kabelegenskaper. Ändras bara sessionerna byggs bara speglingen om, och tas den bort återställs portarna. Inspektorn visar hur många ramar och byte som har skickats ut på målporten.

En **IDS** i IDS-läge kan lyssna på en speglad port: dra en kabel från målporten till ett eget gränssnitt i IDS-enheten, ge det ingen adress och välj det under **Lyssnar på**. Gränssnittet blir promiskuöst, utan ARP och IPv6. En IPS kan inte lyssna på en speglad port.

Valideringen stoppar en målport som också är källport, ligger i ett bond, går till en annan switch eller en brygga i en värd (loop), kräver 802.1X eller är mål för två sessioner.

Begränsningar: Trafik mellan två källportar som båda speglas **in och ut** kommer fram två gånger till målporten (en gång när den går in och en gång när den går ut), som på en riktig switch. Ramar som 802.1X eller port security sedan kastar speglas ändå på vägen in i en Linuxbrygga. Spegling till en annan switch (RSPAN) finns inte.

En AI-assistent sätter samma sak med `natlabb_edit` och `set_device` `mirrors`: `[{"sources":[{"port":"v-pc1","direction":"both"}],"target":"v-ids1"}]`. Mallen **Portspegling till en IDS** har två datorer, en switch och en IDS utan adress. Riktigt test: `tests/real_span.rs`.

## DHCP snooping och ARP-inspektion

Markera switchen och slå på **DHCP snooping och ARP-inspektion**. Varje port är betrodd eller obetrodd. Betrodda är portarna mot DHCP-servern, DHCP-reläet och upplänken; **Föreslå** kryssar i dem efter ritningen. En fast adress som finns bakom en betrodd port släpps inte fram från en obetrodd port, även om ritningen ger en enhet där samma adress (VRRP:s gemensamma adresser undantagna).

På en obetrodd port:

- kastas allt en DHCP-server skickar (OFFER, ACK, NAK), så att en falsk server aldrig får svara,
- släpps ARP bara fram när avsändarens adresser stämmer med tabellen. ARP-sonder (avsändaradress `0.0.0.0`) släpps alltid.

Tabellen har två delar:

- **Utdelade adresser** lärs ur DHCP-svaren som kommer in på betrodda portar: MAC, IP, port, VLAN och lånetid. Förfrågan måste ha kommit från porten, med klientens egen MAC.
- **Fasta adresser** tas ur ritningen: (port, IP) för allt som ligger bakom porten, även routrarnas virtuella VRRP-adresser. MAC-adresserna är okända innan nätet byggs, så för fasta adresser kontrolleras bara porten och IP-adressen.

Lärandet sköts av tjänsten `natlabb snoopd` (en per switch, root, i `/run/natlabb/snoop/<id>/`). Dör den går bindningarna ut när lånen går ut, och ingenting öppnas. Startas den om läser den tillbaka de bindningar som fortfarande gäller. En Linuxbrygga får reglerna med nftables (`bridge natlabb_snoop_<id>`), en Open vSwitch med OpenFlow-flöden (egen kaka, tabell 210), även i användarläge. På en Linuxbrygga går det dessutom att takbegränsa ARP och DHCP per obetrodd port. Det går att ha samtidigt med port security, 802.1X, VLAN (klienten bakom en trunk) och DHCP-relä: riktigt testat i `tests/real_snoop_combo.rs`.

Inspektorn visar bindningarna och de kastade paketen per port. En AI-assistent sätter `set_device` `snooping`, `snooping_trusted` och `snooping_rate_limit`, och `natlabb_mac_table` ger även bindningarna.

Begränsningar:

- ARP-inspektionen och tabellen gäller bara IPv4. För IPv6 finns RA Guard och DHCPv6 Guard (nedan); grannupptäckten i övrigt inspekteras inte.
- En adress som sätts för hand på en enhet i ett byggt nät (och inte står i ritningen) spärras.
- Adresserna i själva IP-paketen kontrolleras inte (ingen IP source guard), bara ARP.
- VXLAN-tunnlar räknas som betrodda.
- Byggs switchen om töms inte tabellen, men en port som blir obetrodd får sin bindning först när klienten begär en ny adress (programmet startar om klienterna bakom porten).
- Takbegränsningen finns inte i Open vSwitch.

Riktigt test: `tests/real_snooping.rs`, och tillsammans med andra skydd `tests/real_snoop_combo.rs`.

### RA Guard och DHCPv6 Guard

En router eller DHCPv6-server på fel port kan ge datorerna fel IPv6-adress och fel gateway. Markera switchen och slå på **RA Guard** eller **DHCPv6 Guard**. De delar de betrodda portarna med DHCP snooping men går att slå på utan den. **Föreslå** kryssar portarna mot DHCP-servern, annars mot alla routrar: kontrollera att ingen felplacerad router blir betrodd.

På en obetrodd port kastas:

- **RA Guard:** router advertisements (ICMPv6 134) och redirect (137),
- **DHCPv6 Guard:** allt till DHCPv6-klientporten (UDP 546), oavsett avsändarport,
- även bakom utökningshuvuden och i första fragmentet. Ett första fragment där det översta huvudet inte går att läsa kastas (RFC 7113). Senare fragment släpps fram, eftersom de inte går att tolka för sig.

Vanlig trafik, grannupptäckt och fragment därifrån går som förut. En Linuxbrygga får reglerna i nftables, en Open vSwitch som flöden (tabell 211, och fragmentläget `nx-match`). Liveinfon och `show ipv6 nd raguard` visar de kastade paketen per port. Kommandoraden har `ipv6 nd raguard` och `ipv6 dhcp guard`, och `natlabb mcp` har `ra_guard` och `dhcp6_guard`. Vägspårningen säger när en dator inte får någon adress för att switchen stoppar den. Mallen **RA Guard: en router på fel port** börjar med skydden av.

Begränsningar:

- Adresser som en dator redan har fått tas inte bort när skyddet slås på. Riv och bygg om, eller vänta ut lånetiden.
- Inga syslog-rader, bara räknare.
- Går inte ihop med QinQ, och i Open vSwitch ses inte ramar med två VLAN-taggar.
- Fragment och utökningshuvuden är inte provade med egenbyggda paket, bara med vanliga fragmenterade ping.

Riktigt test: `tests/real_raguard.rs`.

## DHCP

Routrar och datorer kan ha en DHCP-server på varje gränssnitt, också på ett VLAN-subgränssnitt. Markera enheten, välj gränssnittet i högerpanelen och ställ in:

- **Pool:** första och sista adressen som delas ut, till exempel 10.10.10.100–10.10.10.150.
- **Gateway** och **DNS**, som följer med svaret till klienten. En tom DNS-lista betyder labbets DNS-server, om labbet har någon (se [DNS-server](#dns-server)).
- **Lease-tid:** hur länge en klient får behålla adressen.

Vill en dator få sin adress med DHCP, använd **Hämta adress med DHCP** på gränssnittet. Nätlabb kör då dhclient inuti datorns namnrymd. dhclient körs utan skript (`-sf /bin/true`) och med filer under `/run/dhclient-natlabb-*`, så att Ubuntus AppArmor-profil gäller utan ändringar; adressen och standardrutten sätts av en liten hjälpprocess i samma namnrymd som läser lånefilen. Finns inte dhclient används `udhcpc` eller `dhcpcd`, men de kör ett skript under `/run`, som på de flesta system är `noexec`. Installera därför `isc-dhcp-client`; Nätlabb varnar annars. Nätlabbs egen klient ändrar aldrig datorns riktiga `/etc/resolv.conf`.

Ligger servern på ett annat nät sätter du en **DHCP-relä** på routern. Ange vilka gränssnitt som ska vidarebefordra och serverns IP-adress.

DHCP-servern är dnsmasq (paketet `dnsmasq-base`) och klienten är dhclient (paketet `isc-dhcp-client`). Båda körs inuti labbets namnrymder.

Inspektorn för en DHCP-server visar **Aktiva lån** och **DHCP-logg**. Loggen visar de fyra stegen i DORA: Discover, Offer, Request och Ack. Är poolen slut visas den i rött.

Valideringen före bygget varnar bland annat för pooler utanför nätet, pooler som är mindre än antalet klienter, klienter utan server och två servrar i samma nät. Hjälp → **Så fungerar DHCP i Nätlabb** förklarar stegen.

Mallen **dhcp** ("Labb: DHCP och relä") visar router on a stick med VLAN 10 och 20. Routern r1 är DHCP-server för VLAN 10. För VLAN 20 vidarebefordrar r1 till en egen DHCP-server, dhcp1.

### Nätverksstart (PXE) för virtuella maskiner

Kryssa i **Nätverksstart (PXE)** på en DHCP-pool och **Starta från nätet** på en virtuell maskin i samma nät (eller bakom ett DHCP-relä). Bygg nätet och starta VM:en. QEMU:s nätverkskort har iPXE inbyggt (paketet `ipxe-qemu`), som får adress och filnamn av DHCP-servern och hämtar resten över TFTP från samma `dnsmasq`. VM:en behöver varken avbild eller disk.

- **Kärna tom:** den inbyggda testavbilden, ett litet program på några tiotal byte som skriver `NATLABB NATSTART OK` i konsolen (serieporten). Inget laddas ner.
- **Kärna och initrd:** filer på datorn, till exempel `/boot/vmlinuz-...`. De kopieras till poolens TFTP-mapp under `/run/natlabb/dhcp/tftp/`, och bara den mappen nås över TFTP. Filerna måste ligga under `/boot`, `/home`, `/srv`, `/opt`, `/tmp`, `/var/tmp` eller `/usr/local`, inte vara dolda, och se ut som en Linuxkärna respektive en initrd.
- **Argument:** kärnans kommandorad. Tom betyder `console=ttyS0`.

Ändrar du filen på datorn kopieras den igen först när DHCP-servern byggs om. Nätstarten förutsätter iPXE; ett vanligt nätverkskorts PXE-ROM kan inte köra startskriptet. AI-fälten heter `pxe` i `set_dhcp` och `vm_netboot`.

## Nätverkssystem i virtuella maskiner (MikroTik, OPNsense, VyOS)

En VM kan köra ett riktigt nätverkssystem. Välj **MikroTik**, **OPNsense** eller **VyOS** i paletten, eller under **System** i panelen för en VM. Varje kabel blir en port i kablarnas ordning (`ether1`, `ether2` ... i RouterOS), högst åtta. Adresserna ställs in per port under **Gränssnitt**, standardrutten i fältet **Gateway**. Mallen **mikrotik** ("Labb: MikroTik mellan två nät") visar en RouterOS mellan två nät.

**Avbilder.** Nätlabb hämtar en avbild bara när du trycker på **Ladda ner**, från tillverkarens egen adress över https, med fast version och kontrollerad SHA-256, och sprider den aldrig själv.

| System | Avbild | Villkor |
|---|---|---|
| MikroTik | RouterOS CHR 7.16 från download.mikrotik.com (41 MB, 128 MB uppackad) | Utan licens är varje port begränsad till 1 Mbit/s. |
| OPNsense | 26.7 nano från pkg.opnsense.org (491 MB, 3 GB uppackad) | Fri programvara (BSD 2-klausul). Minst 2 GB minne. |
| VyOS | ingen; peka ut en egen qcow2- eller iso-fil | VyOS egna villkor. |

**Grundinställningen** (värdnamn, adresser, standardrutt och administratörens lösenord) skrivs genom serieporten första gången maskinen startar. **Skriv grundinställningen** skriver den igen medan maskinen kör. Lösenordet slumpas per labb (16 tecken), står i panelen och maskeras som andra hemligheter; det hamnar aldrig på kommandoraden eller i loggen. Inget annat ur ritningen skickas, och adresser och namn kontrolleras strikt först. Maskinen har bara de kablar du ritat: ingen användarnätverk eller annan väg ut.

**Läs av** pingar portarnas adresser från en granne i samma nät och läser för MikroTik även version, gränssnitt, adresser och rutter.

Utan KVM går det mycket långsamt: CHR startar på under en minut, OPNsense tar en kvart.

Gränser:

- VyOS är **inte provat** (deras färdiga avbilder kunde inte hämtas vid utvecklingen).
- OPNsense: bara LAN (första kabeln) och WAN (andra), bara IPv4. Gatewayen måste ligga på WAN-nätet. DHCP-servern på LAN stängs av. Brandväggsreglerna är OPNsenses förval (allt inifrån LAN släpps, inget utifrån på WAN).
- Alla portar måste ligga i samma namnrymd, alltså koppla dem till switchar och inte direkt till datorer eller routrar.
- Det går inte att hämta inställningen från enheten tillbaka till ritningen.
- **Läs av** och **Skriv grundinställningen** loggar ut den som är inloggad i konsolen.
- Avläsningen visas i panelen; den följer inte med i ögonblicksbilden eller rapporten.
- Ändras lösenordet efter första starten måste disken återställas.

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

## Katalogserver

Palettposten **Katalogserver** skapar en dator med en katalogserver (OpenLDAP, `slapd`) på port 389. Inspektorn har fälten **Bas-DN** (bara `dc`-led, tom = `dc=natlabb,dc=lab`), **Användare** (namn, fullständigt namn och lösenord, högst 20) och **Grupper** (högst 10, med medlemmarna ikryssade). I labbfilen:

```json
"services": [{
  "kind": "ldap",
  "engine": "slapd",
  "base_dn": "dc=skolan,dc=lab",
  "accounts": [{ "name": "anna", "full_name": "Anna Andersson", "password": "hemlig" }],
  "groups": [{ "name": "larare", "members": ["anna"] }]
}]
```

Användarna ligger som `uid=anna,ou=users,<bas-DN>` och grupperna som `cn=larare,ou=groups,<bas-DN>`. Från en annan dator i labbet:

```sh
ldapsearch -x -H ldap://10.0.0.10 -D uid=anna,ou=users,dc=skolan,dc=lab -W \
           -b dc=skolan,dc=lab "(objectClass=groupOfNames)"
```

Bara den som har loggat in får söka, och lösenorden kan aldrig läsas, bara användas för inloggning. De skrivs som saltade hashar. Katalogen byggs från labbfilen med `slapadd` vid varje start, så ändringar gjorda med `ldapadd` försvinner (det finns inget administratörskonto). Förbindelsen är okrypterad (ett labb, ingen TLS).

slapd körs i en egen mountnamnrymd där tjänstens filer ligger över `/var/lib/ldap`, så att Ubuntus AppArmor-profil för slapd gäller utan ändringar. En AI-assistent sätter fälten med `service_base_dn`, `service_accounts` och `service_groups`. Kräver paketen `slapd` och `ldap-utils`. Riktigt test i `tests/real_ldap.rs`.

## Active Directory (Samba)

Palettposten **Domänkontrollant** skapar en dator med en domänkontrollant (Samba AD DC): Kerberos, LDAP, SMB och DNS. Inspektorn har fälten **Domän** (t.ex. `labb.test`, inte `.local`), **NetBIOS-namn**, **Adminlösenord**, **Användare** (högst 30), **Grupper** (högst 15), **Organisationsenheter** (högst 10) och **Utdelningar**, visar de senaste inloggningarna ur loggen och har på medlemsdatorerna knappen **Prova inloggning** (biljett och gruppmedlemskap). Lösenorden måste uppfylla Windows-reglerna (minst 7 tecken, tre av fyra teckenslag, inte användarnamnet); tomt fält ger `Natlabb123!`. Mallen **ad** har en domänkontrollant, en filserver i domänen och två datorer där bara den ena användaren kommer åt utdelningen `prov`.

Så hänger det ihop:

- **DNS** är Sambas egen. Datorer i domänen (och filservern) ska ha domänkontrollantens adress som **namnserver**; ingen vidarebefordran från labbets DNS-server behövs. Okända namn skickas vidare till `service_forwarders` om sådana är satta. Filservern och datorerna får A-poster i domänen.
- **Datorer** (fältet *Med i domänen*) får en `krb5.conf` under `/run/natlabb/ad/<namn>/`. I datorns kommandorad: `export KRB5_CONFIG=/run/natlabb/ad/pc1/krb5.conf`, sedan `kinit anna` och `smbclient //fil1.labb.test/prov --use-kerberos=required`. Datorn får inget maskinkonto och ingen PAM-inloggning.
- **Filservern** (Samba, fältet *Domän*) går med i domänen med `net ads join` och kör winbind, så att utdelningar begränsas med domängrupper och domänanvändare. NFS kan inte gå med. Anslutningen görs om när tjänsten byggs om.
- Domänen skapas första gången (några sekunder upp till flera minuter på en långsam dator) och ligger i tjänstens katalog under `/var/lib/natlabb/data/`. Den skapas om bara när domännamnet, NetBIOS-namnet, datorns namn eller adress ändras; nya användare, grupper och enheter läggs in utan att domänen byggs om. Databasen ligger kvar när nätet rivs, töm den med `natlabb data clear`.
- Allt körs i egna mount-, pid- och nätnamnrymder: datorns `/etc/samba`, `/var/lib/samba`, `krb5.conf` och `nsswitch.conf` rörs inte, och tjänsten lyssnar bara i nodens nät. Lösenorden skickas aldrig som kommandoradsargument i klartext, syns inte i förhandsgranskningen och visas inte för AI-assistenten.

Begränsningar: en domän per dator, bara IPv4, inga grupprinciper, förtroenden eller flera domänkontrollanter, och ingen Windows-klient är provad. En AI-assistent sätter fälten med `service_engine sambaad`, `service_realm`, `service_netbios`, `service_admin_password`, `service_ous`, `service_ad_realm` och `ad_realm`. Kräver paketen `samba-ad-dc`, `winbind`, `libnss-winbind` och `krb5-user`. `libnss-winbind` lägger till `winbind` i datorns `/etc/nsswitch.conf` vid installationen; det går att ta bort, labbet har en egen. Riktigt test i `tests/real_ad.rs`.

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

## IPv6-prefix från leverantören (DHCPv6-PD)

Hemma får routern oftast inte en adress utan ett helt nät av leverantören, ett **delegerat prefix**. Det begärs med DHCPv6 i en så kallad **IA_PD**. Ett **/56** rymmer 256 nät av storleken **/64**, och varje LAN behöver ett /64 för att datorerna ska kunna välja sina adresser själva.

I routerns inspektor kryssar du i **Delar ut prefix (leverantör)**: gränssnittet mot kunden (med en IPv6-adress /64 och en router advertisement, som ger kunden standardrutten), en pool (t.ex. `fd00:100::/48`), delegerad längd (56) och lånetid. Hos kunden kryssar du i **Begär prefix (kund)**: gränssnittet mot leverantören och LAN-portarna. Varje LAN-port får sitt /64 i ordning, annonseras med SLAAC, och en `unreachable`-rutt tar hand om resten av prefixet. Leverantören får rutten till det delegerade prefixet. Byter leverantören pool begär kunden om prefixet, LAN:en får det nya och det gamla fasas ut. Ändras leverantörens inställningar börjar den med en tom leasedatabas, så att inga gamla lån förnyas.

Leverantören kör `kea-dhcp6` (paketet `kea-dhcp6-server`) i en egen mountnamnrymd med katalogen `/run/natlabb/pd/<nod>/`, så att datorns `/etc/kea` och tjänster inte rörs. Kunden kör `dhclient -6 -P` och `dnsmasq`. Inspektorn och `sudo natlabb pd labb.json` visar leasarna (prefix, kundens MAC, giltighetstid) och hur kunden delat upp prefixet. Med `natlabb mcp`: `pd_server` och `pd_client`. Mallen **IPv6-prefix från leverantören** visar det, och uppdraget **Prefix från leverantören** i Academy har en för liten delegerad längd att rätta.

Riktigt test i `tests/real_dhcpv6pd.rs`. Begränsningar: går inte över PPPoE; ritningens vägspårning känner inte till delegerade prefix (de bestäms först i det byggda nätet); ett delegerat prefix per kund; Ansible- och containerlab-exporten utelämnar det.

## VPN-gateway (WireGuard och OpenVPN)

Palettposten **VPN-gateway** skapar en router med vidarebefordran och en VPN-tjänst
(WireGuard). Dra en kabel mellan två VPN-gateways: den kabeln blir en tunnel. Ge varje
gateway en tunneladress och de nät den routar genom tunneln, till exempel i en labbfil:

```json
{
  "kind": "vpn",
  "engine": "wireguard",
  "vpn_address": "10.99.0.1/24",
  "vpn_networks": ["10.20.0.0/24"]
}
```

När nätet byggs skapar Nätlabb ett nyckelpar per gateway med `wg genkey` och `wg pubkey`,
skriver `wg0.conf` i tjänstens katalog (`/run/natlabb/svc/<nod>/s<nummer>/`) och startar
`wg-quick` i nodens namnrymd. Den andra sidans publika nyckel, tunneladress och nät hamnar
som en peer, så `wg-quick` lägger också till en rutt för varje nät som den andra sidan
routar genom tunneln. En dator bakom den ena gatewayn når då en dator bakom den andra utan
NAT, eftersom båda sidorna känner igen den andra sidans adresser. Nycklarna skapas
automatiskt och sparas bara i tjänstens katalog, aldrig i labbfilen.

Inspektorn visar gatewayns **Tjänster** med motor (WireGuard eller OpenVPN), **Läge**,
**Tunneladress** och **Nät genom tunneln**, och för fjärråtkomst dessutom **Gateway**.
Liveinfon visar om tunneln kör, **Handskakningen** (`wg show wg0 latest-handshakes`) och de
senaste loggraderna, med knappen **Starta om**. OpenVPN har ingen handskakningslista; dess
läge syns i `error.log`. Kabeln mellan två VPN-gateways ritas i ritytan som en streckad,
lila tunnel.

Valideringen före bygget varnar för en tunneladress som inte är välformad, ett nät som inte
är välformat, en gateway som inte har någon kabel till en annan gateway, en kabel som saknar
adress på den andra sidan och två gateways med samma tunneladress. Saknas wireguard-tools
byggs ingen tunnel, och valideringen varnar om det. **Starta om** i inspektorn stoppar och
startar tunneln. Riktigt test i `tests/real_vpn.rs` pingar mellan datorerna bakom var sin
gateway genom tunneln och visar att en ändrad tunneladress skrivs på båda sidorna.

**Felsök nätet** rapporterar en tunnel som inte är uppe (gränssnittet `wg0`/`tun0` saknas i
kärnan, eller en tunneladress är inte välformad), två gateways med olika motorer eller
WireGuard-nycklar som inte pekar på varandra (`wg show wg0 public-key` och `peers`), och ett
nät som en gateway inte routar genom tunneln, så att den andra sidan saknar rutt dit. **Paketflödet** visar inkapslingen: kabeln mellan gatewayerna bär ett
UDP-paket till motorns port (51820 för WireGuard, 1194 för OpenVPN) med det vanliga
IP-paketet inuti, och den andra gatewayn packar upp det igen innan paketet går vidare mot
datorn. Båda stegen syns med motor, adresser och portar, och det inre IP-paketet visas bredvid.

En AI-assistent kan sätta samma fält med `natlabb_edit` och `set_device`: `service_engine`
(`wireguard`, `openvpn` eller `strongswan`), `service_vpn_mode` (`site-to-site` eller `remote-access`),
`service_vpn_address` (tunneladressen med prefix, t.ex. `10.99.0.1/24`; en tom sträng tar bort
den), `service_vpn_networks` (näten bakom gatewayn som routas genom tunneln; ersätter listan) och
`service_vpn_gateway` (för fjärråtkomst). Fälten gäller nodens första tjänst och gör den till en
VPN-gateway när ingen motor anges; WireGuard är standard. En adress eller ett nät som inte är
välformat nekas, och fälten kan inte sättas i samma ändring som fälten för en annan sorts
tjänst. Mallen **VPN mellan två kontor** (`vpn`) har två VPN-gateways med var sin dator bakom
(10.60.1.0/24 och 10.60.2.0/24) och en WireGuard-tunnel mellan gatewayerna, över kabeln
10.60.0.0/24. Skapa den med `natlabb template vpn`.

Välj motorn `"openvpn"` i labbfilen för samma tunnel med en delad nyckel i stället:

```json
{
  "kind": "vpn",
  "engine": "openvpn",
  "vpn_address": "10.99.0.1/24",
  "vpn_networks": ["10.20.0.0/24"]
}
```

Nätlabb skapar då en 2048-bitarsnyckel en gång per bygge (`/dev/urandom`), skriver
`secret.key` och `service.conf` i båda ändarnas tjänstekataloger och startar OpenVPN i
nodens namnrymd. Sidan med lägst nod-id kopplar upp sig mot den andra sidans adress på
kabeln, den andra sidan lyssnar, och båda får en rutt för varje nät som den andra sidan
routar genom tunneln. Stoppet är tjänsternas vanliga stoppskript med `service.pid`, så en
omstart och nedrivning fungerar som för de andra tjänsterna. Nyckeln sparas bara i
tjänstekatalogen, aldrig i labbfilen. Riktigt test i `tests/real_vpn.rs` pingar mellan
datorerna genom OpenVPN-tunneln och fångar UDP-paketen på kabeln.

### IPsec (strongSwan, IKEv2)

Välj motorn **IPsec (strongSwan)** (`"strongswan"` i labbfilen) för en IPsec-tunnel mellan
två routrar, brandväggar eller VPN-gateways som är ihopkopplade med en kabel. Tjänsten kan
läggas på vilken router eller annan enhet med namnrymd som helst. Välj **+ Lägg till
tjänst → IPsec** i inspektorn för att lägga till tjänsten och slå på vidarebefordran.

```json
{
  "kind": "vpn",
  "engine": "strongswan",
  "vpn_networks": ["10.20.0.0/24"],
  "ipsec_psk": "valfri-nyckel",
  "ipsec_proposal": "aes256-sha256-modp2048"
}
```

Inloggningen är en förhandsdelad nyckel (standard) eller certifikat, se nedan.

IPsec har ingen tunneladress och inget tunnelgränssnitt. Gatewayernas adresser på kabeln är
IKE-ändpunkterna, `vpn_networks` är näten bakom gatewayn (trafikväljarna, `local_ts` och
`remote_ts`) och kärnan kapslar in trafiken mellan näten i ESP. En dator bakom den ena
gatewayn når alltså en dator bakom den andra utan NAT. Ange näten på båda sidorna; utan nät
skyddas bara gatewayns egen adress på kabeln.

Nätlabb kör värdens `charon` (`/usr/lib/ipsec/charon`, direkt därifrån) inuti nodens
namnrymd med en egen `strongswan.conf` och `swanctl/swanctl.conf` i tjänstens katalog
(`/run/natlabb/svc/<nod>/s<nummer>/`). charon har fasta sökvägar, så varje charon körs i en
egen mountnamnrymd (`unshare -m`) där `/etc/strongswan.conf`, `/etc/swanctl` och `/run` är
bindningar mot tjänstekatalogen (`strongswan.conf`, `swanctl/` och `run/`). Där hamnar
`charon.vici`, `charon.pid` och loggen `charon.log`, och `swanctl --load-all` och
`--list-sas` körs i samma namnrymd med `nsenter`. `stroke` (och därmed `charon.ctl`) laddas
inte. Datorns egna `/etc`, `/run` och strongSwan-tjänster rörs inte.
Sidan med lägst nod-id kopplar upp sig (`trap|start`), den
andra svarar (`trap`). Vid bygget startas den som svarar först. Nekas förhandlingen, eller
startas den andra sidan om, tar nästa paket mellan näten upp tunneln igen.

Autentiseringen är en **förhandsdelad nyckel** (`ipsec_psk`, 8-64 tecken). Är fältet tomt
skapar planen en slumpmässig nyckel per par vid varje bygge; sätts den på båda sidorna gäller
nyckeln på gatewayn med lägst id. **Krypteringsförslaget**
(`ipsec_proposal`) gäller både IKE och ESP och är som standard `aes256-sha256-modp2048`
(AES-256, SHA-256, Diffie-Hellman-grupp 14 med PFS). Nyckeln sparas bara i tjänstekatalogen
(läsbar för root), aldrig i datorns `/etc`. Ändras en sida byggs båda sidorna om.

**Certifikat** (`"ipsec_auth": "certificate"`, på båda gatewayerna): när nätet byggs skapar
ett fast rootskript med `openssl` en egen CA för labbet och en nyckel (ECDSA P-256) och ett
certifikat per gateway, med identiteten `<enhet>.natlabb` som SAN och IKE-ID (giltigt två år,
CA:n tio). CA:ns privata nyckel raderas direkt efter utfärdandet. Gatewayens nyckel ligger
bara i tjänstekatalogen (katalogen 0700, filen 0600) och finns aldrig i labbfilen, loggen,
förhandsgranskningen, rapporten, ögonblicksbilder, export eller svar till en AI. Nyckel och
CA skapas om vid varje bygge; en ändring av en IPsec-gateway bygger om alla, så att båda
sidorna alltid har certifikat från samma CA. Nedrivningen tar bort dem.

Med `ipsec_cert` får en gateway ett felaktigt certifikat, för att se vad som händer:
`expired` (utgånget), `wrong-ca` (signerat av en annan CA), `revoked` (i CA:ns spärrlista,
som båda sidorna läser) eller `wrong-identity` (utfärdat för `fel-<enhet>.natlabb`). Den andra
sidan nekar inloggningen och ingen tunnel kommer upp. Valideringen och **Felsök nätet** säger
varför, och inspektorn visar ämne, utfärdare, giltighetstid, fingeravtryck och orsaken ur
charons logg. `natlabb ipsec-ca FIL ENHET [--ut ca.pem]` visar detsamma och sparar labbets
CA-certifikat. Mallen `ipsec-certifikat` (`natlabb template ipsec-certifikat`) är ett färdigt
exempel.

Inspektorns IPsec-sektion har fälten nyckel, krypteringsförslag och **Nät bakom gatewayn**.
Liveinfon visar en rad med antal IKE-SA och CHILD-SA och räknarna för trafiken (byte och
paket in och ut) och hela `swanctl --list-sas` mot nodens egen vici-socket, tillsammans med
de senaste raderna ur `charon.log` och `error.log`. **Felsök nätet** rapporterar en tunnel som inte är uppe
(charon svarar inte, ingen IKE-SA eller ingen CHILD-SA), olika motorer, olika nycklar eller
förslag och nät som inte skyddas av tunneln. **Paketflödet** visar att kabeln mellan
gatewayerna bär ett ESP-paket (IP-protokoll 50, krypterat) i stället för det vanliga
IP-paketet.

Via CLI och MCP sätter `set_device` fälten `service_engine: "strongswan"`,
`service_vpn_networks` (näten bakom gatewayn, samma fält som för de andra VPN-motorerna),
`ipsec_psk`, `ipsec_proposal`, `ipsec_auth` (`psk` eller `certificate`) och `ipsec_cert`.

Programmen `swanctl` och `charon` (paketen `strongswan-swanctl` och `strongswan-charon`)
måste vara installerade, annars varnar valideringen och ingen tunnel byggs; de är
`Suggests` i debianpaketet. Kärnan måste ha ESP (`CONFIG_INET_ESP`, modulen `esp4`); utan
den kommer IKE-SA:n upp men ingen trafik går. Ubuntus AppArmor-profiler för `charon` och
`swanctl` tillåter bara `/etc/strongswan.conf`, `/etc/swanctl/**` och `/run/charon.*`. Det
är just de sökvägarna charon och swanctl ser i sin mountnamnrymd, så inga ändringar i
`/etc/apparmor.d` behövs. Riktigt test i `tests/real_ipsec.rs` kontrollerar att varje
namnrymd får en egen charon och en IKE-SA, och (när kärnan har ESP) att datorer bakom var sin
router når varandra genom tunneln och att en fångst på kabeln visar ESP i stället för ICMP.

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
går genom, eller lyssna på en speglad port i en switch, se [Portspegling](#portspegling-span).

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

## Loggserver (syslog)

**+ Lägg till tjänst → Loggserver** startar rsyslog, som tar emot på UDP och TCP 514 (`"syslog"` med
motorn `"rsyslog"`). Under **Loggar** i inspektorn anger du på de andra enheterna vart de ska skicka
(`syslog_server`, `syslog_tcp`). Varje sådan enhet får en egen rsyslog som skickar nodens tjänsteloggar
och gränssnittens händelser (`ip monitor link`), märkta med nodens namn. Serverns liveinfo visar
raderna med filter på nod; texten rensas från styrtecken eftersom den kommer från andra enheter.

Serverloggen ligger i `/run/natlabb/svc/<nod>/s<nummer>/log/natlabb.log` och kortas vid 1 MB. Loggar
från Bind9 (som skriver under `/var/cache/bind`) och DHCP skickas inte. Paketet heter `rsyslog`.

## SIEM: upptäck och utred

**+ Lägg till tjänst → SIEM** på en dator startar en liten insamlare (ett eget program i `natlabb`, som körs som nobody; inga extra paket) som tar emot syslog på UDP och TCP 514, i formaten RFC 3164 och 5424. **Samla från alla** ställer in loggservern på alla enheter som kan logga och visar först vilka inställningar som ändras. Mallen **SIEM: upptäck och utred** (`natlabb template siem`) är ett litet företag med en uppgift för eleven.

Det här når SIEM:et:

- Brandväggen: nekad trafik, och tillåten trafik för regler med loggning.
- Access-listor: nekad trafik och rader med `log`.
- IDS-larm (Suricata och Snort), inloggningar på RADIUS (802.1X), webbserverns åtkomstlogg (401 räknas som misslyckad inloggning), utdelade DHCP-adresser, rader med `Failed password` eller `Accepted password` och rader som skickas från en terminal i en nod med `logger -n <SIEM:ets adress> -d "text"` (utan `-n` går `logger` till datorns egen logg, inte till labbet).
- Säkerhetsbrott på port på en Linuxbrygga med port security.

Brandvägg och access-lista loggar med nflog (grupp 71) bara när noden skickar till ett SIEM, så andra labb byggs som förut.

Fönstret **SIEM** visar ett tidsdiagram per källa, filter (tid, enhet, källa, allvar, adress, text), larmen med läge (ny, under utredning, stängd) och anteckning, och händelserna bakom det valda larmet. Enheterna i larmet markeras på ritytan, och öppna larm syns som varningar på dem. Reglerna ändras under tjänsten: tröskel, följd, ny i nätet och stort utflöde. Förvalda regler: Portskanning, Gissade lösenord, IDS-larm och tillåten anslutning, Säkerhetsbrott på port, Stort utflöde till ny mottagare och Ny enhet i nätet (avstängd). `natlabb siem labb.json [--larm] [--sok TEXT] [--minuter N] [--json]` skriver ut detsamma, och MCP-verktyget `natlabb_siem` läser det.

Begränsningar:

- Syslog är oskyddat: vem som helst i labbnätet kan skicka en rad i en annan enhets namn. Texterna rensas från styrtecken och kortas, och de är data att utreda.
- Port security samlas inte från Open vSwitch eller i läget som bara släpper paketen, eftersom inget skrivs då. Inloggningar över SSH samlas inte (labbet har ingen loggning för det), och Bind9:s egna filer skickas inte.
- Regeln Stort utflöde kräver en flödesinsamlare och har inget att jämföra med förrän den samlat längre än regelns tid.
- Lagret rymmer 2000 händelser och 512 KiB; de äldsta kastas. Händelser och larm försvinner när nätet rivs eller reglerna ändras (SIEM:et startas om). Anteckningar och lägen sparas i ritningen.
- SIEM:et måste ligga på den här datorn i ett labb delat över flera datorer, och det följer inte med till Ansible eller containerlab.

## Övervakning med SNMP och larm

**SNMP-agent** (`+ Lägg till tjänst`) startar `snmpd` på en enhet, bara läsning med SNMP v2c.
Enhetstypen **Övervakning** i paletten är en dator som frågar målen med några sekunders mellanrum.
Ett larm visas i Nätverksöversikten och som ett märke på ritytan när ett mål inte svarar eller ett av
dess kabelanslutna gränssnitt är nere, och försvinner när felet är borta. Mallen **overvakning** visar
det: stäng av länken mellan routern och datorn.

Communitysträngen (standard `natlabb`) är en hemlighet: den står bara i tjänstens konfigurationsfil,
maskeras i förhandsgranskningen och loggen och kommer inte med i labbrapporten. Den skickas däremot i
klartext över nätet, som alltid med SNMP v2c. Debians MIB-filer behövs inte.

Via CLI och MCP sätter `set_device` fälten `service_engine` (`snmpd` eller `netsnmp`),
`service_community` och `service_targets`. Paketen heter `snmpd` och `snmp`.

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

Kräver FRR:s `pathd` och `staticd` (ingår i paketet `frr` i Ubuntu). Riktigt test i `tests/real_sr.rs`. Begränsningar: bara IPv4; ingen snabb omväg (TI-LFA), för FRR räknar ut reservvägar men Linuxkärnan använder dem inte, så avbrottet blir lika långt; ingen SRv6 genom IS-IS, för `isisd` i Ubuntu 24.04:s FRR 8.4 kan inte dela ut SRv6-lokatorer (statisk SRv6 finns nedan); adjacency-SID:en väljs av FRR och går bara att ange som nummer; `pathd` prövar bara det första steget i listan, så ett fel längre fram märks inte.

### SRv6

Segment Routing över IPv6 skriver vägen som en lista av IPv6-adresser i paketet, utan etiketter och utan FRR. Kryssa i **SRv6** i routerns routingdel. Varje SRv6-router har en **locator** (/48 eller /64, annars väljs `fc00:0:N::/48`) som dess **SID** tas ur: `::1` skickar vidare (End), `::e00`, `::e01` ... skickar till en viss granne (End.X), `::d000` och uppåt packar upp i en VRF (End.DT46) och `::d4`, `::d6` packar upp i den vanliga tabellen. Grannar är SRv6-routrar med globala IPv6-adresser i samma nät på en gemensam länk.

Nätlabb räknar ut kortaste vägen ur ritningen och lägger in allt i kärnan med `ip -6 route ... encap seg6local` och `encap seg6`. **L3VPN**: kryssa i VRF:er, så delas de med VRF:en med samma namn i de andra SRv6-routrarna, IPv4 och IPv6 (anslutna nät och statiska rutter). **Styrda vägar** har ett namn, ett mål, en lista med routrar (`p2`) eller grannlänkar (`p2>p3`) att gå genom, och vilka VRF:er eller nät de gäller. Högst 6 segment.

Bara grannlänkarna är betrodda: på andra gränssnitt kastas paket till routerns locator och paket som redan har en segmentlista. Brandväggen gäller paketet efter att det packats upp. Det yttre huvudet tar 40 byte plus 8 och 16 byte per segment, så sätt MTU 1600 på länkarna mellan SRv6-routrarna.

Vägspårningen och paketflödet visar segmentlistan, routerns inspektor och rapporten visar SID och vägar, och ögonblicksbilder visar skillnader i det byggda nätet. `natlabb srv6 labb.json` skriver tabellen, och i `natlabb mcp` finns fälten `srv6` och `srv6_off`. Mallen **SRv6: styrd väg och L3VPN** har en kort och en lång väg och en kund i två VRF:er.

Kärnan behöver `CONFIG_IPV6_SEG6_LWTUNNEL` (och `CONFIG_NET_VRF` för L3VPN). Riktigt test i `tests/real_srv6.rs`. Begränsningar: inget routingprotokoll delar ut SID:en (FRR 8.4 kan inte, och FRR 10 används inte för det), så en bruten länk läggs inte om förrän nätet byggs om med länken borttagen; ingen komprimerad SID (uSID); ingen HMAC; Ansible- och containerlab-exporten utelämnar SRv6; delade labb på flera datorer är inte provade.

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

## IS-IS

Kryssa i **IS-IS** under Dynamisk routing (FRR:s `isisd`, i samma ramverk som OSPF). Varje router har en **area** (t.ex. `49.0001`), ett **system-id** (tomt = ur enhetens nummer), en **nivå** (1, 2 eller båda) och gränssnitt med egen nivå, **metrik** (10) och **passivt** läge. Samma instans bär IPv4 och IPv6. **Lösenord** skyddar hello och LSP:er med MD5 och visas aldrig i förhandsgranskningen eller för AI:n. Anslutna och statiska rutter och standardrutten kan annonseras.

Grannar på nivå 1 kräver samma area. En router på bara nivå 1 får en standardrutt mot närmaste router på båda nivåerna. FRR 8 för **inte** nivå 1-nät till nivå 2: andra areor lär sig bara de nät som nivå 1-2-routrarna själva sitter i, och ritningen varnar när det gör att ett nät inte nås. IS-IS körs inte i VRF:er. Inspektorn och ögonblicksbilderna visar grannarna, och vägspårningen räknar IS-IS-vägarna (avstånd 115, efter OSPF). Med `natlabb mcp` sätts det med `set_device` och `isis`. Mallen **IS-IS med två areor** och en lektion i kursen om dynamisk routing visar det, och `tests/real_isis.rs` provar det på riktigt.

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

## Trådlöst nät

Dra in en **Accesspunkt** från paletten, koppla en kabel till en switch och en länk till varje dator. Datorns länk blir trådlös (prickad på ritytan): den får gränssnittet `wlan0` och adresser, DHCP och gateway ställs in precis som på en kabel. En router kan också vara trådlös (kryssa i **Trådlös** på länken). Mallen **Trådlöst nät** visar det. Det kräver paketen `iw`, `hostapd` och `wpasupplicant` och kärnans modul `mac80211_hwsim`.

- Skydd: WPA2-PSK, WPA3-SAE (med PMF) eller öppet. Lösenordet är 8 till 63 tecken, tomt = `natlabb123`. Varje dator kan få ett eget lösenord på länken, till exempel för att visa vad som händer med fel lösenord.
- Kanal 1-11 (2,4 GHz) eller 36, 40, 44, 48 (5 GHz), och eventuellt ett VLAN på kablarna för nätet.
- Panelen visar anslutna datorer hos accesspunkten och datorns anslutning och signal. Med `natlabb mcp` sätts det med `set_device ap` och `set_interface wifi` och `wifi_ssid`.

**Datorns eget wifi rörs aldrig.** Radiokorten är simulerade och skapas av Nätlabb inne i accesspunktens namnrymd, så NetworkManager och andra program ser dem aldrig. Nätlabb tar bort korten innan datorernas namnrymder rivs (tar du själv bort en trådlös dators namnrymd flyttar kärnan det simulerade kortet till datorn tills accesspunkten rivs). Nätlabb kör bara `iw` mot kort som heter `nl-<nod>` och har drivrutinen `mac80211_hwsim`. Modulen laddas med `radios=0` om den inte redan finns och laddas aldrig ur. Korten hos en accesspunkt (eller en roaminggrupp) hör bara varandra, så olika grupper och labb stör inte varandra. Spärrar datorns flygplansläge eller `rfkill` all radio gäller det även de simulerade korten.

**Flera nätnamn.** En accesspunkt kan sända upp till fyra SSID (**Lägg till SSID**), vart och ett med eget skydd, lösenord, VLAN, dolt nätnamn och klientisolering. Har något nät ett VLAN ska switchporten mot accesspunkten vara en trunk som bär det taggat; ett nät utan VLAN går otaggat. Datorns nät väljs på den trådlösa länken (**Nät (SSID)**). Klientisoleringen stoppar trafik mellan datorer genom samma accesspunkt, inte mellan accesspunkter.

**Roaming.** Accesspunkter med samma **Roaminggrupp** och SSID är ett nät. Datorn kopplas till en av dem och börjar där. I det byggda nätet flyttas den med **Flytta till <accesspunkt>** i datorns panel, och byter av sig själv om accesspunkten försvinner (prova med feltestet, `--fel "accesspunkt ap1"`). Panelen visar accesspunkt, kanal och signal samt hur lång tid varje byte tog, till exempel "laptop bytte från ap1 till ap2 på 250 ms", och hur många ping som försvann. Switcharna lär sig den nya porten, och DHCP-adressen behålls. Spårningen och paketflödet går via den accesspunkt datorn är ansluten till. **Snabb övergång (802.11r)** slås på i hela gruppen; i det simulerade radiot är vinsten liten, och på en långsam dator kan ett byte nekas en gång och göras om.

Alla radiokort i en grupp skapas i den första accesspunktens namnrymd, så datorn hör gruppens accesspunkter men inte andra gruppers eller labbs. Signalstyrkan är densamma överallt: läget på ritytan styr inte vilken accesspunkt datorn väljer.

`show wlan summary` och `show wireless client summary` i kommandoraden visar näten och var datorerna är. Mallen **Trådlöst kontor: roaming och gästnät** (`natlabb template tradlost-kontor`) har två accesspunkter med ett kontorsnät i VLAN 10 och ett gästnät i VLAN 20 som bara når internet.

Lösenorden står bara i `/run/natlabb/wifi/<nod>/` (filer med rättigheterna 0600) och visas inte i förhandsgranskningen, loggen eller rapporten. Gränser: ett trådlöst gränssnitt per dator, inget länkaggregat, VLAN-undergränssnitt, 802.1X eller kabelegenskaper på en trådlös länk, och containerlab- och Ansible-exporten tar inte med det. Alla ändringar i det trådlösa bygger om alla radiokort. Riktiga test i `tests/real_wifi.rs` och `tests/real_wifi_roaming.rs`.

### WPA2- och WPA3-Enterprise

Välj skyddet **WPA2-Enterprise** eller **WPA3-Enterprise** på ett SSID så loggar var och en in med eget konto mot en RADIUS-server i labbet (PEAP med MSCHAPv2, samma konton som för 802.1X). Accesspunkten får en egen adress på bryggan (**AP-adress**, i samma nät som servern, otaggat), serverns adress och den delade hemligheten; den läggs själv till som klient på servern. På datorns trådlösa länk anger du användarnamn och kontots lösenord. Mallen **Trådlöst på företaget: konto och VLAN** visar det med två accesspunkter.

- Har kontot ett VLAN på RADIUS-servern hamnar datorn i det, annars i nätets eget VLAN. Kabeln till switchen bär VLAN:en taggade.
- Servern får ett certifikat från labbets CA med namnet `radius.natlabb`. Datorn kontrollerar både utfärdaren och namnet, och det går inte att stänga av: utan kontrollen kan en accesspunkt med samma nätnamn ta emot inloggningen.
- WPA2-Enterprise använder nyckelhanteringen WPA-EAP, WPA3-Enterprise använder SHA-256 (WPA-EAP-SHA256) med obligatorisk PMF. 192-bitarsläget och EAP-TLS (certifikat för användarna) finns inte.
- Vem som är inloggad på vilken accesspunkt, och i vilket VLAN, syns i accesspunktens panel och med `show wireless client summary`.
- Att byta accesspunkt ger en ny inloggning; snabb övergång (802.11r) finns inte för Enterprise.
- RADIUS-servern måste ligga på samma dator som accesspunkten. Datorernas VLAN ändras först vid nästa inloggning eller bygge.

En AI-assistent sätter `ap.security` till `wpa2-enterprise` eller `wpa3-enterprise` med `ap.radius`, och `set_interface` med `wifi_user` och `wifi_password`. Riktigt test i `tests/real_wifi_enterprise.rs`.

## PPPoE (uppringning mot en leverantör)

En router kan spela internetleverantör och en annan kunden som ringer upp, precis som med fiber eller DSL. Det kräver paketen `ppp` och `pppoe` (rp-pppoe) och kärnans modul `pppoe`.

- **Leverantören** (**Tar emot** under **PPPoE** i inspektorn) får ett gränssnitt mot kunderna, routerns adress i sessionerna (`10.64.0.1`), en adresspool (`10.64.0.100`, 50 adresser) och konton med namn, lösenord och eventuellt en fast adress utanför poolen. Inloggningen är CHAP. `pppoe-server` startas i nodens namnrymd.
- **Kunden** (**Ringer upp**) får ett WAN-gränssnitt utan egen adress, användarnamn och lösenord. `pppd` ringer upp med kärnans PPPoE-modul och ger `ppp0` adressen, standardrutten och MTU 1492. Trafiken från LAN:et maskeras ut genom `ppp0` (går att stänga av) och TCP:s MSS kläms till 1452. Försvinner länken ringer `pppd` upp igen av sig själv.

Ta inte med någon standardgateway på kunden. Lösenord tomma i ritningen blir `natlabb`, och de får inte börja med `@` eller innehålla citattecken eller bakstreck. De står bara i `/run/natlabb/pppoe/<nod>/` (filer med rättigheterna 0600), aldrig på `pppd`:s kommandorad, och visas inte i förhandsgranskningen, loggen eller rapporten.

`pppd` läser alltid `/etc/ppp` (där datorns egna skript startar om tjänster) och skriver pid-filer i `/run`. Nätlabb kör därför programmen i en egen mountnamnrymd, där `/etc/ppp` är nodens egen katalog och `/run` ett eget tmpfs, så att datorns filer och PPPoE-anslutning inte berörs.

**PPPoE-status** visar läget (ansluten, kopplar upp, inloggningen nekades), adressen, upptiden och loggen, och hos leverantören sessionerna. Med `natlabb mcp` sätts det med `set_device` och `pppoe` respektive `pppoe_server`.

Vägspårningen och paketflödet följer sessionen och säger varför den inte kommer upp (fel lösenord, okänt konto, ingen leverantör). Mallen **PPPoE mot en leverantör** (`natlabb template pppoe`) visar det.

Gränser: bara IPv4, ett gränssnitt per sida, och NAT på `ppp0` går inte att kombinera med brandväggszonerna. Riktigt test i `tests/real_pppoe.rs`.

## GRE-tunnlar

En GRE-tunnel kopplar ihop två routrar genom ett nät som inte känner till det de har bakom sig. I ruttens ögon är tunneln en kabel: den får en egen inre adress, och statiska rutter, OSPF (som punkt-till-punkt) och BGP kan gå i den. Lägg till den under **Tunnlar (GRE)** i routerns panel (namn, källa, den andra sidans adress i underlaget, inre adress, nyckel och MTU), med `set_device gre` i styrningen eller i kommandoraden:

```
interface Tunnel0
 ip address 10.255.0.1 255.255.255.252
 tunnel source Gi0/0
 tunnel destination 203.0.113.2
 tunnel key 42
 tunnel protection ipsec shared-key en-lang-nyckel
```

Tunneln får MTU 1476 (1472 med nyckel, 1400 med IPsec) och MSS kläms på TCP genom den. **Kryptera med IPsec** krypterar GRE-paketen mellan de två adresserna (strongSwan i transportläge); en nod kan inte samtidigt ha en IPsec-gateway. Spårningen och paketflödet visar det yttre och det inre huvudet, och säger till om vägen till tunnelns andra ände går genom tunneln själv (rekursiv routing, så att tunneln går upp och ner). Mallen **GRE-tunnel mellan två kontor** visar allt. Kräver kärnmodulen `ip_gre`.

**IPv6 i tunneln.** Ange även **Inre IPv6** (t.ex. `fd00:1::1/64`, i kommandoraden `ipv6 address`) så går IPv6 i samma tunnel, med statiska rutter, OSPFv3 eller BGP.

Gränser: ingen VRF för tunneln, underlaget är IPv4 (kärnan klarar `ip6gre`, men Nätlabb bygger det inte), och Cisco-importen hoppar över tunnelgränssnitt.

## DMVPN

DMVPN (fas 3) binder ihop många kontor utan att varje par behöver en egen tunnel: ett nav och kontor med ett multipunktsgränssnitt (mGRE) och FRR:s `nhrpd`. Kontoren registrerar sig hos navet. De första paketen mellan två kontor går genom navet, som säger till om en kortare väg (`ip nhrp redirect`), och sedan går trafiken direkt (`ip nhrp shortcut`). Ett nytt kontor läggs till utan att navet eller de andra ändras.

Slå på det under **DMVPN** i routerns panel (roll, inre adress i det gemensamma nätet, källa, navets adresser hos kontoren, nät-id, nyckel, NHRP-lösenord, giltighet och IPsec), med `set_device dmvpn` eller i kommandoraden (`interface Tunnel0`, `tunnel mode gre multipoint`, `ip nhrp ...`, `show ip nhrp`, `show dmvpn`). Kör OSPF på `dmvpn0` (punkt-till-multipunkt) eller statiska rutter via navet. Spårningen säger att första paketet går via navet och sedan direkt, och att nya genvägar inte kan bildas när navet är nere (de som finns lever tills giltigheten gått ut). Mallen **DMVPN med ett nav och tre kontor** visar allt. Kräver paketet `frr` och kärnmodulerna `ip_gre`, `nfnetlink_log` och `nft_log`.

**IPv6 i tunneln.** Ge navet och kontoren en **Inre IPv6** i ett gemensamt nät (t.ex. `fd00:ff::1/64`): kontoren registrerar båda adresserna hos navet, och IPv6 går över samma IPv4-underlag. **IPv6 mellan två kontor går alltid via navet**: `nhrpd` i FRR 8.4 och 10.7 bildar inga genvägar för IPv6 (frågan når det andra kontoret men svaret kommer aldrig fram), så Nätlabb ber inte om dem. `show ipv6 nhrp` och panelen visar cachen. Ruttningen för IPv6 är statiska rutter via navet eller BGP: OSPFv3 får inga grannar, för tunneln har medvetet ingen länklokal adress (med en sådan registrerar `nhrpd` i FRR 8.4 inte den globala).

Gränser: ett nav per nät, IPv4 som underlag (`nhrpd` skickar ingenting över `ip6gre`) och ingen VRF. NHRP-lösenordet kräver FRR 10 (FRR 8.4 i Ubuntu 24.04 har inget sådant kommando, så det används inte där). IPsec går i transportläge med en fälla mot vilken adress som helst i stället för `tunnel protection` via vici, och kan inte kombineras med GRE-tunnlar eller en IPsec-gateway på samma router.

## SD-WAN

SD-WAN binder ihop upp till åtta routrar ("kontor") med krypterade tunnlar (WireGuard) över flera förbindelser och väljer väg efter hur de faktiskt mår. Markera en router, kryssa i **Med i SD-WAN** och lägg till 1-4 underlag (WAN-förbindelser): ett namn ("färg", t.ex. `internet` eller `mpls`), gränssnittet och vid behov gatewayen. Tunnlar byggs mellan underlag med samma färg, mellan alla kontor eller bara till navet. Näten bakom kontoret tas ur ritningen om de inte skrivs in. Nycklarna genereras vid bygget och sparas inte i labbfilen.

En agent per kontor (`natlabb sdwan-agent`) skickar fem små prober i sekunden i varje tunnel och mäter fördröjning (i ett håll), jitter och förlust över tio sekunder. Trafiken delas i klasser med krav:

| Klass | Känns igen på | Förlust | Fördröjning | Jitter |
|---|---|---|---|---|
| Samtal | DSCP 46 | 1 % | 150 ms | 30 ms |
| Video | DSCP 34 | 2 % | 200 ms | 50 ms |
| Affärssystem | DSCP 18 | 2 % | 200 ms | 100 ms |
| Övrigt | allt annat | 5 % | 400 ms | 200 ms |

Kraven, det föredragna underlaget och lastdelning ändras i fönstret **SD-WAN** (**Fönster**-menyn) eller med `set_sdwan`; matchning på port, protokoll och nät går att ange i labbfilen och med `set_sdwan`. Klassen byter väg direkt när kraven bryts och går tillbaka först efter 30 sekunder utan fel. Håller ingen kraven tas den bästa. Fönstret visar mätvärden, MOS, tidslinje, vald väg och varför den byttes. Samma sak ger `natlabb sdwan FIL`, `show sdwan` och `natlabb_sdwan`. Mallen **SD-WAN: huvudkontor och två filialer** har Internet och MPLS med olika fördröjning.

Klassvalet görs med nftables-märken och policyregler med märke och tabell 5000-5007 (prioritet 900-907). Dör agenten ligger de senast valda rutterna kvar.

Begränsningar: bara IPv4. Trafik till Internet går alltid ut lokalt, bara näten bakom de andra kontoren går i tunnlarna. Inte i delade labb eller tillsammans med VRF, EVPN eller MPLS i samma router. Varje riktning väljer väg för sig, och DSCP kopieras inte till det yttre huvudet. En brandvägg på kontorets router måste släppa in UDP 51900-51931. Paketvägen följer det byggda valet, annars det föredragna underlaget, och känner inte paketets DSCP. Kräver `wireguard-tools` och kärnans WireGuard (eller `wireguard-go`).

## NAT64 och DNS64

Datorer med bara IPv6 kan nå servrar med bara IPv4. Det kräver paketet `tayga` (översättningen sker i vanlig användarrymd genom ett TUN-gränssnitt, utan egna kärnmoduler) och `bind9` för DNS64.

- **NAT64** (kryssrutan i routerns inspektor) ger routern gränssnittet `nat64` med `tayga`. Routern behöver IPv6 påslaget, en IPv6-adress mot datorerna, en IPv4-adress mot servrarna och vidarebefordran. Paketen ur IPv4-poolen maskeras bakom routerns vanliga adress, så servrarna behöver ingen rutt tillbaka. **Prefix** är tomt = `fd64:ff9b::/96`, **IPv4-pool** tom = `192.168.255.0/24` (får inte krocka med adresser i labbet).
- **DNS64** (i en Bind9-servers inställningar) svarar med en IPv6-adress i prefixet för namn som bara har en IPv4-adress. Prefixet måste vara samma som NAT64-routerns.
- Datorerna har bara IPv6: adress, standardgateway mot routern och namnservern (DNS-servern).

Det välkända prefixet `64:ff9b::/96` går att skriva in, men RFC 6052 förbjuder det för privata IPv4-adresser och `tayga` följer det (även dokumentationsnäten räknas dit), så ritningen varnar.

**NAT64-status** visar om `tayga` kör, paketräknarna och vilka IPv6-datorer som har fått en IPv4-adress (tabellen skrivs då och då). Vägspårningen och paketflödet visar översättningen åt båda hållen. Med `natlabb mcp` sätts det med `set_device` och `nat64` respektive `service_dns64`. Mallen **NAT64 och DNS64** (`natlabb template nat64`) visar det: `ping server.lab.test` från `pc1`.

Gränser: en `tayga` per router, bara /96-prefix, brandväggens zoner gäller inte gränssnittet `nat64`, och IPv4 till IPv6 (servrar med bara IPv6) stöds inte. Riktigt test i `tests/real_nat64.rs`.

## Routingstabell, ARP och MAC-tabell

Inspektorn för routrar och datorer visar **Routingtabell** och **ARP-tabell**. Routingtabellen har mål, nästa hopp, gränssnitt och källa: ansluten, statisk eller dynamisk. Innan nätet är byggt visas tabellen som ritningen ger, "enligt ritningen".

Inspektorn för en switch visar **MAC-tabellen**: MAC-adress, VLAN, port, typ (dynamisk, statisk eller lokal) och ålder. Du kan filtrera på VLAN, port eller MAC. Tryck **Uppdatera**, eller låt tabellen uppdateras av sig själv. En adress som har bytt port markeras. Fungerar för Linux-bryggor och Open vSwitch.

I terminalen: `sudo natlabb mac FIL SWITCH` och `natlabb routes FIL ENHET`. Som root visar `routes` den riktiga tabellen om nätet är byggt.

## IPv6

Nätlabb stänger av IPv6 i varje enhet som standard, så att fångsterna blir rena. Ta bort **Stäng av IPv6** i inspektorn för varje dator och router som ska använda IPv6. Skriv sedan adresserna med prefix på gränssnitten (`fd00:10::5/64`), eventuellt tillsammans med en IPv4-adress (dual stack), och routerns adress i fältet **IPv6-gateway**. Statiska rutter skrivs som för IPv4; mål och nästa hopp ska vara av samma slag.

- Routrar med vidarebefordran på skickar vidare båda familjerna. Adresserna går att använda direkt efter bygget (grannkontrollen DAD är avstängd i labbet).
- Brandväggens zoner och regler gäller även IPv6 (egna `ip6`-tabeller). Regler med en IPv4-adress gäller bara IPv4, och tvärtom. Standardbrandväggen nekar IPv6 in från WAN utom vidarebefordrade portar. Portvidarebefordran kan gå till en IPv6-adress, och IPv6 kan maskeras (NAT66) om du slår på det, se [Linux-router](#linux-router-nat-och-brandvägg).
- **Följ vägen**, **Sök fel** och paketflödet hanterar båda familjerna. För IPv6 visas grannupptäckten (ND) i stället för ARP. Har en enhet IPv6-inställningar medan IPv6 är avstängt varnar Nätlabb, med en knapp som slår på det.
- **Annonser och DHCPv6:** på routern, under **IPv6: annonser och DHCPv6**, väljer du gränssnitt och SLAAC eller DHCPv6 (gränssnittet behöver en adress med /64). På datorns gränssnitt väljer du **IPv6 automatiskt**. Mallen **Dual stack** visar SLAAC. I CLI/MCP: `router_advertisements` i `set_device` och `auto6` i `set_interface`.
- DHCPv6-klienten är `dhclient -6` med samma hjälpprocess som för IPv4. Ett lån som servern tar tillbaka i förtid (NAK eller release) ligger kvar tills det går ut eller ersätts.
- Gränser: gatewayen får inte vara en länklokal adress (`fe80::`), automatisk adressering ger bara IPv4 och brandväggens räknare i liveinfon visar bara IPv4.

## Labbtester

Skriv vad som ska gälla i labbet och prova allt på en gång: "pc1 ska nå webben på port 443", "gästnätet ska INTE nå servern", "trafiken ska gå genom r2". Fönstret **Labbtester** öppnas från menyn eller med Ctrl+K. Där lägger du till, ändrar, stänger av och kör tester, ett i taget eller alla. **Föreslå tester** ger förslag som beskriver hur nätet är nu (dator till gateway och tjänster, det som access-listor och brandvägg stoppar, routinggrannar), och du kryssar i vilka som ska läggas till. Med **Kör efter varje bygge** (avstängt från början) körs testerna några sekunder efter att ett bygge lyckats.

Testerna har samma slag av mål som [uppdragen](#egna-uppdrag-och-prov): når och når inte (ping, TCP- eller UDP-port), namn, väg, grannar, tjänst, rutt, adress, VLAN, DHCP-lån och HTTPS. De sparas i labbfilen (högst 200) och påverkar aldrig bygget. Byter en enhet namn följer testerna med. Tas en enhet bort står testet kvar och går inte att prova.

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

## Adressplanerare

**Nät → Adressplanerare…** (eller Ctrl+K) delar upp ett eller flera IPv4-nät efter antalet enheter i ritningens nät (switchar, VLAN och länkar), och kanske ett IPv6-block med ett /64 per nät. Varje nät får fältet **Plats för**, störst först och rätt justerat, /30 eller /31 på routerlänkar och /32 på loopbackar. Gateway ligger först eller sist, sedan servrar, sedan klienter, och ett DHCP-område räknas ut där det finns en DHCP-server. Nät kan låsas. Publika nät (till exempel leverantörens), nät som överlappar andra och nät som går till datorns gränssnitt är låsta från början.

**Förhandsvisa** listar allt som ändras: gränssnitt, gateway, DHCP, statiska rutter, routingprotokollens nät, access-listor, brandvägg, NAT, DNS, VRRP och VPN-nät. Det som inte säkert går att översätta ändras inte utan står under **Se över själv**, liksom fri text. **Använd** är ett ångra-steg. Planen kan kopieras som CSV eller sparas som CSV eller labbrapport. Fliken **Kalkylator** visar nätadress, broadcast, mask och wildcardmask och delar ett nät i N delar.

```
natlabb adressplan lab.json --nat 10.10.0.0/16              # förslag, ändrar inget
natlabb adressplan lab.json --nat 10.10.0.0/16 --anvand -o ny.json
natlabb adressplan lab.json --nat "10.10.0.0/16, 2001:db8:10::/48" --csv
natlabb adressplan rakna 10.0.0.0/22 --dela 5
```

Flaggorna `--gateway-sist`, `--lank31`, `--gruppera`, `--reserv`, `--las NAMN`, `--las-upp NAMN`, `--json` och `--rapport` finns också. AI:n har verktyget `natlabb_address_plan` (bara förslag).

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

## Labbrapport

**Arkiv → Exportera rapport…** eller `natlabb report lab.json --ut rapport.html` skriver en fristående HTML-fil om nätet: ritningen, enheterna, adressplanen, VLAN, rutter, NAT och tunnlar, DHCP, brandväggsregler, tjänster och resultatet av kontrollen och felsökningen (på ritningen, inte på ett byggt nät). Öppna filen i webbläsaren och skriv ut till PDF. Den har inga skript och hämtar inget utifrån.

Lösenord och nycklar tas inte med. Rapporten visar bara uttryckligen valda fält; anteckningar, egna webbsidor, SQL, QEMU-argument, containerkommandon och IDS-mönster utelämnas, och nft-regler rensas på kommentarer och texter. Lägg ändå inte hemligheter i namn på enheter eller i adressfält, och titta igenom rapporten innan du delar den.

## Ögonblicksbilder och jämförelse

**Arkiv → Ögonblicksbilder…** sparar ritningen med ett namn, och är nätet byggt även dess läge: länkar uppe eller nere, adresser, rutter med protokoll, grannar, MAC-tabeller, nftables- och Open vSwitch-regler och om tjänsterna kör. Två bilder, eller en bild och läget nu, jämförs som en lista per enhet, till exempel "r1: rutten 10.0.2.0/24 går nu via 10.0.0.2 i stället för via 10.0.1.2". Räknare, åldrar, ordning och MAC-adresser (som byts vid ombygge) räknas inte som skillnader, och grannar och MAC-poster redovisas bara när de har bytt värde. Lösenord visas aldrig, bara att de har ändrats.

**Återställ ritningen** går att ångra med Ctrl+Z. Är nätet byggt erbjuds att bygga skillnaden som vanligt. Har någon ändrat direkt i det byggda nätet (till exempel med `ip route`) utan att ritningen ändrats, riv nätet och bygg om.

Bilderna ligger bredvid labbfilen i `<labbfilen>.ogonblick/` (t.ex. `lab.json.ogonblick/`) och följer med om både filen och katalogen flyttas. Ritningen kan innehålla lösenord, så katalogen har läget 0700 och filerna 0600. En osparad ritning måste sparas först.

```sh
sudo natlabb snapshot save lab.json före        # utan sudo: bara ritningen
natlabb snapshot list lab.json
sudo natlabb snapshot diff lab.json före [efter]  # utan "efter": läget nu
sudo natlabb snapshot restore lab.json före --apply
natlabb snapshot delete lab.json före
```

`restore` sparar först den tidigare ritningen som "före återställning …". AI-verktygen `natlabb_snapshot_save`, `_list`, `_diff` och `_restore` gör detsamma; återställning kräver att du godkänner.

## Containerlab och Ansible

**Arkiv → Importera containerlab…**, **Exportera containerlab…** och **Exportera Ansible…**. Alla tre listar det som inte följde med.

```sh
natlabb export clab lab.json -o lab.clab.yml
natlabb import clab annan.clab.yml -o lab.json   # skriver inte över
natlabb export ansible lab.json -o ansible/      # inventory.yml, playbook.yml, hemligheter.example.yml
```

**Containerlab, export:** datorer, routrar och containrar blir `kind: linux` med `exec`-rader för adresser, VLAN-gränssnitt, rutter och vidarebefordran; switchar blir `bridge` eller `ovs-bridge`. Bryggorna måste finnas på värden innan `containerlab deploy`, och portarnas VLAN-kommandon står överst i filen. `eth0` är hanteringsnätet i containerlab, så en enhet med `eth0` får sina gränssnitt flyttade ett steg (`eth1`, …); Nätlabb flyttar tillbaka vid import. Tjänster, brandväggar, NAT och lösenord tas inte med.

**Containerlab, import:** filen behandlas som opålitlig (högst 1 MB, inga YAML-alias, namnen kontrolleras). Noder av slagen `linux`, `bridge` och `ovs-bridge` och kablar i kort eller utökad form tas in. Inga `exec`-rader körs: bara `ip addr`, `ip route`, `ip link` och `sysctl …ip_forward` tolkas in i ritningen. Allt annat listas. Efter import i programmet är direktbygget avslaget, så att du kan granska innan du bygger.

**Ansible:** en play per dator, router och server med paket, adresser, VLAN och rutter (ett skript som startar med maskinen), nftables och de vanliga tjänsterna. Switchar, VXLAN, DHCP-klient, 802.1X och några tjänster konfigureras inte och listas. Byt `ansible_host` och `natlabb_ifaces` i `inventory.yml` till riktiga värden. Standardrutten byts bara om `natlabb_default_route` är `true`, så att du inte tappar kontakten med maskinen. Lösenord blir variabler: kopiera `hemligheter.example.yml` till `hemligheter.yml`, fyll i och kryptera med `ansible-vault`. Playbooken utgår från Debian eller Ubuntu (apt, systemd) och är inte körd mot riktiga maskiner av Nätlabbs tester; kör den med `--check --diff` först.

AI-verktyget `natlabb_export` ger samma filer som text, utan lösenord.

## Importera konfiguration (Cisco, Junos, RouterOS)

**Arkiv → Importera konfiguration…** gör en ritning av en eller flera inställningar: `show running-config` (Cisco IOS och IOS-XE), `show configuration` (Juniper Junos, med klamrar eller `| display set`) och `/export` (MikroTik RouterOS 6 och 7). Skriv en sökväg per rad eller klistra in texten. Fönstret visar vilket format varje fil känns igen som, och det går att bestämma själv. Flera Cisco-enheter får stå i samma fil, och en mapp tar med sina `.txt`-, `.cfg`-, `.conf`-, `.log`-, `.rsc`- och `.set`-filer. Lägg gärna till `show cdp neighbors detail` eller `show lldp neighbors detail`, så blir kablarna säkrare. Olika leverantörer går bra att blanda i samma import: kablarna dras mellan dem efter gemensamma nät, taggade VLAN och beskrivningar.

```sh
natlabb import R1.cfg ex1.conf gw.rsc -o lab.json    # skriver inte över; rapporten på stderr
natlabb import --fran junos ex1.set                  # utan --fran känns formatet igen per fil
natlabb import-cisco R1.cfg SW1.cfg                  # som förut
```

AI-verktyget `natlabb_import_config` gör detsamma med texterna och frågar dig först. Inget byggs förrän du trycker på **Bygg**.

**Obs:** importen är skriven efter leverantörernas offentliga syntax och provad med påhittade exempelfiler. Den är inte provad med inställningar från riktiga enheter, så läs rapporten.

**Det här tas med från Cisco:** gränssnitt och beskrivningar, VLAN och VLAN-namn, route-maps för policybaserad routing, access- och trunkportar, underportar (router på en pinne), SVI, port-channel, port security, STP, statiska rutter, OSPF, BGP, NAT, DHCP-server och DHCP-relä, NTP, samt HSRP (`standby`, blir HSRP) och VRRP (`vrrp`, blir VRRP).

**Från Junos:** host-name, gränssnitt och units (IPv4, IPv6, vlan-id, ethernet-switching, irb), ae med LACP, VLAN, statiska rutter, router-id, OSPF och OSPF3, IS-IS, BGP, VRRP, routing-instances (virtual-router och vrf), filter som access-listor, säkerhetszoner och policyer, käll- och mål-NAT, DHCP-pooler och DHCP-relä, NTP, syslog, LLDP, RSTP och MSTP. `groups`, `apply-groups`, `inactive:` och `deactivate` följs.

**Från RouterOS:** identity, gränssnitt, en brygga med portar och VLAN-filtrering, `/interface vlan`, bonding, GRE, adresser, DHCP-klient, DHCP-server och relä, VRF, statiska rutter, OSPF och BGP (v6 och v7), VRRP, brandväggens kedja `forward`, masquerade och dst-nat, DNS, NTP, syslog och spanning tree.

**Så blir enheterna:** en switch som routar (L3-switch, eller en MikroTik med brygga och adresser) blir två enheter, switchen och routern `namn-l3`, med en trunk emellan. Kablarna tas ur Nätlabbs egna kommentarer, CDP/LLDP, `description`, underportarnas VLAN och gemensamma nät, i den ordningen. En port med inställningar men utan känd granne får en dator utan adress. Portens ursprungliga namn står i beskrivningen.

**Rapporten** säger vad som antogs och vad som inte togs med, rad för rad. Inget tolkas om i tysthet: det som inte går att uttrycka exakt står där. En brandvägg eller ett filter tas med helt eller inte alls. Lösenord, hashar, communities och nycklar tas aldrig med; rapporten säger bara vilka slag som fanns. Sätt dem på nytt i inspektorn.

**Gränser:** bara IPv4-delen av BGP, ingen route reflector och inga ruttfilter för BGP, inga fasta adresser i DHCP, inga spärrar av typen svart hål, bara en brygga per MikroTik, inget WireGuard, EoIP eller trådlöst, och SNMP sätts upp för hand. Från Cisco: inga ACL:er eller zonbrandväggar, route-maps bara så långt policybaserad routing går och inga VRF:er utöver det kommandoraden själv förstår; HSRP-autentisering tas inte med (inga lösenord importeras). Filerna räknas som opålitliga: högst 1 MB per fil, 4 MB tillsammans, 100 filer och 100 enheter. Utskriften från Nätlabbs egen `show running-config` går att läsa tillbaka, men datorernas adresser och tjänster finns inte i den.

## Importera från GNS3 och EVE-NG

**Arkiv → Importera GNS3 eller EVE-NG…** (eller `natlabb import FIL`) gör en ritning av ett projekt:

- **GNS3:** `.gns3` (projektfilen i sin mapp, format 2.x och 3.x) eller ett portabelt projekt, `.gns3project`.
- **EVE-NG:** `.unl`, flera `.unl` på en gång, eller en exporterad `.zip`.

```sh
natlabb import projekt.gns3 -o lab.json          # skriver inte över; rapporten på stderr
natlabb import ett.unl tva.unl -o lab.json       # läggs bredvid varandra
```

**Så översätts enheterna.** VPCS blir datorer med adress och gateway ur `startup.vpc`. Dynamips-, IOL- och QEMU-enheter blir routrar, switchar eller datorer efter avbildens namn. GNS3:s switch behåller portarnas VLAN. Hubbar, och EVE-NG-nät med fler än två portar, blir switchar. Ett EVE-NG-nät med två portar blir en kabel, liksom en seriell länk. Docker blir en container med bara avbildens namn: importen hämtar och startar inget, men **ett bygge gör det**, så kontrollera avbilden först. Startinställningar som känns igen (Cisco, Junos, RouterOS) läses med samma tolkar som [konfigurationsimporten](#importera-konfiguration-cisco-junos-routeros). Heter portarna olika i projektet och i inställningen matchas de i ordning, och rapporten säger det. Placeringen följer projektet. Kablarna är projektets egna: inga gissas.

**Moln, NAT och management** (`pnet`) kopplas aldrig till datorns riktiga nät. I deras ställe står en fristående switch, och rapporten säger det.

**Rapporten** listar allt som inte gick att ta med och allt som antogs, som för Cisco. Lösenord och nycklar tas aldrig med.

**Filerna räknas som opålitliga.** Arkiv läses i minnet och inga sökvägar ur dem skrivs. Gränser: 200 enheter, 500 kablar, 4 MB per fil, 32 MB uppackat, 5 000 filer i ett arkiv och högst 200 gångers uppackning. XML med DTD nekas, så inga entiteter expanderas. Startskript och startkommandon tas aldrig med.

**Gränser:** VirtualBox, VMware och okända typer blir datorer eller utelämnas; avbilder och diskar följer aldrig med. QinQ blir en trunk. Inställningar för QEMU-enheter finns bara med om projektet har dem som textfil. Importen är provad med påhittade projekt och med ett portabelt projekt skapat av GNS3-server 2.2 (VPCS, switch och hubb). Den är **inte provad med GNS3-routrar eller mot en riktig EVE-NG-installation**.

## NetBox: hämta och lämna adressplanen

Har du ett eget NetBox (3.7 eller 4.x) kan **Arkiv, NetBox…** (eller kommandopaletten) rita ditt nät efter det och lämna labbets adressplan dit. Allt går genom NetBox REST-API, som din vanliga användare.

**Adress och token.** Du anger båda. Token sparas bara i `~/.local/share/natlabb/keys.json` (läsbar bara för dig), under den adress den hör till, och skickas aldrig någon annanstans: omdirigeringar och länkar till nästa sida på en annan värd följs inte. Den står aldrig i labbfilen, loggar, rapporten eller AI-svar. Certifikatet kontrolleras mot datorns certifikatlager (eller `SSL_CERT_FILE`). `http://` går bara om du kryssar i det, för då går token i klartext.

**Hämta.** Välj en site eller ett prefix. **Ny ritning** ritar enheterna med gränssnitt, adresser, VLAN och kablar (du granskar och bygger själv; rapporten säger vad som antagits). Enheter med rollen server, host, pc, klient och liknande blir datorer, de med switch i rollen switchar, övriga routrar. **Jämför adresserna** visar vilka adresser som skiljer sig på enheter och gränssnitt med samma namn i ritningen; inget ändras förrän du valt och bekräftat.

**Skicka till NetBox.** **Torrkörning** först: listan säger vad som skapas, ändras, redan är lika och krockar. Nätlabb skapar prefix, VLAN och IP-adresser (och enheter och gränssnitt om du valt site, roll och enhetstyp) och märker dem med taggen `natlabb`. Bara det som har taggen ändras; annat som skiljer sig står under **Krockar** och rörs inte. Inget tas bort. Får din token inte skapa taggen skrivs ingenting: skapa den i NetBox först. **Skriv till NetBox** gör det listan säger, och gör ingenting om NetBox har ändrats sedan torrkörningen.

```sh
natlabb netbox testa --url https://netbox.exempel.se --token-stdin --spara < token.txt
natlabb netbox hamta --site labbet --ut nytt.json            # torrkörning; --utfor skriver
natlabb netbox hamta --prefix 10.20.0.0/16 --fil labb.json   # visar ändringarna; --utfor gör dem
natlabb netbox lamna labb.json --site labbet                 # torrkörning; --utfor skriver
natlabb netbox lamna labb.json --site labbet --roll nat --typ virtuell --utfor
natlabb netbox glom                                          # glöm den sparade token
```

Token går aldrig som argument. AI-verktyget `natlabb_netbox` kan bara läsa och torrköra, med den adress och token du sparat.

**Gränser.** Bara den vanliga routingtabellen (inte VRF). Virtuella maskiner, loopbackar, IPv6 länklokalt, LAG, VLAN-grupper och kablar mot annat än gränssnitt tas inte med. Lämningen skapar inga kablar, VRRP-adresser eller primära IP-adresser, och DHCP-gränssnitt har ingen adress att lämna. Nya fysiska gränssnitt får typen `1000base-t`.

## Felsökningsuppdrag

Välj **Nät → Felsökningsuppdrag…**. Välj ett labb och en typ av fel, eller låt programmet slumpa. Ritningen ersätts då med en trasig kopia av labbet. Hitta felet och rätta det. Det finns tre nivåer av ledtråd. Nätlabb kontrollerar svaret automatiskt och säger **Rätt! …** när nätet fungerar.

Felen som kan väljas är fel VLAN, fel nätmask, saknad default route, fel gateway, fel VXLAN, en brandväggsregel som blockerar, ett gränssnitt som är avstängt, att vidarebefordran är av, fel NAT och fel DNS. I labb med dynamisk routing finns också fel OSPF-area, fel AS-nummer och passivt gränssnitt.

- **Fel NAT:** Linux-routern maskerar ut genom fel gränssnitt, eller har ingen NAT alls, så svaren från det yttre nätet hittar inte tillbaka. Målet är en dator i internet-nätet.
- **Brandvägg blockerar:** förutom en fri nft-regel kan en zonbrandvägg ha en tillåt-regel borttagen eller en nekande regel först i listan.
- **Fel DNS:** namnet (till exempel `www.foretag.se`) går inte att nå eftersom en A-post pekar fel eller saknas, eller datorn frågar fel namnserver. Adressen i sig fungerar. Uppdraget är löst när namnet ger samma adress som i det fungerande nätet och den nås.

Mallen **foretagsnat** är den enda som har både NAT, en zonbrandvägg och en DNS-server, så alla tre uppdragen finns där.

## 802.1X med RADIUS

En port i en **Switch (brygga)** eller **Switch (Open vSwitch)** kan kräva att datorn loggar in innan den släpps in. Palettposten **RADIUS-server** skapar en dator med FreeRADIUS på port 1812 och användaren `anna`. Inställningarna:

1. **Servern:** användare (högst 20) och en **delad hemlighet** (tom = `natlabb`).
2. **Switchen:** slå på **802.1X mot en RADIUS-server** och ange en **managementadress** (t.ex. `10.60.0.250/24`, i samma nät som servern), serverns adress, hemligheten och vid behov management-VLAN.
3. **Porten:** markera kabeln och kryssa i **Kräv 802.1X-inloggning** på switchens ände.
4. **Datorn:** kryssa i **Logga in med 802.1X** på datorns ände och ange användarnamn och lösenord.

Så här fungerar det:

- Switchens management får en egen namnrymd (`nl-1x-<id>`) med ett ben in i bryggan, så att frågorna till RADIUS går genom labbets nät. Datorns egna nät används aldrig.
- `hostapd` körs där, och `tc` flyttar bara portens EAPOL-ramar dit. En nftables-tabell (`bridge natlabb_1x_<id>`) kastar allt annat till och från porten tills inloggningen är godkänd, och öppnar den då för datorns MAC-adress. Utan adress, server eller `hostapd` förblir porten spärrad. En vaktslinga frågar `hostapd` två gånger i sekunden och håller öppningen vid liv i 30 sekunder i taget, så porten stängs även om `hostapd` eller slingan dör.
- I Open vSwitch går trafiken förbi bryggans nftables-hakar. Där ligger spärren i stället på portens eget gränssnitt (`netdev natlabb_1x_<id>`, en kedja in och en ut), så att inte heller flödad eller inlärd trafik når en spärrad port. Dessutom läggs OpenFlow-flöden med en egen kaka som kastar allt från porten och släpper in den godkända adressen i 30 sekunder i taget. Managementbenet är en accessport i bryggan, och `hostapd` kopplas aldrig in i den.
- Med Open vSwitch i användarläge (utan kärnmodulen) läser switchen ramarna före nftables, och då är det flödena som spärrar inkommande trafik. Bryggan får `fail_mode=secure`, så den öppnas inte om `ovs-vswitchd` startas om, men den måste då byggas om för att skicka trafik igen (en ändring av 802.1X lägger tillbaka 802.1X-flödena, inte port security). Att slå på eller av 802.1X på en sådan switch bygger om hela bryggan.
- På ett länkaggregat (bond) spärras alla kablar, och de öppnas och stängs tillsammans. Kryssa i 802.1X på bondets första kabel: switchen får en `hostapd` per bond och datorn loggar in på bondets gränssnitt. I en Linuxbrygga spärras bondet självt. I Open vSwitch har bondet ingen enhet i kärnan, så varje kabel får egna kedjor och flöden med gemensamma mängder, och EAPOL från switchen skickas ut på alla kablar. Före inloggningen går bara EAPOL fram, och i ett LACP-bond även LACP (ethertype `0x8809` till `01:80:c2:00:00:02`), som bondet behöver för att komma upp. Ändras bondets kablar byggs bondet och spärren om och datorn loggar in på nytt.
- Datorn loggar in med `wpa_supplicant` (PEAP med MSCHAPv2). Serverns certifikat är nytt för varje bygge och kontrolleras inte.
- Port security kan vara på samtidigt. Spärren ligger före, så en dator som inte loggat in lärs inte in.
- När kabeln är markerad visas portens läge och datorns inloggningslogg. RADIUS-loggen visas under tjänsten.

En ändring av 802.1X bygger om hela 802.1X-delen, så alla loggar in igen. Efter en nekad inloggning dröjer nästa försök omkring en minut. En AI-assistent sätter fälten med `dot1x_address`, `dot1x_server`, `dot1x_secret`, `dot1x_vlan`, `service_radius_secret`, `service_accounts` och `set_interface` med `dot1x`, `dot1x_identity` och `dot1x_password`. Mallen **802.1X med RADIUS** har en dator med rätt lösenord och en med fel. Kräver `freeradius`, `openssl`, `hostapd` och `wpasupplicant`. Riktiga test i `tests/real_dot1x.rs` och `tests/real_dot1x_bond.rs`.

## Nätåtkomst efter användare

En port med **Kräv 802.1X-inloggning** kan lägga datorn i olika VLAN beroende på vem som loggar in. Mallen **Nätåtkomst efter användare** visar allt: `anstalld1` hamnar i VLAN 10, `elev1` i VLAN 20, `skrivare1` i VLAN 30 och `okand1` i gäst-VLAN 99, och adressen (192.168.10, .20, .30 eller .99) visar vart datorn kom.

Inställningar:

- **RADIUS-servern:** ett **VLAN** per användare (0 = portens eget), och en lista **MAC-adresser** med namn och VLAN för enheter utan 802.1X. Det är serverns svar som bestämmer, inte ritningen.
- **Switchporten:** **Tillåt MAC-inloggning**, **Gäst-VLAN**, **Nekad-VLAN** och väntetiden (10 sekunder).
- **Datorn:** en fast **MAC-adress** (annars får den en ny vid varje bygge).

Så här går det till:

- Loggar datorn in med 802.1X sätts portens VLAN innan spärren öppnas (`bridge vlan ... pvid untagged`, i Open vSwitch `tag`). Vid utloggning eller urdragen kabel stängs spärren först och sedan återställs VLAN:et. Kommer kabeln tillbaka frågar switchen datorn på nytt.
- Svarar ingen på 802.1X inom väntetiden frågar switchen RADIUS med MAC-adressen (utan kolon, gemener) som namn och lösenord och `Service-Type = Call-Check`. Godkänns den inte heller hamnar porten i gäst-VLAN, om det är satt.
- Efter en nekad inloggning hamnar porten i nekad-VLAN, annars förblir den spärrad. En dator som pratat 802.1X blir aldrig gäst.
- En port har ett VLAN åt gången: en andra dator som hör till ett annat VLAN nekas. Ett VLAN som inte finns i switchen (ingen port, trunk eller VLAN-namn) nekas, och loggen säger varför.
- När porten öppnas börjar datorns DHCP-klient om, så att den får en adress i rätt nät.
- `hostapd` (drivrutinen `wired`) kan inte sätta VLAN själv. Med nätåtkomst går frågorna därför genom `natlabb nac-vakt` i switchens managementnamnrymd, som skickar dem oförändrade till servern, kontrollerar svarets signatur och läser VLAN:et. Vakten ersätter skalvakten; portarna stängs om `hostapd` eller vakten dör. Switchar utan de här inställningarna byggs som förut.

**MAC-adresser går att härma**, så MAC-inloggning är ett svagt skydd. Ge sådana enheter ett VLAN med få rättigheter.

Kommandoraden: `authentication port-control auto`, `dot1x pae authenticator`, `mab`, `authentication event no-response action authorize vlan N`, `authentication event fail action authorize vlan N`, `show authentication sessions [interface X]` och `show dot1x all`. Vem som är inne syns också när kabeln är markerad och i ögonblicksbilderna.

Gränser:

- Porten ska vara en accessport eller utan VLAN. Trunk, röst-VLAN och operatörsswitch (QinQ) går inte.
- VLAN från en RADIUS-server utanför ritningen används bara på switchar där någon port har MAC-inloggning, gäst- eller nekad-VLAN.
- Vägspårningen räknar med det VLAN ritningen pekar ut (konto, MAC-lista, gäst), inte med vad som händer i det byggda nätet.
- Bara IPv4-DHCP börjar om när porten öppnas.
- Inloggningarna skickas inte till loggservern eller SIEM.

Riktigt test i `tests/real_natatkomst.rs`.

## MACsec

En kabel mellan datorer, routrar, värdar och switchar kan krypteras med **MACsec** (IEEE 802.1AE): välj kabeln och kryssa **Kryptera med MACsec**. Mallen **MACsec – krypterade kablar** har en krypterad trunk mellan två switchar och en krypterad länk mellan två routrar.

- **Nyckeln** (CAK, 32 eller 64 hexsiffror) och dess namn (CKN) är labbhemligheter. Tomt fält ger en fast labbnyckel. **Annan nyckel i B-änden** ger olika nycklar och därmed ingen trafik.
- **GCM-AES-128** förhandlar nycklarna med MKA (`wpa_supplicant`). **GCM-AES-256** har fasta nycklar räknade ur CAK, eftersom Ubuntus `wpa_supplicant` bara delar ut 128-bitarsnycklar; de byts inte under körning.
- **Kryptera** eller bara signera, och **replay-skydd** med fönster.
- MACsec lägger till 32 byte per ram: en routad port får MTU 1468, en bryggport behåller 1500 och kabeln får 32 byte mer.
- I nätet får porten sitt vanliga namn (`macsec`-enheten), och veth-änden under den heter `nlms<länk>a`/`b`. Wireshark på porten visar klartext; **Visa kabeln** (under kabeln i inspektorn) visar de krypterade ramarna.

Kommandoraden:

```
key chain kedja macsec
 key 4e41544c4142
  key-string 00112233445566778899aabbccddeeff
interface GigabitEthernet0/1
 macsec
 mka pre-shared-key key-chain kedja
show macsec summary
show mka sessions
```

`mka policy NAMN` (chiffer, replay-fönster, bara signering), `mka pre-shared-key ckn <ckn> cak <cak>` och `macsec encrypt` / `no macsec encrypt` finns också. Byte av nyckel med MKA startar bara om förhandlingen; av/på, chiffer och fasta nycklar bygger om kabeln.

Gränser:

- Inte på trådlösa länkar, länkaggregat, virtuella maskiner, containrar, "Befintligt gränssnitt", kablar mellan två datorer i ett delat labb eller kablar med 802.1X.
- Nyckelfilerna ligger i `/run/natlabb/macsec` (bara root). De skickas dolda till skriptet som skriver dem och syns inte i processlistan.
- MKA:s hälsningar (EAPOL) går okrypterade på kabeln, som i verkligheten.
- En port utan säker kanal släpper inget igenom. Statiska rutter som försvinner när porten stängs läggs tillbaka av en vakt.
- Export till Ansible och containerlab tar inte med MACsec, och **Hämta in från datorn** känner inte igen det.

Riktigt test i `tests/real_macsec.rs`.

## Mallar

Under **Arkiv → Mallar** finns färdiga nät:

| Mall | Innehåll |
|---|---|
| 01a | Namnrymd, veth och brygga (lab 01A) |
| 01b | VLAN och routing i Open vSwitch (lab 01B) |
| 02a | VXLAN mellan två värdar (labb 02A) |
| vm | Koppling till en riktig virtuell maskin |
| nordvik | Hela Nordvik-nätet, M-1 till M-3: router on a stick med VLAN-subgränssnitt, nftables-regler, Göteborg som datorn själv och VXLAN till Borås |
| dhcp | Labb: DHCP och relä. Router on a stick med VLAN 10 och 20, DHCP på r1 och en separat server som r1 reläar för VLAN 20 |
| webbserver | En webbserver (Nginx) och en klient på en switch, nät 10.30.0.0/24 |
| lastbalanserare | Två webbservrar bakom en lastbalanserare (HAProxy) och en klient på en switch, nät 10.40.0.0/24 |
| proxyserver | En proxyserver (Squid), en webbserver (Nginx) och en klient på en switch, nät 10.55.0.0/24 |
| epost | Två e-postservrar med var sin domän, en DNS-server med MX-poster och en klient på en switch, nät 10.45.0.0/24 |
| brandvagg | En brandvägg mellan ett innernät och en DMZ, med en webbserver i DMZ och en klient |
| vpn | VPN mellan två kontor: två VPN-gateways (WireGuard) med en dator bakom var sin och en tunnel mellan gatewayerna |
| ipsec-certifikat | IPsec med certifikat: två gateways med certifikat från labbets egen CA och en dator bakom var sin, se [IPsec](#ipsec-strongswan-ikev2) |
| overvakning | En övervakning som frågar SNMP-agenterna på en router och en dator och larmar när en länk går ner |
| portsecurity | Två datorer på en switch där varje port bara får använda en MAC-adress |
| span | Portspegling till en IDS: en switch kopierar en dators trafik till en IDS utan adress, nät 10.70.0.0/24 |
| dot1x | En switch med 802.1X, en RADIUS-server, en dator med rätt lösenord och en med fel, nät 10.60.0.0/24 |
| natatkomst | Nätåtkomst efter användare: två datorer med 802.1X i var sitt VLAN, en skrivare med MAC-inloggning och en okänd dator i gäst-VLAN, se [Nätåtkomst efter användare](#nätåtkomst-efter-användare) |
| aaa | Administratörsinloggning med TACACS+: två routrar, en administratörsdator och en TACACS+-server med grupperna admin och drift (drift får bara `show`), se [Inloggning mot TACACS+ och RADIUS](#inloggning-mot-tacacs-och-radius) |
| automation | Automation med NETCONF och RESTCONF: två routrar och en switch med `netconf-yang`, `restconf` och `gnxi`, se [NETCONF, RESTCONF och gNMI](#netconf-restconf-och-gnmi) |
| mlag | En server med LACP till två switchar och en dator på varje switch, nät 10.0.0.0/24 |
| foretagsnat | Ett helt företagsnät: Linux-router med NAT mot internet, IDS (IDS-läge), brandvägg med DMZ (lastbalanserare och två webbservrar), DNS, databas, proxy och en WireGuard-tunnel till ett filialkontor |
| ospf | Tre routrar i en triangel med OSPF och en dator bakom två av dem, se [Dynamisk routing](#dynamisk-routing-ospf-bgp-och-rip-med-frr) |
| isis | Tre routrar med IS-IS i två areor, se [IS-IS](#is-is). Kräver paketet frr |
| multicast | Tre routrar med OSPF och PIM-SM, en switch med IGMP snooping, en sändare och tre datorer, se [Multicast](#multicast). Kräver paketet frr |
| qinq | Två operatörsswitchar och två kunder med samma VLAN-nummer, se [QinQ](#qinq-8021ad) |
| spineleaf | Två spine- och tre leaf-routrar med BGP EVPN, se [EVPN med VXLAN](#evpn-med-vxlan-spine-och-leaf). Kräver paketet frr |
| spineleaf-gateway | Samma med en distribuerad gateway i varje leaf, se [Distribuerad gateway](#distribuerad-gateway). Kräver paketet frr |
| tvaisp | En router med två internetleverantörer: hälsokontroll, automatisk växling och en regel per port, se [Två internetleverantörer](#två-internetleverantörer-och-policybaserad-routing) |
| policyrouting | Kontoret med en snabb och en långsam länk: policyregler väljer efter port och DSCP och kastar telnet |
| vrrp | Två routrar med en gemensam virtuell gateway, två datorer och ett nät bakom en uppströmsrouter, se [Redundant gateway](#redundant-gateway-vrrp-med-keepalived) |
| bgp | Två routrar i var sitt autonomt system med eBGP och en dator bakom varje |
| l3vpn | Två PE- och en P-router med MPLS och två kunder med samma adresser, se [MPLS med L3VPN](#mpls-med-l3vpn). Kräver paketet frr |
| sdwan | Huvudkontor och två filialer med Internet och MPLS, se [SD-WAN](#sd-wan). Kräver paketet wireguard-tools |
| segmentrouting | Operatörsnät med Segment Routing, två vägar och en SR-policy, se [Segment Routing](#segment-routing). Kräver paketet frr |

## Egna skript och nät som redan finns

**Nät → Kör skript…** kör dina egna `bygg.sh`, `riv.sh` eller `testa.sh` som root. Utdata visas i fliken Skript.

**Nät → Läs in nätet från datorn** läser av nätet som finns just nu och ritar upp det. Programmet läser namnrymder, veth-par, bryggor, OVS-portar med taggar, VXLAN, adresser, routes och nftables.

**Nät → Exportera bygg.sh och riv.sh…** skriver ritningen som skript i samma stil som kursens `bygg.sh`. **Nät → Visa skript…** visar dem.

Topologier är JSON-filer. Standardmappen är `~/natlabb`.

## Riktiga VM:ar

Nätlabb kan skapa och starta virtuella maskiner själv. Det behövs inga egna diskavbilder och ingen libvirt.

1. Lägg ut en **Virtuell maskin** och dra en kabel från den till en switch.
2. Markera VM:en och välj en avbild under **1. Välj avbild** i panelen till höger. **Alpine** rekommenderas (160 MB). Debian 12, Ubuntu 24.04 och den lilla CirrOS finns också.
3. Tryck på **Ladda ner**. Avbilden hämtas en gång och delas av alla VM:ar.
4. Ge VM:en en adress under **3. Adress i VM:en**. **Föreslå** hittar en ledig adress i rätt nät. Adressen sätts inuti VM:en med cloud-init när den startar.
5. Tryck på **Starta VM**. En konsol öppnas längst ner. Logga in med `natlabb` / `natlabb` och pinga.

Varje VM får en egen disk (en qcow2-kopia ovanpå avbilden) i `~/.local/share/natlabb/vms/`. **Återställ disk** gör den som ny igen. Med KVM startar en VM på några sekunder. Utan KVM, till exempel i en VM som saknar nästlad virtualisering, tar det ett par minuter.

Saknas QEMU visar panelen knappen **Installera QEMU**. Hjälp → **Så kör du en VM** visar stegen igen.

Vill du köra en egen VM kan du fortfarande välja en egen diskavbild, kopiera QEMU-kommandot eller ett libvirt-utdrag (`<interface type='ethernet'>`). Enheten **Befintligt gränssnitt** kopplar ett gränssnitt som redan finns på datorn till en switch, till exempel `virbr0`, `vnet0`, `vboxnet0` eller `eth1`.

## Azure-VM:ar

Nätlabb kan koppla in dina VM:ar i Microsoft Azure i nätet du har ritat, som om de satt på samma switch. Det fungerar både på din egen dator och när Nätlabb körs i en VM, även bakom NAT.

1. **Installera az:** Azure CLI behövs. Välj Nät → **Azure…**. Saknas az finns där en knapp som installerar den med Microsofts eget skript.
2. **Logga in:** tryck på **Logga in**. Nätlabb visar en kod. Öppna https://microsoft.com/devicelogin, skriv koden och logga in med ditt Microsoft-konto.
3. **Lägg till VM:en:** fönstret visar dina VM:ar med läge och publik IP. Tryck på **Lägg till** vid den VM du vill använda. Där kan du också starta och stoppa VM:ar. Stoppa avallokerar VM:en, så att den inte kostar något.
4. **Dra en kabel och ge en adress:** dra en kabel från Azure-VM:en till en switch eller dator. Ge den en labbadress under **3. Adress i Azure-VM:en** (Föreslå hittar en ledig).
5. **Anslut:** tryck på **Anslut**. Efter ungefär en minut står det "ansluten" och du kan pinga Azure-VM:en från datorerna i ritningen.

Så här fungerar det:

- **Tunneln:** Nätlabb bygger en WireGuard-tunnel från den här datorn till VM:ens publika adress, med VXLAN inuti. Azure-VM:en hamnar därför i samma lager 2-nät som labben och får ett eget nätkort `vx-natlabb` med labbadressen.
- **VM:ens sida:** den sätts upp med `az vm run-command`, så du behöver ingen SSH. Nätlabb öppnar också en UDP-port (51820) i VM:ens nätverkssäkerhetsgrupp. Det kostar inget extra. VM:ens vanliga Azure-nät rörs inte.
- **Krav:** VM:en måste köra Linux och ha en publik IP-adress. På den här datorn behövs `wireguard-tools`.
- **Koppla från:** tar bort tunneln i VM:en och stänger porten igen.

I terminalen finns samma sak: `natlabb azure status`, `natlabb azure login`, `natlabb azure list` och `natlabb azure connect FIL ENHET`.

## AWS (EC2)

Nätlabb kan koppla in dina Linux-instanser i Amazon EC2 på samma sätt som en Azure-VM: de hamnar på samma switch som resten av labben. **Startade instanser kostar pengar hos AWS.** Även avstängda kan kosta för diskar och fasta publika adresser.

1. **Installera AWS CLI** (`aws`), helst version 2 enligt [Amazons anvisning](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html). Version 1 går också.
2. **Logga in själv** i en terminal som din vanliga användare: `aws configure`, eller `aws configure sso` en gång och sedan `aws sso login`. Nätlabb läser, sparar och visar aldrig några nycklar, och kör aldrig `aws` som root.
3. **Lägg till instansen:** välj Nät → **AWS…**, välj profil och region, och tryck på **Lägg till**. Där kan du också starta och stoppa instanser.
4. **Dra en kabel och ge en adress:** dra en kabel till en switch eller dator och ge instansen en labbadress under **3. Adress i instansen**.
5. **Anslut:** tryck på **Anslut**. Programmet frågar först, eftersom det öppnar en UDP-port. Efter någon minut står tunneln uppe och du kan pinga instansen.

Så här fungerar det:

- **Tunneln** är densamma som för Azure: WireGuard till instansens publika IPv4-adress, med VXLAN inuti.
- **Instansens sida** sätts upp med SSM (`aws ssm send-command`), utan SSH. Instansen behöver SSM-agenten (finns i Amazon Linux och Ubuntu) och en instansroll med `AmazonSSMManagedInstanceCore`.
- **Säkerhetsgruppen:** bara UDP-porten (51820) öppnas, från alla adresser (`0.0.0.0/0`, som för Azure), i instansens första säkerhetsgrupp. Regeln märks `natlabb-tunnel <instans-id>`, och **Koppla från** tar bara bort sådana regler. En port som redan var öppen rörs inte. Delar flera instanser samma säkerhetsgrupp får alla porten öppen, och de med samma port delar regeln.
- **Rättigheter:** `sts:GetCallerIdentity`, `ec2:DescribeInstances`, `ec2:DescribeRegions`, `ec2:DescribeSecurityGroupRules`, `ec2:AuthorizeSecurityGroupIngress`, `ec2:RevokeSecurityGroupIngress`, `ec2:StartInstances`, `ec2:StopInstances`, `ssm:DescribeInstanceInformation`, `ssm:SendCommand` och `ssm:GetCommandInvocation`.
- **Krav:** Linux, publik IPv4-adress (den byts när instansen startas om, om du inte har en Elastic IP, så tryck på Anslut igen) och `wireguard-tools` på den här datorn.

I terminalen: `natlabb aws status`, `natlabb aws login` (kör `aws sso login`), `natlabb aws list --region eu-north-1`, `natlabb aws connect FIL ENHET` (frågar om porten; `--yes` svarar ja) och `natlabb aws disconnect FIL ENHET`.

## AI-assistenten

![AI-assistenten har lagt till en webbserver i nätet, byggt det och testat sidan från en annan dator](docs/ai-assistent.png)

Nätlabb har en inbyggd assistent i en panel bredvid ritningen. Skriv till exempel "bygg ett nät med tre datorer, en switch och en router till ett annat nät", så ritar den nätet, kontrollerar det och bygger det om du säger ja. Den förklarar och felsöker också. Öppna panelen med knappen **AI** i verktygsfältet eller **Ctrl+J**. Enter skickar, Skift+Enter ger en ny rad. **Stopp** avbryter svaret och **Nytt samtal** börjar om. **Visa det som skickades** under en fråga visar exakt vad som gick iväg, och **Fråga AI:n** finns i en enhets högerklicksmeny, i **Felsök nätet** och i dialogen **Bygget misslyckades** (den fyller i textfältet, och inget skickas förrän du trycker).

Välj vilken AI som svarar under panelens **Inställningar**:

- **Systemagenten**: datorns egen agent (goose över ACP) på LFS-bygget. Den är förvald när `/etc/ai/agent.toml` finns. Agenten får verktygen från Nätlabb genom en MCP-server på `127.0.0.1` med en engångsnyckel, och frågar du efter något utanför Nätlabb visas agentens fråga i panelen (ett nej om du inte svarar).
- **Lokal modell**: modellen på porten i `[local]` i `/etc/ai/agent.toml`. Ollama och LM Studio väljs som tjänster nedan.
- **API-tjänst eller egen adress**: DeepSeek, OpenRouter, OpenAI, Anthropic, Google och fler, eller en egen OpenAI-kompatibel adress. Bara https, utom till den egna datorn och det egna nätet. Modellen måste kunna använda verktyg.

Vad assistenten får göra med ritningen väljer du överst i panelen:

- **Rita direkt** (förvalt): ändringarna görs genast, som ett ångra-steg, och visas som ett kort med en **Ångra**-knapp.
- **Fråga först**: du ser ändringarna och säger **Gör det** eller **Nej**.
- **Bara läsa**: assistenten får läsa och förklara men inte ändra.

Att bygga, riva, starta VM:ar, ändra i Azure och återställa en port frågar alltid först. För bygge kan du kryssa i **Fråga inte mer i det här samtalet**. Ett bygge går sedan som vanligt, med förhandsgranskning och riskbedömning. I läget Bygg direkt byggs assistentens ändringar inte av sig själva. Under ett prov i Academy är assistenten avstängd. Inställningarna för externa assistenter (MCP, nedan) är oberoende av den här.

### Handledare

Kryssa i **Handledare** överst i panelen när du vill lära dig i stället för att få svaret. Assistenten ställer frågor och ger ledtrådar som blir starkare i tre steg. **Ge mig en ledtråd** ber om nästa steg och **Rätta min lösning** rättar ritningen med samma kontroller som Academy och felsökningsuppdragen använder, godkänt eller inte per kriterium utan att säga svaret. Utan laddad övning kontrolleras bara att ritningen inte har fel.

Det handlar inte bara om instruktionen till modellen: i handledarläget finns bara verktyg som läser och provar (inte rita, bygga, riva eller starta något), **Felsök** är borta, och kontrollen och vägspårningen säger inte vad som är fel. Ett uppdrags inlagda fel, ledtrådar och lösning lämnas aldrig ut. Modellen ser däremot ritningen och kan själv räkna ut felet; att den inte säger det bygger på instruktionen. Läget börjar ett nytt samtal och är avstängt under ett prov.

**Det här skickas.** Din fråga, en rad om ritningen (antal enheter och kablar, läge, markerad enhet) och det verktygen läser går till den AI du valt: till din egen dator, till systemagenten eller till tjänsten på internet. Lösenord, delade nycklar och privata nycklar byts mot `[dold]` först, och reglerna i `[privacy]` i `/etc/ai/agent.toml` gäller. Ingenting skickas förrän du har valt en AI och skrivit en fråga. API-nycklar sparas i `~/.local/share/natlabb/keys.json` (bara du kan läsa filen); miljövariabler som `OPENROUTER_API_KEY` används om ingen nyckel är sparad.

På kommandoraden:

```
natlabb ai --check ["FRÅGA"]          # provar anslutningen, ändrar inget
natlabb ai FIL "FRÅGA" [--yes]        # ritar och felsöker i filen (bygger inte), frågar före sparande
natlabb ai --handledare FIL ["FRÅGA"] [--lektion bygg-1]
                                      # ledtrådar och rättning, ändrar inget ("ledtråd", "rätta", tom rad slutar)
natlabb ai key TJÄNST [--remove]      # sparar (eller tar bort) en nyckel utan eko
```

`--provider` (`system`, `lokal`, `egen` eller en tjänst) och `--model` väljer annat än i inställningarna.

## Låt en AI bygga (MCP)

En AI-assistent som Claude kan rita och bygga i Nätlabb via MCP (Model Context Protocol). Den ser ändringarna dyka upp i ritningen medan den arbetar.

1. Öppna Nätlabb och välj Hjälp → **Koppla en AI (MCP)…**. Kryssa i **Låt AI-assistenter styra Nätlabb**. Det är avstängt från början.
2. Lägg till Nätlabb i assistenten. I Claude Code:

   ```
   claude mcp add natlabb -- natlabb mcp
   ```

   I Claude Desktop, i `claude_desktop_config.json`:

   ```json
   {"mcpServers": {"natlabb": {"command": "natlabb", "args": ["mcp"]}}}
   ```

3. Be assistenten om ett nät, till exempel "två datorer på en switch och en router till ett annat nät, och pinga mellan dem".

Assistenten kan lägga ut enheter, dra kablar, sätta adresser och tjänster (webbserverns motor, port och egen HTML, DNS-serverns zoner, poster, vidarebefordran och lyssnande adress, lastbalanserarens backends, algoritm och hälsokontroll, databasserverns databas, användare, lösenord, tillåtna nät och SQL, proxyserverns motor, port, tillåtna nät och blockerade domäner, e-postserverns domän och brevlådor, katalogserverns bas-DN, användare och grupper, IDS/IPS:ens motor, läge, gränssnitt och regler, VPN-gatewayns motor, läge, tunneladress, nät och gateway, Linux-routerns WAN-gränssnitt, standardbrandvägg och portvidarebefordran, brandväggens zoner och regler, switchportens port security), sätta nodernas namnservrar, ladda mallar, bygga och riva nätet, starta VM:ar, koppla in Azure-VM:ar och EC2-instanser (när du har loggat in), återställa en port security-port och köra läsande felsökning som `ping`, `traceroute`, `ip addr`, `bridge link` och `tcpdump -c`. Den kan inte köra godtyckliga kommandon. Är Nätlabb inte öppet startar `natlabb mcp` programmet.

Det finns 65 verktyg. Nya sedan 0.3.0 är bland andra `natlabb_address_plan`, `natlabb_what_if`, `natlabb_test`, `natlabb_faulttest`, `natlabb_routes`, `natlabb_mac_table`, `natlabb_neighbors`, `natlabb_trace_path`, `natlabb_troubleshoot`, `natlabb_propose_edits`, `natlabb_reset_port`, `natlabb_multicast`, `natlabb_kubernetes`, `natlabb_flows`, `natlabb_sdwan`, `natlabb_siem`, `natlabb_netbox`, `natlabb_metrics`, `natlabb_zero_trust`, `natlabb_zero_trust_probe`, `natlabb_waf`, `natlabb_waf_probe`, `natlabb_dns_attempts`, `natlabb_iot`, `natlabb_iot_command`, `natlabb_modbus`, `natlabb_modbus_write`, inspelningens `natlabb_recording_list`, `natlabb_recording_show`, `natlabb_recording_start` och `natlabb_recording_stop`, telefonins `natlabb_call_start` och `natlabb_get_calls` och trafikgeneratorns `natlabb_traffic_start`, `natlabb_traffic_status` och `natlabb_traffic_stop`.
`natlabb_traffic_stop`, samt AWS-verktygen `natlabb_aws_status`, `natlabb_aws_list_instances`, `natlabb_aws_connect`, `natlabb_aws_disconnect` och `natlabb_aws_power`.

AI:n analyserar och föreslår som standard. Varje ändring från AI:n, både `natlabb_edit` och `natlabb_propose_edits`, visas i dialogen **AI vill ändra nätet** tillsammans med AI:ns skäl. Du godkänner eller nekar. Inställningen **Låt AI:n ändra utan att fråga** finns också, och den är av från början. Läsande anrop loggas i fliken Logg som "AI läste: …".

**Hemligheter.** En extern assistent ser aldrig lösenord, delade nycklar, communitysträngar, databasens SQL, anteckningarna, QEMU-argument eller containerkommandon. Webbsidans HTML och IDS-reglernas mönster ser den, så att den kan ändra dem. Fälten står som `[dold]` i ritningen, värdena stryks ur alla andra verktygssvar (felmeddelanden, diagnoser och byggloggar), och reglerna i `[privacy]` i `/etc/ai/agent.toml` gäller. Det går inte att stänga av. Skickar assistenten tillbaka `[dold]` i en ändring, eller utelämnar lösenordet för ett konto eller en BGP-granne, behålls det riktiga värdet; ett `[dold]` som inte hör till något sparat värde nekas.

Med den här kopplingen skickar Nätlabb ingenting till någon AI-tjänst: bara assistenten du själv kopplar in läser uppgifterna. Vad [AI-assistenten](#ai-assistenten) i programmet skickar står ovan.

## Kommandorad (IOS-lik)

Routrar och switchar har en kommandorad som beter sig ungefär som den på nätutrustning. Öppna den genom att högerklicka på enheten och välja **Kommandorad**, med knappen **Kommandorad** i inspektorn, eller i ett skal:

```
sudo natlabb kommandorad lab.json r1            # skriv kommandon; Tab, ? och pil upp fungerar
sudo natlabb kommandorad lab.json r1 < kommandon.txt
```

Lägena är användarläge (`>`), privilegierat (`#`), konfiguration (`(config)#`) och underlägena för gränssnitt, undergränssnitt, VLAN, SVI, route-map, `router ospf|bgp|rip`, DHCP-pool, VRF och linje. `enable`, `disable`, `configure terminal`, `exit`, `end`, `do` och `no` fungerar, entydiga förkortningar likaså (`sh ip int br`), `?` hjälper var som helst på raden och Tab skriver ut ordet. `| include`, `| exclude`, `| begin` och `| section` filtrerar. Ett helt block går att klistra in; fel rapporteras med radnummer.

- `show` läser det **byggda** nätet. Är inget byggt säger kommandot det; `show running-config` kommer ur ritningen och fungerar ändå. Lösenord visas som `[dold]`. `ping` och `traceroute` körs från enheten (inte från en switch, som saknar adress).
- `configure` ändrar **ritningen**, med samma kontroller som inspektorn. I fönstret är en konfigurationssession ett ångra-steg (Ctrl+Z), och i läget Bygg direkt byggs ändringen. I skalet sparas filen vid `write memory`; med `--bygg` byggs skillnaden också i nätet. Skalet utgår från att det byggda nätet (om enheten finns) stämmer med filen när det startar. `--yes` godkänner riskfyllda ändringar utan fråga. `--lasning` öppnar kommandoraden för bara läsning.
- Gränssnitten heter som i Nätlabb (`eth0`, `v-pc1`) men går också att skriva `Gi0/0`, `Fa0/0` eller `e0/0`: `ethN` är `Gi0/N`, övriga portar får de lägsta lediga numren i namnordning. Bond heter `Po1`, `Po2`.
- **SVI (`interface vlan N`)**: en switch har ingen egen routing. Den ligger i routern `switchnamn-l3` med en trunk emellan, precis som en importerad L3-switch; båda skapas när de saknas, och `no interface vlan N` tar bort (den sista tar med sig routern). `ip address`, `ip helper-address`, `shutdown` (inte VLAN 1), `ip routing`, `ip default-gateway`, `ip policy route-map`, `ip access-group` och `standby`/`vrrp` går på switchen. `show ip interface brief` och `show ip route` visar routerns gränssnitt som `VlanN`.
- **VLAN-namn**: `vlan 10` och `name Kontor`. Namnen syns i `show vlan brief`, inspektorn, verktygstipset på ritningen och rapporten.
- **Policybaserad routing**: `route-map NAMN permit|deny SEQ` med `match ip address`, `match ip dscp`, `set ip next-hop`, `set ip default next-hop` och `set interface Null0`, och `ip policy route-map NAMN` på gränssnittet. `set ip next-hop` går före routingtabellen; `default next-hop` bara när bara standardrutten passar; `deny`, eller en rad utan `set`, ger vanlig routing. Raderna blir `ip rule` från prioritet 1000 och träffarna visas i `show route-map`. `match ip address` tar en eller flera [access-listor](#access-listor-acl). Saknas listan, eller använder den något som inte går att välja väg efter (`established`, ICMP-typ, DSCP, andra protokoll än tcp, udp och icmp, eller en gles mask), används klausulen inte och valideringen säger varför. `match length` stöds inte. BGP:s route-maps (från reglerna i inspektorn) är något annat och listas för sig.
- **standby** blir HSRP: `ip`, `priority`, `preempt [delay minimum]`, `timers`, `authentication`, `track [decrement]` och `version`. `show standby` och `show standby brief` läser det byggda nätet.
- **vrrp** blir VRRP: `ip`, `priority`, `preempt`, `timers advertise` och `track`. Grupp 0 finns inte i VRRP. I `show running-config` står VRRP som kommentarer och HSRP som `standby`-rader.
- **Grannar och småsaker**: `show cdp neighbors` visar LLDP om det är på, annars kablarna i ritningen (CDP körs aldrig). `show clock` är datorns klocka, `show users` visar de inloggade över [SSH](#ssh-till-routrar-och-switchar) (i fönstret finns inga). `speed` sätter kabelns bandbredd (netem); `duplex` och `bandwidth` finns inte.
- Det som inte finns svarar `Stöds inte i Nätlabb`, med skäl. Bland annat `ip address dhcp`, VPN och lösenord på konsolen. `ip nat inside source list` översätter bara det listan tillåter (utan lista, allt), se [Access-listor](#access-listor-acl). Ett spanning tree gäller hela switchen.

<!-- kommandon: genereras ur src/ios/table.rs; testet ios::tests::readme_tabellen_ar_aktuell kontrollerar -->
| Kommando | Läge | Enhet | Vad det gör |
| --- | --- | --- | --- |
| `enable` | >, # | båda | Privilegierat läge (#) |
| `disable` | # | båda | Tillbaka till användarläget (>) |
| `configure terminal` | # | båda | Ändra ritningen |
| `exit` | >, # | båda | Stäng kommandoraden |
| `logout` | >, # | båda | Stäng kommandoraden |
| `exit` | alla config-lägen | båda | Ett läge upp |
| `end` | alla config-lägen | båda | Tillbaka till # |
| `do <line>` | alla config-lägen | båda | Kör ett kommando från # härifrån |
| `write [memory]` | # | båda | Spara labbfilen |
| `copy running-config startup-config` | # | båda | Spara labbfilen |
| `terminal length <num>` | >, # | båda | Rader per sida över SSH (0: allt på en gång) |
| `terminal width <num>` | >, # | båda | Ingen verkan: raderna bryts inte |
| `ping <host> [repeat <num>]` | >, # | båda | Skicka ICMP från enheten |
| `traceroute <host>` | >, # | båda | Visa vägen till en adress |
| `show version` | >, # | båda | Enheten och programmets version |
| `show history` | >, # | båda | Raderna du har skrivit |
| `show running-config` | # | båda | Ritningens inställningar för enheten |
| `show ip interface brief` | >, # | båda | Gränssnitt, adresser och läge |
| `show ipv6 interface brief` | >, # | båda | Gränssnitt och IPv6-adresser |
| `show interfaces` | >, # | båda | Alla gränssnitt med räknare |
| `show dmvpn` | >, # | router | DMVPN-grannarna |
| `show ip nhrp` | >, # | router | NHRP-cachen och genvägarna |
| `show ipv6 nhrp` | >, # | router | NHRP-cachen för IPv6 |
| `show interfaces tunnel` | >, # | router | Tunnlarna med räknare |
| `show sdwan` | >, # | router | SD-WAN: tunnlar och vald väg |
| `show interfaces <if>` | >, # | båda | Ett gränssnitt med räknare |
| `show interfaces trunk` | >, # | switch | Trunkportarna och deras VLAN |
| `show ip route [vrf <name>]` | >, # | båda | Routingtabellen (på en switch: dess routers) |
| `show ipv6 route` | >, # | router | Routingtabellen för IPv6 |
| `show arp` | >, # | router | ARP-tabellen |
| `show ip arp` | >, # | router | ARP-tabellen |
| `show mac address-table` | >, # | switch | Inlärda MAC-adresser |
| `show vlan [brief]` | >, # | switch | VLAN och deras portar |
| `show lldp neighbors` | >, # | båda | Grannar som LLDP har hört |
| `show macsec summary` | >, # | båda | MACsec-portarna, chiffer och räknare |
| `show mka sessions` | >, # | båda | Nyckelförhandlingen på MACsec-portarna |
| `show wlan summary` | >, # | båda | Labbets trådlösa nät |
| `show wireless client summary` | >, # | båda | Trådlösa datorer och deras accesspunkt |
| `show spanning-tree mst` | >, # | switch | MSTP: roll och läge per instans |
| `show spanning-tree` | >, # | switch | Rotbrygga och portarnas läge |
| `show ip flow export` | >, # | båda | Flödesexporten och dess räknare |
| `show ip cache flow` | >, # | båda | Flödena enheten har exporterat (5 min) |
| `show flow top` | >, # | båda | Största avsändare, mottagare och portar (5 min) |
| `show segment-routing mpls` | >, # | router | Nod-SID med etikett och väg |
| `show segment-routing traffic-eng policy` | >, # | router | SR-policyer och deras läge |
| `show mpls forwarding-table` | >, # | router | Etiketterna i LFIB |
| `show ip ospf neighbor` | >, # | router | OSPF-grannarna |
| `show ip bgp summary` | >, # | router | BGP-sessionerna |
| `show rpki prefix-table` | >, # | router | ROA:erna från RPKI-servern |
| `show rpki cache-connection` | >, # | router | Kontakten med RPKI-servern |
| `show bgp ipv4 unicast rpki {invalid\|valid\|notfound}` | >, # | router | BGP-rutter efter ursprungskontrollen |
| `show ip eigrp neighbors` | >, # | router | EIGRP-grannarna |
| `show ip eigrp topology` | >, # | router | EIGRP:s topologitabell |
| `show ip eigrp interfaces` | >, # | router | Gränssnitten i EIGRP |
| `show ip rip neighbors` | >, # | router | Routrarna RIP har hört |
| `show etherchannel summary` | >, # | båda | Bond och deras kablar |
| `show ip nat translations` | >, # | router | Aktiva NAT-översättningar |
| `show dns policy` | >, # | router | Spärr och omstyrning av DNS, och vem som försökt |
| `show access-lists [<name>]` | >, # | båda | Access-listorna med träffar |
| `show ip access-lists [<name>]` | >, # | båda | Access-listorna med träffar |
| `show ip interface [<if>]` | >, # | båda | Gränssnitt med access-listor |
| `clear access-list counters` | # | båda | Nollställ träffräknarna |
| `show ipv6 access-list [<name>]` | >, # | båda | IPv6-access-listorna med träffar |
| `clear ipv6 access-list [<name>]` | # | båda | Nollställ IPv6-räknarna |
| `show standby [brief]` | >, # | båda | HSRP-grupperna (virtuell gateway) |
| `show vrrp [brief]` | >, # | båda | VRRP-grupperna |
| `show ip dhcp binding` | >, # | router | Utdelade DHCP-adresser |
| `show ip admission` | >, # | router | Gästportalens inloggade |
| `show ip dhcp pool` | >, # | router | DHCP-poolerna |
| `show ip dhcp snooping` | >, # | switch | DHCP snooping och betrodda portar |
| `show ipv6 nd raguard` | >, # | switch | RA Guard, DHCPv6 Guard och kastade paket |
| `show monitor session` | >, # | switch | Portspeglingen |
| `show vrf` | >, # | router | VRF:erna och deras gränssnitt |
| `show route-map [<name>]` | >, # | båda | route-maps för policyrouting och BGP, med träffar |
| `show ip policy` | >, # | båda | Gränssnitten med ip policy |
| `show clock` | >, # | båda | Datorns klocka |
| `show users` | >, # | båda | Vem som är inloggad |
| `show ssh` | >, # | båda | SSH-sessionerna |
| `show ip ssh` | >, # | båda | Är SSH på? |
| `show lldp` | >, # | båda | Är LLDP på? |
| `show ipv6 interface` | >, # | båda | Se show ipv6 interface brief |
| `show cdp` | >, # | båda | CDP finns inte i Nätlabb |
| `show cdp neighbors` | >, # | båda | Grannar (LLDP, annars ritningens kablar) |
| `show interfaces description` | >, # | båda | Portarnas läge och texter |
| `show interfaces switchport` | >, # | switch | Portarnas VLAN-läge i ritningen |
| `show port-security` | >, # | switch | Portar med port security |
| `show authentication sessions [interface <if>]` | >, # | switch | Vem som är inloggad på portarna |
| `show dot1x all` | >, # | switch | Portarna med 802.1X |
| `key chain <name> macsec` | config | båda | Nyckelkedja för MACsec |
| `no key chain <name>` | config | båda | Ta bort nyckelkedjan |
| `key <name>` | config-keychain | båda | Nyckelns namn (CKN, hex) |
| `key-string <name>` | config-keychain | båda | Nyckeln (CAK, 32 eller 64 hex) |
| `mka policy <name>` | config | båda | MKA-policy |
| `no mka policy <name>` | config | båda | Ta bort MKA-policyn |
| `macsec-cipher-suite {gcm-aes-128\|gcm-aes-256}` | config-mka-policy | båda | Chiffer (256 ger fasta nycklar) |
| `replay-protection window-size <num>` | config-mka-policy | båda | Replay-skydd |
| `no replay-protection` | config-mka-policy | båda | Inget replay-skydd |
| `integrity-only` | config-mka-policy | båda | Signera utan att kryptera |
| `no integrity-only` | config-mka-policy | båda | Kryptera |
| `macsec` | config-if | båda | MACsec på kabeln |
| `no macsec` | config-if | båda | Ingen MACsec |
| `macsec encrypt` | config-if | båda | Kryptera ramarna |
| `no macsec encrypt` | config-if | båda | Bara signera |
| `macsec cipher-suite {gcm-aes-128\|gcm-aes-256}` | config-if | båda | Chiffer |
| `macsec replay-protection window-size <num>` | config-if | båda | Replay-skydd |
| `no macsec replay-protection` | config-if | båda | Inget replay-skydd |
| `mka policy <name>` | config-if | båda | Använd MKA-policyn |
| `mka pre-shared-key key-chain <name>` | config-if | båda | Nyckel ur en nyckelkedja |
| `mka pre-shared-key ckn <name> cak <name>` | config-if | båda | Nyckel för den här änden |
| `no mka pre-shared-key` | config-if | båda | Ta bort portens nyckel |
| `hostname <name>` | config | båda | Byt namn på enheten |
| `interface <if>` | config | båda | Ställ in ett gränssnitt |
| `vlan <num>` | config | switch | VLAN (finns när en port använder det) |
| `interface vlan <num>` | config | switch | SVI: switchens adress i ett VLAN |
| `no interface vlan <num>` | config | switch | Ta bort ett SVI |
| `ip routing` | config | switch | Ruttning mellan SVI:erna |
| `no ip routing` | config | switch | Ingen ruttning mellan SVI:erna |
| `ip default-gateway <ip>` | config | switch | Switchens standardgateway |
| `no ip default-gateway` | config | switch | Ta bort standardgatewayen |
| `route-map <name> [{permit\|deny}] [<num>]` | config | båda | Rad i en route-map (permit 10) |
| `no route-map <name> [{permit\|deny}] [<num>]` | config | båda | Ta bort en rad eller hela route-mapen |
| `ip domain-name <name>` | config | router | Sökdomänen för namnuppslag |
| `no ip domain-name` | config | router | Ingen sökdomän |
| `ip domain-lookup` | config | båda | Ingen verkan |
| `no ip domain-lookup` | config | båda | Ingen verkan |
| `ip route <ip> <ip> <ip>` | config | router | Statisk rutt via nästa hopp |
| `ip route <ip> <ip> <if>` | config | router | Statisk rutt ut genom ett gränssnitt |
| `no ip route <ip> <ip>` | config | router | Ta bort rutter till nätet |
| `no ip route <ip> <ip> <ip>` | config | router | Ta bort en statisk rutt |
| `no ip route <ip> <ip> <if>` | config | router | Ta bort en statisk rutt |
| `ipv6 route <prefix6> <ip6>` | config | router | Statisk IPv6-rutt |
| `no ipv6 route <prefix6> <ip6>` | config | router | Ta bort en IPv6-rutt |
| `ip flow-export destination <ip>` | config | båda | Skicka flöden till insamlaren |
| `ip flow-export destination <ip> <num>` | config | båda | Skicka flöden till insamlaren (port 2055) |
| `ip flow-export version {9\|10\|ipfix}` | config | båda | NetFlow v9 eller IPFIX |
| `no ip flow-export destination` | config | båda | Sluta exportera flöden |
| `ip flow ingress` | config-if | båda | Mät inkommande trafik på gränssnittet |
| `no ip flow ingress` | config-if | båda | Mät inte gränssnittet |
| `lldp run` | config | båda | Slå på LLDP (grannupptäckt) |
| `no lldp run` | config | båda | Stäng av LLDP |
| `ip routing` | config | router | Vidarebefordra IPv4 mellan näten |
| `no ip routing` | config | router | Vidarebefordra inte |
| `ipv6 unicast-routing` | config | router | Slå på IPv6 och vidarebefordran |
| `ip default-gateway <ip>` | config | router | Standardgateway |
| `no ip default-gateway` | config | router | Ta bort standardgatewayen |
| `router ospf <num>` | config | router | OSPF |
| `no router ospf <num>` | config | router | Stäng av OSPF |
| `router bgp <num>` | config | router | BGP |
| `no router bgp <num>` | config | router | Stäng av BGP |
| `router eigrp <num>` | config | router | EIGRP |
| `no router eigrp <num>` | config | router | Stäng av EIGRP |
| `ip hello-interval eigrp <num> <num>` | config-if | router | Sekunder mellan EIGRP:s hello |
| `ip hold-time eigrp <num> <num>` | config-if | router | Hold-tiden grannen får |
| `delay <num>` | config-if | router | EIGRP:s delay i tiotal mikrosekunder |
| `bandwidth <num>` | config-if | router | Bandbredd i kbit/s för EIGRP:s metrik |
| `router rip` | config | router | RIP version 2 |
| `no router rip` | config | router | Stäng av RIP |
| `vrf definition <name>` | config | router | Skapa en VRF |
| `ip vrf <name>` | config | router | Skapa en VRF |
| `no vrf definition <name>` | config | router | Ta bort en VRF |
| `no ip vrf <name>` | config | router | Ta bort en VRF |
| `access-list <num> {permit\|deny\|remark} <line>` | config | båda | En rad i en numrerad access-lista |
| `no access-list <num>` | config | båda | Ta bort en numrerad access-lista |
| `ip access-list {standard\|extended} <name>` | config | båda | Gå in i en namngiven access-lista |
| `no ip access-list {standard\|extended} <name>` | config | båda | Ta bort en access-lista |
| `ip access-list resequence <name> <num> <num>` | config | båda | Numrera om raderna |
| `ipv6 access-list <name>` | config | router | Gå in i en IPv6-access-lista |
| `no ipv6 access-list <name>` | config | router | Ta bort en IPv6-access-lista |
| `sequence <num> {permit\|deny\|remark} <line>` | config-nacl | båda | En rad med radnummer (IPv6) |
| `no sequence <num>` | config-nacl | båda | Ta bort en rad (IPv6) |
| `ipv6 traffic-filter <name> {in\|out}` | config-if, config-if (vlan) | båda | Lägg en IPv6-access-lista på gränssnittet |
| `no ipv6 traffic-filter <name> {in\|out}` | config-if, config-if (vlan) | båda | Ta bort IPv6-access-listan |
| `permit <line>` | config-nacl | båda | Tillåt det som matchar |
| `deny <line>` | config-nacl | båda | Neka det som matchar |
| `remark <line>` | config-nacl | båda | En anmärkning i listan |
| `<num> {permit\|deny\|remark} <line>` | config-nacl | båda | En rad med radnummer |
| `no <num>` | config-nacl | båda | Ta bort en rad |
| `no {permit\|deny\|remark} <line>` | config-nacl | båda | Ta bort raden med det innehållet |
| `ip access-group <name> {in\|out}` | config-if, config-if (vlan) | båda | Lägg en access-lista på gränssnittet |
| `no ip access-group <name> {in\|out}` | config-if, config-if (vlan) | båda | Ta bort access-listan |
| `no interface <name>` | config | router | Ta bort en tunnel |
| `tunnel source <name>` | config-if | router | Tunnelns egen ände: port eller adress |
| `tunnel destination <ip>` | config-if | router | Den andra sidans adress i underlaget |
| `tunnel mode gre ip` | config-if | router | GRE punkt till punkt |
| `tunnel mode gre multipoint` | config-if | router | mGRE för DMVPN |
| `ip nhrp network-id <num>` | config-if | router | NHRP:s nät-id, samma i hela nätet |
| `ip nhrp holdtime <num>` | config-if | router | Hur länge en registrering gäller |
| `ip nhrp authentication <name>` | config-if | router | NHRP-lösenord, högst 8 tecken |
| `ip nhrp redirect` | config-if | router | Navet: säg till om genvägar |
| `ip nhrp shortcut` | config-if | router | Kontor: använd genvägar |
| `ip nhrp nhs <ip> nbma <ip>` | config-if | router | Kontor: navets inre adress och adress i underlaget |
| `tunnel key <num>` | config-if | router | GRE-nyckel, samma i båda ändar |
| `no tunnel key` | config-if | router | Ingen GRE-nyckel |
| `ip mtu <num>` | config-if | router | Tunnelns MTU |
| `tunnel protection ipsec shared-key <name>` | config-if | router | Kryptera tunneln med IPsec |
| `no tunnel protection` | config-if | router | Ingen kryptering |
| `ip nat inside source list <name> interface <if> overload` | config | router | NAT ut genom gränssnittet |
| `no ip nat inside source list <name> interface <if> overload` | config | router | Stäng av NAT |
| `ip nat inside source static {tcp\|udp} <ip> <num> interface <if> <num>` | config | router | Portvidarebefordran in |
| `no ip nat inside source static {tcp\|udp} <ip> <num> interface <if> <num>` | config | router | Ta bort en portvidarebefordran |
| `ip dhcp pool <name>` | config | router | DHCP-pool |
| `no ip dhcp pool <name>` | config | router | Ta bort DHCP-poolen |
| `ip dhcp excluded-address <ip> [<ip>]` | config | router | Adresser poolen inte delar ut |
| `ip dhcp snooping` | config | switch | Kasta DHCP-svar från obetrodda portar |
| `no ip dhcp snooping` | config | switch | Stäng av DHCP snooping |
| `ipv6 nd raguard` | config | switch | Kasta routerannonser från obetrodda portar |
| `no ipv6 nd raguard` | config | switch | Stäng av RA Guard |
| `ipv6 dhcp guard` | config | switch | Kasta DHCPv6-svar från obetrodda portar |
| `no ipv6 dhcp guard` | config | switch | Stäng av DHCPv6 Guard |
| `ip name-server <ip> [<ip>]` | config | router | Enhetens namnservrar |
| `no ip name-server` | config | router | Inga namnservrar |
| `ntp server <ip>` | config | router | Synka mot en tidsserver |
| `no ntp server <ip>` | config | router | Sluta synka mot servern |
| `logging host <ip>` | config | router | Skicka loggar till servern |
| `no logging host` | config | router | Skicka inga loggar |
| `spanning-tree mode {pvst\|rapid-pvst}` | config | switch | STP eller RSTP |
| `spanning-tree vlan <vlans>` | config | switch | Slå på spanning tree |
| `no spanning-tree vlan <vlans>` | config | switch | Stäng av spanning tree |
| `spanning-tree vlan <vlans> priority <num>` | config | switch | Bryggprioritet |
| `spanning-tree vlan <vlans> forward-time <num>` | config | switch | Forward delay i sekunder |
| `monitor session <num> source interface <if> [{rx\|tx\|both}]` | config | switch | Spegla en port |
| `monitor session <num> destination interface <if>` | config | switch | Porten som får kopiorna |
| `no monitor session <num>` | config | switch | Ta bort speglingen |
| `line {console\|vty} <num> [<num>]` | config | båda | Linje (vty: inloggning över SSH) |
| `login local` | config-line | båda | Ingen verkan: SSH frågar alltid efter en användare |
| `transport input {ssh\|none}` | config-line | båda | SSH på eller av |
| `username <name> [privilege <num>] {secret\|password} <line>` | config | båda | Användare för SSH (privilege 15 ger #) |
| `no username <name>` | config | båda | Ta bort en användare |
| `enable secret <line>` | config | båda | Lösenordet för enable över SSH |
| `no enable secret` | config | båda | Inget enable-lösenord |
| `ip ssh version <num>` | config | båda | Ingen verkan: alltid version 2 |
| `crypto key generate rsa` | config | båda | Ingen verkan: Nätlabb skapar värdnycklarna |
| `crypto key generate rsa modulus <num>` | config | båda | Ingen verkan: Nätlabb skapar värdnycklarna |
| `crypto key generate rsa general-keys modulus <num>` | config | båda | Ingen verkan: Nätlabb skapar värdnycklarna |
| `username <name> privilege <num>` | config | båda | Nivån för en användare med nyckel |
| `ip ssh pubkey-chain` | config | båda | Publika nycklar för SSH |
| `username <name>` | ssh-pubkey-chain | båda | Användaren vars nycklar ställs in |
| `no username <name>` | ssh-pubkey-chain | båda | Ta bort användarens nycklar |
| `key-string` | ssh-pubkey-user | båda | Klistra in en publik nyckel, sedan exit |
| `no key-string` | ssh-pubkey-user | båda | Ta bort användarens nycklar |
| `ip scp server enable` | config | båda | scp av running-config |
| `no ip scp server enable` | config | båda | Ingen scp |
| `netconf-yang` | config | båda | NETCONF över SSH |
| `no netconf-yang` | config | båda | Ingen NETCONF |
| `restconf` | config | båda | RESTCONF över HTTPS |
| `no restconf` | config | båda | Ingen RESTCONF |
| `gnxi` | config | båda | gNMI med TLS |
| `no gnxi` | config | båda | Ingen gNMI |
| `aaa new-model` | config | båda | Slå på AAA |
| `no aaa new-model` | config | båda | Stäng av AAA och ta bort dess inställningar |
| `tacacs server <name>` | config | båda | En TACACS+-server |
| `no tacacs server <name>` | config | båda | Ta bort servern |
| `radius server <name>` | config | båda | En RADIUS-server |
| `no radius server <name>` | config | båda | Ta bort servern |
| `address ipv4 <ip>` | config-server | båda | Serverns adress |
| `address ipv4 <ip> auth-port <num> acct-port <num>` | config-server | båda | Adress och portar (RADIUS) |
| `port <num>` | config-server | båda | Serverns port |
| `key <line>` | config-server | båda | Den delade nyckeln |
| `aaa group server {tacacs+\|radius} <name>` | config | båda | En grupp av servrar |
| `no aaa group server {tacacs+\|radius} <name>` | config | båda | Ta bort gruppen |
| `server name <name>` | config-sg | båda | Servern i gruppen |
| `aaa authentication login default <line>` | config | båda | Var inloggningen prövas |
| `no aaa authentication login default` | config | båda | Bara lokala användare |
| `aaa authorization exec default <line>` | config | båda | Var nivån bestäms |
| `no aaa authorization exec default` | config | båda | Ingen prövning av nivån |
| `aaa authorization commands <num> default <line>` | config | båda | Var kommandon prövas |
| `no aaa authorization commands <num> default` | config | båda | Ingen prövning av kommandon |
| `aaa accounting exec default start-stop group <name>` | config | båda | Bokför inloggningar |
| `no aaa accounting exec default` | config | båda | Bokför inte inloggningar |
| `aaa accounting commands <num> default start-stop group <name>` | config | båda | Bokför kommandon |
| `no aaa accounting commands <num> default` | config | båda | Bokför inte kommandon |
| `show aaa servers` | >, # | båda | AAA-servrarna |
| `show accounting` | >, # | båda | Loggen över vem som körde vad (SSH) |
| `show ip ssh pubkey-chain` | >, # | båda | Publika nycklar |
| `ip address <ip> <ip> [secondary]` | config-if | router | Adress och nätmask |
| `no ip address` | config-if | router | Ta bort IPv4-adresserna |
| `ipv6 address <prefix6>` | config-if | router | IPv6-adress med prefix |
| `no ipv6 address` | config-if | router | Ta bort IPv6-adresserna |
| `shutdown` | config-if | båda | Stäng av porten |
| `no shutdown` | config-if | båda | Slå på porten |
| `mtu <num>` | config-if | båda | MTU i byte |
| `description <line>` | config-if | båda | Text om porten |
| `no description` | config-if | båda | Ta bort texten |
| `vrf forwarding <name>` | config-if | router | Lägg gränssnittet i en VRF |
| `ip vrf forwarding <name>` | config-if | router | Lägg gränssnittet i en VRF |
| `no vrf forwarding` | config-if | router | Tillbaka till den vanliga tabellen |
| `no ip vrf forwarding` | config-if | router | Tillbaka till den vanliga tabellen |
| `encapsulation dot1q <num>` | config-if | router | Undergränssnittets VLAN |
| `ip helper-address <ip>` | config-if | router | Skicka DHCP vidare till servern |
| `no ip helper-address <ip>` | config-if | router | Sluta skicka DHCP vidare |
| `ip ospf cost <num>` | config-if | router | Kostnad i OSPF |
| `ip ospf hello-interval <num>` | config-if | router | Hello-tid (gäller hela routern) |
| `ip ospf <num> area <host>` | config-if | router | Gränssnittet i en OSPF-area |
| `ip nat {inside\|outside}` | config-if | router | Behövs inte: se ip nat inside source |
| `switchport mode {access\|trunk}` | config-if | switch | Access- eller trunkport |
| `no switchport mode` | config-if | switch | Portens vanliga VLAN-läge |
| `switchport access vlan <num>` | config-if | switch | Portens VLAN |
| `no switchport access vlan` | config-if | switch | Tillbaka till VLAN 1 |
| `switchport voice vlan <num>` | config-if | switch | Röst-VLAN för en IP-telefon |
| `no switchport voice vlan` | config-if | switch | Inget röst-VLAN |
| `switchport trunk allowed vlan <vlans>` | config-if | switch | VLAN som får gå i trunken |
| `switchport trunk allowed vlan {add\|remove} <vlans>` | config-if | switch | Lägg till eller ta bort VLAN i trunken |
| `switchport trunk native vlan <num>` | config-if | switch | Otaggat VLAN i trunken |
| `no switchport trunk native vlan` | config-if | switch | Inget otaggat VLAN |
| `switchport port-security` | config-if | switch | Bara kända MAC-adresser |
| `switchport port-security maximum <num>` | config-if | switch | Högst så många adresser |
| `switchport port-security mac-address sticky` | config-if | switch | Lärda adresser ligger kvar |
| `switchport port-security mac-address <mac>` | config-if | switch | En tillåten adress |
| `switchport port-security violation {protect\|restrict\|shutdown}` | config-if | switch | Vad en främmande adress leder till |
| `no switchport port-security` | config-if | switch | Stäng av port security |
| `spanning-tree cost <num>` | config-if | switch | Portens kostnad |
| `spanning-tree port-priority <num>` | config-if | switch | Portens prioritet |
| `channel-group <num> mode {active\|passive}` | config-if | båda | LACP-bond med kablarna mot samma enhet |
| `no channel-group` | config-if | båda | Vanliga kablar igen |
| `dot1x port-control auto` | config-if | switch | Kräv 802.1X-inloggning |
| `no dot1x port-control` | config-if | switch | Inget krav på inloggning |
| `authentication port-control auto` | config-if | switch | Kräv 802.1X-inloggning |
| `no authentication port-control` | config-if | switch | Inget krav på inloggning |
| `dot1x pae authenticator` | config-if | switch | Portens roll i 802.1X |
| `mab` | config-if | switch | MAC-inloggning för enheter utan 802.1X |
| `no mab` | config-if | switch | Ingen MAC-inloggning |
| `authentication event no-response action authorize vlan <num>` | config-if | switch | Gäst-VLAN |
| `no authentication event no-response` | config-if | switch | Inget gäst-VLAN |
| `authentication event fail action authorize vlan <num>` | config-if | switch | VLAN efter nekad inloggning |
| `no authentication event fail` | config-if | switch | Spärrad efter nekad inloggning |
| `ip dhcp snooping trust` | config-if | switch | Betrodd port |
| `no ip dhcp snooping trust` | config-if | switch | Obetrodd port |
| `ip dhcp snooping limit rate <num>` | config-if | switch | Paket per sekund (gäller hela switchen) |
| `ip policy route-map <name>` | config-if | router | Policybaserad routing för det som kommer in |
| `no ip policy route-map <name>` | config-if | router | Ta bort ip policy |
| `speed <num>` | config-if | båda | Kabelns bandbredd i Mbit/s |
| `speed auto` | config-if | båda | Ingen begränsning |
| `no speed` | config-if | båda | Ingen begränsning |
| `ip address <ip> <ip> [secondary]` | config-if (vlan) | switch | SVI:ts adress |
| `no ip address` | config-if (vlan) | switch | Ta bort IPv4-adresserna |
| `ip helper-address <ip>` | config-if (vlan) | switch | Skicka DHCP vidare till servern |
| `no ip helper-address <ip>` | config-if (vlan) | switch | Sluta skicka DHCP vidare |
| `shutdown` | config-if (vlan) | switch | Stäng av SVI:t |
| `no shutdown` | config-if (vlan) | switch | Slå på SVI:t |
| `ip policy route-map <name>` | config-if (vlan) | switch | Policybaserad routing för det som kommer in |
| `no ip policy route-map <name>` | config-if (vlan) | switch | Ta bort ip policy |
| `standby version <num>` | config-if, config-if (vlan) | båda | HSRP version 1 eller 2 |
| `standby <num> ip <ip>` | config-if, config-if (vlan) | båda | Virtuell adress (HSRP) |
| `standby <num> priority <num>` | config-if, config-if (vlan) | båda | Högst prioritet blir Active |
| `standby <num> preempt [delay minimum <num>]` | config-if, config-if (vlan) | båda | Ta över från lägre prioritet |
| `no standby <num> preempt` | config-if, config-if (vlan) | båda | Ta inte över av sig självt |
| `standby <num> timers <num> <num>` | config-if, config-if (vlan) | båda | Hello- och holdtid i sekunder |
| `standby <num> authentication <name>` | config-if, config-if (vlan) | båda | Lösenord för gruppen |
| `standby <num> authentication text <name>` | config-if, config-if (vlan) | båda | Lösenord för gruppen |
| `standby <num> track <if> [decrement <num>]` | config-if, config-if (vlan) | båda | Sänk prioriteten om gränssnittet går ner |
| `no standby <num>` | config-if, config-if (vlan) | båda | Ta bort gruppen |
| `vrrp <num> ip <ip>` | config-if, config-if (vlan) | båda | Virtuell adress |
| `vrrp <num> priority <num>` | config-if, config-if (vlan) | båda | Högst prioritet tar adressen |
| `vrrp <num> preempt` | config-if, config-if (vlan) | båda | Ta tillbaka rollen |
| `no vrrp <num> preempt` | config-if, config-if (vlan) | båda | Ta inte tillbaka rollen |
| `vrrp <num> timers advertise <num>` | config-if, config-if (vlan) | båda | Sekunder mellan annonseringarna |
| `vrrp <num> track <if>` | config-if, config-if (vlan) | båda | Lämna rollen om gränssnittet går ner |
| `no vrrp <num>` | config-if, config-if (vlan) | båda | Ta bort gruppen |
| `match ip address <line>` | config-route-map | båda | Träffa det access-listan släpper igenom |
| `no match ip address` | config-route-map | båda | Träffa allt |
| `match ip dscp <line>` | config-route-map | båda | Träffa DSCP (tal eller ef, af21, cs3) |
| `match dscp <line>` | config-route-map | båda | Träffa DSCP |
| `no match ip dscp` | config-route-map | båda | Alla DSCP |
| `no match dscp` | config-route-map | båda | Alla DSCP |
| `set ip next-hop <ip>` | config-route-map | båda | Skicka dit, före routingtabellen |
| `no set ip next-hop` | config-route-map | båda | Inget nästa hopp |
| `set ip default next-hop <ip>` | config-route-map | båda | Skicka dit när bara standardrutten passar |
| `no set ip default next-hop` | config-route-map | båda | Inget standardhopp |
| `set interface <name>` | config-route-map | båda | Null0: kasta paketet |
| `no set interface` | config-route-map | båda | Kasta inte |
| `name <name>` | config-vlan | switch | VLAN:ets namn |
| `no name` | config-vlan | switch | Inget namn |
| `network <ip> <ip> area <host>` | router ospf | router | Gränssnitten i nätet deltar |
| `no network <ip> <ip> area <host>` | router ospf | router | Gränssnitten i nätet deltar inte |
| `router-id <ip>` | router ospf | router | Router-id |
| `passive-interface <if>` | router ospf | router | Annonsera men sök inga grannar |
| `no passive-interface <if>` | router ospf | router | Sök grannar igen |
| `default-information originate` | router ospf | router | Annonsera standardrutten |
| `no default-information originate` | router ospf | router | Annonsera inte standardrutten |
| `neighbor <host> remote-as <num>` | router bgp | router | Grannens AS |
| `neighbor <host> next-hop-self` | router bgp | router | Sätt egen adress som nästa hopp |
| `neighbor <host> password <name>` | router bgp | router | Sessionens lösenord |
| `no neighbor <host>` | router bgp | router | Ta bort grannen |
| `network <ip> mask <ip>` | router bgp | router | Annonsera nätet |
| `no network <ip> mask <ip>` | router bgp | router | Sluta annonsera nätet |
| `network <prefix6>` | router bgp | router | Annonsera IPv6-nätet |
| `bgp router-id <ip>` | router bgp | router | Router-id |
| `bgp rpki server <host>` | router bgp | router | Fråga den här RPKI-servern |
| `no bgp rpki server <host>` | router bgp | router | Sluta fråga servern |
| `bgp rpki {mark\|reject\|prefer}` | router bgp | router | Markera, neka ogiltiga eller föredra giltiga |
| `no bgp rpki` | router bgp | router | Ingen ursprungskontroll |
| `redistribute {connected\|ospf}` | router bgp | router | Annonsera anslutna nät eller OSPF:s |
| `no redistribute {connected\|ospf}` | router bgp | router | Sluta annonsera dem |
| `segment-routing mpls` | router ospf | router | Segment Routing i stället för LDP |
| `no segment-routing mpls` | router ospf | router | LDP delar ut etiketterna igen |
| `network <ip> [<ip>]` | router eigrp | router | Näten som deltar, med jokertecken |
| `no network <ip> [<ip>]` | router eigrp | router | Ta bort ett nät |
| `passive-interface <if>` | router eigrp | router | Annonsera men sök inga grannar här |
| `no passive-interface <if>` | router eigrp | router | Sök grannar här igen |
| `eigrp router-id <ip>` | router eigrp | router | Router-id |
| `no eigrp router-id` | router eigrp | router | Automatiskt router-id |
| `redistribute {connected\|static}` | router eigrp | router | Annonsera anslutna nät eller statiska rutter |
| `no redistribute {connected\|static}` | router eigrp | router | Sluta annonsera dem |
| `variance <num>` | router eigrp | router | Även dyrare vägar |
| `maximum-paths <num>` | router eigrp | router | Högst så många vägar per nät |
| `no auto-summary` | router eigrp | router | Näten slås aldrig ihop här |
| `network <ip>` | router rip | router | Gränssnitten i nätet deltar |
| `no network <ip>` | router rip | router | Gränssnitten i nätet deltar inte |
| `passive-interface <if>` | router rip | router | Annonsera men skicka inget här |
| `no passive-interface <if>` | router rip | router | Skicka uppdateringar här igen |
| `timers basic <num>` | router rip | router | Sekunder mellan uppdateringarna |
| `version 2` | router rip | router | Alltid version 2 här |
| `no auto-summary` | router rip | router | Näten slås aldrig ihop här |
| `network <ip> <ip>` | dhcp-config | router | Poolens nät och mask |
| `default-router <ip>` | dhcp-config | router | Klienternas gateway |
| `dns-server <ip> [<ip>]` | dhcp-config | router | Klienternas DNS-servrar |
| `lease <num> [<num>] [<num>]` | dhcp-config | router | Lånetid: dagar, timmar, minuter |

### SSH till routrar och switchar

Samma kommandorad går att nå med `ssh`, **Netmiko** (`device_type="cisco_ios"`) och **Ansible** (`cisco.ios`, `network_cli`). Det är Nätlabbs egen server, inte OpenSSH: det finns inget skal på datorn bakom, och användarna finns bara i labbet.

**Slå på.** Kryssa i **SSH** i inspektorn för en router eller switch och lägg till en användare med lösenord, eller på kommandoraden:

```
username admin privilege 15 secret ETT-BRA-LOSENORD
enable secret ETT-TILL
line vty 0 4
 transport input ssh
```

Det finns inget standardlösenord, och `privilege 15` börjar direkt i `#`. En fil som bara öppnas startar ingenting: servern startar när du själv har slagit på SSH. Kommer inloggningarna från en fil, en gäst i en delad ritning eller AI:n frågar Nätlabb vid **Bygg** (F5) om de ska släppas in, och visar vilka de är. Utan fönster: `sudo natlabb ssh-server lab.json` (nätet ska vara byggt; Ctrl+C avslutar; att starta den godkänner filens användare).

**Nå enheten.**

- Från en dator i labbet: `ssh admin@10.0.0.1` (port 22 på någon av enhetens adresser). En switch nås på sitt SVI (`interface vlan N`).
- Från den egna datorn: en port per enhet på 127.0.0.1, från 2201. Inspektorn visar den och **Kopiera exempel** ger färdig text.

**Netmiko** (lösenordet i `NATLABB_SSH_PASSWORD`):

```python
import os
from netmiko import ConnectHandler

d = ConnectHandler(device_type="cisco_ios", host="10.66.0.1",
    username="admin", password=os.environ["NATLABB_SSH_PASSWORD"])
print(d.send_command("show ip interface brief"))
d.send_config_set(["ip route 10.88.0.0 255.255.255.0 10.66.0.2"])
d.save_config()
```

**Ansible**, `hosts.yml` och `play.yml`:

```yaml
all:
  hosts:
    sshr1:
      ansible_host: 10.66.0.1
      ansible_user: admin
      ansible_password: "{{ lookup('env', 'NATLABB_SSH_PASSWORD') }}"
      ansible_connection: ansible.netcommon.network_cli
      ansible_network_os: cisco.ios.ios
```

```yaml
- hosts: all
  gather_facts: false
  tasks:
    - cisco.ios.ios_command:
        commands: ["show ip interface brief", "show version"]
    - cisco.ios.ios_config:
        lines: ["ip route 10.77.0.0 255.255.255.0 10.66.0.2"]
    - cisco.ios.ios_facts:
        gather_subset: [default, interfaces]
```

Klienten frågar om värdnyckeln första gången; den sparas per labb och enhet i Nätlabbs tillståndskatalog, inte i labbfilen, så den är densamma efter ett nytt bygge. På en långsam dator kan Ansible behöva längre tidsgränser (`ANSIBLE_PERSISTENT_CONNECT_TIMEOUT`, `ANSIBLE_PERSISTENT_COMMAND_TIMEOUT`).

**Ändringar** går samma väg som i fönstret: in i ritningen (ett ångra-steg per konfigurationsblock) och byggs i nätet. Statiska rutter läggs om utan att sessionen märker det. En ändring som bygger om själva enheten (eller kabeln sessionen går genom) bryter anslutningen. Bygger den om mycket, som ett namnbyte på en router med många kablar, frågar fönstret som vanligt först; klienten får besked direkt. Sitter enheten i ett nät som når datorns riktiga nät, eller är ändringen riskfylld, måste den godkännas i fönstret (och nekas av `ssh-server`). `write memory` sparar labbfilen.

**Skydd.** Avstängt tills du slår på det. Lösenord eller publik nyckel, med två sekunders väntan efter fel lösenord, utelåsning efter fem fel från en adress (trettio på enheten) i fem minuter, högst fem sessioner per enhet, 30 sekunder att logga in och tio minuters tystnad. Ingen portvidarebefordran, agent, X11 eller miljö, och inget skal eller filsystem: av sftp finns bara de två konfigurationsfilerna (se nedan). En session ändrar bara sin egen enhet. Reläet i enhetens namnrymd kör inte som root och kopierar bara byte; protokollet tolkas i Nätlabbs vanliga process. Inloggningar loggas i fliken Logg och till enhetens loggserver. Lösenorden står i labbfilen (dolda i utskrifter, rapporter och för assistenten): dela inte filen om de är hemliga.

**Saknas.** `loopback`-gränssnitt, enheter på andra datorer i ett delat labb, och SSH följer inte med till containerlab eller Ansible-exporten. `show version` säger ärligt att det är Nätlabb, så `ansible_net_model` är tom. `ios_facts` får inga IPv6-adresser.

### Nycklar i stället för lösenord

En användare kan ha upp till fyra publika nycklar: ed25519, ecdsa eller RSA på minst 2048 bitar (med SHA-2; `ssh-rsa` med SHA-1 och DSA godtas inte). Lösenordet får då lämnas tomt, och ett tomt lösenord öppnar aldrig något. Klistra in raden eller välj `.pub`-filen i inspektorn, som visar fingeravtrycket (SHA256), eller skriv på kommandoraden:

```
ip ssh pubkey-chain
 username anna
  key-string
   ssh-ed25519 AAAA... anna@dator
  exit
```

`no key-string` under användaren tar bort nycklarna. Raderna tolkas strikt och skrivs om (kommentaren rensas); något som liknar en privat nyckel nekas. Nycklarna ingår i godkännandet: en fil som lägger till en nyckel måste godkännas som ett nytt lösenord.

### Kopiera konfigurationen med scp

`ip scp server enable` (av från början, även i inspektorn) slår på det för användare på nivå 15:

```
scp anna@10.70.0.1:running-config r1.cfg
scp r1.cfg anna@10.70.0.1:running-config
scp anna@10.70.0.1:startup-config .
```

Både dagens `scp` (SFTP) och `scp -O` fungerar. Det finns bara de två namnen: inga filer på datorn nås, och kataloger, listning och rekursiv kopiering stöds inte. `running-config` är samma text som `show running-config`, alltså utan lösenord och nycklar till servrar. En fil som skickas till `running-config` slås ihop rad för rad genom kommandoraden, med samma kontroller och godkännanden; rader med dolda hemligheter hoppas över och `end` avslutar. `startup-config` går bara att läsa. Taket är 256 KiB och 5000 rader. En rad som nekas stoppar inte de andra, precis som när man klistrar in.

### Inloggning mot TACACS+ och RADIUS

Lägg till tjänsten **TACACS+** på en dator (eller dra in enheten **TACACS+-server**), och ge den en delad nyckel, användare och grupper. En grupp har en nivå och kommandoregler, till exempel `permit show`: första träffen på hela ord gäller, och finns det regler nekas allt annat. Servern är Nätlabbs egen (RFC 8907: inloggning med PAP eller ASCII, behörighet och bokföring) eftersom Ubuntu saknar ett underhållet paket. Den kör i datorns namnrymd utan rättigheter när porten väl är öppen. Den vanliga RADIUS-tjänsten duger också för administratörer: ge kontot en nivå, som skickas som `Cisco-AVPair shell:priv-lvl`. Nyckeln på enhetens `radius server` ska vara tjänstens delade hemlighet.

På routern eller switchen:

```
aaa new-model
tacacs server tacacs1
 address ipv4 10.70.0.10
 key EN-LABBNYCKEL
aaa authentication login default group tacacs+ local
aaa authorization exec default group tacacs+ local
aaa authorization commands 15 default group tacacs+ local
aaa accounting exec default start-stop group tacacs+
aaa accounting commands 15 default start-stop group tacacs+
```

RADIUS anges med `radius server NAMN` och `address ipv4 A.B.C.D auth-port 1812`, och grupper med `aaa group server tacacs+|radius NAMN`. Frågan går verkligen över labbets nät, från enhetens adress, genom ett eget relä (`natlabb ssh-aaa`) som bara får ansluta till de adresser och portar som står i ritningen. Enheten måste alltså nå servern.

**Lokala användare som reserv** gäller bara när servern **inte svarar**, aldrig när den nekar. Fel delad nyckel räknas som att den inte svarar. Nycklar (publika) finns bara hos lokala användare: med `group tacacs+` först släpps nyckeln in bara om TACACS+ godkänner namnet eller inte svarar, och med `group radius` bara om RADIUS inte svarar. Att byta `aaa`-inställningar kopplar inte ner sessioner som redan är inloggade med ett lokalt konto.

Mallen **Administratörsinloggning med TACACS+** (`aaa`) visar allt: två routrar, en administratörsdator och en server med grupperna admin och drift.

**Säkerhet.** TACACS+ döljer bara innehållet med MD5 enligt standarden (RFC 8907 kallar det obfuskering) och skyddar inte mot att paket ändras på vägen. Det hör hemma på ett skyddat ledningsnät, inte på ett nät med obetrodda datorer. RADIUS-svar godtas bara med giltig signatur och Message-Authenticator. Efter tio fel på en minut för samma namn från samma enhet nekar TACACS+-servern det namnet en stund. Nycklar och lösenord står i labbfilen och i serverns fil (0600), aldrig i kommandorader eller förhandsgranskningar.

### Logg över vem som körde vad

Varje kommando i en SSH-session loggas med tid, enhet, användare, adress, kommando, om det tilläts och hur det gick. Lösenord och nycklar maskeras (`username anna secret ***`), också i rader som inte gick att tolka. Loggen visas i fönstret **Kommandologg** (knappen i SSH-delen av inspektorn, med sökning) och med `show accounting` i sessionen, sparas per labb i Nätlabbs tillståndskatalog (0600, högst 2000 poster och 1 MiB) och skickas till enhetens loggserver och, med `aaa accounting`, till TACACS+-servern (`accounting.log`). Loggen förs av Nätlabb: den gäller SSH, inte kommandoraden i fönstret, och skyddar inte mot den som själv sköter datorn.

### NETCONF, RESTCONF och gNMI

Routrar och switchar kan också styras med maskinläsbara protokoll. Alla tre är avstängda tills du slår på dem, per enhet, i inspektorns SSH-del eller på kommandoraden:

```
username admin privilege 15 secret ETT-BRA-LOSENORD
netconf-yang
restconf
gnxi
```

| Protokoll | I labbet | Från den egna datorn | Klienter som provats |
| --- | --- | --- | --- |
| NETCONF (RFC 6241/6242) | port 830, och SSH-port 22 med subsystemet `netconf` | samma port som SSH (från 2201) | ncclient |
| RESTCONF (RFC 8040, JSON) | HTTPS på port 443 | från 8443 | curl, Terraform |
| gNMI 0.10 (gRPC, TLS) | port 9339 | från 9339 | pygnmi |

Inspektorn visar portarna, och `sudo natlabb ssh-server FIL` skriver ut dem. Mallen **Automation med NETCONF och RESTCONF** (`automation`) har allt påslaget.

**Datamodellen** är densamma för alla tre, en liten del av IETF:s modeller med två egna för det som saknas: `ietf-system` (värdnamn), `ietf-interfaces` med `ietf-ip` (beskrivning, uppe/nere, IPv4 och IPv6, räknare), `natlabb-vlans` (VLAN och switchportar, på switchar) och `natlabb-routing` (statiska rutter). Det är inte hela modellerna: gränssnitt skapas genom att dra en kabel, och inga SVI:er eller delgränssnitt kan ändras den här vägen.

```
curl -k -u admin:LOSENORD https://10.80.0.1/restconf/data/ietf-interfaces:interfaces
curl -k -u admin:LOSENORD -X PATCH -H 'Content-Type: application/yang-data+json' \
  -d '{"ietf-interfaces:interface":[{"name":"eth1","enabled":false}]}' \
  'https://10.80.0.1/restconf/data/ietf-interfaces:interfaces/interface=eth1'
```

NETCONF har bara datalagret `running` (inget `candidate`), `edit-config` med `merge`, `replace`, `create`, `delete` och `remove`, `lock`, `validate`, `close-session` och `kill-session`, och subträdsfilter. gNMI har `Capabilities`, `Get`, `Set` och `Subscribe` (ONCE och SAMPLE/STREAM, minst en sekund mellan mätningarna); ON_CHANGE och POLL saknas, liksom kodningen PROTO.

**Ändringar** går samma väg som i SSH-sessionen: in i ritningen och ut i det byggda nätet, med samma behörighet (skrivning kräver nivå 15), samma AAA (TACACS+ och RADIUS, även kommandoauktorisation), samma godkännanden och samma kommandologg, där varje ändring står som den kommandorad den motsvarar. Hemligheter lämnas aldrig ut: modellen har inga.

**Certifikat.** Varje enhet får ett eget egensignerat certifikat för 127.0.0.1 och sina adresser, i Nätlabbs tillståndskatalog. Labbets CA används inte, eftersom dess privata nyckel aldrig sparas. Certifikatet behålls mellan starter, så det som exporterats till Terraform fortsätter gälla.

**Skydd.** Samma relä och samma tak som för SSH: protokollen tolkas i Nätlabbs vanliga process, aldrig som root. Meddelanden är högst 256 KiB, XML tas utan DTD och entiteter, och antalet sessioner, anrop, noder och prenumerationer har tak.

**Terraform och OpenTofu.** **Arkiv, Exportera Terraform…** (eller `natlabb terraform LABB KATALOG`) skriver en `main.tf` för enheterna med RESTCONF, med deras certifikat i `certs/`. Den använder providern [`magodo/restful`](https://registry.terraform.io/providers/magodo/restful) 0.26.0, som är allmän: de providrar som är byggda för Ciscos YANG-modeller passar inte här, och den här jämför bara fälten som står i filen och prövar certifikatet. Lösenordet står aldrig i filen:

```
export TF_VAR_password=...
terraform init && terraform apply
```

Nätet ska vara byggt och servern igång. `destroy` tar bara bort resurserna ur Terraform; enheterna behåller adresser och rutter. Nätlabb installerar inte Terraform. Byter en enhet port (de delas ut i ordning) går det att ändra med variablerna `port_NAMN`.

## Kommandoraden

```
natlabb template [id] [fil]          # skapar en mall (01a, 01b, 02a, vm, nordvik, dhcp, webbserver, lastbalanserare, proxyserver, epost, brandvagg, vpn, portsecurity, foretagsnat, automation)
natlabb check FIL                    # kontrollerar en topologifil
natlabb terraform FIL KATALOG        # main.tf för enheterna med restconf på
natlabb report FIL [--ut UTFIL]      # labbrapport som HTML (utan --ut: FIL med ändelsen .html)
sudo natlabb test FIL [--ritning]    # kör labbtesterna (utgångskod 0, 1 eller 2)
sudo natlabb faulttest FIL --fel F --mellan A,B   # inför ett fel, mät avbrottet, återställ
sudo natlabb data list               # sparade filer och brev
sudo natlabb data clear LABB/ENHET   # ta bort dem (frågar först)
natlabb script FIL [--teardown] [--sudo]
natlabb plan FIL [--from GAMMAL] [--live]  # förhandsgranskar: skapas, ändras, tas bort, risker, kommandon
sudo natlabb apply FIL [--dry-run] [--keep-on-error] [--resume] [--from GAMMAL] [--yes]
sudo natlabb teardown FIL [--force] [--dry-run]
natlabb snapshot save|list|diff|restore|delete FIL …  # ögonblicksbilder
natlabb export clab|ansible FIL [-o UT]   # containerlab-fil eller Ansible-playbook
natlabb import clab FIL.clab.yml [-o UT]  # ritning ur en containerlab-fil
natlabb import PROJEKT... [-o UT]          # ritning ur GNS3 eller EVE-NG
natlabb journal FIL [-n N] [--details]     # vad som gjorts, vad som misslyckats och ångrats
sudo natlabb discover [-o FIL]       # läser av nätet som finns och sparar det
sudo natlabb mac FIL SWITCH          # visar switchens MAC-tabell
sudo natlabb port-reset FIL SWITCH PORT  # återställer en port security-port
sudo natlabb sdwan FIL [--json]      # SD-WAN: tunnlarnas mätvärden, vald väg och byten
natlabb routes FIL ENHET             # visar routingtabellen (som root: den riktiga, om nätet är byggt)
natlabb trace FIL FRÅN TILL [--live] # följer vägen mellan två enheter eller IP-adresser ("server tcp/80" för policyregler)
natlabb troubleshoot FIL [--live]    # söker fel i nätet (ändrar inget)
natlabb update --check               # söker efter en nyare version
sudo natlabb update                  # laddar ner och installerar den
natlabb kommandorad FIL ENHET        # Kommandorad (IOS-lik) mot en router eller switch
natlabb mcp                          # MCP-server för AI-assistenter (se ovan)
natlabb ai FIL "FRÅGA"               # AI-assistenten på en topologifil (se ovan)
natlabb azure status|login|list      # Azure: inloggning och dina VM:ar
natlabb azure connect FIL ENHET      # förbereder Azure-VM:en för tunneln
natlabb aws status|login|list        # AWS: inloggning och dina EC2-instanser
natlabb aws connect FIL ENHET        # förbereder instansen för tunneln (frågar om porten)
sudo natlabb container list [--engine docker|podman]  # Docker- och Podman-containrar
natlabb container images             # avbilder som gränssnittet föreslår
```

## Containrar (Docker och Podman)

En enhet av typen **Container** är en Docker- eller Podman-container som kopplas in i nätet som en dator. Nätlabb startar den med `--network none` (och etiketten `natlabb`), kopplar in dess namnrymd med `ip netns attach` och bygger sedan kablar, adresser, gateway och rutter som för en dator. Välj motor, avbild (`alpine:latest`, `nginx:alpine` ...) och eventuellt ett eget kommando i panelen till höger. Första bygget hämtar avbilden om den saknas, vilket kan ta en stund. Mallen **Containrar på en switch** visar hur det ser ut.

- **Befintliga containrar.** Kryssa i att containern redan finns, så kopplas den bara in och ut. Den måste köra, och Nätlabb tar aldrig bort den. Containrar som Nätlabb själv skapat tas bort vid nedrivning, men bara om de har etiketten `natlabb`.
- **Root.** Containerkommandona körs som root genom hjälpprocessen, så att labbet och listan i gränssnittet ser samma containrar (Podman har en egen samling per användare).
- **Terminal.** `natlabb container list` visar containrarna och vilka som Nätlabb skapat, och MCP-verktyget `natlabb_list_containers` gör samma sak för en AI.
- Docker eller Podman måste vara installerade (`docker.io` eller `podman`); annars varnar kontrollen.

## Kubernetes (k3s)

En **Kubernetes-nod** (paletten) är en container som kör k3s: en nod per enhet, kopplad i nätet som en dator. Välj **Server** eller **Agent** och klustrets namn i panelen, ge varje nod en fast IPv4-adress och en gateway, och bygg. Noderna startar i bygget, sedan ansluter de och apparna startas i bakgrunden (någon eller några minuter). Mallen **Kubernetes-kluster med k3s** har en server, två agenter, en router och en klient som når en webbapp på port 30080.

**Full tillgång till datorn.** Noderna körs med `--privileged`, vilket i praktiken ger dem root på datorn. Det gäller bara den fastlåsta avbilden `rancher/k3s` i en fast form (inga egna volymer eller kommandon), och bygget visar en fara som måste godkännas, även för ändringar från en AI. En snävare uppsättning rättigheter (`--cap-add SYS_ADMIN` med flera och utan seccomp) prövades men kom inte förbi `/dev/kmsg` och hade i praktiken gett samma tillgång. Kubelet vill skriva globala inställningar (`vm.overcommit_memory`, `kernel.panic` med flera): i containern är `/proc/sys/kernel` och `/proc/sys/vm` skrivskyddade och de värdena ersatta, så datorns inställningar ändras inte.

- **Appar.** Namn, avbild, repliker, port och eventuellt NodePort. Nätlabb skriver manifestet själv; egen YAML går inte. Att lägga till, skala eller ta bort en app startar inte om klustret.
- **Avbilder.** Saknade avbilder hämtas på datorn när nätet byggs (med ditt godkännande), sparas i `/var/lib/natlabb/k8s/avbilder` och läggs in i noderna. Själva labbet behöver inget internet. Poddar kan därför bara använda avbilder som står bland apparna.
- **Läget.** Fönstret Kubernetes (knappen i panelen) visar noder, poddar, tjänster och fel. Antal poddar står vid noden på ritytan, och klustret ramas in. Trafiken mellan poddar på olika noder går i VXLAN (flannel, UDP 8472) och går att visa i paketflödet. `natlabb kubectl FIL k3s -- get pods -A` läser (bara läsande kommandon); i serverns konsol går hela `kubectl`. `natlabb_kubernetes` i AI-kopplingen läser samma sak och kan prova en app mot en annan.
- **Fel.** Dra ur en nods kabel (eller kör ett feltest på den): efter någon minut är noden `NotReady`, och poddarna flyttas efter 300 sekunder (**Flytta poddar efter** ändrar det).
- **Behov.** Räkna med 1 GB minne för servern och 0,5 GB per agent (uppmätt i tomgång: ungefär 450 MB för servern och 130 till 190 MB per agent), och 250 till 300 MB disk per nod. Kärnan behöver `overlay`, `br_netfilter`, `vxlan`, `nf_conntrack` och iptables eller nftables.

### Flera servrar

Ett kluster har en, tre eller fem servrar. Med flera startar den första i ritningen k3s inbyggda etcd (`--cluster-init`) och de andra ansluter till den. Mer än hälften av servrarna måste svara (**kvorum**), annars går klustret inte att ändra: tre servrar tål att en stannar, fem att två stannar. Två eller fyra servrar går att bygga men ger en varning, eftersom de inte tål fler fel än en och tre. Agenterna ansluter till den första servern och får sedan alla servrars adresser. Fönstret Kubernetes och panelen visar hur många servrar som är redo. Mallen **Kubernetes med tre servrar** har tre servrar och en agent och behöver ungefär 4 GB minne.

Att lägga till eller ta bort en agent, eller gå från tre till fem servrar, lämnar klustret igång. Ändras en server som redan finns (till exempel dess adress), eller går klustret från en till flera servrar, byggs hela klustret om.

### Ingress, regler och lagring

Mallen **Kubernetes: Ingress, regler och lagring** har en server och tre appar.

- **Ingress.** Ge en app ett **värdnamn** (och eventuellt en sökväg). Då startar Nätlabb traefik, samma avbild som k3s har med sig, som en egen DaemonSet på port 80 på varje nod. Den inbyggda traefik startas med Helm och kräver ytterligare två avbilder, därför används inte den. Från en dator utanför: `curl -H 'Host: web.lab' http://10.60.0.11/`. Sökvägen skickas vidare oförändrad till appen. Det finns ingen TLS.
- **Regler (NetworkPolicy).** Per app: nås av **alla i klustret**, **bara valda appar** eller **ingen app**. Med ett värdnamn släpps Ingressen också in. Reglerna gäller trafik in till appen, inte vart den själv får gå. En begränsad app går inte säkert att nå på NodePort. Fönstret Kubernetes visar vem som får nå vad, och **Prova** gör ett riktigt försök från en podd till en annan (`wget` i avbilden) och säger om det gick och vad ritningen säger. Samma sak med `sudo natlabb k8s-prova FIL k3s gast db`.
- **Volymer (local-path).** En app kan få en volym med storlek och sökväg i containern. Filerna **finns kvar när appen eller podden startas om**, men **försvinner när nätet rivs** och när klustret byggs om: de ligger i nodens datakatalog. Storleken begränsar inte vad som skrivs, och en ändrad storlek ger en ny, tom volym. Med flera repliker hamnar alla på samma nod.

Den **första** regeln eller volymen i ett byggt kluster slår på k3s policykontroll respektive local-path på servrarna, och då byggs klustret om (data försvinner). Därefter ändras regler, volymer och värdnamn utan omstart.

**Det här går inte:** bara versionen i listan, inga egna manifest, ingen LoadBalancer eller TLS, ingen metrics-server, noderna måste ligga på den här datorn i ett delat labb, och containerlab och Ansible får inte med klustret. Nodernas data ligger under `/var/lib/natlabb/k8s` och tas bort vid rivning; de sparade avbilderna ligger kvar till nästa bygge.

## Ett labb över flera datorer

Ett stort nät kan delas på flera datorer. Öppna **Nät, Datorer…**, fyll i den här datorns adress och lägg till de andra med namn, adress och ssh-mål (`användare@dator` eller ett `Host` ur `~/.ssh/config`). Välj sedan **Dator** för en enhet i panelen till höger. Enheter på en annan dator får ett märke på ritytan. En kabel mellan två datorer byggs som en VXLAN-tunnel (UDP-port 14789, eget VNI per kabel från 16000000), och bygge, uppdatering, rivning, status, konsol, ping och hastighetstest går till enhetens dator. Nätlabb startar `natlabb helper` där genom din egen `ssh`, med samma protokoll som lokalt.

**Förbered den andra datorn.**

1. Installera samma version av Nätlabb (kontrolleras vid anslutningen) och `openssh-server`, helst på samma distribution: vilka program och kärnfunktioner som finns läses av på datorn du kör Nätlabb på.
2. Lägg din publika nyckel där: `ssh-copy-id användare@dator`. Nätlabb frågar aldrig efter lösenord och sparar inga.
3. Anslut en gång för hand (`ssh användare@dator`), så att värdnyckeln godkänns. Värdnyckelkontrollen stängs aldrig av.
4. Ge användaren rätt att starta hjälpprocessen utan lösenord. Kör `sudo visudo -f /etc/sudoers.d/natlabb` och skriv `användare ALL=(root) NOPASSWD: /usr/bin/natlabb helper`. Raden ger i praktiken root över nätverket på datorn, så ge den bara till en användare du litar på.
5. Öppna UDP-port 14789 mellan datorerna. VXLAN är inte krypterat: använd bara ett nät du litar på.

Prova med **Testa anslutningen** i fönstret eller `natlabb machines check labb.json`. `natlabb machines list` visar datorerna och deras enheter, och `natlabb apply` och `natlabb teardown` fungerar som vanligt. En AI kan se datorerna och flytta enheter mellan dem, men inte lägga till datorer eller ändra ssh-mål.

**Om en dator inte går att nå** byggs ingenting. Rivning tar bort det som går att nå och säger vad som ligger kvar. Riv igen när datorn svarar.

**Det här går inte:** en kabel mellan datorer kan inte vara trådlös, ingå i en bond eller MLAG eller sitta på en enhet med bara ett gränssnitt. Noder som delar 802.1X, MLAG, trådlöst nät eller DNSSEC, eller som har certifikat (HTTPS eller IPsec), måste ligga på samma dator. En klient på en annan dator än webbservern litar inte på labbets CA. Den som tar emot en portspegling måste ligga på samma dator som switchen. VM:ar, Azure- och AWS-enheter går bara på den här datorn. Tunneln har MTU 1450, och en urkopplad kabel märks inte i andra änden. Fångst till Wireshark eller fil fungerar bara för enheter på den här datorn (**Fånga paket** går för alla), skript, containerlab och Ansible kan inte exporteras för ett delat labb, och `natlabb speedtest`, `multicast`, `faulttest` och `kommandorad` i terminalen nekas för det (använd fönstret). Två labb med samma datorer samtidigt kan få samma VNI.

## Säkra byggen: granska, återställning och märken

- **Granska ändringarna.** Under **Bygg** visas vad som skapas, ändras och tas bort, med risker märkta **Info**, **Varning** eller **Fara**. Risker kan vara noder i datorns egen namnrymd, fysiska nätverkskort, rutter och sysctl på datorn, en OVS-port på en befintlig brygga, namn som redan finns och inte är Nätlabbs, och många borttagningar. Kommandona kan kopieras, och **Visa bara risker** döljer resten. En vanlig ny byggning kan hoppa över granskningen med **Visa inte igen för vanliga byggen**. Varningar och faror granskas alltid. I läget Bygg direkt tillämpas ändringar direkt, om de inte har en varning eller fara.
- **Förhandsgranskning i terminalen.** Samma innehåll som en text. `natlabb plan` (och `apply --dry-run`, utan root) visar vad som skapas, ändras och tas bort, och markerar risker: noder i datorns egen namnrymd, fysiska nätverkskort, rutter och `sysctl` på datorn, namn som redan finns och inte är Nätlabbs. Med `--live` (root) läses datorn av först. Riskfyllda eller borttagande ändringar kräver att du bekräftar (`j` vid frågan, eller `--yes`).
- **Återställning.** Varje steg noteras när det skapar något. Går ett steg fel ångras det som redan byggts, bakvänt. Dialogen **Bygget misslyckades** visar steget, kommandot, felet, vad som skapats och vad som ångrats. Tryck **Bygg om** för att försöka igen. En misslyckad uppdatering av ett byggt nät återställer det gamla: **Nätet är som före ändringen**. I terminalen gör `natlabb apply` samma sak som standard. `--from GAMMAL` används för uppdateringar.
- **Behåll det som byggts.** Under Nät finns inställningen **Behåll det som byggts om något går fel**. Då ångras inget. Dialogen erbjuder i stället **Försök igen**, som fortsätter från kommandot som föll, och **Återställ**. Med **Försök igen** antas det som byggts före felet fortfarande finns. I terminalen: `--keep-on-error`, och `apply --resume` fortsätter när orsaken är åtgärdad.
- **Journal.** Varje körning loggas i `~/.local/state/natlabb/journal/` (flyttas med `NATLABB_STATE_DIR`). Under Nät → **Bygglogg…** visas tidigare körningar med OK eller FEL, steg och vad som ångrats. `natlabb journal FIL [-n N] [--details]` gör detsamma i terminalen.
- **Märken.** Det Nätlabb skapar märks: länkar, bryggor och TAP-gränssnitt får aliaset `natlabb:LABB` (`ip -d link show`), Open vSwitch-bryggor och -portar `external_ids:natlabb`, och varje namnrymd märks på sin `lo`. `teardown` river bara märkta saker (och namnrymder som finns i journalen). Omärkta saker lämnas kvar med en förklaring att de inte skapats av Nätlabb. **Riv ändå (force)** eller `natlabb teardown FIL --force` river även dem. Labb byggda med 0.4.0 eller äldre saknar märken, så de kräver force en gång. En befintlig brygga med samma namn som en labbswitch stoppar bygget i stället för att ta över den.

## Krav och begränsningar

- Linux. Programmet är testat på Ubuntu 24.04. Det behöver iproute2.
- Open vSwitch kräver paketet `openvswitch-switch`. Om kärnan saknar modulen openvswitch skapas OVS-bryggor i användarrymden (`datapath_type=netdev`) automatiskt.
- Fångst kräver `tcpdump`. Firewallregler kräver `nftables`.
- DHCP kräver `dnsmasq-base` och `isc-dhcp-client`. DNS-servern med Bind9 kräver `bind9`, och dnsmasq följer med `dnsmasq-base`. Lastbalanseraren med HAProxy kräver `haproxy`, databasservern med PostgreSQL kräver `postgresql`, proxyservern kräver `squid` eller `tinyproxy`, e-postservern kräver `postfix` och `dovecot-imapd`, katalogservern kräver `slapd` och `ldap-utils`, filservern `samba` och `smbclient` (NFS: `nfs-ganesha` och `nfs-ganesha-vfs`), 802.1X kräver `freeradius`, `openssl`, `hostapd` och `wpasupplicant`, IDS/IPS kräver `suricata` eller `snort` (IPS med Snort kräver DAQ-modulen `daq_nfq.so`, som följer med Snort 2.9 på Ubuntu 24.04), och webbservern kräver `nginx` eller `apache2`. Wireshark kräver paketet `wireshark`.
- Med Open vSwitch i användarläge (utan kärnmodulen) behövs ethtool för DHCP: Nätlabb stänger av checksumme-avlastningen i labbens namnrymder.
- Hjälpprocessen som kör som root kör bara tillåtna kommandon och rör inte datorns egna nätverkskort, loopback eller standardrutt (ett fysiskt kort i en "Befintligt gränssnitt"-nod får kopplas till en brygga). Uppdateringar installeras bara med en kontrollsumma som stämmer.
- VLAN-subgränssnitt kräver kärnmodulen 8021q.
- Kabelegenskaperna kräver kärnmodulen `sch_netem`.
- Länkaggregeringen kräver kärnmodulen `bonding`.
- På arm64 (till exempel Raspberry Pi 5 med 64-bitars Ubuntu 24.04 eller Debian 13) fungerar namnrymder, switchar, routrar och tjänster som vanligt. Virtuella maskiner är x86 och emuleras där, så de blir långsamma.
- Virtuella maskiner kräver `qemu-system-x86`, `qemu-utils` och `cloud-image-utils`. De följer med som rekommenderade paket. Nätverkssystemen behöver också `unzip` (MikroTik) och `bzip2` (OPNsense) för att packa upp avbilden.

**Varning:** Programmet ändrar datorns riktiga nät, som root. Kör det i en virtuell maskin eller på en labdator.

Nätet finns kvar när programmet stängs. Stängning river inte nätet. Använd **Töm** eller **Riv** för att ta bort det.

Genvägar: Ctrl+N, Ctrl+O och Ctrl+S för ny, öppna och spara. Ctrl+Z och Ctrl+Y för ångra och gör om. F5 bygger. Delete tar bort det som är markerat. Esc avbryter en kabel. Alla kortkommandon står under **Hjälp, Kortkommandon**.

**Kommandopaletten** (Ctrl+K, eller Hjälp, Kommandopalett) är en sökruta med allt i menyerna, alla mallar och ritningens enheter (**Gå till** markerar enheten och flyttar dit ritytan). Sökningen bryr sig inte om stora bokstäver eller å, ä och ö, och tecknen behöver bara komma i rätt ordning. Utan sökord står de senast valda överst. Piltangenterna väljer, Enter kör och Esc stänger. Ett kommando från paletten ger samma frågor och spärrar som från menyn, och det som är avslaget där går inte att köra. Medan man skriver i ett textfält gäller bara Ctrl+S och Ctrl+J.

## Utveckling

```
cargo test                                             # enhetstester och regressionstester
NATLABB_REAL=1 cargo test --lib plan -- --ignored --test-threads=1   # riktig inkrementell test, kör som root
```

Det riktiga testet ändrar nätet på datorn. Kör det bara i en VM.

### Tester

`cargo test` kör enhetstester och testerna i tests/plan_regressions.rs (planens kommandon och CLI:ts kontroll före bygget). De bygger inget i kärnan.

De riktiga nättesterna (tests/real_l2_l3.rs, tests/real_overlay.rs) bygger riktiga namnrymder, veth-par, bryggor, Open vSwitch, VLAN, VXLAN och TAP, kontrollerar kärnans tillstånd med ping och `ip`, och river allt efteråt. De hoppar över sig själva (med en notis) om de inte körs som root med NATLABB_REAL=1:

    cargo test --no-default-features --test '*' --no-run   # bygg som vanlig användare
    sudo env NATLABB_REAL=1 target/debug/deps/real_l2_l3-<hash> --test-threads=1 --nocapture
    # eller, om du redan är root:
    NATLABB_REAL=1 cargo test --test '*' -- --test-threads=1

Kör dem med --test-threads=1. Varje test har ett eget namnprefix (it1, it2, ...) och rör inte resurser det inte skapat. Tester som behöver Open vSwitch (openvswitch-switch måste köra) eller VLAN-undergränssnitt (kärnmodulen 8021q) hoppar över sig själva när det saknas. CI kör dem i jobbet `integration` (.github/workflows/ci.yml).

CI (GitHub Actions) körs på varje pull request och varje push till main: `cargo fmt --check`, `clippy -D warnings`, tester, `cargo audit`, release-bygge och bygge utan GUI, samt jobbet `integration` med de riktiga nättesterna.

Källkoden ligger i `src/`:

| Fil | Innehåll |
|---|---|
| `model.rs` | Topologin: enheter, kablar och gränssnitt |
| `plan.rs` | Kommandona som bygger, river och ändrar nätet |
| `validate.rs` | Kontrollerna före bygget |
| `dns.rs` | DNS-konfigurationen för Bind9 och dnsmasq |
| `ids.rs` | IDS/IPS: regler, konfiguration och skript för Suricata och Snort, och larmen |
| `qinq.rs` | QinQ (802.1ad): kundportar och kontrollerna |
| `mstp.rs` | MSTP: CIST och instanser, BPDU, regionens summa och netlink |
| `lldp.rs` | LLDP: `lldpd` per nod och jämförelsen med ritningen |
| `sr.rs` | Segment Routing: nod-SID, SR-policyer (`pathd`, `staticd`) och vägen för etiketterna |
| `span.rs` | Portspegling (SPAN): `tc`-filter och Open vSwitch-Mirror |
| `snoop.rs` | DHCP snooping och ARP-inspektion: reglerna och tjänsten `natlabb snoopd` |
| `templates.rs` | Mallarna |
| `discover.rs` | Avläsningen av nätet som finns |
| `helper.rs`, `exec.rs` | Hjälpprocessen som kör kommandon som root |
| `status.rs` | Gränssnittens läge och räknare |
| `update.rs` | Sökning efter nya versioner och installation |
| `gui/` | Det grafiska programmet. Huvudfilen är uppdelad i moduler under `gui/app/` (state, persistence, actions, build, events, dialogs, menu, toolbar, keyboard, windows, transaction, overview m.fl.) |

Granskning, bygge och tester använder samma plan och samma backend-gränssnitt. `LinuxBackend` kör riktiga kommandon, `DryRunBackend` visar dem utan att köra dem och `TestBackend` används i testerna.

## DeepSeek-agenten

En autonom agent (DeepSeek genom openscale, i GitHub Actions) tar uppgifter ur `docs/agent/BACKLOG.md`, implementerar dem med tester och mergar ändringen till `main` när hela CI är grön. Hur den fungerar, hur den sätts upp och hur den pausas står i [docs/agent/README.md](docs/agent/README.md).

# Rita och bygga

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

## Enhetstyper

Paletten har vanliga enheter (dator, router, switch) och färdiga enhetstyper med förinställda tjänster. Varje typ har ett eget avsnitt nedan:

| Enhetstyp | Vad den är | Avsnitt |
|---|---|---|
| Linux-router | Router med vidarebefordran, källNAT och standardbrandvägg | [Linux-router](brandvagg.md#linux-router-nat-och-brandvägg) |
| Brandvägg | Router med zoner och regler i nftables | [Brandvägg](brandvagg.md#brandvägg) |
| Linux-switch | Switch (brygga) med VLAN på portarna | [Linux-switch](switchar.md#linux-switch-brygga) |
| Port security | MAC-begränsning per switchport | [Port security](switchar.md#port-security-på-switchar) |
| Portspegling | Kopior av portarnas trafik till en målport | [Portspegling](switchar.md#portspegling-span) |
| DHCP snooping och ARP-inspektion | Skydd mot falska DHCP-servrar och ARP-förgiftning | [Snooping](switchar.md#dhcp-snooping-och-arp-inspektion) |
| Lastbalanserare | HAProxy eller Nginx framför flera webbservrar | [Lastbalanserare](tjanster.md#lastbalanserare) |
| DNS-server | Bind9 eller dnsmasq med zoner och poster | [DNS-server](tjanster.md#dns-server) |
| Webbserver | Nginx eller Apache | [Webbserver](tjanster.md#webbserver-tjänster) |
| Databasserver | PostgreSQL | [Databasserver](tjanster.md#databasserver) |
| E-postserver | Postfix och Dovecot | [E-postserver](tjanster.md#e-postserver) |
| Katalogserver | OpenLDAP | [Katalogserver](inloggning.md#katalogserver) |
| Domänkontrollant | Active Directory med Samba | [Active Directory](inloggning.md#active-directory-samba) |
| Proxyserver | Squid eller Tinyproxy | [Proxyserver](tjanster.md#proxyserver) |
| VPN-gateway | WireGuard eller OpenVPN | [VPN-gateway](vpn.md#vpn-gateway-wireguard-och-openvpn) |
| IPsec | IKEv2 med strongSwan mellan två gateways | [IPsec](vpn.md#ipsec-strongswan-ikev2) |
| IDS/IPS | Suricata eller Snort, larm eller inline | [IDS/IPS](brandvagg.md#idsips-suricata-och-snort) |
| Övervakning | Frågar SNMP-agenter och larmar | [Övervakning](overvakning.md#övervakning-med-snmp-och-larm) |

Mallen **foretagsnat** använder dem tillsammans, se [Mallar](#mallar).

## Kabelegenskaper (netem)

Välj en kabel för att ge den **fördröjning**, **jitter**, **paketförlust** och en **bandbreddsgräns**. Då går det att öva med lastbalanserare, VPN och felsökning på något som liknar en riktig förbindelse. En kabel med egenskaper får en liten etikett på ritytan, och i ett byggt nät visar panelen köerna som de ser ut just nu.

- Värdena gäller **åt båda hållen**: samma kö sätts på kabelns båda ändar. 20 ms fördröjning ger alltså 40 ms tur och retur, och 5 % förlust drabbar varje riktning för sig.
- Ändringar slår igenom utan att kabeln byggs om: bara kön byts (`tc qdisc replace dev X root netem ...`), och tas den bort körs `tc qdisc del`. En misslyckad uppdatering ger tillbaka det gamla värdet.
- Nätlabb lägger aldrig en kö på datorns egna gränssnitt. En kabel till ett **befintligt gränssnitt** får därför inga egenskaper, och en kabel till en **VM** eller **Azure-VM** får dem bara i riktning mot den virtuella maskinen. Kontrollen varnar för båda.
- Kräver kärnmodulen `sch_netem` (på vissa Ubuntu-kärnor i paketet `linux-modules-extra-...`). Saknas den byggs nätet utan egenskaperna och kontrollen varnar.
- **Felsök nätet** och **Paketflöde** följer ritningen och räknar inte med egenskaperna, så 100 % förlust syns bara i riktiga försök (`ping`).

För en AI (MCP) finns åtgärden `set_cable` med `delay_ms`, `jitter_ms`, `loss_percent` och `rate_kbit`; 0 tar bort ett värde.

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
| ipsec-certifikat | IPsec med certifikat: två gateways med certifikat från labbets egen CA och en dator bakom var sin, se [IPsec](vpn.md#ipsec-strongswan-ikev2) |
| overvakning | En övervakning som frågar SNMP-agenterna på en router och en dator och larmar när en länk går ner |
| portsecurity | Två datorer på en switch där varje port bara får använda en MAC-adress |
| span | Portspegling till en IDS: en switch kopierar en dators trafik till en IDS utan adress, nät 10.70.0.0/24 |
| dot1x | En switch med 802.1X, en RADIUS-server, en dator med rätt lösenord och en med fel, nät 10.60.0.0/24 |
| natatkomst | Nätåtkomst efter användare: två datorer med 802.1X i var sitt VLAN, en skrivare med MAC-inloggning och en okänd dator i gäst-VLAN, se [Nätåtkomst efter användare](inloggning.md#nätåtkomst-efter-användare) |
| aaa | Administratörsinloggning med TACACS+: två routrar, en administratörsdator och en TACACS+-server med grupperna admin och drift (drift får bara `show`), se [Inloggning mot TACACS+ och RADIUS](kommandorad.md#inloggning-mot-tacacs-och-radius) |
| automation | Automation med NETCONF och RESTCONF: två routrar och en switch med `netconf-yang`, `restconf` och `gnxi`, se [NETCONF, RESTCONF och gNMI](kommandorad.md#netconf-restconf-och-gnmi) |
| mlag | En server med LACP till två switchar och en dator på varje switch, nät 10.0.0.0/24 |
| foretagsnat | Ett helt företagsnät: Linux-router med NAT mot internet, IDS (IDS-läge), brandvägg med DMZ (lastbalanserare och två webbservrar), DNS, databas, proxy och en WireGuard-tunnel till ett filialkontor |
| ospf | Tre routrar i en triangel med OSPF och en dator bakom två av dem, se [Dynamisk routing](routing.md#dynamisk-routing-ospf-bgp-och-rip-med-frr) |
| isis | Tre routrar med IS-IS i två areor, se [IS-IS](routing.md#is-is). Kräver paketet frr |
| multicast | Tre routrar med OSPF och PIM-SM, en switch med IGMP snooping, en sändare och tre datorer, se [Multicast](routing.md#multicast). Kräver paketet frr |
| qinq | Två operatörsswitchar och två kunder med samma VLAN-nummer, se [QinQ](switchar.md#qinq-8021ad) |
| spineleaf | Två spine- och tre leaf-routrar med BGP EVPN, se [EVPN med VXLAN](routing.md#evpn-med-vxlan-spine-och-leaf). Kräver paketet frr |
| spineleaf-gateway | Samma med en distribuerad gateway i varje leaf, se [Distribuerad gateway](routing.md#distribuerad-gateway). Kräver paketet frr |
| tvaisp | En router med två internetleverantörer: hälsokontroll, automatisk växling och en regel per port, se [Två internetleverantörer](routing.md#två-internetleverantörer-och-policybaserad-routing) |
| policyrouting | Kontoret med en snabb och en långsam länk: policyregler väljer efter port och DSCP och kastar telnet |
| vrrp | Två routrar med en gemensam virtuell gateway, två datorer och ett nät bakom en uppströmsrouter, se [Redundant gateway](routing.md#redundant-gateway-vrrp-med-keepalived) |
| bgp | Två routrar i var sitt autonomt system med eBGP och en dator bakom varje |
| l3vpn | Två PE- och en P-router med MPLS och två kunder med samma adresser, se [MPLS med L3VPN](routing.md#mpls-med-l3vpn). Kräver paketet frr |
| sdwan | Huvudkontor och två filialer med Internet och MPLS, se [SD-WAN](vpn.md#sd-wan). Kräver paketet wireguard-tools |
| segmentrouting | Operatörsnät med Segment Routing, två vägar och en SR-policy, se [Segment Routing](routing.md#segment-routing). Kräver paketet frr |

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

## Säkra byggen: granska, återställning och märken

- **Granska ändringarna.** Under **Bygg** visas vad som skapas, ändras och tas bort, med risker märkta **Info**, **Varning** eller **Fara**. Risker kan vara noder i datorns egen namnrymd, fysiska nätverkskort, rutter och sysctl på datorn, en OVS-port på en befintlig brygga, namn som redan finns och inte är Nätlabbs, och många borttagningar. Kommandona kan kopieras, och **Visa bara risker** döljer resten. En vanlig ny byggning kan hoppa över granskningen med **Visa inte igen för vanliga byggen**. Varningar och faror granskas alltid. I läget Bygg direkt tillämpas ändringar direkt, om de inte har en varning eller fara.
- **Förhandsgranskning i terminalen.** Samma innehåll som en text. `natlabb plan` (och `apply --dry-run`, utan root) visar vad som skapas, ändras och tas bort, och markerar risker: noder i datorns egen namnrymd, fysiska nätverkskort, rutter och `sysctl` på datorn, namn som redan finns och inte är Nätlabbs. Med `--live` (root) läses datorn av först. Riskfyllda eller borttagande ändringar kräver att du bekräftar (`j` vid frågan, eller `--yes`).
- **Återställning.** Varje steg noteras när det skapar något. Går ett steg fel ångras det som redan byggts, bakvänt. Dialogen **Bygget misslyckades** visar steget, kommandot, felet, vad som skapats och vad som ångrats. Tryck **Bygg om** för att försöka igen. En misslyckad uppdatering av ett byggt nät återställer det gamla: **Nätet är som före ändringen**. I terminalen gör `natlabb apply` samma sak som standard. `--from GAMMAL` används för uppdateringar.
- **Behåll det som byggts.** Under Nät finns inställningen **Behåll det som byggts om något går fel**. Då ångras inget. Dialogen erbjuder i stället **Försök igen**, som fortsätter från kommandot som föll, och **Återställ**. Med **Försök igen** antas det som byggts före felet fortfarande finns. I terminalen: `--keep-on-error`, och `apply --resume` fortsätter när orsaken är åtgärdad.
- **Journal.** Varje körning loggas i `~/.local/state/natlabb/journal/` (flyttas med `NATLABB_STATE_DIR`). Under Nät → **Bygglogg…** visas tidigare körningar med OK eller FEL, steg och vad som ångrats. `natlabb journal FIL [-n N] [--details]` gör detsamma i terminalen.
- **Märken.** Det Nätlabb skapar märks: länkar, bryggor och TAP-gränssnitt får aliaset `natlabb:LABB` (`ip -d link show`), Open vSwitch-bryggor och -portar `external_ids:natlabb`, och varje namnrymd märks på sin `lo`. `teardown` river bara märkta saker (och namnrymder som finns i journalen). Omärkta saker lämnas kvar med en förklaring att de inte skapats av Nätlabb. **Riv ändå (force)** eller `natlabb teardown FIL --force` river även dem. Labb byggda med 0.4.0 eller äldre saknar märken, så de kräver force en gång. En befintlig brygga med samma namn som en labbswitch stoppar bygget i stället för att ta över den.

## Egna skript och nät som redan finns

**Nät → Kör skript…** kör dina egna `bygg.sh`, `riv.sh` eller `testa.sh` som root. Utdata visas i fliken Skript.

**Nät → Läs in nätet från datorn** läser av nätet som finns just nu och ritar upp det. Programmet läser namnrymder, veth-par, bryggor, OVS-portar med taggar, VXLAN, adresser, routes och nftables.

**Nät → Exportera bygg.sh och riv.sh…** skriver ritningen som skript i samma stil som kursens `bygg.sh`. **Nät → Visa skript…** visar dem.

Topologier är JSON-filer. Standardmappen är `~/natlabb`.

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

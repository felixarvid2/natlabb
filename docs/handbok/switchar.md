# Switchar och VLAN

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

## MSTP

Med RSTP delar alla VLAN på ett träd. **MSTP** (802.1s) ger grupper av VLAN var sitt träd, så att parallella länkar används. Slå på RSTP på en Linuxswitch och kryssa i **Flera instanser (MSTP)**. Ange region, revision och instanser (nummer, VLAN och prioritet). Switchar hör till samma region bara när namnet, revisionen och tabellen VLAN till instans är lika. Mot andra regioner och vanliga RSTP- eller STP-switchar gäller ett gemensamt träd (CIST).

Instanserna körs av samma tjänst som RSTP (`natlabb rstpd`). Bryggan får `mst_enabled`, VLAN:en mappas och porttillstånden sätts per instans i kärnan (Linux 5.18 eller nyare). Panelen och `show spanning-tree mst` visar rot, roll och läge per port och instans. Mallen **mstp** visar två VLAN på var sin väg.

Open vSwitch stöder inte MSTP, och det går inte ihop med MLAG eller QinQ. Riktigt test i `tests/real_mstp.rs`.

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

## LLDP

Kryssa i **LLDP (grannupptäckt)** på en dator, router, värd, container eller switch. Nätlabb kör då `lldpd`, ett per nod i nodens namnrymd (switchar i datorns egen, bara på sina egna portar), med egen socket och egna filer i `/run/natlabb/lldp/`. Datorns egen `lldpd` påverkas inte.

I ett byggt nät visar panelen **LLDP-grannar**, och kommandot `show lldp neighbors` i kommandoraden. Grannarna jämförs med ritningens kablar mellan noder som båda kör LLDP:

- **Saknad:** kabeln finns i ritningen men grannen hörs inte.
- **Oväntad:** en granne hörs på en port där ritningen inte har någon sådan kabel.
- **Fel port:** rätt granne, men på en annan av dess portar.

En brygga skickar inte LLDP vidare, så en switch måste ha LLDP påslaget för att synas. Sändningen är var femte sekund. Kräver paketet `lldpd`. Riktigt test i `tests/real_lldp.rs`.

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

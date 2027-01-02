# Ändringslogg

## Kommande

- Rättat: med Segment Routing över OSPF kunde de andra routrarna sakna etiketten till en router vars routing startats om, i upp till en halvtimme. Då slutade styrda vägar dit att fungera.

## 0.15.0

- **Skyddade labbfiler:** kryptera labbet med ett lösenord (Arkiv, Skydda med lösenord), eller spara en kopia utan hemligheter att dela med andra. Även ögonblicksbilder och det sparade byggda nätet krypteras. `natlabb skydda`, `oppna-skydd`, `utan-hemligheter` och `--losenordsfil`. Nya labbfiler med lösenord kan bara läsas av ägaren.
- **Lösenord i processlistan:** tjänsternas konfiguration skickas inte längre på kommandoraden när nätet byggs, så andra användare på datorn kan inte läsa den. Journalen sparar den inte heller. Undantaget är Kubernetes-klustrets token.
- **Labbtester mot det byggda nätet:** adresser, VLAN, rutter och UDP-portar mäts nu på riktigt, och "når inte" godkänns inte när tjänsten bara är avstängd.
- **Import från GNS3 och EVE-NG:** öppna projekt och exporterade arkiv i Arkiv-menyn eller med `natlabb import`. Importen hämtar och startar inget.
- **Adressplanerare:** dela upp ett nät efter antal enheter, se allt som ändras och lägg in det med ett ångra-steg. Med kalkylator och `natlabb adressplan`.
- **Vad händer om?:** se utan att bygga vad som slutar fungera om kablar eller enheter försvinner, och hitta enda felpunkter. Även `natlabb vad-hander-om`.
- **Administratörsinloggning:** SSH med publika nycklar, `scp` av konfigurationen, inloggning mot TACACS+ eller RADIUS med kommandoregler, logg över vem som körde vad och mallen Administratörsinloggning med TACACS+.
- **HSRP:** redundant gateway som på Cisco (version 1 och 2), med `standby` i kommandoraden och Cisco-importen, status i inspektorn, feltest och mallen `hsrp`. `standby` ger nu HSRP i stället för VRRP; `vrrp` fungerar som förut.
- **Webbrandvägg (WAF):** nginx med ModSecurity och OWASP:s regler framför labbets webbservrar, med lägena Upptäck och Blockera, händelselogg, ofarliga provbegäranden och mallen `waf`.
- **Krypterad DNS:** DoT och DoH på labbets DNS-server och datorer, spärr och omstyrning på routern, kanariedomänen och mallen `doh`.
- **Automation:** NETCONF, RESTCONF och gNMI till routrar och switchar (`netconf-yang`, `restconf`, `gnxi`), mallen `automation` och export av en `main.tf` för Terraform eller OpenTofu.
- **MACsec:** kablar mellan datorer, routrar och switchar kan krypteras, med nycklar som förhandlas (MKA, 128 bitar) eller är fasta (256 bitar). Mall `macsec`.
- **Trådlöst:** WPA2- och WPA3-Enterprise mot labbets RADIUS-server, med VLAN per användare. Mall `wifi-foretag`.
- **Industrinät med Modbus:** styrenhet, operatörspanel, Modbusfilter och zoner, mallen `industri` och en Academy-kurs om att hålla styrsystemet åtskilt från kontoret.
- **SRv6:** Segment Routing över IPv6, med styrda vägar och L3VPN per VRF.
- **IPv6-prefix från leverantören (DHCPv6-PD):** kundens router får ett prefix och delar ut ett eget /64 på varje LAN.
- **AWS:** Linux-instanser i Amazon EC2 kan kopplas in i ritningen som en Azure-VM (fönstret AWS, `natlabb aws` och MCP). Anslutningsskriptet lämnar inte längre kvar en provlänk i maskinen, inte heller i Azure.
- **Active Directory med Samba:** domänkontrollant med användare, grupper och OU:er, filserver i domänen med utdelningar efter grupp, och datorer som medlemmar med Prova inloggning. Mallen `ad`.
- **EIGRP** på routrarna (IPv4) med egen tjänst: `router eigrp` i kommandoraden och Cisco-importen, grannar och topologi i inspektorn, `D`-rutter, omkoppling med DUAL och mallen `eigrp`. Rutter från DHCP visas i `show ip route` nu som `S` med avstånd 254, som på Cisco, för `D` är EIGRP.
- **Vägspårningen** prövar nu brandväggen med trafikens eget protokoll och porten efter en portvidarebefordran.
- **Paket för arm64:** Nätlabb går att installera på till exempel Raspberry Pi 5 med 64-bitars system. Virtuella maskiner emuleras där och blir långsamma.

## 0.14.0

- **Labbtester:** skriv vad som ska gälla i labbet, till exempel att kontoret når webben och att gästnätet inte gör det. Prova allt med ett klick eller `natlabb test`, mot ritningen och det byggda nätet, och se vad som gick sönder sedan sist. Nätlabb föreslår tester utifrån ritningen, och skript kan läsa JSON, JUnit och utgångskoden.
- **Gästportal på routern:** gäster får adress och DNS men släpps ut först när de har godkänt villkoren, skrivit en besökskod eller loggat in på en webbsida. Var och en släpps ut en viss tid och når inte de lokala näten. Fönstret "Inloggade gäster", `natlabb gastportal`, `show ip admission` och ny mall: `gastnat`.
- **SSH till routrar och switchar:** samma kommandorad som i fönstret, för `ssh`, Netmiko och Ansible, så att nätautomation kan övas mot labbet. Egna användare med nivå, `enable secret` och `line vty`. Avstängt från början och utan standardlösenord. `natlabb ssh-server FIL` kör den utan fönster.
- **Nätåtkomst efter användare:** 802.1X lägger datorn i användarens VLAN på switchporten. Skrivare och annat utan 802.1X loggar in på sin MAC-adress, och övriga kan hamna i ett gäst-VLAN eller ett VLAN för nekade. Fast MAC-adress på datorer, `show authentication sessions` och mallen `natatkomst`.
- Vägspårningen bedömer access-listor mot port och protokoll när målet har en port, inte bara som ping.
- Ändrade statiska rutter läggs om direkt, utan att routern byggs om.
- Rättat: flödesanalysen räknade för många byte när två routrar eller switchar rapporterade samma trafik och delade upp den olika i tiden.

## 0.13.0

- **Flöden över tid (NetFlow och sFlow):** routrar, datorer och Linuxbryggor skickar NetFlow v9 eller IPFIX, och Open vSwitch sFlow, till en insamlare i labbet. Fönstret Flöden visar vem som pratar med vem, topplistor och takt över tid. `natlabb flode`, `show ip cache flow` och ny mall: `flode`.
- **Import från Juniper och MikroTik:** `show configuration` från Junos och `/export` från RouterOS blir en ritning, även blandat med Cisco i samma nät. Rapporten visar vad som inte följde med. Lösenord och nycklar tas aldrig med. Arkiv-menyn, `natlabb import` eller genom en AI.
- **SD-WAN:** krypterade tunnlar (WireGuard) mellan upp till åtta routrar med flera förbindelser. Varje programklass får den väg som håller dess krav på förlust, fördröjning och jitter, och byter själv när en förbindelse blir dålig. Fönstret SD-WAN, `show sdwan`, `natlabb sdwan` och ny mall: `sdwan`.
- **Klassrumsläge:** läraren gör uppdrag och prov med facit, poäng, ledtrådar och frågor. Eleverna lämnar in en `.natsvar`-fil, och Nätlabb rättar en hel mapp med översikt, vanliga fel och export till CSV och HTML. Inget skickas över nätet. `natlabb klassrum`.
- **IP-telefoni:** en telefonväxel (Asterisk) och IP-telefoner (baresip) som registrerar sig och ringer varandra på riktigt, med röst-VLAN och QoS. Fönstret Telefoni ringer, mäter förlust, jitter och MOS och spelar upp ljudet som kom fram. Nytt kommando: `natlabb ring`. Ny mall: `telefoni`.
- **Trådlöst:** upp till fyra nätnamn (SSID) per accesspunkt med egna VLAN, roaming mellan accesspunkter med Flytta till och 802.11r, feltest för accesspunkter och `show wlan summary`. Ny mall: `tradlost-kontor`.
- **RPKI:** en RPKI-server i labbet talar om vilket AS som får annonsera vilket nät, och BGP-routrarna markerar, nekar eller prioriterar efter det. Ny mall: `rpki`.
- **RA Guard och DHCPv6 Guard** på switchar: portar som inte är betrodda får inte skicka routerannonser eller DHCPv6-svar. Ny mall: `raguard`.
- **Zero trust:** en åtkomstgateway släpper in användare till varje program efter certifikat och grupp, inte efter var i nätet de sitter. Certifikat går att dra in, och varje beslut loggas. `natlabb zerotrust` och mallen `zerotrust`.
- **SIEM:** loggar från brandväggar, IDS, servrar och switchar samlas och tolkas till händelser i samma fönster, med regler som larmar och en utredning per larm. `natlabb siem` och en mall.
- **Mätvärden:** Prometheus samlar värden från alla enheter och larmar, och Grafana visar dem i två färdiga paneler. Fönstret Mätvärden, `natlabb matt` och mallen `matvarden`.
- **IPv6 i fler funktioner:** access-listor för IPv6 (`ipv6 access-list` och `ipv6 traffic-filter`), IPv6 genom GRE- och DMVPN-tunnlar, och IPv6 över MPLS (6VPE) och Segment Routing.
- **IoT-nät med MQTT:** en mäklare (Mosquitto) med TLS, användare och ACL, sensorer som skickar mätvärden, styrdon (lampa, fläkt, lås, ventil), regler, fönstret IoT och `natlabb iot`.
- **Mer Kubernetes:** Ingress med värdnamn, åtkomstregler mellan appar (NetworkPolicy) med en knapp som provar dem, volymer som finns kvar när en app startas om, och kluster med tre eller fem servrar.
- **NetBox:** rita ett nät efter ditt NetBox (3.7 och 4.x) eller uppdatera adresserna i en ritning, och lämna labbets prefix, VLAN och adresser dit efter en torrkörning (Arkiv, NetBox; `natlabb netbox`).
- **Flera i samma ritning:** dela ritningen, släpp in andra som ansluter med ssh, och se varandras ändringar, markeringar och muspekare. Gäster ser inga lösenord och kan inte bygga.
- **Uppspelning:** spela in ett byggt nät och dra i en tidslinje för att se hur länkar, trafik, grannar och rutter såg ut vid varje tidpunkt, med märken för händelser och egna bokmärken. `natlabb spela-in` och `natlabb inspelning`.
- **MikroTik, OPNsense och VyOS** i virtuella maskiner, med en port per kabel. Nätlabb hämtar avbilden (MikroTik och OPNsense) när du ber om det och skriver adresser, standardrutt, värdnamn och lösenord vid första starten. Ny mall: `mikrotik`.
- **Säkerhet för labbfiler från andra:** SQL-texten och lösenordet i en databasserver kan inte längre köra program på datorn, `natlabb script` vägrar labb med fel och håller texten i skriptet avskild, och gränssnittsnamn får bara innehålla bokstäver, siffror och `_ . @ -`. `psql`-kommandon som `\copy` i SQL-fältet fungerar inte längre.
- Minne, lösenord och annat som bara gäller en virtuell maskin bygger inte längre om dess nätkort, så en maskin som kör tappar inte nätet.
- Tjänster som startas om väntar tills den gamla processen har gått, så att porten är ledig.
- **Segment Routing:** policyerna försvinner inte längre ur bilden en stund när vägarna i nätet ändras. Avläsningen väntar tills de är omlagda.

## 0.12.0

- **Kubernetes (k3s):** Kubernetes-noder i Docker eller Podman blir ett kluster i ritningens nät, med appar, repliker och NodePort. Tunnlarna mellan noderna syns i ritningen, och paketflödet visar vägen genom VXLAN till podden. Labbet behöver inget internet när avbilderna är hämtade. Noderna kör med full tillgång till datorn (`--privileged`), och det godkänner du när du bygger. Ny mall: `kubernetes`. `natlabb kubectl`.
- **Trafikgenerator:** webbsurfning, samtal, video, nedladdningar, DNS-frågor och säkerhetskopiering samtidigt mellan labbets enheter. Takt, svarstid, förlust, jitter och uppskattad samtalskvalitet (MOS) per ström, och en jämförelse före och efter en ändring. Ny mall: `trafik`. `natlabb trafik`.
- **GRE-tunnlar** mellan routrar, med OSPF eller statiska rutter genom tunneln och IPsec som val. Ny mall: `gre`.
- **DMVPN (fas 3):** ett nav och flera kontor som hittar varandra direkt. Panelen och `show dmvpn` visar genvägarna. Ny mall: `dmvpn`.
- **Segment Routing (SR-MPLS):** OSPF eller IS-IS delar ut etiketterna i stället för LDP, och L3VPN fungerar ovanpå. En SR-policy skickar en kund, ett nät eller en etikett en egen väg genom nätet. Paketflödet visar etikettstacken hopp för hopp. Ny mall: `segmentrouting`.
- **Access-listor (ACL)** på routrar och på switchar med `interface vlan`: numrerade och namngivna, standard och extended, in och ut, med träffräknare. Samma rader som i Cisco, i panelen och i kommandoraden. NAT kan begränsas med en lista, och listorna följer med vid import från Cisco. Ny mall: `acl`.
- **Policybaserad routing** väljer även på källport, portintervall och DSCP, kan göra undantag eller kasta, spårar nästa hopp och räknar träffar. Ny mall: `policyrouting`.
- **Fler Cisco-kommandon:** `route-map` och `ip policy`, namn på VLAN, `interface vlan` på en switch, `standby` och `vrrp`, `interface TunnelN`, `speed` och fler `show`-kommandon.
- Rättat: med flera internetleverantörer kunde routern sluta växla väg, för att vakten skrev över sin egen lista.
- Rättat: när en router byggdes om kunde bygget stanna med "File exists", för att kärnan städar den gamla kabeln i efterhand.

## 0.11.0

- **Engelska:** hela programmet finns på engelska: fönstret, kurserna, mallarna, felsökningen, rapporten, kommandoraden och AI-assistenten. Välj språk under Visa, eller med `NATLABB_LANG=en`. Den som redan har använt Nätlabb behåller svenskan.
- **HTTPS i labbet:** webbservrar och lastbalanserare får certifikat från labbets egen CA, som datorerna i labbet litar på. Certifikatet kan vara giltigt, utgånget, ha fel namn eller komma från en okänd CA.
- **DNSSEC:** Bind9 signerar zoner och kontrollerar signaturer. En trasig signatur går att slå på för att se vad som händer.
- **Nätverksstart (PXE):** DHCP-servern delar ut startfilen, och en virtuell maskin kan starta från nätet. En liten testavbild följer med, eller så väljer du kärna och initrd på datorn.
- **Ett labb över flera datorer:** varje enhet kan ligga på en egen dator. Kablarna mellan datorerna blir VXLAN-tunnlar, och Nätlabb bygger, visar och river på varje dator över din egen ssh. Inga lösenord sparas, och alla datorer måste ha samma version. Fönstret finns under Nät → Datorer.
- **MSTP:** flera Spanning Tree-instanser på Linuxbryggor, så att olika VLAN tar olika vägar. Fungerar mot switchar med vanlig RSTP. `show spanning-tree mst` och ny mall: `mstp`. Kräver Linux 5.18.
- **LLDP:** enheterna hittar sina grannar med `lldpd`, och Nätlabb jämför dem med ritningens kablar: saknad, oväntad eller fel port. `show lldp neighbors`.
- **QinQ (802.1ad):** en operatörsswitch bär kundernas VLAN i ett yttre VLAN, i Linuxbryggor och Open vSwitch. Paketflödet visar båda taggarna. Ny mall: `qinq`.
- **EVPN med distribuerad gateway:** samma gatewayadress och MAC i varje leaf, och routing mellan L2-näten utan central router. ARP till kända datorer besvaras av den egna leafen. Ny mall: `spineleaf-gateway`.
- **NAT64 och DNS64:** datorer med bara IPv6 når servrar med bara IPv4 på namn, med `tayga` i routern och Bind9. Ny mall: `nat64`.
- **MPLS med L3VPN:** P- och PE-routrar med LDP och VPNv4 håller isär kunder som har samma adresser. Paketflödet visar etiketterna hopp för hopp. Ny mall: `l3vpn`.
- **BFD** för OSPF, IS-IS och BGP: ett avbrott upptäcks på under en sekund även när gränssnittet är uppe. Feltestet visar skillnaden med och utan.
- **Import från Cisco:** `show running-config` från IOS och IOS-XE blir en ritning, med en rapport över vad som inte följde med. Lösenord tas aldrig med. Arkiv-menyn, `natlabb import-cisco` eller genom en AI.
- **Kommandopalett (Ctrl+K):** sök bland allt i menyerna, mallarna och enheterna. Listan över kortkommandon under Hjälp är nu fullständig.
- Rättat: RIP, RIPng och EVPN med distribuerad gateway fungerar nu även med FRR 10.
- Rättat: i ett trådlöst nät med lösenord fick datorerna ingen adress på Linux 7.3.

## 0.10.0

- **Academy-kursen Säkerhet:** en falsk DHCP-server, två enheter med gatewayens adress och en obehörig dator på en port. Du hittar felet och skyddar porten med DHCP snooping, ARP-inspektion eller port security.
- ARP-inspektionen släpper inte längre fram en adress från en obetrodd port om samma adress finns bakom en betrodd port.
- **IPsec med certifikat:** labbet får en egen CA och varje gateway ett certifikat; utgånget, annan CA, spärrat och fel identitet går att prova. Ny mall: `ipsec-certifikat`. `natlabb ipsec-ca`.
- IPsec-tunneln kommer upp igen när förhandlingen har nekats vid start eller den andra gatewayn har startats om.
- **Multicast:** IGMP snooping på switchar (med querier, fast leave och fasta grupper i Linuxbryggor), PIM-SM mellan routrar, och Prova multicast som visar mottagna och förlorade paket per mottagare. Ny mall: `multicast`.
- **Feltest med ett klick:** välj ett fel (dra ur en kabel, stäng av en switch eller router, stoppa eller krascha en tjänst eller routingdemon) och vilka som ska nå varandra. Nätlabb mäter avbrottet åt båda hållen, visar en tidslinje och återställer alltid felet. Nät → Feltest, `natlabb faulttest` eller genom en AI.
- **Mät hastighet** mellan två enheter med `iperf3`: TCP eller UDP, riktning, antal strömmar och tid, med graf, fördröjning under last och förlust. Högerklicka på en enhet, eller `natlabb speedtest`.
- **QoS:** klasser per gränssnitt med garanterad och högsta bandbredd och prioritet, efter DSCP, port eller adress. Ny mall: `qos`.
- **Ögonblicksbilder:** spara ritningen och nätets läge med ett namn, jämför två bilder eller en bild med läget nu, och återställ. Arkiv-menyn eller `natlabb snapshot`.
- **Import och export:** containerlab (`.clab.yml`) åt båda hållen, och Ansible (inventory och playbook utan lösenord).
- **Portspegling (SPAN)** i Linuxbryggor och Open vSwitch. En IDS kan lyssna på en speglad port. Ny mall: `span`.
- **DHCP snooping och ARP-inspektion:** falska DHCP-servrar och förfalskad ARP stoppas på portar som inte är betrodda.
- **VRF:** flera skilda routingtabeller i en router, med statiska rutter, OSPF och BGP i varje. Samma adresser får finnas i olika VRF:er.
- **Två internetleverantörer:** hälsokontroll per länk och automatisk växling eller lastdelning, och regler som styr viss trafik till en viss leverantör. Ny mall.
- **Trådlöst nät:** accesspunkt och trådlösa datorer med WPA2, WPA3 eller öppet nät, på simulerade radiokort. Datorns eget wifi rörs aldrig. Ny mall.
- **PPPoE:** en leverantör med inloggning och en kundrouter som ringer upp.
- **Kommandorad som i en Cisco-switch:** `show`, `configure terminal`, frågetecken och Tab för hjälp, på routrar och switchar. Det som skrivs ändrar ritningen, och `show` läser det byggda nätet. Högerklicka → Kommandorad, eller `natlabb kommandorad`.
- **Egna uppdrag och prov:** skriv en uppgift med startnät, mål, ledtrådar och tid, dela den som en fil (`.natuppdrag`) och rätta automatiskt. Nät → Egna uppdrag och slumpade fel, eller `natlabb uppdrag`.
- **Slumpade fel:** felsökningsuppdrag i tre svårighetsgrader. Samma frö ger alltid samma uppdrag. Även `natlabb ovning`.
- **IS-IS:** nivå 1, 2 eller båda, kostnad, lösenord och IPv6, med grannar och rutter i livevyn.
- **EVPN med VXLAN:** spine och leaf där samma nät finns bakom flera routrar. MAC-adresserna sprids med BGP. Mallen "Spine och leaf med EVPN" visar det. Ingen distribuerad gateway: trafik mellan två VNI:er går genom en router som sitter i båda.
- **Länkaggregering mot två Open vSwitch (MLAG med LACP):** eller en Open vSwitch och en Linuxbrygga, för en dator eller router.
- **MLAG när kabeln mellan switcharna går av:** switchen med högst id stänger sina portar tills kabeln är tillbaka, så att nätet inte delas. Är den andra switchen död är portarna kvar.
- **Aktiv/reserv med fler än två kablar:** båda ändar byter till samma kabel när den aktiva går ner.
- **AI:n som handledare:** ledtrådar i tre steg och rättning i stället för svar. Den kan bara läsa och prova, inte ändra.
- **Lösenord döljs för externa AI-klienter (MCP)** på samma sätt som för den inbyggda assistenten. Skickar klienten tillbaka `[dold]` behålls det riktiga värdet.
- Rättat: en DHCP-server kunde bli kvar efter rivning när nätet revs och byggdes om direkt.
- Rättat: OpenVPN-nyckeln syntes base64-kodad i visade kommandorader.

## 0.9.0

- **Länkaggregering mot två switchar (MLAG):** en dator, router eller switch kan bonda kablar till två switchar som uppträder som en, så att trafiken fortsätter när en kabel eller en hel switch går ner. LACP mot Linuxbryggor, aktiv/reserv även mot Open vSwitch. Ny mall: `mlag`.
- **RSTP på Linuxbryggor:** kryssrutan RSTP fungerar nu även där, inte bara i Open vSwitch. En ny väg tar några sekunder i stället för en halv minut.
- **BGP-lösenord och regler per granne:** TCP MD5-lösenord, och route-maps med prefixlistor in och ut som tillåter eller nekar nät och sätter local preference, MED, AS-path prepend och communities. **Följ vägen** räknar med dem.
- **802.1X på ett bond:** fungerar nu även i Open vSwitch. Alla kablar är spärrade tills datorn har loggat in, och öppnas och stängs tillsammans.
- **NAT för IPv6 (NAT66):** kryssrutan **Maskera IPv6** på Linux-routern, och portvidarebefordran till IPv6-adresser. Avstängt från början, eftersom IPv6 normalt inte behöver NAT.
- På system utan `apt` visar Nätlabb vilka program du behöver installera själv, i stället för att köra `apt-get` och misslyckas. Är Nätlabb installerat med `lpkg` står det hur du uppdaterar.
- Rättat: IPS (Suricata och Snort) fungerar även på datorer utan `iptables`. Regeln för `nft` var felskriven, så bara reservvägen med `iptables` fungerade.
- Rättat: en förfrågan som AI-assistentens verktygsserver nekar får alltid sitt svar, i stället för att anslutningen ibland bryts.

## 0.8.0

- AI-assistent i appen: skriv vad du vill ha, så ritar, bygger, förklarar och felsöker AI:n. Den frågar innan den bygger eller river, och ändringar i ritningen går att ångra. Den använder systemets agent (goose), en lokal modell eller en egen API-nyckel. Lösenord och nycklar i ritningen döljs innan något skickas. Finns också som `natlabb ai`.
- Dynamisk routing med FRR: OSPF, BGP och RIP, för både IPv4 och IPv6. **Följ vägen** räknar med rutterna redan innan nätet är byggt.
- Redundant gateway med VRRP (keepalived), för IPv4 och IPv6.
- IPv6 i adresser, gateway och statiska rutter, med SLAAC, router advertisements och DHCPv6.
- Länkaggregering med LACP eller aktiv/reserv, och Spanning Tree med bryggprioritet, portkostnad och RSTP för Open vSwitch. Nätlabb varnar för loopar.
- Kabelegenskaper: fördröjning, jitter, paketförlust och bandbredd per kabel.
- 802.1X med RADIUS på portar i Linux-bryggor och Open vSwitch.
- Nya tjänster: e-post (Postfix och Dovecot), katalog (OpenLDAP), filserver (Samba eller NFS), tidsserver (chrony), loggserver (rsyslog) och övervakning med SNMP och larm.
- Filer på filservern och brev i e-postservern finns kvar när nätet byggs om eller rivs. Töm dem i inspektorn eller med `natlabb data clear`.
- Academy: provläge med tid och poäng, Bygg företagsnätet i fem steg och kursen Dynamisk routing. Nya felsökningsuppdrag om routing och loopar.
- Labbrapport som HTML med ritning, adressplan och konfiguration, utan lösenord: Arkiv → Exportera rapport… eller `natlabb report`.
- Nio nya mallar: OSPF, BGP, VRRP, e-post, övervakning, länkaggregering, Spanning Tree, 802.1X och dual stack.
- Rättat: DHCP-klienten får sin adress på Ubuntu med AppArmor. Nätlabb märker när datorn har startats om och bygger nätet på nytt i stället för att misslyckas. Lösenord och nycklar visas inte längre i bygglogg och förhandsgranskning.

## 0.7.0

- Välkomstfönstret samlar guiden, labbmallarna och en tom ritning. Nätlabb frågar om du vill spara en ändrad ritning innan du börjar på en ny.
- Sök efter enheter och tjänster i paletten. Verktygsraden anpassar sig till smalare fönster, ritytan har zoomknappar och IP-adresser är lättare att läsa när kablar passerar bakom dem.
- Anslutningsstatusen visar när hjälpprogrammet är frånkopplat. Torrkörningar i gränssnittet har en egen nätstatus i minnet och lämnar det sparade nätet och byggloggen orörda.
- Nya tjänster för webb, DNS, lastbalansering, PostgreSQL och proxy. I inspektorn kan du ändra inställningar, se loggar och starta om tjänster.
- Linux-routrar med NAT och portvidarebefordran, brandväggar med zoner och regler, VLAN och trunkar på Linux-bryggor samt port security på både Linux-bryggor och Open vSwitch.
- VPN med WireGuard, OpenVPN och IPsec (strongSwan) samt IDS/IPS med Suricata och Snort.
- Sju nya labbmallar, bland annat Företagsnät, Brandvägg med DMZ och VPN mellan två kontor. Nya felsökningsuppdrag för NAT, brandväggar och DNS.
- Debianpaketet går nu att bygga även med restriktiva filrättigheter (`umask 0077`).

## 0.6.0

- Containrar: Docker- och Podman-containrar som enheter i nätet (`Container`). Nätlabb startar dem med `--network none`, kopplar in namnrymden och bygger kablar, adresser, gateway och rutter som för en dator. Riv tar bort bara containrar som Nätlabb skapat.
- Befintliga containrar: Nät → Containrar… listar Docker- och Podman-containrar, och "Lägg till i labbet" kopplar in dem. De lämnas orörda vid nedrivning. Containern måste köra när du bygger.
- Inspektorn visar status och knapparna Starta, Stoppa, Loggar och Konsol. Ny mall "Containrar på en switch", `natlabb container list|images` och MCP-verktyget `natlabb_list_containers` (22 verktyg totalt).

## 0.5.0

- Granska innan bygget: **Bygg** visar vad som skapas, ändras och tas bort, risker märkta Info, Varning och Fara, och kommandona. `natlabb plan FIL [--from GAMMAL] [--live]` och `natlabb apply FIL --dry-run`. `apply` frågar innan riskfyllda eller borttagande ändringar (`--yes` utan terminal).
- Bygget är en transaktion: varje steg noteras, och vid fel ångras det som redan byggts. Dialogen "Bygget misslyckades" visar steg, kommando, fel, vad som skapats och vad som ångrats. Inställningen "Behåll det som byggts om något går fel" ger "Försök igen" och "Återställ". En misslyckad uppdatering återställer det gamla nätet.
- Bygglogg (Nät → Bygglogg…) och `natlabb journal FIL`, med OK eller FEL per körning. `natlabb apply --keep-on-error` och `--resume`. Loggen ligger i `~/.local/state/natlabb/journal`.
- Märkning: det Nätlabb skapar märks, och `teardown` river bara märkta saker. Omärkta saker lämnas kvar med en förklaring, och `Riv ändå (force)` eller `natlabb teardown FIL --force` river dem. Labb byggda med 0.4.0 eller äldre saknar märken och kräver force en gång. En befintlig brygga med samma namn som en labbswitch stoppar bygget i stället för att ta över den.
- Nätverksöversikt (Visa → Nätverksöversikt): antal enheter, nät och VLAN, problemlista, gränssnitt uppe och nere, VM:ars CPU och minne, och trafikgrafer för byggda nät. Placera automatiskt (Ctrl+Shift+L, ångra med Ctrl+Z). Nät som färgade grupper, IP-adresser vid kabeländarna, teman Mörkt, Ljust och Hög kontrast, och export till SVG eller PNG.
- Paketflöde (Nät → Visa paketets väg (animering)…): en ping animeras steg för steg, med ARP, Ethernet, MAC-inlärning, VLAN, routing, VXLAN och ICMP. Klicka på ett steg för rubrikfälten. "Observera riktig ping" fångar en riktig ping med tcpdump.
- Nätlabb Academy (Hjälp → Nätlabb Academy (övningar)…): kurserna IP-adresser och subnät, VLAN och trunkar, routing och default gateway, NAT och brandväggar, felsökning och OSPF (kommer senare). Uppgifterna rättas automatiskt, med ledtråd och lösning. Nästa lektion låses upp när den föregående är klar.
- Felsökningsuppdrag (Nät → Felsökningsuppdrag…): en ritning med ett slumpat eller valt fel, med tre nivåer av ledtråd.
- Utveckling: planen och bygget använder samma backend-gränssnitt (LinuxBackend, DryRunBackend, TestBackend), och GUI:ts huvudfil är uppdelad i moduler under `src/gui/app/`.

## 0.4.0

- DHCP: DHCP-server på varje gränssnitt (också på VLAN-subgränssnitt) i routrar och datorer, med pool, gateway, DNS och lease-tid. DHCP-relä och "Hämta adress med DHCP" per gränssnitt. Byggs med dnsmasq och dhclient inuti labbets namnrymder.
- Inspektorn visar aktiva lån och DHCP-logg med stegen DORA. En full pool visas i rött. Valideringen varnar för pooler utanför nätet, för små pooler, klienter utan server och två servrar i samma nät.
- Ny mall "dhcp" (Labb: DHCP och relä) och hjälpen Så fungerar DHCP i Nätlabb.
- Statiska routes läggs till med `proto static`.
- MAC-tabell i switchens inspektör för Linux-bryggor och Open vSwitch, med filter för VLAN, port och MAC, och automatisk uppdatering. Adresser som bytt port markeras. `natlabb mac`.
- Routingtabell och ARP-tabell i inspektorn för routrar och datorer. Innan nätet är byggt visas tabellen som ritningen ger. `natlabb routes`.
- Felsök nätet: Följ vägen mellan två enheter eller IP-adresser, och Sök fel i hela nätet. Fynd märks VERIFIERAT eller HYPOTES, med underlag och förslag på åtgärd. Tillämpa… frågar först. Kopiera rapporten ger text att klistra in i en AI. `natlabb trace` och `natlabb troubleshoot`.
- Wireshark: öppna en kabel eller ett gränssnitt i Wireshark, eller fånga till en PCAP-fil. Fångstfilter och visningsfilter. Saknas Wireshark kan programmet installera det.
- AI (MCP): sex nya verktyg, 21 totalt. Ändringar från AI:n visas i dialogen "AI vill ändra nätet" och måste godkännas. Inställningen "Låt AI:n ändra utan att fråga" är av från början.
- Tester och CI: GitHub Actions kör formatering, clippy, tester, cargo audit, release-bygge och ett jobb med riktiga nättester med sudo.
- Säkerhet: hjälpprocessen som kör som root har en lista över tillåtna kommandon och kontrollerar argumenten innan något körs. Datorns egna nätverkskort, loopback och standardrutten skyddas: de får inte tas bort, stängas av eller få nya adresser. Ett fysiskt kort som du lagt in som "Befintligt gränssnitt" får kopplas till och från en brygga, men inte kortet som bär standardrutten. Kommandoraden följer samma regler.
- Säkerhet: jobb som root har tidsgräns, och hjälpprocessen tar emot högst 64 jobb och rader på högst 64 KiB. Kontrollsocketen tar högst fyra klienter och förfrågningar på högst 1 MiB.
- Uppdateringar installeras bara om kontrollsumman (SHA-256) finns och stämmer, paketet kommer från projektets releaser på GitHub och versionen i paketet är den som visas. Rutan visar version och adress innan installationen.
- Med Open vSwitch i användarläge stängs checksumme-avlastningen av i labbens namnrymder (med ethtool), så att DHCP fungerar även utan kärnmodulen.

## 0.3.0

- Azure: logga in med az (kod i webbläsaren), se dina VM:ar, starta och stoppa dem, och koppla in dem i nätet med Anslut. Tunneln är WireGuard med VXLAN inuti, så Azure-VM:en sitter på samma switch som labben. VM:ens sida sätts upp med az vm run-command, utan SSH.
- Ny enhet Azure-VM med molnikon, steg i panelen och status för tunneln ("ansluten" och senaste kontakt).
- `natlabb azure status|login|list|connect|disconnect` i terminalen och fem nya MCP-verktyg för Azure.
- WireGuard i användarläge (wireguard-go) när kärnan saknar WireGuard.
- Azure-fönstret och välkomstfönstret får plats bättre, och statusraden säger vad du gör härnäst med en Azure-VM.

## 0.2.0

- Välkomstfönster och en guide i åtta steg som bygger ett första nät tillsammans med användaren. Guiden visar var man ska klicka och kan göra varje steg åt en.
- Nätlabb skapar och startar VM:ar själv: välj avbild (Alpine, Debian 12, Ubuntu 24.04 eller CirrOS), ladda ner, ge VM:en en adress och starta. Adressen sätts med cloud-init, och VM:ens konsol öppnas i programmet.
- AI-assistenter kan rita, bygga och felsöka via MCP (`natlabb mcp`). Det är avstängt tills man slår på det under Hjälp.
- Adresser automatiskt: nya datorer får en ledig adress när de kopplas in, och Nät → Ge adresser automatiskt fyller i resten.
- Kontroll av att det som behövs finns på datorn, med knapp för att installera det som saknas.
- Tydligare texter, verktygstips, en statusrad med nästa steg och problem som säger vad man ska göra.
- Snygga fönsterknappar på Wayland (förut vita fyrkanter i GNOME) och kopiera/klistra in via systemets urklipp.

## 0.1.0

- Första versionen: rita ett nät som i Packet Tracer och bygg det på riktigt i Linux (namnrymder, veth, Linuxbryggor, Open vSwitch med VLAN, VXLAN, VLAN-subgränssnitt, nftables, TAP för VM:ar).
- Läget Bygg direkt bygger varje ändring direkt; Bygg med knappen bygger och river på kommando.
- Konsol, riktig terminal, trafikfångst och statusprickar per kabelände.
- Mallar för labb 01A, 01B, 02A, en VM och Nordvik M-1–M-3.
- Kör egna skript, läs in nätet som finns och exportera bygg.sh och riv.sh.
- Söker efter uppdateringar bland releaserna på GitHub och installerar dem.
- Debianpaket med menypost, ikon och polkit-regel.

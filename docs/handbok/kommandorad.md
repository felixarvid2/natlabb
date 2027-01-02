# Enheternas kommandorad och automation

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
- **Policybaserad routing**: `route-map NAMN permit|deny SEQ` med `match ip address`, `match ip dscp`, `set ip next-hop`, `set ip default next-hop` och `set interface Null0`, och `ip policy route-map NAMN` på gränssnittet. `set ip next-hop` går före routingtabellen; `default next-hop` bara när bara standardrutten passar; `deny`, eller en rad utan `set`, ger vanlig routing. Raderna blir `ip rule` från prioritet 1000 och träffarna visas i `show route-map`. `match ip address` tar en eller flera [access-listor](brandvagg.md#access-listor-acl). Saknas listan, eller använder den något som inte går att välja väg efter (`established`, ICMP-typ, DSCP, andra protokoll än tcp, udp och icmp, eller en gles mask), används klausulen inte och valideringen säger varför. `match length` stöds inte. BGP:s route-maps (från reglerna i inspektorn) är något annat och listas för sig.
- **standby** blir HSRP: `ip`, `priority`, `preempt [delay minimum]`, `timers`, `authentication`, `track [decrement]` och `version`. `show standby` och `show standby brief` läser det byggda nätet.
- **vrrp** blir VRRP: `ip`, `priority`, `preempt`, `timers advertise` och `track`. Grupp 0 finns inte i VRRP. I `show running-config` står VRRP som kommentarer och HSRP som `standby`-rader.
- **Grannar och småsaker**: `show cdp neighbors` visar LLDP om det är på, annars kablarna i ritningen (CDP körs aldrig). `show clock` är datorns klocka, `show users` visar de inloggade över [SSH](#ssh-till-routrar-och-switchar) (i fönstret finns inga). `speed` sätter kabelns bandbredd (netem); `duplex` och `bandwidth` finns inte.
- Det som inte finns svarar `Stöds inte i Nätlabb`, med skäl. Bland annat `ip address dhcp`, VPN och lösenord på konsolen. `ip nat inside source list` översätter bara det listan tillåter (utan lista, allt), se [Access-listor](brandvagg.md#access-listor-acl). Ett spanning tree gäller hela switchen.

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

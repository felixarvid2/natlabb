# Adresser, DHCP och IPv6

## DHCP

Routrar och datorer kan ha en DHCP-server på varje gränssnitt, också på ett VLAN-subgränssnitt. Markera enheten, välj gränssnittet i högerpanelen och ställ in:

- **Pool:** första och sista adressen som delas ut, till exempel 10.10.10.100–10.10.10.150.
- **Gateway** och **DNS**, som följer med svaret till klienten. En tom DNS-lista betyder labbets DNS-server, om labbet har någon (se [DNS-server](tjanster.md#dns-server)).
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

## IPv6

Nätlabb stänger av IPv6 i varje enhet som standard, så att fångsterna blir rena. Ta bort **Stäng av IPv6** i inspektorn för varje dator och router som ska använda IPv6. Skriv sedan adresserna med prefix på gränssnitten (`fd00:10::5/64`), eventuellt tillsammans med en IPv4-adress (dual stack), och routerns adress i fältet **IPv6-gateway**. Statiska rutter skrivs som för IPv4; mål och nästa hopp ska vara av samma slag.

- Routrar med vidarebefordran på skickar vidare båda familjerna. Adresserna går att använda direkt efter bygget (grannkontrollen DAD är avstängd i labbet).
- Brandväggens zoner och regler gäller även IPv6 (egna `ip6`-tabeller). Regler med en IPv4-adress gäller bara IPv4, och tvärtom. Standardbrandväggen nekar IPv6 in från WAN utom vidarebefordrade portar. Portvidarebefordran kan gå till en IPv6-adress, och IPv6 kan maskeras (NAT66) om du slår på det, se [Linux-router](brandvagg.md#linux-router-nat-och-brandvägg).
- **Följ vägen**, **Sök fel** och paketflödet hanterar båda familjerna. För IPv6 visas grannupptäckten (ND) i stället för ARP. Har en enhet IPv6-inställningar medan IPv6 är avstängt varnar Nätlabb, med en knapp som slår på det.
- **Annonser och DHCPv6:** på routern, under **IPv6: annonser och DHCPv6**, väljer du gränssnitt och SLAAC eller DHCPv6 (gränssnittet behöver en adress med /64). På datorns gränssnitt väljer du **IPv6 automatiskt**. Mallen **Dual stack** visar SLAAC. I CLI/MCP: `router_advertisements` i `set_device` och `auto6` i `set_interface`.
- DHCPv6-klienten är `dhclient -6` med samma hjälpprocess som för IPv4. Ett lån som servern tar tillbaka i förtid (NAK eller release) ligger kvar tills det går ut eller ersätts.
- Gränser: gatewayen får inte vara en länklokal adress (`fe80::`), automatisk adressering ger bara IPv4 och brandväggens räknare i liveinfon visar bara IPv4.

## IPv6-prefix från leverantören (DHCPv6-PD)

Hemma får routern oftast inte en adress utan ett helt nät av leverantören, ett **delegerat prefix**. Det begärs med DHCPv6 i en så kallad **IA_PD**. Ett **/56** rymmer 256 nät av storleken **/64**, och varje LAN behöver ett /64 för att datorerna ska kunna välja sina adresser själva.

I routerns inspektor kryssar du i **Delar ut prefix (leverantör)**: gränssnittet mot kunden (med en IPv6-adress /64 och en router advertisement, som ger kunden standardrutten), en pool (t.ex. `fd00:100::/48`), delegerad längd (56) och lånetid. Hos kunden kryssar du i **Begär prefix (kund)**: gränssnittet mot leverantören och LAN-portarna. Varje LAN-port får sitt /64 i ordning, annonseras med SLAAC, och en `unreachable`-rutt tar hand om resten av prefixet. Leverantören får rutten till det delegerade prefixet. Byter leverantören pool begär kunden om prefixet, LAN:en får det nya och det gamla fasas ut. Ändras leverantörens inställningar börjar den med en tom leasedatabas, så att inga gamla lån förnyas.

Leverantören kör `kea-dhcp6` (paketet `kea-dhcp6-server`) i en egen mountnamnrymd med katalogen `/run/natlabb/pd/<nod>/`, så att datorns `/etc/kea` och tjänster inte rörs. Kunden kör `dhclient -6 -P` och `dnsmasq`. Inspektorn och `sudo natlabb pd labb.json` visar leasarna (prefix, kundens MAC, giltighetstid) och hur kunden delat upp prefixet. Med `natlabb mcp`: `pd_server` och `pd_client`. Mallen **IPv6-prefix från leverantören** visar det, och uppdraget **Prefix från leverantören** i Academy har en för liten delegerad längd att rätta.

Riktigt test i `tests/real_dhcpv6pd.rs`. Begränsningar: går inte över PPPoE; ritningens vägspårning känner inte till delegerade prefix (de bestäms först i det byggda nätet); ett delegerat prefix per kund; Ansible- och containerlab-exporten utelämnar det.

## NAT64 och DNS64

Datorer med bara IPv6 kan nå servrar med bara IPv4. Det kräver paketet `tayga` (översättningen sker i vanlig användarrymd genom ett TUN-gränssnitt, utan egna kärnmoduler) och `bind9` för DNS64.

- **NAT64** (kryssrutan i routerns inspektor) ger routern gränssnittet `nat64` med `tayga`. Routern behöver IPv6 påslaget, en IPv6-adress mot datorerna, en IPv4-adress mot servrarna och vidarebefordran. Paketen ur IPv4-poolen maskeras bakom routerns vanliga adress, så servrarna behöver ingen rutt tillbaka. **Prefix** är tomt = `fd64:ff9b::/96`, **IPv4-pool** tom = `192.168.255.0/24` (får inte krocka med adresser i labbet).
- **DNS64** (i en Bind9-servers inställningar) svarar med en IPv6-adress i prefixet för namn som bara har en IPv4-adress. Prefixet måste vara samma som NAT64-routerns.
- Datorerna har bara IPv6: adress, standardgateway mot routern och namnservern (DNS-servern).

Det välkända prefixet `64:ff9b::/96` går att skriva in, men RFC 6052 förbjuder det för privata IPv4-adresser och `tayga` följer det (även dokumentationsnäten räknas dit), så ritningen varnar.

**NAT64-status** visar om `tayga` kör, paketräknarna och vilka IPv6-datorer som har fått en IPv4-adress (tabellen skrivs då och då). Vägspårningen och paketflödet visar översättningen åt båda hållen. Med `natlabb mcp` sätts det med `set_device` och `nat64` respektive `service_dns64`. Mallen **NAT64 och DNS64** (`natlabb template nat64`) visar det: `ping server.lab.test` från `pc1`.

Gränser: en `tayga` per router, bara /96-prefix, brandväggens zoner gäller inte gränssnittet `nat64`, och IPv4 till IPv6 (servrar med bara IPv6) stöds inte. Riktigt test i `tests/real_nat64.rs`.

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

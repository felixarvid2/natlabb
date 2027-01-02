# Import och export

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

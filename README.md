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

## Språk

Nätlabb finns på svenska och engelska. I fönstret väljer du under **Visa → Språk / Language**: **Som systemet**, **Svenska** eller **English**. **Som systemet** ger engelska om datorn är inställd på ett annat språk än svenska. Första gången programmet startas gäller systemets språk; den som redan har använt Nätlabb behåller svenskan.

Valet sparas i `~/.config/natlabb/language.json`, så att kommandoraden talar samma språk som fönstret. Miljövariabeln `NATLABB_LANG` (`en`, `sv` eller `system`) går före det sparade valet:

```
NATLABB_LANG=en natlabb --help
```

Utan variabel och sparat val är kommandoraden på svenska. Kommandon, flaggor, JSON, exporterade filer och kommentarerna i `show running-config` är desamma på båda språken.

## Handbok

Allt om funktionerna finns i handboken:

- [Rita och bygga](docs/handbok/rita-och-bygga.md): Bygga ett nät, Enhetstyper, Kabelegenskaper, Mallar, Rita tillsammans, Skydda labbfilen, Ögonblicksbilder och jämförelse, Säkra byggen: granska, återställning och märken, Egna skript och nät som redan finns, Ett labb över flera datorer
- [Switchar och VLAN](docs/handbok/switchar.md): Linux-switch, VLAN och trunkar, QinQ, Spanning tree, MSTP, Länkaggregering, LLDP, Port security på switchar, DHCP snooping och ARP-inspektion, Portspegling, MACsec
- [Adresser, DHCP och IPv6](docs/handbok/adresser.md): DHCP, IPv6, IPv6-prefix från leverantören, NAT64 och DNS64, Adressplanerare, NetBox: hämta och lämna adressplanen
- [Routing](docs/handbok/routing.md): Dynamisk routing, EIGRP, IS-IS, VRF, Multicast, EVPN med VXLAN, Två internetleverantörer och policybaserad routing, Redundant gateway (VRRP och HSRP), QoS, PPPoE, Routingstabell, ARP och MAC-tabell
- [Router, NAT och brandvägg](docs/handbok/brandvagg.md): Linux-router, Brandvägg, Access-listor, Gästportal, IDS/IPS
- [VPN och tunnlar](docs/handbok/vpn.md): VPN-gateway, GRE-tunnlar, DMVPN, SD-WAN
- [Inloggning till nätet](docs/handbok/inloggning.md): 802.1X med RADIUS, Nätåtkomst efter användare, Katalogserver, Active Directory
- [Trådlöst nät](docs/handbok/tradlost.md): accesspunkter, flera SSID, WPA2 och WPA3, roaming
- [Servrar och tjänster](docs/handbok/tjanster.md): Webbserver, DNS-server, Lastbalanserare, Databasserver, E-postserver, Filserver, Sparade filer och brev, Proxyserver, Tidsserver och tidssynk
- [IP-telefoni, IoT och industrinät](docs/handbok/telefoni-och-iot.md): IP-telefoni, IoT-nät med MQTT, Industrinät med Modbus
- [Övervakning och loggar](docs/handbok/overvakning.md): Loggserver, SIEM: upptäck och utred, Övervakning med SNMP och larm, Mätvärden med Prometheus och Grafana, Flödesanalys
- [Testa och felsöka](docs/handbok/felsokning.md): Se vad som händer, Nätverksöversikt, Paketflöde, Labbtester, Felsök nätet, Vad händer om?, Feltest, Inspelning och uppspelning, Wireshark, Trafikgenerator, Hastighetstest mellan två enheter, Labbrapport
- [Nätlabb Academy och uppdrag](docs/handbok/academy.md): Nätlabb Academy, Felsökningsuppdrag
- [Import och export](docs/handbok/import-och-export.md): Importera konfiguration, Importera från GNS3 och EVE-NG, Containerlab och Ansible
- [Virtuella maskiner, moln och containrar](docs/handbok/vm-och-containrar.md): Riktiga VM:ar, Nätverkssystem i virtuella maskiner, Containrar, Kubernetes, Azure-VM:ar, AWS
- [Enheternas kommandorad och automation](docs/handbok/kommandorad.md): kommandona i enheterna, SSH, NETCONF, RESTCONF och gNMI
- [AI och kommandot natlabb](docs/handbok/ai-och-skript.md): AI-assistenten, Låt en AI bygga, Kommandoraden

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

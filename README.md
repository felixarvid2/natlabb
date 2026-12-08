# Nätlabb

Nätlabb är ett skrivbordsprogram i Rust (egui) för Linux. Man ritar ett nät, ungefär som i Cisco Packet Tracer, men det som ritas byggs på riktigt i Linux-kärnan. Datorer och routrar är nätverksnamnrymder (network namespaces), kablar är veth-par, switchar är Linux-bryggor eller Open vSwitch, och VXLAN-tunnlar och TAP-gränssnitt för riktiga virtuella maskiner finns också. Programmet är gjort för laborationerna 01A, 01B och 02A och för Nordvik-projektet (M-1 till M-3).

![Labb 02A byggd live: två värdar och en VXLAN-tunnel](docs/skarmbild.png)

Bilden visar labb 02A. VXLAN-tunneln är streckad i lila. Gröna kablar betyder att gränssnittet är uppe. En kabel lyser när trafik går över den.

## Kom igång

Ladda ner `natlabb_<version>_amd64.deb` från [Releases](https://github.com/felixarvid2/natlabb/releases/latest) och installera den:

```
sudo apt install ./natlabb_*_amd64.deb
```

Paketet drar in det programmet behöver. Open vSwitch, tcpdump, nftables och QEMU följer med som rekommenderade paket. Paketet kräver glibc 2.39, alltså Ubuntu 24.04 eller Debian 13 (trixie) och senare. Sedan finns **Nätlabb** i programmenyn, eller kör `natlabb` i en terminal.

Första gången visas ett välkomstfönster. Där kan du gå igenom en guide på fem minuter som bygger ett första nät steg för steg, öppna en färdig labb eller börja med en tom ritning. Fönstret kontrollerar också att det som behövs finns på datorn och kan installera det som saknas. Det går att öppna igen under Hjälp → **Välkommen och guide**.

Programmet söker efter nya versioner när det startar, högst en gång per dygn. Finns en ny version visas en rad överst med knappen **Uppdatera**, som laddar ner paketet, kontrollerar summan och installerar det. Under Hjälp finns **Sök efter uppdateringar** och en ruta för att stänga av den automatiska kontrollen. På kommandoraden: `natlabb update --check`, eller `sudo natlabb update` för att installera.

### Bygga från källkod

Installera Rust med [rustup](https://rustup.rs) och de paket som behövs:

```
sudo apt install iproute2 openvswitch-switch tcpdump nftables curl
```

```
cargo build --release
./target/release/natlabb
```

Debianpaketet byggs med `sh packaging/build-deb.sh` och hamnar i `target/debian/`, med en `.sha256` bredvid.

Programmet körs som vanlig användare. Ett hjälpprogram behöver root och startas en gång. Under "Rättigheter" i verktygsraden väljer du hur det ska få root: pkexec, sudo, eller direkt om du redan är root. Klicka sedan på **Anslut**.

## Bygga ett nät

Lägg ut enheter från paletten till vänster: Dator, Router, Switch (brygga), Switch (Open vSwitch), Värd, Virtuell maskin och Befintligt gränssnitt.

Välj **Kabel** och klicka på två enheter för att dra en kabel mellan dem. Ett gränssnitt skapas på varje sida.

Adresser, gateway, VLAN, MTU och andra inställningar ändrar du i högerpanelen, som visar den enhet eller kabel som är vald.

Det finns två lägen. Växla dem i början av verktygsraden:

- **Bygg direkt** (standard). Varje ändring byggs på det riktiga systemet efter en kort paus. Bara det som ändrats byggs om. En ny kabel ger bara den kabelns kommandon.
- **Bygg med knappen**. Redigera fritt. Tryck på **Bygg** (F5) för att bygga allt, eller **Riv** för att ta ner allt.

I läget Bygg direkt tar knappen **Töm** ner nätet och byter till läget Bygg med knappen.

## Se vad som händer

**Logg.** Varje riktigt kommando visas i fliken Logg. Här ser du vad en dragen kabel blev i Linux, till exempel `ip netns add`, `ip link add … type veth` och `ovs-vsctl add-port … tag=110`.

**Konsol.** Högerklicka på en enhet och välj **Konsol** för att köra kommandon i enhetens namnrymd, till exempel `ping` eller `ip route`. Dubbelklick på en enhet öppnar också konsolen.

**Öppna terminal** startar en riktig terminal i namnrymden.

**Pinga härifrån** testar anslutningen från enheten.

**Fångst.** Högerklicka på en kabel och välj **Fånga trafik**. Det startar tcpdump. Paketen visas i fliken Fångst, med färger för ICMP, ARP och VXLAN.

**Statusprickar.** Vid varje kabelände sitter en prick, som i Packet Tracer. Grön betyder att gränssnittet är uppe, röd att det är nere och grå att nätet inte är byggt. En kabel är grön när båda ändarna är uppe och lyser gult när trafik går.

## Mallar

Under **Arkiv → Mallar** finns färdiga nät:

| Mall | Innehåll |
|---|---|
| 01a | Namnrymd, veth och brygga (lab 01A) |
| 01b | VLAN och routing i Open vSwitch (lab 01B) |
| 02a | VXLAN mellan två värdar (labb 02A) |
| vm | Koppling till en riktig virtuell maskin |
| nordvik | Hela Nordvik-nätet, M-1 till M-3: router on a stick med VLAN-subgränssnitt, nftables-regler, Göteborg som datorn själv och VXLAN till Borås |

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

Assistenten kan lägga ut enheter, dra kablar, sätta adresser, ladda mallar, bygga och riva nätet, starta VM:ar, koppla in Azure-VM:ar (när du har loggat in) och köra läsande felsökning som `ping`, `traceroute`, `ip addr`, `bridge link` och `tcpdump -c`. Den kan inte köra godtyckliga kommandon. Är Nätlabb inte öppet startar `natlabb mcp` programmet.

## Kommandoraden

```
natlabb template [id] [fil]          # skapar en mall (01a, 01b, 02a, vm, nordvik)
natlabb check FIL                    # kontrollerar en topologifil
natlabb script FIL [--teardown] [--sudo]
sudo natlabb apply FIL               # bygger nätet från filen
sudo natlabb teardown FIL            # river nätet från filen
sudo natlabb discover [-o FIL]       # läser av nätet som finns och sparar det
natlabb update --check               # söker efter en nyare version
sudo natlabb update                  # laddar ner och installerar den
natlabb mcp                          # MCP-server för AI-assistenter (se ovan)
natlabb azure status|login|list      # Azure: inloggning och dina VM:ar
natlabb azure connect FIL ENHET      # förbereder Azure-VM:en för tunneln
```

## Krav och begränsningar

- Linux. Programmet är testat på Ubuntu 24.04. Det behöver iproute2.
- Open vSwitch kräver paketet `openvswitch-switch`. Om kärnan saknar modulen openvswitch skapas OVS-bryggor i användarrymden (`datapath_type=netdev`) automatiskt.
- Fångst kräver `tcpdump`. Firewallregler kräver `nftables`.
- VLAN-subgränssnitt kräver kärnmodulen 8021q.
- Virtuella maskiner kräver `qemu-system-x86`, `qemu-utils` och `cloud-image-utils`. De följer med som rekommenderade paket.

**Varning:** Programmet ändrar datorns riktiga nät, som root. Kör det i en virtuell maskin eller på en labdator.

Nätet finns kvar när programmet stängs. Stängning river inte nätet. Använd **Töm** eller **Riv** för att ta bort det.

Genvägar: Ctrl+N, Ctrl+O och Ctrl+S för ny, öppna och spara. Ctrl+Z och Ctrl+Y för ångra och gör om. F5 bygger. Delete tar bort det som är markerat. Esc avbryter en kabel.

## Utveckling

```
cargo test                                             # 86 tester
NATLABB_REAL=1 cargo test --lib plan -- --ignored --test-threads=1   # riktig inkrementell test, kör som root
```

Det riktiga testet ändrar nätet på datorn. Kör det bara i en VM.

Källkoden ligger i `src/`:

| Fil | Innehåll |
|---|---|
| `model.rs` | Topologin: enheter, kablar och gränssnitt |
| `plan.rs` | Kommandona som bygger, river och ändrar nätet |
| `validate.rs` | Kontrollerna före bygget |
| `templates.rs` | Mallarna |
| `discover.rs` | Avläsningen av nätet som finns |
| `helper.rs`, `exec.rs` | Hjälpprocessen som kör kommandon som root |
| `status.rs` | Gränssnittens läge och räknare |
| `update.rs` | Sökning efter nya versioner och installation |
| `gui/` | Det grafiska programmet |

# Ändringslogg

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

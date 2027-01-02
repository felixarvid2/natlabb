# Övervakning och loggar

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

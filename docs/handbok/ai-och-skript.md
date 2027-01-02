# AI och kommandot natlabb

## AI-assistenten

![AI-assistenten har lagt till en webbserver i nätet, byggt det och testat sidan från en annan dator](../ai-assistent.png)

Nätlabb har en inbyggd assistent i en panel bredvid ritningen. Skriv till exempel "bygg ett nät med tre datorer, en switch och en router till ett annat nät", så ritar den nätet, kontrollerar det och bygger det om du säger ja. Den förklarar och felsöker också. Öppna panelen med knappen **AI** i verktygsfältet eller **Ctrl+J**. Enter skickar, Skift+Enter ger en ny rad. **Stopp** avbryter svaret och **Nytt samtal** börjar om. **Visa det som skickades** under en fråga visar exakt vad som gick iväg, och **Fråga AI:n** finns i en enhets högerklicksmeny, i **Felsök nätet** och i dialogen **Bygget misslyckades** (den fyller i textfältet, och inget skickas förrän du trycker).

Välj vilken AI som svarar under panelens **Inställningar**:

- **Systemagenten**: datorns egen agent (goose över ACP) på LFS-bygget. Den är förvald när `/etc/ai/agent.toml` finns. Agenten får verktygen från Nätlabb genom en MCP-server på `127.0.0.1` med en engångsnyckel, och frågar du efter något utanför Nätlabb visas agentens fråga i panelen (ett nej om du inte svarar).
- **Lokal modell**: modellen på porten i `[local]` i `/etc/ai/agent.toml`. Ollama och LM Studio väljs som tjänster nedan.
- **API-tjänst eller egen adress**: DeepSeek, OpenRouter, OpenAI, Anthropic, Google och fler, eller en egen OpenAI-kompatibel adress. Bara https, utom till den egna datorn och det egna nätet. Modellen måste kunna använda verktyg.

Vad assistenten får göra med ritningen väljer du överst i panelen:

- **Rita direkt** (förvalt): ändringarna görs genast, som ett ångra-steg, och visas som ett kort med en **Ångra**-knapp.
- **Fråga först**: du ser ändringarna och säger **Gör det** eller **Nej**.
- **Bara läsa**: assistenten får läsa och förklara men inte ändra.

Att bygga, riva, starta VM:ar, ändra i Azure och återställa en port frågar alltid först. För bygge kan du kryssa i **Fråga inte mer i det här samtalet**. Ett bygge går sedan som vanligt, med förhandsgranskning och riskbedömning. I läget Bygg direkt byggs assistentens ändringar inte av sig själva. Under ett prov i Academy är assistenten avstängd. Inställningarna för externa assistenter (MCP, nedan) är oberoende av den här.

### Handledare

Kryssa i **Handledare** överst i panelen när du vill lära dig i stället för att få svaret. Assistenten ställer frågor och ger ledtrådar som blir starkare i tre steg. **Ge mig en ledtråd** ber om nästa steg och **Rätta min lösning** rättar ritningen med samma kontroller som Academy och felsökningsuppdragen använder, godkänt eller inte per kriterium utan att säga svaret. Utan laddad övning kontrolleras bara att ritningen inte har fel.

Det handlar inte bara om instruktionen till modellen: i handledarläget finns bara verktyg som läser och provar (inte rita, bygga, riva eller starta något), **Felsök** är borta, och kontrollen och vägspårningen säger inte vad som är fel. Ett uppdrags inlagda fel, ledtrådar och lösning lämnas aldrig ut. Modellen ser däremot ritningen och kan själv räkna ut felet; att den inte säger det bygger på instruktionen. Läget börjar ett nytt samtal och är avstängt under ett prov.

**Det här skickas.** Din fråga, en rad om ritningen (antal enheter och kablar, läge, markerad enhet) och det verktygen läser går till den AI du valt: till din egen dator, till systemagenten eller till tjänsten på internet. Lösenord, delade nycklar och privata nycklar byts mot `[dold]` först, och reglerna i `[privacy]` i `/etc/ai/agent.toml` gäller. Ingenting skickas förrän du har valt en AI och skrivit en fråga. API-nycklar sparas i `~/.local/share/natlabb/keys.json` (bara du kan läsa filen); miljövariabler som `OPENROUTER_API_KEY` används om ingen nyckel är sparad.

På kommandoraden:

```
natlabb ai --check ["FRÅGA"]          # provar anslutningen, ändrar inget
natlabb ai FIL "FRÅGA" [--yes]        # ritar och felsöker i filen (bygger inte), frågar före sparande
natlabb ai --handledare FIL ["FRÅGA"] [--lektion bygg-1]
                                      # ledtrådar och rättning, ändrar inget ("ledtråd", "rätta", tom rad slutar)
natlabb ai key TJÄNST [--remove]      # sparar (eller tar bort) en nyckel utan eko
```

`--provider` (`system`, `lokal`, `egen` eller en tjänst) och `--model` väljer annat än i inställningarna.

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

Assistenten kan lägga ut enheter, dra kablar, sätta adresser och tjänster (webbserverns motor, port och egen HTML, DNS-serverns zoner, poster, vidarebefordran och lyssnande adress, lastbalanserarens backends, algoritm och hälsokontroll, databasserverns databas, användare, lösenord, tillåtna nät och SQL, proxyserverns motor, port, tillåtna nät och blockerade domäner, e-postserverns domän och brevlådor, katalogserverns bas-DN, användare och grupper, IDS/IPS:ens motor, läge, gränssnitt och regler, VPN-gatewayns motor, läge, tunneladress, nät och gateway, Linux-routerns WAN-gränssnitt, standardbrandvägg och portvidarebefordran, brandväggens zoner och regler, switchportens port security), sätta nodernas namnservrar, ladda mallar, bygga och riva nätet, starta VM:ar, koppla in Azure-VM:ar och EC2-instanser (när du har loggat in), återställa en port security-port och köra läsande felsökning som `ping`, `traceroute`, `ip addr`, `bridge link` och `tcpdump -c`. Den kan inte köra godtyckliga kommandon. Är Nätlabb inte öppet startar `natlabb mcp` programmet.

Det finns 65 verktyg. Nya sedan 0.3.0 är bland andra `natlabb_address_plan`, `natlabb_what_if`, `natlabb_test`, `natlabb_faulttest`, `natlabb_routes`, `natlabb_mac_table`, `natlabb_neighbors`, `natlabb_trace_path`, `natlabb_troubleshoot`, `natlabb_propose_edits`, `natlabb_reset_port`, `natlabb_multicast`, `natlabb_kubernetes`, `natlabb_flows`, `natlabb_sdwan`, `natlabb_siem`, `natlabb_netbox`, `natlabb_metrics`, `natlabb_zero_trust`, `natlabb_zero_trust_probe`, `natlabb_waf`, `natlabb_waf_probe`, `natlabb_dns_attempts`, `natlabb_iot`, `natlabb_iot_command`, `natlabb_modbus`, `natlabb_modbus_write`, inspelningens `natlabb_recording_list`, `natlabb_recording_show`, `natlabb_recording_start` och `natlabb_recording_stop`, telefonins `natlabb_call_start` och `natlabb_get_calls` och trafikgeneratorns `natlabb_traffic_start`, `natlabb_traffic_status` och `natlabb_traffic_stop`.
`natlabb_traffic_stop`, samt AWS-verktygen `natlabb_aws_status`, `natlabb_aws_list_instances`, `natlabb_aws_connect`, `natlabb_aws_disconnect` och `natlabb_aws_power`.

AI:n analyserar och föreslår som standard. Varje ändring från AI:n, både `natlabb_edit` och `natlabb_propose_edits`, visas i dialogen **AI vill ändra nätet** tillsammans med AI:ns skäl. Du godkänner eller nekar. Inställningen **Låt AI:n ändra utan att fråga** finns också, och den är av från början. Läsande anrop loggas i fliken Logg som "AI läste: …".

**Hemligheter.** En extern assistent ser aldrig lösenord, delade nycklar, communitysträngar, databasens SQL, anteckningarna, QEMU-argument eller containerkommandon. Webbsidans HTML och IDS-reglernas mönster ser den, så att den kan ändra dem. Fälten står som `[dold]` i ritningen, värdena stryks ur alla andra verktygssvar (felmeddelanden, diagnoser och byggloggar), och reglerna i `[privacy]` i `/etc/ai/agent.toml` gäller. Det går inte att stänga av. Skickar assistenten tillbaka `[dold]` i en ändring, eller utelämnar lösenordet för ett konto eller en BGP-granne, behålls det riktiga värdet; ett `[dold]` som inte hör till något sparat värde nekas.

Med den här kopplingen skickar Nätlabb ingenting till någon AI-tjänst: bara assistenten du själv kopplar in läser uppgifterna. Vad [AI-assistenten](#ai-assistenten) i programmet skickar står ovan.

## Kommandoraden

```
natlabb template [id] [fil]          # skapar en mall (01a, 01b, 02a, vm, nordvik, dhcp, webbserver, lastbalanserare, proxyserver, epost, brandvagg, vpn, portsecurity, foretagsnat, automation)
natlabb check FIL                    # kontrollerar en topologifil
natlabb terraform FIL KATALOG        # main.tf för enheterna med restconf på
natlabb report FIL [--ut UTFIL]      # labbrapport som HTML (utan --ut: FIL med ändelsen .html)
sudo natlabb test FIL [--ritning]    # kör labbtesterna (utgångskod 0, 1 eller 2)
sudo natlabb faulttest FIL --fel F --mellan A,B   # inför ett fel, mät avbrottet, återställ
sudo natlabb data list               # sparade filer och brev
sudo natlabb data clear LABB/ENHET   # ta bort dem (frågar först)
natlabb script FIL [--teardown] [--sudo]
natlabb plan FIL [--from GAMMAL] [--live]  # förhandsgranskar: skapas, ändras, tas bort, risker, kommandon
sudo natlabb apply FIL [--dry-run] [--keep-on-error] [--resume] [--from GAMMAL] [--yes]
sudo natlabb teardown FIL [--force] [--dry-run]
natlabb snapshot save|list|diff|restore|delete FIL …  # ögonblicksbilder
natlabb export clab|ansible FIL [-o UT]   # containerlab-fil eller Ansible-playbook
natlabb import clab FIL.clab.yml [-o UT]  # ritning ur en containerlab-fil
natlabb import PROJEKT... [-o UT]          # ritning ur GNS3 eller EVE-NG
natlabb journal FIL [-n N] [--details]     # vad som gjorts, vad som misslyckats och ångrats
sudo natlabb discover [-o FIL]       # läser av nätet som finns och sparar det
sudo natlabb mac FIL SWITCH          # visar switchens MAC-tabell
sudo natlabb port-reset FIL SWITCH PORT  # återställer en port security-port
sudo natlabb sdwan FIL [--json]      # SD-WAN: tunnlarnas mätvärden, vald väg och byten
natlabb routes FIL ENHET             # visar routingtabellen (som root: den riktiga, om nätet är byggt)
natlabb trace FIL FRÅN TILL [--live] # följer vägen mellan två enheter eller IP-adresser ("server tcp/80" för policyregler)
natlabb troubleshoot FIL [--live]    # söker fel i nätet (ändrar inget)
natlabb update --check               # söker efter en nyare version
sudo natlabb update                  # laddar ner och installerar den
natlabb kommandorad FIL ENHET        # Kommandorad (IOS-lik) mot en router eller switch
natlabb mcp                          # MCP-server för AI-assistenter (se ovan)
natlabb ai FIL "FRÅGA"               # AI-assistenten på en topologifil (se ovan)
natlabb azure status|login|list      # Azure: inloggning och dina VM:ar
natlabb azure connect FIL ENHET      # förbereder Azure-VM:en för tunneln
natlabb aws status|login|list        # AWS: inloggning och dina EC2-instanser
natlabb aws connect FIL ENHET        # förbereder instansen för tunneln (frågar om porten)
sudo natlabb container list [--engine docker|podman]  # Docker- och Podman-containrar
natlabb container images             # avbilder som gränssnittet föreslår
```

# Virtuella maskiner, moln och containrar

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

## Nätverkssystem i virtuella maskiner (MikroTik, OPNsense, VyOS)

En VM kan köra ett riktigt nätverkssystem. Välj **MikroTik**, **OPNsense** eller **VyOS** i paletten, eller under **System** i panelen för en VM. Varje kabel blir en port i kablarnas ordning (`ether1`, `ether2` ... i RouterOS), högst åtta. Adresserna ställs in per port under **Gränssnitt**, standardrutten i fältet **Gateway**. Mallen **mikrotik** ("Labb: MikroTik mellan två nät") visar en RouterOS mellan två nät.

**Avbilder.** Nätlabb hämtar en avbild bara när du trycker på **Ladda ner**, från tillverkarens egen adress över https, med fast version och kontrollerad SHA-256, och sprider den aldrig själv.

| System | Avbild | Villkor |
|---|---|---|
| MikroTik | RouterOS CHR 7.16 från download.mikrotik.com (41 MB, 128 MB uppackad) | Utan licens är varje port begränsad till 1 Mbit/s. |
| OPNsense | 26.7 nano från pkg.opnsense.org (491 MB, 3 GB uppackad) | Fri programvara (BSD 2-klausul). Minst 2 GB minne. |
| VyOS | ingen; peka ut en egen qcow2- eller iso-fil | VyOS egna villkor. |

**Grundinställningen** (värdnamn, adresser, standardrutt och administratörens lösenord) skrivs genom serieporten första gången maskinen startar. **Skriv grundinställningen** skriver den igen medan maskinen kör. Lösenordet slumpas per labb (16 tecken), står i panelen och maskeras som andra hemligheter; det hamnar aldrig på kommandoraden eller i loggen. Inget annat ur ritningen skickas, och adresser och namn kontrolleras strikt först. Maskinen har bara de kablar du ritat: ingen användarnätverk eller annan väg ut.

**Läs av** pingar portarnas adresser från en granne i samma nät och läser för MikroTik även version, gränssnitt, adresser och rutter.

Utan KVM går det mycket långsamt: CHR startar på under en minut, OPNsense tar en kvart.

Gränser:

- VyOS är **inte provat** (deras färdiga avbilder kunde inte hämtas vid utvecklingen).
- OPNsense: bara LAN (första kabeln) och WAN (andra), bara IPv4. Gatewayen måste ligga på WAN-nätet. DHCP-servern på LAN stängs av. Brandväggsreglerna är OPNsenses förval (allt inifrån LAN släpps, inget utifrån på WAN).
- Alla portar måste ligga i samma namnrymd, alltså koppla dem till switchar och inte direkt till datorer eller routrar.
- Det går inte att hämta inställningen från enheten tillbaka till ritningen.
- **Läs av** och **Skriv grundinställningen** loggar ut den som är inloggad i konsolen.
- Avläsningen visas i panelen; den följer inte med i ögonblicksbilden eller rapporten.
- Ändras lösenordet efter första starten måste disken återställas.

## Containrar (Docker och Podman)

En enhet av typen **Container** är en Docker- eller Podman-container som kopplas in i nätet som en dator. Nätlabb startar den med `--network none` (och etiketten `natlabb`), kopplar in dess namnrymd med `ip netns attach` och bygger sedan kablar, adresser, gateway och rutter som för en dator. Välj motor, avbild (`alpine:latest`, `nginx:alpine` ...) och eventuellt ett eget kommando i panelen till höger. Första bygget hämtar avbilden om den saknas, vilket kan ta en stund. Mallen **Containrar på en switch** visar hur det ser ut.

- **Befintliga containrar.** Kryssa i att containern redan finns, så kopplas den bara in och ut. Den måste köra, och Nätlabb tar aldrig bort den. Containrar som Nätlabb själv skapat tas bort vid nedrivning, men bara om de har etiketten `natlabb`.
- **Root.** Containerkommandona körs som root genom hjälpprocessen, så att labbet och listan i gränssnittet ser samma containrar (Podman har en egen samling per användare).
- **Terminal.** `natlabb container list` visar containrarna och vilka som Nätlabb skapat, och MCP-verktyget `natlabb_list_containers` gör samma sak för en AI.
- Docker eller Podman måste vara installerade (`docker.io` eller `podman`); annars varnar kontrollen.

## Kubernetes (k3s)

En **Kubernetes-nod** (paletten) är en container som kör k3s: en nod per enhet, kopplad i nätet som en dator. Välj **Server** eller **Agent** och klustrets namn i panelen, ge varje nod en fast IPv4-adress och en gateway, och bygg. Noderna startar i bygget, sedan ansluter de och apparna startas i bakgrunden (någon eller några minuter). Mallen **Kubernetes-kluster med k3s** har en server, två agenter, en router och en klient som når en webbapp på port 30080.

**Full tillgång till datorn.** Noderna körs med `--privileged`, vilket i praktiken ger dem root på datorn. Det gäller bara den fastlåsta avbilden `rancher/k3s` i en fast form (inga egna volymer eller kommandon), och bygget visar en fara som måste godkännas, även för ändringar från en AI. En snävare uppsättning rättigheter (`--cap-add SYS_ADMIN` med flera och utan seccomp) prövades men kom inte förbi `/dev/kmsg` och hade i praktiken gett samma tillgång. Kubelet vill skriva globala inställningar (`vm.overcommit_memory`, `kernel.panic` med flera): i containern är `/proc/sys/kernel` och `/proc/sys/vm` skrivskyddade och de värdena ersatta, så datorns inställningar ändras inte.

- **Appar.** Namn, avbild, repliker, port och eventuellt NodePort. Nätlabb skriver manifestet själv; egen YAML går inte. Att lägga till, skala eller ta bort en app startar inte om klustret.
- **Avbilder.** Saknade avbilder hämtas på datorn när nätet byggs (med ditt godkännande), sparas i `/var/lib/natlabb/k8s/avbilder` och läggs in i noderna. Själva labbet behöver inget internet. Poddar kan därför bara använda avbilder som står bland apparna.
- **Läget.** Fönstret Kubernetes (knappen i panelen) visar noder, poddar, tjänster och fel. Antal poddar står vid noden på ritytan, och klustret ramas in. Trafiken mellan poddar på olika noder går i VXLAN (flannel, UDP 8472) och går att visa i paketflödet. `natlabb kubectl FIL k3s -- get pods -A` läser (bara läsande kommandon); i serverns konsol går hela `kubectl`. `natlabb_kubernetes` i AI-kopplingen läser samma sak och kan prova en app mot en annan.
- **Fel.** Dra ur en nods kabel (eller kör ett feltest på den): efter någon minut är noden `NotReady`, och poddarna flyttas efter 300 sekunder (**Flytta poddar efter** ändrar det).
- **Behov.** Räkna med 1 GB minne för servern och 0,5 GB per agent (uppmätt i tomgång: ungefär 450 MB för servern och 130 till 190 MB per agent), och 250 till 300 MB disk per nod. Kärnan behöver `overlay`, `br_netfilter`, `vxlan`, `nf_conntrack` och iptables eller nftables.

### Flera servrar

Ett kluster har en, tre eller fem servrar. Med flera startar den första i ritningen k3s inbyggda etcd (`--cluster-init`) och de andra ansluter till den. Mer än hälften av servrarna måste svara (**kvorum**), annars går klustret inte att ändra: tre servrar tål att en stannar, fem att två stannar. Två eller fyra servrar går att bygga men ger en varning, eftersom de inte tål fler fel än en och tre. Agenterna ansluter till den första servern och får sedan alla servrars adresser. Fönstret Kubernetes och panelen visar hur många servrar som är redo. Mallen **Kubernetes med tre servrar** har tre servrar och en agent och behöver ungefär 4 GB minne.

Att lägga till eller ta bort en agent, eller gå från tre till fem servrar, lämnar klustret igång. Ändras en server som redan finns (till exempel dess adress), eller går klustret från en till flera servrar, byggs hela klustret om.

### Ingress, regler och lagring

Mallen **Kubernetes: Ingress, regler och lagring** har en server och tre appar.

- **Ingress.** Ge en app ett **värdnamn** (och eventuellt en sökväg). Då startar Nätlabb traefik, samma avbild som k3s har med sig, som en egen DaemonSet på port 80 på varje nod. Den inbyggda traefik startas med Helm och kräver ytterligare två avbilder, därför används inte den. Från en dator utanför: `curl -H 'Host: web.lab' http://10.60.0.11/`. Sökvägen skickas vidare oförändrad till appen. Det finns ingen TLS.
- **Regler (NetworkPolicy).** Per app: nås av **alla i klustret**, **bara valda appar** eller **ingen app**. Med ett värdnamn släpps Ingressen också in. Reglerna gäller trafik in till appen, inte vart den själv får gå. En begränsad app går inte säkert att nå på NodePort. Fönstret Kubernetes visar vem som får nå vad, och **Prova** gör ett riktigt försök från en podd till en annan (`wget` i avbilden) och säger om det gick och vad ritningen säger. Samma sak med `sudo natlabb k8s-prova FIL k3s gast db`.
- **Volymer (local-path).** En app kan få en volym med storlek och sökväg i containern. Filerna **finns kvar när appen eller podden startas om**, men **försvinner när nätet rivs** och när klustret byggs om: de ligger i nodens datakatalog. Storleken begränsar inte vad som skrivs, och en ändrad storlek ger en ny, tom volym. Med flera repliker hamnar alla på samma nod.

Den **första** regeln eller volymen i ett byggt kluster slår på k3s policykontroll respektive local-path på servrarna, och då byggs klustret om (data försvinner). Därefter ändras regler, volymer och värdnamn utan omstart.

**Det här går inte:** bara versionen i listan, inga egna manifest, ingen LoadBalancer eller TLS, ingen metrics-server, noderna måste ligga på den här datorn i ett delat labb, och containerlab och Ansible får inte med klustret. Nodernas data ligger under `/var/lib/natlabb/k8s` och tas bort vid rivning; de sparade avbilderna ligger kvar till nästa bygge.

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

## AWS (EC2)

Nätlabb kan koppla in dina Linux-instanser i Amazon EC2 på samma sätt som en Azure-VM: de hamnar på samma switch som resten av labben. **Startade instanser kostar pengar hos AWS.** Även avstängda kan kosta för diskar och fasta publika adresser.

1. **Installera AWS CLI** (`aws`), helst version 2 enligt [Amazons anvisning](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html). Version 1 går också.
2. **Logga in själv** i en terminal som din vanliga användare: `aws configure`, eller `aws configure sso` en gång och sedan `aws sso login`. Nätlabb läser, sparar och visar aldrig några nycklar, och kör aldrig `aws` som root.
3. **Lägg till instansen:** välj Nät → **AWS…**, välj profil och region, och tryck på **Lägg till**. Där kan du också starta och stoppa instanser.
4. **Dra en kabel och ge en adress:** dra en kabel till en switch eller dator och ge instansen en labbadress under **3. Adress i instansen**.
5. **Anslut:** tryck på **Anslut**. Programmet frågar först, eftersom det öppnar en UDP-port. Efter någon minut står tunneln uppe och du kan pinga instansen.

Så här fungerar det:

- **Tunneln** är densamma som för Azure: WireGuard till instansens publika IPv4-adress, med VXLAN inuti.
- **Instansens sida** sätts upp med SSM (`aws ssm send-command`), utan SSH. Instansen behöver SSM-agenten (finns i Amazon Linux och Ubuntu) och en instansroll med `AmazonSSMManagedInstanceCore`.
- **Säkerhetsgruppen:** bara UDP-porten (51820) öppnas, från alla adresser (`0.0.0.0/0`, som för Azure), i instansens första säkerhetsgrupp. Regeln märks `natlabb-tunnel <instans-id>`, och **Koppla från** tar bara bort sådana regler. En port som redan var öppen rörs inte. Delar flera instanser samma säkerhetsgrupp får alla porten öppen, och de med samma port delar regeln.
- **Rättigheter:** `sts:GetCallerIdentity`, `ec2:DescribeInstances`, `ec2:DescribeRegions`, `ec2:DescribeSecurityGroupRules`, `ec2:AuthorizeSecurityGroupIngress`, `ec2:RevokeSecurityGroupIngress`, `ec2:StartInstances`, `ec2:StopInstances`, `ssm:DescribeInstanceInformation`, `ssm:SendCommand` och `ssm:GetCommandInvocation`.
- **Krav:** Linux, publik IPv4-adress (den byts när instansen startas om, om du inte har en Elastic IP, så tryck på Anslut igen) och `wireguard-tools` på den här datorn.

I terminalen: `natlabb aws status`, `natlabb aws login` (kör `aws sso login`), `natlabb aws list --region eu-north-1`, `natlabb aws connect FIL ENHET` (frågar om porten; `--yes` svarar ja) och `natlabb aws disconnect FIL ENHET`.

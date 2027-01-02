# IP-telefoni, IoT och industrinät

## IP-telefoni

Lägg in en **Telefonväxel** (Asterisk) och **IP-telefoner** (SIP-klienten baresip) från paletten, eller öppna mallen **IP-telefoni: två kontor** (`telefoni`). Telefonerna registrerar sig hos växeln när nätet byggs. Inga ljudkort används: telefonen talar med ett ljud som Nätlabb gör själv, och det som kommer fram spelas in.

* Varje telefon har nummer, namn, SIP-lösenord (tomt = `natlabb`) och växel. Nya telefoner får numren 101, 102 och så vidare.
* På växeln kan du ange en **ringgrupp**. `*43` är ekotest och `*44` taltest. Det finns ingen röstbrevlåda.
* **Röst-VLAN** sätts på switchporten (i panelen eller `switchport voice vlan 20`). Telefonen taggar sin trafik själv och en dator bakom telefonen går otaggad i portens VLAN. Fungerar med Linux-bryggor och Open vSwitch. Växelns port är en vanlig accessport i röst-VLAN:et, och routern behöver ett underinterface för det.
* Ljudet märks DSCP EF (46) och signaleringen CS3, så att QoS kan ge samtalen företräde.

Ring med **Telefoni** (Ctrl+K eller knappen **Ring...** på en telefon) eller från kommandoraden:

```
sudo natlabb ring labb.json --fran tel1 --till tel3 --tid 10 [--json]
```

Du får förlust, jitter, tur och retur och en uppskattad MOS (förenklad E-modell) åt båda hållen, växelns samtalslista och inspelningen, som går att lyssna på (`paplay`, `aplay` eller `xdg-open`, som din vanliga användare) eller spara. Mätvärdena kommer ur RTCP och kräver ett samtal på minst 6 sekunder. Telefonerna svarar automatiskt. AI-klienter har `natlabb_call_start` och `natlabb_get_calls`.

Begränsningar: bara IPv4 och en dator (inte delade labb), ingen LLDP-MED (telefonen får röst-VLAN:et ur ritningen), ingen DHCP på röst-VLAN, samtal högst 60 sekunder, och vägspårningen visar datorn bakom en telefon som direkt ansluten till switchen. Ansible- och containerlab-exporten sätter inte upp telefonin.

Kräver paketen `asterisk`, `asterisk-core-sounds-en-gsm` och `baresip`.

## IoT-nät med MQTT

Mallen **IoT-nät med MQTT** har en mäklare, två sensorer och två styrdon i ett eget VLAN bakom en brandvägg.

- **Mäklaren** är Mosquitto i datorns namnrymd, körd som en vanlig användare med egna filer under tjänstens katalog. Port 1883, eller 8883 med ett certifikat från labbets CA (**TLS** på tjänsten). Användare med lösenord, ACL per användare (ämnesmönster, läsa eller skriva) och anonyma anslutningar av eller på. Lösenorden hashas hos mäklaren, filerna kan bara ägaren läsa och de visas inte i förhandsvisningen eller loggarna.
- **Sensorer** (temperatur, fukt, rörelse, effekt) skickar påhittade mätvärden som JSON till `iot/<namn>/data`. **Styrdon** (lampa, fläkt, lås, ventil) tar kommandon på `iot/<namn>/cmd` och skickar sitt läge till `iot/<namn>/state`. Båda skickar `online` till `iot/<namn>/status`, och mäklaren skickar `offline` åt en enhet som försvinner (sista viljan). Klienten är en egen liten MQTT 3.1.1 i programmet (`natlabb iot-agent`), som lämnar root innan den tolkar något paket.
- **Regler** ställs in på mäklaren: när en sensors värde är över, under eller lika med ett värde skickas ett kommando till ett styrdon. Kommandot skickas när villkoret blir sant, inte vid varje mätning.
- Fönstret **IoT** (Ctrl+K) visar enheterna med läge, senaste värdet och en kurva, knappar för kommandon och meddelandeloggen med filter på ämnet.

```
sudo natlabb iot labb.json [--json]
sudo natlabb iot labb.json --till las --kommando unlock
```

AI-klienter har `natlabb_iot` och `natlabb_iot_command`.

I mallen får kontoret nå mäklaren och enheterna, medan IoT-nätet bara når mäklarens TCP-port 8883, varken kontoret eller Internet. Kontrollen av nätet varnar för enheter utan mäklare, okända användare, ACL som stoppar enhetens eget ämne, anonyma anslutningar, avsaknad av TLS, en brandvägg eller access-lista som stoppar porten och IoT-enheter i samma nät som kontorsdatorerna.

Begränsningar: bara IPv4, en mäklare per dator och en dator (inte delade labb), bara QoS 0 och 1, inga bryggor mellan mäklare. Enheter i samma VLAN når varandra. Lösenorden skickas dolda till de fasta skripten och syns inte i processlistan medan nätet byggs. Ansible- och containerlab-exporten sätter inte upp IoT-nätet.

Kräver paketet `mosquitto`. Paketet startar en egen tjänst på datorn; Nätlabb använder den inte (`sudo systemctl disable --now mosquitto` stänger av den).

## Industrinät med Modbus

Mallen **Industrinät med Modbus** visar hur ett styrsystem (OT) hålls åtskilt från kontoret (IT): ett kontorsnät, en DMZ med historikserver och filter, ett driftnät med operatörspanelen och ett styrnät med två styrenheter. Allt är en simulering i labbet; ingenting ansluts till riktig utrustning.

**Modbus har ingen inloggning och ingen kryptering.** Den som når TCP-port 502 kan läsa och skriva. Skyddet är att bara rätt datorer når porten.

- **Styrenhet (PLC)** väljs i inspektorn under Industrinät på en dator. Det är en egen Modbus TCP-server (funktionskod 1–6, 15 och 16, felkod 01–03) med en enkel process: vattentank, transportband eller värme, med automatik eller manuellt läge, börvärde, gränser och nödstopp.
- **Operatörspanel (HMI)** läser styrenheterna med valt intervall, direkt eller genom ett filter, och kan skriva.
- Fönstret **Industrinät** (Ctrl+K) visar processbilden med värden hämtade över labbets nät genom panelen, en kurva, styrenheternas logg (vem som läste eller skrev vad och när, i UTC) och fliken **Zoner**.
- **Zoner** (kontor, DMZ, drift, styrning, enligt Purdue-modellen) märks på enheter och switchar. Nätlabb visar vilka flöden brandväggarna och access-listorna släpper och varnar när kontoret når port 502.
- **Modbusfiltret** på en router eller dator i DMZ släpper eller nekar per källa, unit id, funktionskod och registerområde. Utan regel får man bara läsa. Det nekade får felkod 01, loggas och kan skickas till loggservern.
- Academy har kursen **Industrinät**, där kontoret från början når styrenheten.

```
sudo natlabb modbus status labb.json [--json]
natlabb modbus zoner labb.json
sudo natlabb modbus las labb.json pc1 plc-tank niva
sudo natlabb modbus skriv labb.json hmi plc-tank borvarde 80
```

Kommandona använder samma vanliga klient som panelen och går bara mellan enheter i ritningen. AI-klienter har `natlabb_modbus` och `natlabb_modbus_write`.

Begränsningar: bara IPv4. Fel unit id ger felkod 0B. Ett filter på en enhet med brandvägg går förbi reglerna för vidarebefordran (nätkontrollen varnar), så lägg det på en egen dator. Labbtest kan kräva att port 502 nås eller inte, men inte ett registervärde. Paketflödet visar inte Modbus för sig. Zoner märks inte på VLAN. Industrinätet går inte i ett labb över flera datorer och följer inte med i Ansible- eller containerlab-exporten.

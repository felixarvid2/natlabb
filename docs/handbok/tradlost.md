# Trådlöst nät

## Trådlöst nät

Dra in en **Accesspunkt** från paletten, koppla en kabel till en switch och en länk till varje dator. Datorns länk blir trådlös (prickad på ritytan): den får gränssnittet `wlan0` och adresser, DHCP och gateway ställs in precis som på en kabel. En router kan också vara trådlös (kryssa i **Trådlös** på länken). Mallen **Trådlöst nät** visar det. Det kräver paketen `iw`, `hostapd` och `wpasupplicant` och kärnans modul `mac80211_hwsim`.

- Skydd: WPA2-PSK, WPA3-SAE (med PMF) eller öppet. Lösenordet är 8 till 63 tecken, tomt = `natlabb123`. Varje dator kan få ett eget lösenord på länken, till exempel för att visa vad som händer med fel lösenord.
- Kanal 1-11 (2,4 GHz) eller 36, 40, 44, 48 (5 GHz), och eventuellt ett VLAN på kablarna för nätet.
- Panelen visar anslutna datorer hos accesspunkten och datorns anslutning och signal. Med `natlabb mcp` sätts det med `set_device ap` och `set_interface wifi` och `wifi_ssid`.

**Datorns eget wifi rörs aldrig.** Radiokorten är simulerade och skapas av Nätlabb inne i accesspunktens namnrymd, så NetworkManager och andra program ser dem aldrig. Nätlabb tar bort korten innan datorernas namnrymder rivs (tar du själv bort en trådlös dators namnrymd flyttar kärnan det simulerade kortet till datorn tills accesspunkten rivs). Nätlabb kör bara `iw` mot kort som heter `nl-<nod>` och har drivrutinen `mac80211_hwsim`. Modulen laddas med `radios=0` om den inte redan finns och laddas aldrig ur. Korten hos en accesspunkt (eller en roaminggrupp) hör bara varandra, så olika grupper och labb stör inte varandra. Spärrar datorns flygplansläge eller `rfkill` all radio gäller det även de simulerade korten.

**Flera nätnamn.** En accesspunkt kan sända upp till fyra SSID (**Lägg till SSID**), vart och ett med eget skydd, lösenord, VLAN, dolt nätnamn och klientisolering. Har något nät ett VLAN ska switchporten mot accesspunkten vara en trunk som bär det taggat; ett nät utan VLAN går otaggat. Datorns nät väljs på den trådlösa länken (**Nät (SSID)**). Klientisoleringen stoppar trafik mellan datorer genom samma accesspunkt, inte mellan accesspunkter.

**Roaming.** Accesspunkter med samma **Roaminggrupp** och SSID är ett nät. Datorn kopplas till en av dem och börjar där. I det byggda nätet flyttas den med **Flytta till <accesspunkt>** i datorns panel, och byter av sig själv om accesspunkten försvinner (prova med feltestet, `--fel "accesspunkt ap1"`). Panelen visar accesspunkt, kanal och signal samt hur lång tid varje byte tog, till exempel "laptop bytte från ap1 till ap2 på 250 ms", och hur många ping som försvann. Switcharna lär sig den nya porten, och DHCP-adressen behålls. Spårningen och paketflödet går via den accesspunkt datorn är ansluten till. **Snabb övergång (802.11r)** slås på i hela gruppen; i det simulerade radiot är vinsten liten, och på en långsam dator kan ett byte nekas en gång och göras om.

Alla radiokort i en grupp skapas i den första accesspunktens namnrymd, så datorn hör gruppens accesspunkter men inte andra gruppers eller labbs. Signalstyrkan är densamma överallt: läget på ritytan styr inte vilken accesspunkt datorn väljer.

`show wlan summary` och `show wireless client summary` i kommandoraden visar näten och var datorerna är. Mallen **Trådlöst kontor: roaming och gästnät** (`natlabb template tradlost-kontor`) har två accesspunkter med ett kontorsnät i VLAN 10 och ett gästnät i VLAN 20 som bara når internet.

Lösenorden står bara i `/run/natlabb/wifi/<nod>/` (filer med rättigheterna 0600) och visas inte i förhandsgranskningen, loggen eller rapporten. Gränser: ett trådlöst gränssnitt per dator, inget länkaggregat, VLAN-undergränssnitt, 802.1X eller kabelegenskaper på en trådlös länk, och containerlab- och Ansible-exporten tar inte med det. Alla ändringar i det trådlösa bygger om alla radiokort. Riktiga test i `tests/real_wifi.rs` och `tests/real_wifi_roaming.rs`.

### WPA2- och WPA3-Enterprise

Välj skyddet **WPA2-Enterprise** eller **WPA3-Enterprise** på ett SSID så loggar var och en in med eget konto mot en RADIUS-server i labbet (PEAP med MSCHAPv2, samma konton som för 802.1X). Accesspunkten får en egen adress på bryggan (**AP-adress**, i samma nät som servern, otaggat), serverns adress och den delade hemligheten; den läggs själv till som klient på servern. På datorns trådlösa länk anger du användarnamn och kontots lösenord. Mallen **Trådlöst på företaget: konto och VLAN** visar det med två accesspunkter.

- Har kontot ett VLAN på RADIUS-servern hamnar datorn i det, annars i nätets eget VLAN. Kabeln till switchen bär VLAN:en taggade.
- Servern får ett certifikat från labbets CA med namnet `radius.natlabb`. Datorn kontrollerar både utfärdaren och namnet, och det går inte att stänga av: utan kontrollen kan en accesspunkt med samma nätnamn ta emot inloggningen.
- WPA2-Enterprise använder nyckelhanteringen WPA-EAP, WPA3-Enterprise använder SHA-256 (WPA-EAP-SHA256) med obligatorisk PMF. 192-bitarsläget och EAP-TLS (certifikat för användarna) finns inte.
- Vem som är inloggad på vilken accesspunkt, och i vilket VLAN, syns i accesspunktens panel och med `show wireless client summary`.
- Att byta accesspunkt ger en ny inloggning; snabb övergång (802.11r) finns inte för Enterprise.
- RADIUS-servern måste ligga på samma dator som accesspunkten. Datorernas VLAN ändras först vid nästa inloggning eller bygge.

En AI-assistent sätter `ap.security` till `wpa2-enterprise` eller `wpa3-enterprise` med `ap.radius`, och `set_interface` med `wifi_user` och `wifi_password`. Riktigt test i `tests/real_wifi_enterprise.rs`.

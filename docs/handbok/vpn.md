# VPN och tunnlar

## VPN-gateway (WireGuard och OpenVPN)

Palettposten **VPN-gateway** skapar en router med vidarebefordran och en VPN-tjänst
(WireGuard). Dra en kabel mellan två VPN-gateways: den kabeln blir en tunnel. Ge varje
gateway en tunneladress och de nät den routar genom tunneln, till exempel i en labbfil:

```json
{
  "kind": "vpn",
  "engine": "wireguard",
  "vpn_address": "10.99.0.1/24",
  "vpn_networks": ["10.20.0.0/24"]
}
```

När nätet byggs skapar Nätlabb ett nyckelpar per gateway med `wg genkey` och `wg pubkey`,
skriver `wg0.conf` i tjänstens katalog (`/run/natlabb/svc/<nod>/s<nummer>/`) och startar
`wg-quick` i nodens namnrymd. Den andra sidans publika nyckel, tunneladress och nät hamnar
som en peer, så `wg-quick` lägger också till en rutt för varje nät som den andra sidan
routar genom tunneln. En dator bakom den ena gatewayn når då en dator bakom den andra utan
NAT, eftersom båda sidorna känner igen den andra sidans adresser. Nycklarna skapas
automatiskt och sparas bara i tjänstens katalog, aldrig i labbfilen.

Inspektorn visar gatewayns **Tjänster** med motor (WireGuard eller OpenVPN), **Läge**,
**Tunneladress** och **Nät genom tunneln**, och för fjärråtkomst dessutom **Gateway**.
Liveinfon visar om tunneln kör, **Handskakningen** (`wg show wg0 latest-handshakes`) och de
senaste loggraderna, med knappen **Starta om**. OpenVPN har ingen handskakningslista; dess
läge syns i `error.log`. Kabeln mellan två VPN-gateways ritas i ritytan som en streckad,
lila tunnel.

Valideringen före bygget varnar för en tunneladress som inte är välformad, ett nät som inte
är välformat, en gateway som inte har någon kabel till en annan gateway, en kabel som saknar
adress på den andra sidan och två gateways med samma tunneladress. Saknas wireguard-tools
byggs ingen tunnel, och valideringen varnar om det. **Starta om** i inspektorn stoppar och
startar tunneln. Riktigt test i `tests/real_vpn.rs` pingar mellan datorerna bakom var sin
gateway genom tunneln och visar att en ändrad tunneladress skrivs på båda sidorna.

**Felsök nätet** rapporterar en tunnel som inte är uppe (gränssnittet `wg0`/`tun0` saknas i
kärnan, eller en tunneladress är inte välformad), två gateways med olika motorer eller
WireGuard-nycklar som inte pekar på varandra (`wg show wg0 public-key` och `peers`), och ett
nät som en gateway inte routar genom tunneln, så att den andra sidan saknar rutt dit. **Paketflödet** visar inkapslingen: kabeln mellan gatewayerna bär ett
UDP-paket till motorns port (51820 för WireGuard, 1194 för OpenVPN) med det vanliga
IP-paketet inuti, och den andra gatewayn packar upp det igen innan paketet går vidare mot
datorn. Båda stegen syns med motor, adresser och portar, och det inre IP-paketet visas bredvid.

En AI-assistent kan sätta samma fält med `natlabb_edit` och `set_device`: `service_engine`
(`wireguard`, `openvpn` eller `strongswan`), `service_vpn_mode` (`site-to-site` eller `remote-access`),
`service_vpn_address` (tunneladressen med prefix, t.ex. `10.99.0.1/24`; en tom sträng tar bort
den), `service_vpn_networks` (näten bakom gatewayn som routas genom tunneln; ersätter listan) och
`service_vpn_gateway` (för fjärråtkomst). Fälten gäller nodens första tjänst och gör den till en
VPN-gateway när ingen motor anges; WireGuard är standard. En adress eller ett nät som inte är
välformat nekas, och fälten kan inte sättas i samma ändring som fälten för en annan sorts
tjänst. Mallen **VPN mellan två kontor** (`vpn`) har två VPN-gateways med var sin dator bakom
(10.60.1.0/24 och 10.60.2.0/24) och en WireGuard-tunnel mellan gatewayerna, över kabeln
10.60.0.0/24. Skapa den med `natlabb template vpn`.

Välj motorn `"openvpn"` i labbfilen för samma tunnel med en delad nyckel i stället:

```json
{
  "kind": "vpn",
  "engine": "openvpn",
  "vpn_address": "10.99.0.1/24",
  "vpn_networks": ["10.20.0.0/24"]
}
```

Nätlabb skapar då en 2048-bitarsnyckel en gång per bygge (`/dev/urandom`), skriver
`secret.key` och `service.conf` i båda ändarnas tjänstekataloger och startar OpenVPN i
nodens namnrymd. Sidan med lägst nod-id kopplar upp sig mot den andra sidans adress på
kabeln, den andra sidan lyssnar, och båda får en rutt för varje nät som den andra sidan
routar genom tunneln. Stoppet är tjänsternas vanliga stoppskript med `service.pid`, så en
omstart och nedrivning fungerar som för de andra tjänsterna. Nyckeln sparas bara i
tjänstekatalogen, aldrig i labbfilen. Riktigt test i `tests/real_vpn.rs` pingar mellan
datorerna genom OpenVPN-tunneln och fångar UDP-paketen på kabeln.

### IPsec (strongSwan, IKEv2)

Välj motorn **IPsec (strongSwan)** (`"strongswan"` i labbfilen) för en IPsec-tunnel mellan
två routrar, brandväggar eller VPN-gateways som är ihopkopplade med en kabel. Tjänsten kan
läggas på vilken router eller annan enhet med namnrymd som helst. Välj **+ Lägg till
tjänst → IPsec** i inspektorn för att lägga till tjänsten och slå på vidarebefordran.

```json
{
  "kind": "vpn",
  "engine": "strongswan",
  "vpn_networks": ["10.20.0.0/24"],
  "ipsec_psk": "valfri-nyckel",
  "ipsec_proposal": "aes256-sha256-modp2048"
}
```

Inloggningen är en förhandsdelad nyckel (standard) eller certifikat, se nedan.

IPsec har ingen tunneladress och inget tunnelgränssnitt. Gatewayernas adresser på kabeln är
IKE-ändpunkterna, `vpn_networks` är näten bakom gatewayn (trafikväljarna, `local_ts` och
`remote_ts`) och kärnan kapslar in trafiken mellan näten i ESP. En dator bakom den ena
gatewayn når alltså en dator bakom den andra utan NAT. Ange näten på båda sidorna; utan nät
skyddas bara gatewayns egen adress på kabeln.

Nätlabb kör värdens `charon` (`/usr/lib/ipsec/charon`, direkt därifrån) inuti nodens
namnrymd med en egen `strongswan.conf` och `swanctl/swanctl.conf` i tjänstens katalog
(`/run/natlabb/svc/<nod>/s<nummer>/`). charon har fasta sökvägar, så varje charon körs i en
egen mountnamnrymd (`unshare -m`) där `/etc/strongswan.conf`, `/etc/swanctl` och `/run` är
bindningar mot tjänstekatalogen (`strongswan.conf`, `swanctl/` och `run/`). Där hamnar
`charon.vici`, `charon.pid` och loggen `charon.log`, och `swanctl --load-all` och
`--list-sas` körs i samma namnrymd med `nsenter`. `stroke` (och därmed `charon.ctl`) laddas
inte. Datorns egna `/etc`, `/run` och strongSwan-tjänster rörs inte.
Sidan med lägst nod-id kopplar upp sig (`trap|start`), den
andra svarar (`trap`). Vid bygget startas den som svarar först. Nekas förhandlingen, eller
startas den andra sidan om, tar nästa paket mellan näten upp tunneln igen.

Autentiseringen är en **förhandsdelad nyckel** (`ipsec_psk`, 8-64 tecken). Är fältet tomt
skapar planen en slumpmässig nyckel per par vid varje bygge; sätts den på båda sidorna gäller
nyckeln på gatewayn med lägst id. **Krypteringsförslaget**
(`ipsec_proposal`) gäller både IKE och ESP och är som standard `aes256-sha256-modp2048`
(AES-256, SHA-256, Diffie-Hellman-grupp 14 med PFS). Nyckeln sparas bara i tjänstekatalogen
(läsbar för root), aldrig i datorns `/etc`. Ändras en sida byggs båda sidorna om.

**Certifikat** (`"ipsec_auth": "certificate"`, på båda gatewayerna): när nätet byggs skapar
ett fast rootskript med `openssl` en egen CA för labbet och en nyckel (ECDSA P-256) och ett
certifikat per gateway, med identiteten `<enhet>.natlabb` som SAN och IKE-ID (giltigt två år,
CA:n tio). CA:ns privata nyckel raderas direkt efter utfärdandet. Gatewayens nyckel ligger
bara i tjänstekatalogen (katalogen 0700, filen 0600) och finns aldrig i labbfilen, loggen,
förhandsgranskningen, rapporten, ögonblicksbilder, export eller svar till en AI. Nyckel och
CA skapas om vid varje bygge; en ändring av en IPsec-gateway bygger om alla, så att båda
sidorna alltid har certifikat från samma CA. Nedrivningen tar bort dem.

Med `ipsec_cert` får en gateway ett felaktigt certifikat, för att se vad som händer:
`expired` (utgånget), `wrong-ca` (signerat av en annan CA), `revoked` (i CA:ns spärrlista,
som båda sidorna läser) eller `wrong-identity` (utfärdat för `fel-<enhet>.natlabb`). Den andra
sidan nekar inloggningen och ingen tunnel kommer upp. Valideringen och **Felsök nätet** säger
varför, och inspektorn visar ämne, utfärdare, giltighetstid, fingeravtryck och orsaken ur
charons logg. `natlabb ipsec-ca FIL ENHET [--ut ca.pem]` visar detsamma och sparar labbets
CA-certifikat. Mallen `ipsec-certifikat` (`natlabb template ipsec-certifikat`) är ett färdigt
exempel.

Inspektorns IPsec-sektion har fälten nyckel, krypteringsförslag och **Nät bakom gatewayn**.
Liveinfon visar en rad med antal IKE-SA och CHILD-SA och räknarna för trafiken (byte och
paket in och ut) och hela `swanctl --list-sas` mot nodens egen vici-socket, tillsammans med
de senaste raderna ur `charon.log` och `error.log`. **Felsök nätet** rapporterar en tunnel som inte är uppe
(charon svarar inte, ingen IKE-SA eller ingen CHILD-SA), olika motorer, olika nycklar eller
förslag och nät som inte skyddas av tunneln. **Paketflödet** visar att kabeln mellan
gatewayerna bär ett ESP-paket (IP-protokoll 50, krypterat) i stället för det vanliga
IP-paketet.

Via CLI och MCP sätter `set_device` fälten `service_engine: "strongswan"`,
`service_vpn_networks` (näten bakom gatewayn, samma fält som för de andra VPN-motorerna),
`ipsec_psk`, `ipsec_proposal`, `ipsec_auth` (`psk` eller `certificate`) och `ipsec_cert`.

Programmen `swanctl` och `charon` (paketen `strongswan-swanctl` och `strongswan-charon`)
måste vara installerade, annars varnar valideringen och ingen tunnel byggs; de är
`Suggests` i debianpaketet. Kärnan måste ha ESP (`CONFIG_INET_ESP`, modulen `esp4`); utan
den kommer IKE-SA:n upp men ingen trafik går. Ubuntus AppArmor-profiler för `charon` och
`swanctl` tillåter bara `/etc/strongswan.conf`, `/etc/swanctl/**` och `/run/charon.*`. Det
är just de sökvägarna charon och swanctl ser i sin mountnamnrymd, så inga ändringar i
`/etc/apparmor.d` behövs. Riktigt test i `tests/real_ipsec.rs` kontrollerar att varje
namnrymd får en egen charon och en IKE-SA, och (när kärnan har ESP) att datorer bakom var sin
router når varandra genom tunneln och att en fångst på kabeln visar ESP i stället för ICMP.

## GRE-tunnlar

En GRE-tunnel kopplar ihop två routrar genom ett nät som inte känner till det de har bakom sig. I ruttens ögon är tunneln en kabel: den får en egen inre adress, och statiska rutter, OSPF (som punkt-till-punkt) och BGP kan gå i den. Lägg till den under **Tunnlar (GRE)** i routerns panel (namn, källa, den andra sidans adress i underlaget, inre adress, nyckel och MTU), med `set_device gre` i styrningen eller i kommandoraden:

```
interface Tunnel0
 ip address 10.255.0.1 255.255.255.252
 tunnel source Gi0/0
 tunnel destination 203.0.113.2
 tunnel key 42
 tunnel protection ipsec shared-key en-lang-nyckel
```

Tunneln får MTU 1476 (1472 med nyckel, 1400 med IPsec) och MSS kläms på TCP genom den. **Kryptera med IPsec** krypterar GRE-paketen mellan de två adresserna (strongSwan i transportläge); en nod kan inte samtidigt ha en IPsec-gateway. Spårningen och paketflödet visar det yttre och det inre huvudet, och säger till om vägen till tunnelns andra ände går genom tunneln själv (rekursiv routing, så att tunneln går upp och ner). Mallen **GRE-tunnel mellan två kontor** visar allt. Kräver kärnmodulen `ip_gre`.

**IPv6 i tunneln.** Ange även **Inre IPv6** (t.ex. `fd00:1::1/64`, i kommandoraden `ipv6 address`) så går IPv6 i samma tunnel, med statiska rutter, OSPFv3 eller BGP.

Gränser: ingen VRF för tunneln, underlaget är IPv4 (kärnan klarar `ip6gre`, men Nätlabb bygger det inte), och Cisco-importen hoppar över tunnelgränssnitt.

## DMVPN

DMVPN (fas 3) binder ihop många kontor utan att varje par behöver en egen tunnel: ett nav och kontor med ett multipunktsgränssnitt (mGRE) och FRR:s `nhrpd`. Kontoren registrerar sig hos navet. De första paketen mellan två kontor går genom navet, som säger till om en kortare väg (`ip nhrp redirect`), och sedan går trafiken direkt (`ip nhrp shortcut`). Ett nytt kontor läggs till utan att navet eller de andra ändras.

Slå på det under **DMVPN** i routerns panel (roll, inre adress i det gemensamma nätet, källa, navets adresser hos kontoren, nät-id, nyckel, NHRP-lösenord, giltighet och IPsec), med `set_device dmvpn` eller i kommandoraden (`interface Tunnel0`, `tunnel mode gre multipoint`, `ip nhrp ...`, `show ip nhrp`, `show dmvpn`). Kör OSPF på `dmvpn0` (punkt-till-multipunkt) eller statiska rutter via navet. Spårningen säger att första paketet går via navet och sedan direkt, och att nya genvägar inte kan bildas när navet är nere (de som finns lever tills giltigheten gått ut). Mallen **DMVPN med ett nav och tre kontor** visar allt. Kräver paketet `frr` och kärnmodulerna `ip_gre`, `nfnetlink_log` och `nft_log`.

**IPv6 i tunneln.** Ge navet och kontoren en **Inre IPv6** i ett gemensamt nät (t.ex. `fd00:ff::1/64`): kontoren registrerar båda adresserna hos navet, och IPv6 går över samma IPv4-underlag. **IPv6 mellan två kontor går alltid via navet**: `nhrpd` i FRR 8.4 och 10.7 bildar inga genvägar för IPv6 (frågan når det andra kontoret men svaret kommer aldrig fram), så Nätlabb ber inte om dem. `show ipv6 nhrp` och panelen visar cachen. Ruttningen för IPv6 är statiska rutter via navet eller BGP: OSPFv3 får inga grannar, för tunneln har medvetet ingen länklokal adress (med en sådan registrerar `nhrpd` i FRR 8.4 inte den globala).

Gränser: ett nav per nät, IPv4 som underlag (`nhrpd` skickar ingenting över `ip6gre`) och ingen VRF. NHRP-lösenordet kräver FRR 10 (FRR 8.4 i Ubuntu 24.04 har inget sådant kommando, så det används inte där). IPsec går i transportläge med en fälla mot vilken adress som helst i stället för `tunnel protection` via vici, och kan inte kombineras med GRE-tunnlar eller en IPsec-gateway på samma router.

## SD-WAN

SD-WAN binder ihop upp till åtta routrar ("kontor") med krypterade tunnlar (WireGuard) över flera förbindelser och väljer väg efter hur de faktiskt mår. Markera en router, kryssa i **Med i SD-WAN** och lägg till 1-4 underlag (WAN-förbindelser): ett namn ("färg", t.ex. `internet` eller `mpls`), gränssnittet och vid behov gatewayen. Tunnlar byggs mellan underlag med samma färg, mellan alla kontor eller bara till navet. Näten bakom kontoret tas ur ritningen om de inte skrivs in. Nycklarna genereras vid bygget och sparas inte i labbfilen.

En agent per kontor (`natlabb sdwan-agent`) skickar fem små prober i sekunden i varje tunnel och mäter fördröjning (i ett håll), jitter och förlust över tio sekunder. Trafiken delas i klasser med krav:

| Klass | Känns igen på | Förlust | Fördröjning | Jitter |
|---|---|---|---|---|
| Samtal | DSCP 46 | 1 % | 150 ms | 30 ms |
| Video | DSCP 34 | 2 % | 200 ms | 50 ms |
| Affärssystem | DSCP 18 | 2 % | 200 ms | 100 ms |
| Övrigt | allt annat | 5 % | 400 ms | 200 ms |

Kraven, det föredragna underlaget och lastdelning ändras i fönstret **SD-WAN** (**Fönster**-menyn) eller med `set_sdwan`; matchning på port, protokoll och nät går att ange i labbfilen och med `set_sdwan`. Klassen byter väg direkt när kraven bryts och går tillbaka först efter 30 sekunder utan fel. Håller ingen kraven tas den bästa. Fönstret visar mätvärden, MOS, tidslinje, vald väg och varför den byttes. Samma sak ger `natlabb sdwan FIL`, `show sdwan` och `natlabb_sdwan`. Mallen **SD-WAN: huvudkontor och två filialer** har Internet och MPLS med olika fördröjning.

Klassvalet görs med nftables-märken och policyregler med märke och tabell 5000-5007 (prioritet 900-907). Dör agenten ligger de senast valda rutterna kvar.

Begränsningar: bara IPv4. Trafik till Internet går alltid ut lokalt, bara näten bakom de andra kontoren går i tunnlarna. Inte i delade labb eller tillsammans med VRF, EVPN eller MPLS i samma router. Varje riktning väljer väg för sig, och DSCP kopieras inte till det yttre huvudet. En brandvägg på kontorets router måste släppa in UDP 51900-51931. Paketvägen följer det byggda valet, annars det föredragna underlaget, och känner inte paketets DSCP. Kräver `wireguard-tools` och kärnans WireGuard (eller `wireguard-go`).

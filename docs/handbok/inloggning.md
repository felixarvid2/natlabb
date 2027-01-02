# Inloggning till nätet

## 802.1X med RADIUS

En port i en **Switch (brygga)** eller **Switch (Open vSwitch)** kan kräva att datorn loggar in innan den släpps in. Palettposten **RADIUS-server** skapar en dator med FreeRADIUS på port 1812 och användaren `anna`. Inställningarna:

1. **Servern:** användare (högst 20) och en **delad hemlighet** (tom = `natlabb`).
2. **Switchen:** slå på **802.1X mot en RADIUS-server** och ange en **managementadress** (t.ex. `10.60.0.250/24`, i samma nät som servern), serverns adress, hemligheten och vid behov management-VLAN.
3. **Porten:** markera kabeln och kryssa i **Kräv 802.1X-inloggning** på switchens ände.
4. **Datorn:** kryssa i **Logga in med 802.1X** på datorns ände och ange användarnamn och lösenord.

Så här fungerar det:

- Switchens management får en egen namnrymd (`nl-1x-<id>`) med ett ben in i bryggan, så att frågorna till RADIUS går genom labbets nät. Datorns egna nät används aldrig.
- `hostapd` körs där, och `tc` flyttar bara portens EAPOL-ramar dit. En nftables-tabell (`bridge natlabb_1x_<id>`) kastar allt annat till och från porten tills inloggningen är godkänd, och öppnar den då för datorns MAC-adress. Utan adress, server eller `hostapd` förblir porten spärrad. En vaktslinga frågar `hostapd` två gånger i sekunden och håller öppningen vid liv i 30 sekunder i taget, så porten stängs även om `hostapd` eller slingan dör.
- I Open vSwitch går trafiken förbi bryggans nftables-hakar. Där ligger spärren i stället på portens eget gränssnitt (`netdev natlabb_1x_<id>`, en kedja in och en ut), så att inte heller flödad eller inlärd trafik når en spärrad port. Dessutom läggs OpenFlow-flöden med en egen kaka som kastar allt från porten och släpper in den godkända adressen i 30 sekunder i taget. Managementbenet är en accessport i bryggan, och `hostapd` kopplas aldrig in i den.
- Med Open vSwitch i användarläge (utan kärnmodulen) läser switchen ramarna före nftables, och då är det flödena som spärrar inkommande trafik. Bryggan får `fail_mode=secure`, så den öppnas inte om `ovs-vswitchd` startas om, men den måste då byggas om för att skicka trafik igen (en ändring av 802.1X lägger tillbaka 802.1X-flödena, inte port security). Att slå på eller av 802.1X på en sådan switch bygger om hela bryggan.
- På ett länkaggregat (bond) spärras alla kablar, och de öppnas och stängs tillsammans. Kryssa i 802.1X på bondets första kabel: switchen får en `hostapd` per bond och datorn loggar in på bondets gränssnitt. I en Linuxbrygga spärras bondet självt. I Open vSwitch har bondet ingen enhet i kärnan, så varje kabel får egna kedjor och flöden med gemensamma mängder, och EAPOL från switchen skickas ut på alla kablar. Före inloggningen går bara EAPOL fram, och i ett LACP-bond även LACP (ethertype `0x8809` till `01:80:c2:00:00:02`), som bondet behöver för att komma upp. Ändras bondets kablar byggs bondet och spärren om och datorn loggar in på nytt.
- Datorn loggar in med `wpa_supplicant` (PEAP med MSCHAPv2). Serverns certifikat är nytt för varje bygge och kontrolleras inte.
- Port security kan vara på samtidigt. Spärren ligger före, så en dator som inte loggat in lärs inte in.
- När kabeln är markerad visas portens läge och datorns inloggningslogg. RADIUS-loggen visas under tjänsten.

En ändring av 802.1X bygger om hela 802.1X-delen, så alla loggar in igen. Efter en nekad inloggning dröjer nästa försök omkring en minut. En AI-assistent sätter fälten med `dot1x_address`, `dot1x_server`, `dot1x_secret`, `dot1x_vlan`, `service_radius_secret`, `service_accounts` och `set_interface` med `dot1x`, `dot1x_identity` och `dot1x_password`. Mallen **802.1X med RADIUS** har en dator med rätt lösenord och en med fel. Kräver `freeradius`, `openssl`, `hostapd` och `wpasupplicant`. Riktiga test i `tests/real_dot1x.rs` och `tests/real_dot1x_bond.rs`.

## Nätåtkomst efter användare

En port med **Kräv 802.1X-inloggning** kan lägga datorn i olika VLAN beroende på vem som loggar in. Mallen **Nätåtkomst efter användare** visar allt: `anstalld1` hamnar i VLAN 10, `elev1` i VLAN 20, `skrivare1` i VLAN 30 och `okand1` i gäst-VLAN 99, och adressen (192.168.10, .20, .30 eller .99) visar vart datorn kom.

Inställningar:

- **RADIUS-servern:** ett **VLAN** per användare (0 = portens eget), och en lista **MAC-adresser** med namn och VLAN för enheter utan 802.1X. Det är serverns svar som bestämmer, inte ritningen.
- **Switchporten:** **Tillåt MAC-inloggning**, **Gäst-VLAN**, **Nekad-VLAN** och väntetiden (10 sekunder).
- **Datorn:** en fast **MAC-adress** (annars får den en ny vid varje bygge).

Så här går det till:

- Loggar datorn in med 802.1X sätts portens VLAN innan spärren öppnas (`bridge vlan ... pvid untagged`, i Open vSwitch `tag`). Vid utloggning eller urdragen kabel stängs spärren först och sedan återställs VLAN:et. Kommer kabeln tillbaka frågar switchen datorn på nytt.
- Svarar ingen på 802.1X inom väntetiden frågar switchen RADIUS med MAC-adressen (utan kolon, gemener) som namn och lösenord och `Service-Type = Call-Check`. Godkänns den inte heller hamnar porten i gäst-VLAN, om det är satt.
- Efter en nekad inloggning hamnar porten i nekad-VLAN, annars förblir den spärrad. En dator som pratat 802.1X blir aldrig gäst.
- En port har ett VLAN åt gången: en andra dator som hör till ett annat VLAN nekas. Ett VLAN som inte finns i switchen (ingen port, trunk eller VLAN-namn) nekas, och loggen säger varför.
- När porten öppnas börjar datorns DHCP-klient om, så att den får en adress i rätt nät.
- `hostapd` (drivrutinen `wired`) kan inte sätta VLAN själv. Med nätåtkomst går frågorna därför genom `natlabb nac-vakt` i switchens managementnamnrymd, som skickar dem oförändrade till servern, kontrollerar svarets signatur och läser VLAN:et. Vakten ersätter skalvakten; portarna stängs om `hostapd` eller vakten dör. Switchar utan de här inställningarna byggs som förut.

**MAC-adresser går att härma**, så MAC-inloggning är ett svagt skydd. Ge sådana enheter ett VLAN med få rättigheter.

Kommandoraden: `authentication port-control auto`, `dot1x pae authenticator`, `mab`, `authentication event no-response action authorize vlan N`, `authentication event fail action authorize vlan N`, `show authentication sessions [interface X]` och `show dot1x all`. Vem som är inne syns också när kabeln är markerad och i ögonblicksbilderna.

Gränser:

- Porten ska vara en accessport eller utan VLAN. Trunk, röst-VLAN och operatörsswitch (QinQ) går inte.
- VLAN från en RADIUS-server utanför ritningen används bara på switchar där någon port har MAC-inloggning, gäst- eller nekad-VLAN.
- Vägspårningen räknar med det VLAN ritningen pekar ut (konto, MAC-lista, gäst), inte med vad som händer i det byggda nätet.
- Bara IPv4-DHCP börjar om när porten öppnas.
- Inloggningarna skickas inte till loggservern eller SIEM.

Riktigt test i `tests/real_natatkomst.rs`.

## Katalogserver

Palettposten **Katalogserver** skapar en dator med en katalogserver (OpenLDAP, `slapd`) på port 389. Inspektorn har fälten **Bas-DN** (bara `dc`-led, tom = `dc=natlabb,dc=lab`), **Användare** (namn, fullständigt namn och lösenord, högst 20) och **Grupper** (högst 10, med medlemmarna ikryssade). I labbfilen:

```json
"services": [{
  "kind": "ldap",
  "engine": "slapd",
  "base_dn": "dc=skolan,dc=lab",
  "accounts": [{ "name": "anna", "full_name": "Anna Andersson", "password": "hemlig" }],
  "groups": [{ "name": "larare", "members": ["anna"] }]
}]
```

Användarna ligger som `uid=anna,ou=users,<bas-DN>` och grupperna som `cn=larare,ou=groups,<bas-DN>`. Från en annan dator i labbet:

```sh
ldapsearch -x -H ldap://10.0.0.10 -D uid=anna,ou=users,dc=skolan,dc=lab -W \
           -b dc=skolan,dc=lab "(objectClass=groupOfNames)"
```

Bara den som har loggat in får söka, och lösenorden kan aldrig läsas, bara användas för inloggning. De skrivs som saltade hashar. Katalogen byggs från labbfilen med `slapadd` vid varje start, så ändringar gjorda med `ldapadd` försvinner (det finns inget administratörskonto). Förbindelsen är okrypterad (ett labb, ingen TLS).

slapd körs i en egen mountnamnrymd där tjänstens filer ligger över `/var/lib/ldap`, så att Ubuntus AppArmor-profil för slapd gäller utan ändringar. En AI-assistent sätter fälten med `service_base_dn`, `service_accounts` och `service_groups`. Kräver paketen `slapd` och `ldap-utils`. Riktigt test i `tests/real_ldap.rs`.

## Active Directory (Samba)

Palettposten **Domänkontrollant** skapar en dator med en domänkontrollant (Samba AD DC): Kerberos, LDAP, SMB och DNS. Inspektorn har fälten **Domän** (t.ex. `labb.test`, inte `.local`), **NetBIOS-namn**, **Adminlösenord**, **Användare** (högst 30), **Grupper** (högst 15), **Organisationsenheter** (högst 10) och **Utdelningar**, visar de senaste inloggningarna ur loggen och har på medlemsdatorerna knappen **Prova inloggning** (biljett och gruppmedlemskap). Lösenorden måste uppfylla Windows-reglerna (minst 7 tecken, tre av fyra teckenslag, inte användarnamnet); tomt fält ger `Natlabb123!`. Mallen **ad** har en domänkontrollant, en filserver i domänen och två datorer där bara den ena användaren kommer åt utdelningen `prov`.

Så hänger det ihop:

- **DNS** är Sambas egen. Datorer i domänen (och filservern) ska ha domänkontrollantens adress som **namnserver**; ingen vidarebefordran från labbets DNS-server behövs. Okända namn skickas vidare till `service_forwarders` om sådana är satta. Filservern och datorerna får A-poster i domänen.
- **Datorer** (fältet *Med i domänen*) får en `krb5.conf` under `/run/natlabb/ad/<namn>/`. I datorns kommandorad: `export KRB5_CONFIG=/run/natlabb/ad/pc1/krb5.conf`, sedan `kinit anna` och `smbclient //fil1.labb.test/prov --use-kerberos=required`. Datorn får inget maskinkonto och ingen PAM-inloggning.
- **Filservern** (Samba, fältet *Domän*) går med i domänen med `net ads join` och kör winbind, så att utdelningar begränsas med domängrupper och domänanvändare. NFS kan inte gå med. Anslutningen görs om när tjänsten byggs om.
- Domänen skapas första gången (några sekunder upp till flera minuter på en långsam dator) och ligger i tjänstens katalog under `/var/lib/natlabb/data/`. Den skapas om bara när domännamnet, NetBIOS-namnet, datorns namn eller adress ändras; nya användare, grupper och enheter läggs in utan att domänen byggs om. Databasen ligger kvar när nätet rivs, töm den med `natlabb data clear`.
- Allt körs i egna mount-, pid- och nätnamnrymder: datorns `/etc/samba`, `/var/lib/samba`, `krb5.conf` och `nsswitch.conf` rörs inte, och tjänsten lyssnar bara i nodens nät. Lösenorden skickas aldrig som kommandoradsargument i klartext, syns inte i förhandsgranskningen och visas inte för AI-assistenten.

Begränsningar: en domän per dator, bara IPv4, inga grupprinciper, förtroenden eller flera domänkontrollanter, och ingen Windows-klient är provad. En AI-assistent sätter fälten med `service_engine sambaad`, `service_realm`, `service_netbios`, `service_admin_password`, `service_ous`, `service_ad_realm` och `ad_realm`. Kräver paketen `samba-ad-dc`, `winbind`, `libnss-winbind` och `krb5-user`. `libnss-winbind` lägger till `winbind` i datorns `/etc/nsswitch.conf` vid installationen; det går att ta bort, labbet har en egen. Riktigt test i `tests/real_ad.rs`.

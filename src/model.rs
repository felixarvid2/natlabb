//! Datamodellen: en topologi med noder (enheter) och länkar (kablar).
//!
//! Varje länk blir i kärnan antingen ett veth-par (två ändar) eller, när ena
//! sidan är en VM eller ett befintligt gränssnitt, ett enda gränssnitt (TAP
//! eller det befintliga kortet) som hamnar hos den andra sidan.
//!
//! Var ett gränssnitt hamnar:
//! - `Pc`, `Router`, `Host`: i nodens namnrymd, som heter som noden.
//! - `Switch`, `OvsSwitch`: i värdens egen namnrymd, som port på switchen.
//!   Namnet måste därför vara unikt på hela datorn (t.ex. `v-fil`).
//! - `Vm`, `External`: VM-/kortsidan har inget eget gränssnitt. Enhetens
//!   gränssnittsnamn (TAP-namnet eller det befintliga kortets namn) används,
//!   men placeringen och inställningarna (adresser, brygga, VLAN) tas från
//!   den andra ändens `Iface`.

use crate::bond::BondMode;
use crate::netem::Netem;
use serde::{Deserialize, Serialize};

pub type NodeId = u32;
pub type LinkId = u32;

/// Längsta tillåtna namn på ett gränssnitt i Linux (IFNAMSIZ - 1).
pub const MAX_IFNAME: usize = 15;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum NodeKind {
    /// En dator: en egen namnrymd.
    Pc,
    /// En router: en namnrymd med vidarebefordran påslagen.
    Router,
    /// En switch: en Linuxbrygga i värdens namnrymd.
    Switch,
    /// En switch i Open vSwitch, med VLAN på portarna.
    OvsSwitch,
    /// En värd (hypervisor): en namnrymd med en egen brygga (`br0`) och
    /// eventuella VXLAN-tunnlar, som `vard-a` i labb 02A.
    Host,
    /// En riktig virtuell maskin (QEMU, libvirt, VirtualBox ...) via ett
    /// TAP-gränssnitt.
    Vm,
    /// Ett gränssnitt som redan finns på datorn (nätverkskort, `virbr0`,
    /// `vnet3`, `vboxnet0` ...) och kopplas in i en switch.
    External,
    /// En virtuell maskin i Microsoft Azure som nås genom en tunnel
    /// (WireGuard med VXLAN inuti, se `crate::azure`). Som `Vm` har den ett
    /// enda gränssnitt (VXLAN-enheten) som hamnar hos den andra sidan.
    Azure,
    /// En virtuell maskin i Amazon EC2, kopplad på samma sätt som `Azure`
    /// (se `crate::aws`).
    Aws,
    /// En Docker- eller Podman-container. Containern startas med
    /// `--network none` (eller är en som redan finns), och dess namnrymd kopplas
    /// in med `ip netns attach`. Sedan byggs den som en `Pc`: veth-par,
    /// adresser, gateway och rutter. Se `crate::container`.
    Container,
}

impl NodeKind {
    pub const ALL: [NodeKind; 10] = [
        NodeKind::Pc,
        NodeKind::Router,
        NodeKind::Switch,
        NodeKind::OvsSwitch,
        NodeKind::Host,
        NodeKind::Vm,
        NodeKind::External,
        NodeKind::Azure,
        NodeKind::Aws,
        NodeKind::Container,
    ];

    /// Svenskt namn att visa i gränssnittet.
    pub fn label(self) -> &'static str {
        match self {
            NodeKind::Pc => "Dator",
            NodeKind::Router => "Router",
            NodeKind::Switch => "Switch (brygga)",
            NodeKind::OvsSwitch => "Switch (Open vSwitch)",
            NodeKind::Host => "Värd",
            NodeKind::Vm => "Virtuell maskin",
            NodeKind::External => "Befintligt gränssnitt",
            NodeKind::Azure => "Azure-VM",
            NodeKind::Aws => "AWS EC2",
            NodeKind::Container => "Container",
        }
    }

    /// Prefix för automatiska namn, t.ex. `pc1`, `sw2`.
    pub fn name_prefix(self) -> &'static str {
        match self {
            NodeKind::Pc => "pc",
            NodeKind::Router => "r",
            NodeKind::Switch => "br",
            NodeKind::OvsSwitch => "sw",
            NodeKind::Host => "vard",
            NodeKind::Vm => "vm",
            NodeKind::External => "ext",
            NodeKind::Azure => "az",
            NodeKind::Aws => "aws",
            NodeKind::Container => "ct",
        }
    }

    /// Har noden en egen nätverksnamnrymd?
    pub fn has_netns(self) -> bool {
        matches!(
            self,
            NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container
        )
    }

    /// Är noden en switch i värdens namnrymd?
    pub fn is_switch(self) -> bool {
        matches!(self, NodeKind::Switch | NodeKind::OvsSwitch)
    }

    /// Har noden bara ett gränssnitt, som hamnar hos den andra sidan?
    pub fn is_single_iface(self) -> bool {
        matches!(self, NodeKind::Vm | NodeKind::External) || self.is_cloud()
    }

    /// Är noden en maskin i ett moln, kopplad genom en tunnel?
    pub fn is_cloud(self) -> bool {
        matches!(self, NodeKind::Azure | NodeKind::Aws)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Topology {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub nodes: Vec<Node>,
    #[serde(default)]
    pub links: Vec<Link>,
    #[serde(default = "one")]
    pub next_id: u32,
    /// Andra datorer som labbet byggs på, se `crate::machines`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub machines: Vec<crate::machines::Machine>,
    /// Den här datorns adress mot de andra datorerna.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub local_address: String,
    /// Trafikgeneratorns strömmar, se `crate::trafik`.
    #[serde(default, skip_serializing_if = "crate::trafik::Traffic::is_empty")]
    pub traffic: crate::trafik::Traffic,
    /// Kubernetes-klustrens inställningar och appar, se `crate::k8s`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clusters: Vec<crate::k8s::Cluster>,
    /// SD-WAN-nätet, se `crate::sdwan`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdwan: Option<Box<crate::sdwan::Sdwan>>,
    /// Utredningen av SIEM:ets larm, se `crate::siem`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub siem_cases: Vec<crate::siem::Case>,
    /// Labbtesterna: det som ska gälla i labbet. Påverkar aldrig bygget, se `crate::labbtest`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tests: Vec<crate::labbtest::LabTest>,
    /// Bara under planeringen: datorn som en delplan gäller (`None` = alla).
    #[serde(skip)]
    pub here: Option<u32>,
}

fn one() -> u32 {
    1
}

impl Default for Topology {
    fn default() -> Self {
        Topology {
            name: String::new(),
            notes: String::new(),
            nodes: Vec::new(),
            links: Vec::new(),
            next_id: 1,
            machines: Vec::new(),
            local_address: String::new(),
            traffic: Default::default(),
            clusters: Vec::new(),
            sdwan: None,
            siem_cases: Vec::new(),
            tests: Vec::new(),
            here: None,
        }
    }
}

/// En förinställning för paletten (en "enhetstyp" ovanpå en vanlig nod).
///
/// Appliance styr bara namnet, ikonen och standardvärdena. Det som byggs är
/// alltid nodens `kind`, gränssnitt och `ns` (t.ex. `services`), så gamla
/// labbfiler och planen behöver aldrig känna till den.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum Appliance {
    /// Ingen förinställning: en vanlig enhet av sin typ.
    #[default]
    None,
    /// En dator med en webbserver (Nginx som standard).
    Webbserver,
    /// En dator med en DNS-server (Bind9 som standard).
    Dns,
    /// En dator med en lastbalanserare (HAProxy som standard).
    Lastbalanserare,
    /// En dator med en webbrandvägg (nginx med ModSecurity).
    Webbrandvagg,
    /// En dator med en databasserver (PostgreSQL).
    Databasserver,
    /// En dator med en proxyserver (Squid som standard).
    Proxyserver,
    /// En dator med en e-postserver (Postfix och Dovecot).
    Epostserver,
    /// En dator med en katalogserver (OpenLDAP).
    Katalogserver,
    /// En dator med en filserver (Samba).
    Filserver,
    /// En dator som domänkontrollant (Samba AD).
    Domankontrollant,
    /// En dator med en RADIUS-server (FreeRADIUS).
    Radiusserver,
    /// En dator med Nätlabbs TACACS+-server.
    Tacacsserver,
    /// En dator med en telefonväxel (Asterisk).
    Telefonvaxel,
    /// En IP-telefon (en namnrymd med SIP-klienten baresip).
    Iptelefon,
    /// En dator med en MQTT-mäklare (mosquitto).
    Mqttmaklare,
    /// En IoT-sensor.
    Sensor,
    /// Ett IoT-styrdon (lampa, fläkt, lås eller ventil).
    Styrdon,
    /// En router med vidarebefordran, källNAT och standardbrandvägg.
    Linuxrouter,
    /// En router med vidarebefordran, brandväggszoner och brandväggsregler.
    Brandvagg,
    /// En router med en VPN-tjänst (WireGuard eller OpenVPN).
    Vpn,
    /// En router med en IDS/IPS-tjänst (Suricata eller Snort).
    Ids,
    /// En dator som övervakar SNMP-agenter och larmar.
    Overvakning,
    /// En värd med en trådlös accesspunkt i sin brygga.
    Accesspunkt,
    /// En container med k3s: en nod i ett Kubernetes-kluster.
    Kubernetes,
    /// En dator med Prometheus, som samlar mätvärden.
    Prometheus,
    /// En container med Grafana.
    Grafana,
    /// En virtuell maskin med MikroTik RouterOS (CHR).
    Mikrotik,
    /// En virtuell maskin med OPNsense.
    Opnsense,
    /// En virtuell maskin med VyOS.
    Vyos,
}

impl Appliance {
    /// Förinställningarna som paletten visar (utöver enheternas egna typer).
    pub const ALL: [Appliance; 29] = [
        Appliance::Webbserver,
        Appliance::Dns,
        Appliance::Lastbalanserare,
        Appliance::Webbrandvagg,
        Appliance::Databasserver,
        Appliance::Proxyserver,
        Appliance::Epostserver,
        Appliance::Katalogserver,
        Appliance::Filserver,
        Appliance::Domankontrollant,
        Appliance::Radiusserver,
        Appliance::Tacacsserver,
        Appliance::Telefonvaxel,
        Appliance::Iptelefon,
        Appliance::Mqttmaklare,
        Appliance::Sensor,
        Appliance::Styrdon,
        Appliance::Linuxrouter,
        Appliance::Brandvagg,
        Appliance::Vpn,
        Appliance::Ids,
        Appliance::Overvakning,
        Appliance::Accesspunkt,
        Appliance::Kubernetes,
        Appliance::Prometheus,
        Appliance::Grafana,
        Appliance::Mikrotik,
        Appliance::Opnsense,
        Appliance::Vyos,
    ];

    /// Namnet i paletten och i inspektorn.
    pub fn label(self) -> &'static str {
        match self {
            Appliance::None => "Ingen",
            Appliance::Webbserver => "Webbserver",
            Appliance::Dns => "DNS-server",
            Appliance::Lastbalanserare => "Lastbalanserare",
            Appliance::Webbrandvagg => "Webbrandvägg",
            Appliance::Databasserver => "Databasserver",
            Appliance::Proxyserver => "Proxyserver",
            Appliance::Epostserver => "E-postserver",
            Appliance::Katalogserver => "Katalogserver",
            Appliance::Filserver => "Filserver",
            Appliance::Domankontrollant => "Domänkontrollant",
            Appliance::Radiusserver => "RADIUS-server",
            Appliance::Tacacsserver => "TACACS+-server",
            Appliance::Telefonvaxel => "Telefonväxel",
            Appliance::Iptelefon => "IP-telefon",
            Appliance::Mqttmaklare => "MQTT-mäklare",
            Appliance::Sensor => "Sensor",
            Appliance::Styrdon => "Styrdon",
            Appliance::Linuxrouter => "Linux-router",
            Appliance::Brandvagg => "Brandvägg",
            Appliance::Vpn => "VPN-gateway",
            Appliance::Ids => "IDS/IPS",
            Appliance::Overvakning => "Övervakning",
            Appliance::Accesspunkt => "Accesspunkt",
            Appliance::Kubernetes => "Kubernetes-nod",
            Appliance::Prometheus => "Prometheus",
            Appliance::Grafana => "Grafana",
            Appliance::Mikrotik => "MikroTik",
            Appliance::Opnsense => "OPNsense",
            Appliance::Vyos => "VyOS",
        }
    }

    /// Kort undertext och förklaring till paletten.
    pub fn help(self) -> (&'static str, &'static str) {
        match self {
            Appliance::None => ("", ""),
            Appliance::Webbserver => (
                "dator med webbsida",
                "En dator med en webbserver (Nginx eller Apache) som svarar på en egen port. \
                 Koppla den till en switch och öppna sidan med curl eller en webbläsare",
            ),
            Appliance::Dns => (
                "dator med namnserver",
                "En dator med en DNS-server (Bind9 eller dnsmasq) som svarar för zoner och \
                 vidarebefordrar resten. Koppla den till en switch och fråga den med dig",
            ),
            Appliance::Lastbalanserare => (
                "dator som delar trafiken",
                "En dator med en lastbalanserare (HAProxy eller Nginx) som delar trafiken mellan \
                 webbservrarna i labbet. Välj backends i egenskapspanelen",
            ),
            Appliance::Webbrandvagg => (
                "dator som skyddar webben",
                "En dator med en webbrandvägg (nginx med ModSecurity) framför webbservrarna i labbet. \
                 Välj servrarna i egenskapspanelen och prova med fönstret Webbrandvägg",
            ),
            Appliance::Databasserver => (
                "dator med databas",
                "En dator med en databasserver (PostgreSQL) som svarar på SQL-frågor. Koppla den \
                 till en switch, ange databas, användare och lösenord och fråga den med psql",
            ),
            Appliance::Proxyserver => (
                "dator som förmedlar trafik",
                "En dator med en proxyserver (Squid eller Tinyproxy) som andra datorer hämtar sidor \
                 genom. Koppla den till en switch och ange nät och blockerade domäner",
            ),
            Appliance::Epostserver => (
                "dator med e-post",
                "En dator med en e-postserver (Postfix för SMTP och Dovecot för IMAP). Ange domänen \
                 och brevlådorna i panelen, och lägg en MX-post för domänen i labbets DNS-server",
            ),
            Appliance::Katalogserver => (
                "dator med katalog",
                "En dator med en katalogserver (OpenLDAP) med användare och grupper. Ange bas-DN och \
                 konton i panelen, och logga in och sök med ldapsearch från en annan dator",
            ),
            Appliance::Filserver => (
                "dator med filserver",
                "En dator med en filserver (Samba) med utdelningar och användare. Kom åt filerna med \
                 smbclient från en annan dator; NFS går att välja som motor i panelen",
            ),
            Appliance::Domankontrollant => (
                "Active Directory",
                "En dator med en domänkontrollant (Samba AD) med användare, grupper och egen DNS. \
                 Ge den en fast adress, sätt den som namnserver på datorerna och ange domänen på dem",
            ),
            Appliance::Radiusserver => (
                "dator med RADIUS",
                "En dator med en RADIUS-server (FreeRADIUS) för 802.1X på switchportar. Ange användare \
                 och delad hemlighet i panelen, och slå på 802.1X på switchen",
            ),
            Appliance::Tacacsserver => (
                "dator med TACACS+",
                "En dator med Nätlabbs TACACS+-server för inloggning på routrar och switchar, med \
                 grupper och regler för vilka kommandon de får köra",
            ),
            Appliance::Telefonvaxel => (
                "dator med telefonväxel",
                "En dator med en telefonväxel (Asterisk) som IP-telefonerna registrerar sig hos och \
                 ringer genom. Ge den en fast adress",
            ),
            Appliance::Iptelefon => (
                "IP-telefon",
                "En IP-telefon (SIP-klienten baresip). Ange nummer och lösenord i panelen och koppla \
                 den till en switch; en dator kan kopplas in bakom telefonen",
            ),
            Appliance::Mqttmaklare => (
                "tar emot och skickar MQTT",
                "En dator med mäklaren mosquitto. Sensorer och styrdon ansluter till den, användarna och \
                 deras ACL ställs i panelen, och regler skickar kommandon när ett värde passerar en gräns",
            ),
            Appliance::Sensor => (
                "mäter och rapporterar",
                "En sensor (temperatur, luftfuktighet, rörelse eller effekt) som publicerar påhittade värden \
                 till en MQTT-mäklare",
            ),
            Appliance::Styrdon => (
                "lyder kommandon",
                "Ett styrdon (lampa, fläkt, lås eller ventil) som prenumererar på kommandon och meddelar \
                 sitt läge",
            ),
            Appliance::Linuxrouter => (
                "router med NAT och brandvägg",
                "En router med vidarebefordran, källNAT (masquerade) ut genom WAN-gränssnittet och en \
                 standardbrandvägg. Välj WAN och portvidarebefordran i panelen",
            ),
            Appliance::Brandvagg => (
                "router med zoner och regler",
                "En router med vidarebefordran och en brandvägg med zoner och regler. Koppla kablarna \
                 till var sitt gränssnitt och ändra zonerna och reglerna i panelen",
            ),
            Appliance::Vpn => (
                "router med VPN-tunnel",
                "En router med en VPN-tjänst (WireGuard eller OpenVPN) som knyter ihop labbet med \
                 ett annat kontor eller en enskild dator. Koppla den till en annan VPN-gateway och \
                 ange tunneladressen, näten och motorn i panelen",
            ),
            Appliance::Overvakning => (
                "dator som larmar",
                "En dator som frågar SNMP-agenterna i labbet och larmar när en enhet slutar svara eller \
                 en länk går ner. Ange målens adresser i panelen och lägg till SNMP-agent på målen",
            ),
            Appliance::Accesspunkt => (
                "trådlöst nät",
                "En accesspunkt som kopplar datorer trådlöst till kabelnätet, med WPA2, WPA3 eller öppet \
                 nät. Dra en kabel till en switch och en länk från varje trådlös dator",
            ),
            Appliance::Kubernetes => (
                "container med k3s",
                "En nod i ett Kubernetes-kluster (k3s) i Docker eller Podman. Den första noden blir \
                 server, resten agenter. Koppla noderna till en switch och ge dem adresser och gateway. \
                 Noden kör med full tillgång till datorn",
            ),
            Appliance::Prometheus => (
                "dator som mäter",
                "En dator med Prometheus, som hämtar mätvärden från enheterna med Mätvärden påslaget \
                 och larmar när något är fel. Koppla den till nätet och öppna fönstret Mätvärden",
            ),
            Appliance::Mikrotik => (
                "riktig RouterOS i en VM",
                "MikroTik RouterOS (CHR) i en virtuell maskin med en port per kabel. Hämta \
                 avbilden i egenskapspanelen och tryck på Starta VM. Kräver QEMU",
            ),
            Appliance::Opnsense => (
                "riktig brandvägg i en VM",
                "OPNsense i en virtuell maskin: första kabeln är LAN, den andra WAN. Hämta \
                 avbilden i egenskapspanelen. Kräver QEMU och minst 2 GB minne",
            ),
            Appliance::Vyos => (
                "riktig VyOS i en VM",
                "VyOS i en virtuell maskin. Du pekar ut en egen VyOS-avbild i egenskapspanelen. \
                 Kräver QEMU",
            ),
            Appliance::Grafana => (
                "paneler över nätet",
                "Grafana i Docker eller Podman med två färdiga paneler. Koppla den till nätet, ge den en \
                 adress och tryck på Öppna Grafana när nätet är byggt",
            ),
            Appliance::Ids => (
                "router som larmar och stoppar",
                "En router med en IDS/IPS-tjänst (Suricata eller Snort). I IDS-läge lyssnar den på ett \
                 gränssnitt och skriver larm när trafiken matchar en regel; i IPS-läge sitter den \
                 inline och stoppar trafik som matchar en droppregel. Läge och regler ändras i panelen",
            ),
        }
    }

    /// Enhetstypen förinställningen skapar.
    pub fn node_kind(self) -> NodeKind {
        match self {
            Appliance::None
            | Appliance::Webbserver
            | Appliance::Dns
            | Appliance::Lastbalanserare
            | Appliance::Webbrandvagg
            | Appliance::Databasserver
            | Appliance::Proxyserver
            | Appliance::Overvakning
            | Appliance::Prometheus
            | Appliance::Epostserver
            | Appliance::Katalogserver
            | Appliance::Filserver
            | Appliance::Domankontrollant
            | Appliance::Radiusserver
            | Appliance::Tacacsserver
            | Appliance::Telefonvaxel
            | Appliance::Iptelefon
            | Appliance::Mqttmaklare
            | Appliance::Sensor
            | Appliance::Styrdon => NodeKind::Pc,
            Appliance::Linuxrouter | Appliance::Brandvagg | Appliance::Vpn | Appliance::Ids => {
                NodeKind::Router
            }
            Appliance::Accesspunkt => NodeKind::Host,
            Appliance::Kubernetes | Appliance::Grafana => NodeKind::Container,
            Appliance::Mikrotik | Appliance::Opnsense | Appliance::Vyos => NodeKind::Vm,
        }
    }

    pub fn is_none(&self) -> bool {
        *self == Appliance::None
    }

    /// Sätter förinställningens standardvärden på noden (inte dess typ).
    pub fn configure(self, n: &mut Node) {
        match self {
            Appliance::None => {}
            Appliance::Accesspunkt => n.ns.ap = Some(crate::wifi::ApConfig::default()),
            Appliance::Iptelefon => n.ns.phone = Some(crate::voip::PhoneConfig::default()),
            Appliance::Sensor => n.ns.iot = Some(crate::iot::IotConfig::default()),
            Appliance::Styrdon => {
                n.ns.iot = Some(crate::iot::IotConfig {
                    kind: crate::iot::IotKind::Lampa,
                    ..Default::default()
                });
            }
            Appliance::Mqttmaklare => n.ns.services.push(Service {
                kind: ServiceKind::Mqtt,
                engine: ServiceEngine::Mosquitto,
                https: true,
                ..Service::default()
            }),
            Appliance::Telefonvaxel => n.ns.services.push(Service {
                kind: ServiceKind::Pbx,
                engine: ServiceEngine::Asterisk,
                ..Service::default()
            }),
            Appliance::Kubernetes => {
                n.container.image = crate::k8s::VERSIONS[0].k3s.into();
                n.container.k8s = Some(crate::k8s::K8sNode::default());
            }
            Appliance::Mikrotik => crate::vmsys::set_system(n, Some(NetSystem::Mikrotik)),
            Appliance::Opnsense => crate::vmsys::set_system(n, Some(NetSystem::Opnsense)),
            Appliance::Vyos => crate::vmsys::set_system(n, Some(NetSystem::Vyos)),
            Appliance::Grafana => {
                n.container.image = crate::matvarden::grafana::IMAGE.into();
                n.container.grafana = true;
                if !crate::matvarden::grafana::engine_ok(Engine::Docker)
                    && crate::matvarden::grafana::engine_ok(Engine::Podman)
                {
                    n.container.engine = Engine::Podman;
                }
            }
            Appliance::Prometheus => n.ns.services.push(Service {
                kind: ServiceKind::Prometheus,
                engine: ServiceEngine::Prometheus,
                ..Service::default()
            }),
            Appliance::Webbserver => n.ns.services.push(Service {
                kind: ServiceKind::Web,
                engine: ServiceEngine::Nginx,
                ..Service::default()
            }),
            Appliance::Dns => n.ns.services.push(Service {
                kind: ServiceKind::Dns,
                engine: ServiceEngine::Bind9,
                ..Service::default()
            }),
            Appliance::Webbrandvagg => n.ns.services.push(Service {
                kind: ServiceKind::Waf,
                engine: ServiceEngine::Nginx,
                waf: Some(Default::default()),
                ..Service::default()
            }),
            Appliance::Lastbalanserare => n.ns.services.push(Service {
                kind: ServiceKind::Balancer,
                engine: ServiceEngine::Haproxy,
                ..Service::default()
            }),
            Appliance::Databasserver => n.ns.services.push(Service {
                kind: ServiceKind::Database,
                engine: ServiceEngine::Postgres,
                database: "natlabb".into(),
                db_user: "natlabb".into(),
                db_password: "natlabb".into(),
                ..Service::default()
            }),
            Appliance::Proxyserver => n.ns.services.push(Service {
                kind: ServiceKind::Proxy,
                engine: ServiceEngine::Squid,
                ..Service::default()
            }),
            Appliance::Overvakning => n.ns.services.push(Service {
                kind: ServiceKind::Monitor,
                engine: ServiceEngine::Netsnmp,
                ..Service::default()
            }),
            Appliance::Epostserver => n.ns.services.push(Service {
                kind: ServiceKind::Mail,
                engine: ServiceEngine::Postfix,
                data_id: crate::svcdata::new_id(),
                mail_domain: "natlabb.lab".into(),
                accounts: vec![Account {
                    name: "anna".into(),
                    password: "natlabb".into(),
                    ..Account::default()
                }],
                ..Service::default()
            }),
            Appliance::Katalogserver => n.ns.services.push(Service {
                kind: ServiceKind::Ldap,
                engine: ServiceEngine::Slapd,
                base_dn: crate::ldap::DEFAULT_BASE_DN.into(),
                accounts: vec![Account {
                    name: "anna".into(),
                    full_name: "Anna Andersson".into(),
                    password: "natlabb".into(),
                    vlan: None,
                    level: None,
                }],
                groups: vec![LdapGroup {
                    name: "personal".into(),
                    members: vec!["anna".into()],
                }],
                ..Service::default()
            }),
            Appliance::Filserver => n.ns.services.push(Service {
                kind: ServiceKind::Fileserver,
                engine: ServiceEngine::Samba,
                data_id: crate::svcdata::new_id(),
                accounts: vec![Account {
                    name: "anna".into(),
                    full_name: String::new(),
                    password: "natlabb".into(),
                    vlan: None,
                    level: None,
                }],
                shares: vec![Share {
                    name: "delad".into(),
                    read_only: false,
                    users: vec!["anna".into()],
                }],
                ..Service::default()
            }),
            Appliance::Domankontrollant => n.ns.services.push(crate::ad::new_service()),
            Appliance::Tacacsserver => n.ns.services.push(Service {
                kind: ServiceKind::Tacacs,
                engine: ServiceEngine::Tacacs,
                tacacs: crate::aaa::TacacsConfig {
                    key: "natlabb".into(),
                    users: vec![crate::aaa::TacacsUser {
                        name: "admin".into(),
                        password: "natlabb".into(),
                        group: "admin".into(),
                    }],
                    groups: vec![crate::aaa::TacacsGroup {
                        name: "admin".into(),
                        privilege: 15,
                        commands: Vec::new(),
                    }],
                },
                ..Service::default()
            }),
            Appliance::Radiusserver => n.ns.services.push(Service {
                kind: ServiceKind::Radius,
                engine: ServiceEngine::Freeradius,
                accounts: vec![Account {
                    name: "anna".into(),
                    full_name: String::new(),
                    password: "natlabb".into(),
                    vlan: None,
                    level: None,
                }],
                ..Service::default()
            }),
            // LAN på eth0 och WAN på eth1, som i academy-labbet om NAT.
            Appliance::Linuxrouter => {
                n.ns.forwarding = true;
                n.ns.nat_iface = "eth1".into();
                n.ns.firewall = true;
            }
            // En VPN-gateway routar mellan labbet och tunneln.
            Appliance::Vpn => {
                n.ns.forwarding = true;
                n.ns.services.push(Service {
                    kind: ServiceKind::Vpn,
                    engine: ServiceEngine::Wireguard,
                    ..Service::default()
                });
            }
            // En IDS/IPS routar trafiken mellan sina kablar och lyssnar på eth0.
            Appliance::Ids => {
                n.ns.forwarding = true;
                n.ns.services.push(Service {
                    kind: ServiceKind::Ids,
                    engine: ServiceEngine::Suricata,
                    ids_rules: crate::ids::default_rules(),
                    ..Service::default()
                });
            }
            // LAN på eth0 och WAN på eth1, som en enkel brandvägg med två zoner.
            Appliance::Brandvagg => {
                n.ns.forwarding = true;
                n.ns.firewall_zones = vec![
                    FirewallZone {
                        name: "inside".into(),
                        ifaces: vec!["eth0".into()],
                        policy: FirewallAction::Allow,
                    },
                    FirewallZone {
                        name: "outside".into(),
                        ifaces: vec!["eth1".into()],
                        policy: FirewallAction::Deny,
                    },
                ];
                n.ns.firewall_rules = vec![
                    // Allt inifrån får gå ut, och allt utifrån loggas och nekas.
                    FirewallRule {
                        in_zone: "inside".into(),
                        out_zone: "outside".into(),
                        action: FirewallAction::Allow,
                        ..FirewallRule::default()
                    },
                    FirewallRule {
                        in_zone: "outside".into(),
                        out_zone: "inside".into(),
                        action: FirewallAction::Deny,
                        log: true,
                        ..FirewallRule::default()
                    },
                ];
            }
        }
    }
}

/// Slag av tjänst som körs i en nods namnrymd.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum ServiceKind {
    /// En webbserver med Nginx eller Apache.
    #[default]
    Web,
    /// En DNS-server med Bind9 eller dnsmasq.
    Dns,
    /// En lastbalanserare med HAProxy eller Nginx.
    Balancer,
    /// En databasserver med PostgreSQL.
    Database,
    /// En proxyserver med Squid eller Tinyproxy.
    Proxy,
    /// En VPN-gateway med WireGuard, OpenVPN eller IPsec.
    Vpn,
    /// Ett intrångsdetekterings- och skyddssystem med Suricata eller Snort.
    Ids,
    /// En tidsserver (NTP) med chrony.
    Ntp,
    /// En loggserver (syslog) med rsyslog.
    Syslog,
    /// En SNMP-agent (snmpd).
    Snmp,
    /// En övervakare som frågar SNMP-agenter.
    Monitor,
    /// En e-postserver: Postfix (SMTP) och Dovecot (IMAP).
    Mail,
    /// En katalogserver med OpenLDAP.
    Ldap,
    /// En filserver med Samba (SMB) eller NFS-Ganesha (NFS).
    Fileserver,
    /// En RADIUS-server (FreeRADIUS) för 802.1X.
    Radius,
    /// En flödesinsamlare för NetFlow, IPFIX och sFlow (se `crate::flode`).
    FlowCollector,
    /// En telefonväxel (Asterisk) för IP-telefonerna.
    Pbx,
    /// En RPKI-server (stayrtr) som routrarna frågar om BGP-rutternas ursprung.
    Rpki,
    /// En åtkomstgateway för zero trust (nginx, se `crate::zerotrust`).
    AccessGateway,
    /// Samlad logganalys med regler och larm (se `crate::siem`).
    Siem,
    /// Prometheus, som samlar mätvärden (se `crate::matvarden`).
    Prometheus,
    /// En MQTT-mäklare (mosquitto) för IoT-enheterna.
    Mqtt,
    /// Nätlabbs TACACS+-server (se `crate::aaa`).
    Tacacs,
    /// En webbrandvägg (nginx med ModSecurity, se `crate::waf`).
    Waf,
    /// En domänkontrollant med Samba (se `crate::ad`).
    DomainController,
}

impl ServiceKind {
    pub const ALL: [ServiceKind; 25] = [
        ServiceKind::Web,
        ServiceKind::Dns,
        ServiceKind::Balancer,
        ServiceKind::Database,
        ServiceKind::Proxy,
        ServiceKind::Vpn,
        ServiceKind::Ids,
        ServiceKind::Ntp,
        ServiceKind::Syslog,
        ServiceKind::Snmp,
        ServiceKind::Monitor,
        ServiceKind::Mail,
        ServiceKind::Ldap,
        ServiceKind::Fileserver,
        ServiceKind::Radius,
        ServiceKind::FlowCollector,
        ServiceKind::Pbx,
        ServiceKind::Rpki,
        ServiceKind::AccessGateway,
        ServiceKind::Siem,
        ServiceKind::Prometheus,
        ServiceKind::Mqtt,
        ServiceKind::Tacacs,
        ServiceKind::Waf,
        ServiceKind::DomainController,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ServiceKind::Web => "webbservern",
            ServiceKind::Dns => "DNS-servern",
            ServiceKind::Balancer => "lastbalanseraren",
            ServiceKind::Database => "databasservern",
            ServiceKind::Proxy => "proxyservern",
            ServiceKind::Vpn => "VPN-gatewayn",
            ServiceKind::Ids => "IDS/IPS-tjänsten",
            ServiceKind::Ntp => "tidsservern",
            ServiceKind::Syslog => "loggservern",
            ServiceKind::Snmp => "SNMP-agenten",
            ServiceKind::Monitor => "övervakningen",
            ServiceKind::Mail => "e-postservern",
            ServiceKind::Ldap => "katalogservern",
            ServiceKind::Fileserver => "filservern",
            ServiceKind::Radius => "RADIUS-servern",
            ServiceKind::FlowCollector => "flödesinsamlaren",
            ServiceKind::Pbx => "telefonväxeln",
            ServiceKind::Rpki => "RPKI-servern",
            ServiceKind::AccessGateway => "åtkomstgatewayen",
            ServiceKind::Siem => "SIEM",
            ServiceKind::Prometheus => "Prometheus-servern",
            ServiceKind::Mqtt => "MQTT-mäklaren",
            ServiceKind::Tacacs => "TACACS+-servern",
            ServiceKind::Waf => "webbrandväggen",
            ServiceKind::DomainController => "domänkontrollanten",
        }
    }

    /// Tjänstens standardport när `Service::port` är 0. WireGuard är
    /// standardmotorn för en VPN-gateway och lyssnar på 51820.
    pub fn port(self) -> u16 {
        match self {
            ServiceKind::Web | ServiceKind::Balancer | ServiceKind::Waf => 80,
            ServiceKind::Dns => 53,
            ServiceKind::Database => 5432,
            ServiceKind::Proxy => 3128,
            ServiceKind::Vpn => 51820,
            // IDS/IPS lyssnar inte på någon port.
            ServiceKind::Ids => 0,
            ServiceKind::Ntp => 123,
            ServiceKind::Syslog => 514,
            ServiceKind::Snmp => 161,
            // Övervakaren lyssnar inte på någon port.
            ServiceKind::Monitor => 0,
            ServiceKind::Mail => 25,
            ServiceKind::Ldap => 389,
            ServiceKind::Fileserver => 445,
            ServiceKind::Radius => 1812,
            ServiceKind::FlowCollector => crate::flode::NETFLOW_PORT,
            ServiceKind::Pbx => 5060,
            ServiceKind::Rpki => crate::rpki::DEFAULT_PORT,
            ServiceKind::AccessGateway => crate::zerotrust::PORT,
            ServiceKind::Siem => crate::syslog::PORT,
            ServiceKind::Prometheus => crate::matvarden::PROMETHEUS_PORT,
            ServiceKind::Mqtt => crate::iot::PORT,
            ServiceKind::Tacacs => 49,
            ServiceKind::DomainController => 88,
        }
    }
}

/// Version av NetFlow-exporten.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum FlowVersion {
    #[default]
    V9,
    Ipfix,
}

impl FlowVersion {
    pub const ALL: [FlowVersion; 2] = [FlowVersion::V9, FlowVersion::Ipfix];

    pub fn label(self) -> &'static str {
        match self {
            FlowVersion::V9 => "NetFlow v9",
            FlowVersion::Ipfix => "IPFIX",
        }
    }

    /// Versionsnumret i paketen.
    pub fn number(self) -> u16 {
        match self {
            FlowVersion::V9 => 9,
            FlowVersion::Ipfix => 10,
        }
    }
}

fn flow_active_default() -> u16 {
    10
}

fn flow_inactive_default() -> u16 {
    5
}

fn flow_sampling_default() -> u16 {
    1
}

/// Flödesexport från en router, värd eller switch till en insamlare (se `crate::flode`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FlowExport {
    /// Noden med flödesinsamlaren.
    pub collector: NodeId,
    /// Insamlarens adress. Tom = väljs ur nodens adresser.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub address: String,
    /// NetFlow-versionen (routrar och Linuxbryggor; Open vSwitch skickar alltid sFlow).
    #[serde(default)]
    pub version: FlowVersion,
    /// Ett pågående flöde skickas så här ofta (sekunder).
    #[serde(default = "flow_active_default")]
    pub active_secs: u16,
    /// Ett tyst flöde skickas efter så här lång tid (sekunder).
    #[serde(default = "flow_inactive_default")]
    pub inactive_secs: u16,
    /// Gränssnitten som mäts (inkommande trafik). Tomt = alla med kabel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    /// VRF:en som insamlaren nås genom. Tom = den vanliga tabellen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vrf: String,
    /// Open vSwitch: var N:te paket räknas (sFlow).
    #[serde(default = "flow_sampling_default")]
    pub sampling: u16,
}

impl FlowExport {
    pub fn new(collector: NodeId) -> FlowExport {
        FlowExport {
            collector,
            address: String::new(),
            version: FlowVersion::V9,
            active_secs: flow_active_default(),
            inactive_secs: flow_inactive_default(),
            interfaces: Vec::new(),
            vrf: String::new(),
            sampling: flow_sampling_default(),
        }
    }
}

/// Motorn en tjänst körs med (värdens eget program, inuti nodens namnrymd).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum ServiceEngine {
    #[default]
    Nginx,
    Apache,
    Bind9,
    Dnsmasq,
    /// Lastbalanseraren HAProxy.
    Haproxy,
    /// Databasservern PostgreSQL.
    Postgres,
    /// Proxyservern Squid.
    Squid,
    /// Proxyservern Tinyproxy.
    Tinyproxy,
    /// VPN-gatewayn WireGuard (kärnans tunnel, med `wg`).
    Wireguard,
    /// VPN-gatewayn OpenVPN.
    Openvpn,
    /// IPsec med strongSwan (`charon` och `swanctl`, IKEv2).
    Strongswan,
    /// IDS/IPS-tjänsten Suricata.
    Suricata,
    /// IDS/IPS-tjänsten Snort.
    Snort,
    /// Tidsservern chrony (`chronyd`).
    Chrony,
    /// Loggservern rsyslog (`rsyslogd`).
    Rsyslog,
    /// SNMP-agenten `snmpd`.
    Snmpd,
    /// Net-SNMP:s frågeverktyg (`snmpget` och `snmpwalk`).
    Netsnmp,
    /// E-postservern Postfix (med Dovecot för IMAP).
    Postfix,
    /// Katalogservern OpenLDAP.
    Slapd,
    /// Filservern Samba (SMB).
    Samba,
    /// Filservern NFS-Ganesha (NFS version 4).
    Ganesha,
    /// RADIUS-servern FreeRADIUS.
    Freeradius,
    /// Nätlabbs egen flödesinsamlare.
    Flowcollector,
    /// Telefonväxeln Asterisk (`chan_pjsip`).
    Asterisk,
    /// RPKI-servern StayRTR.
    Stayrtr,
    /// Nätlabbs egen SIEM-insamlare.
    Siem,
    /// Prometheus.
    Prometheus,
    /// MQTT-mäklaren mosquitto.
    Mosquitto,
    /// Nätlabbs egen TACACS+-server.
    Tacacs,
    /// Samba som domänkontrollant (`samba`).
    SambaAd,
}

impl ServiceEngine {
    pub const ALL: [ServiceEngine; 30] = [
        ServiceEngine::Nginx,
        ServiceEngine::Apache,
        ServiceEngine::Bind9,
        ServiceEngine::Dnsmasq,
        ServiceEngine::Haproxy,
        ServiceEngine::Postgres,
        ServiceEngine::Squid,
        ServiceEngine::Tinyproxy,
        ServiceEngine::Wireguard,
        ServiceEngine::Openvpn,
        ServiceEngine::Strongswan,
        ServiceEngine::Suricata,
        ServiceEngine::Snort,
        ServiceEngine::Chrony,
        ServiceEngine::Rsyslog,
        ServiceEngine::Snmpd,
        ServiceEngine::Netsnmp,
        ServiceEngine::Postfix,
        ServiceEngine::Slapd,
        ServiceEngine::Samba,
        ServiceEngine::Ganesha,
        ServiceEngine::Freeradius,
        ServiceEngine::Flowcollector,
        ServiceEngine::Asterisk,
        ServiceEngine::Stayrtr,
        ServiceEngine::Siem,
        ServiceEngine::Prometheus,
        ServiceEngine::Mosquitto,
        ServiceEngine::Tacacs,
        ServiceEngine::SambaAd,
    ];

    /// Programmet som startas (`nginx`, `apache2`, `named`, `dnsmasq`, `haproxy`,
    /// `postgres`, `squid` eller `tinyproxy`).
    pub fn program(self) -> &'static str {
        match self {
            ServiceEngine::Nginx => "nginx",
            ServiceEngine::Apache => "apache2",
            ServiceEngine::Bind9 => "named",
            ServiceEngine::Dnsmasq => "dnsmasq",
            ServiceEngine::Haproxy => "haproxy",
            ServiceEngine::Postgres => "postgres",
            ServiceEngine::Squid => "squid",
            ServiceEngine::Tinyproxy => "tinyproxy",
            ServiceEngine::Wireguard => "wg",
            ServiceEngine::Openvpn => "openvpn",
            ServiceEngine::Strongswan => "swanctl",
            ServiceEngine::Suricata => "suricata",
            ServiceEngine::Snort => "snort",
            ServiceEngine::Chrony => "chronyd",
            ServiceEngine::Rsyslog => "rsyslogd",
            ServiceEngine::Snmpd => "snmpd",
            ServiceEngine::Netsnmp => "snmpget",
            ServiceEngine::Postfix => "postfix",
            ServiceEngine::Slapd => "slapd",
            ServiceEngine::Samba => "smbd",
            ServiceEngine::Ganesha => "ganesha.nfsd",
            ServiceEngine::Freeradius => "freeradius",
            ServiceEngine::Asterisk => "asterisk",
            ServiceEngine::Stayrtr => "stayrtr",
            ServiceEngine::Flowcollector | ServiceEngine::Siem | ServiceEngine::Tacacs => "natlabb",
            ServiceEngine::Prometheus => "prometheus",
            ServiceEngine::Mosquitto => "mosquitto",
            ServiceEngine::SambaAd => "samba",
        }
    }

    /// Paketet som programmet ligger i.
    pub fn package(self) -> &'static str {
        match self {
            ServiceEngine::Nginx => "nginx",
            ServiceEngine::Apache => "apache2",
            ServiceEngine::Bind9 => "bind9",
            ServiceEngine::Dnsmasq => "dnsmasq",
            ServiceEngine::Haproxy => "haproxy",
            ServiceEngine::Postgres => "postgresql",
            ServiceEngine::Squid => "squid",
            ServiceEngine::Tinyproxy => "tinyproxy",
            ServiceEngine::Wireguard => "wireguard-tools",
            ServiceEngine::Openvpn => "openvpn",
            ServiceEngine::Strongswan => "strongswan-swanctl",
            ServiceEngine::Suricata => "suricata",
            ServiceEngine::Snort => "snort",
            ServiceEngine::Chrony => "chrony",
            ServiceEngine::Rsyslog => "rsyslog",
            ServiceEngine::Snmpd => "snmpd",
            ServiceEngine::Netsnmp => "snmp",
            ServiceEngine::Postfix => "postfix dovecot-imapd",
            ServiceEngine::Slapd => "slapd",
            ServiceEngine::Samba => "samba",
            ServiceEngine::Ganesha => "nfs-ganesha nfs-ganesha-vfs",
            ServiceEngine::Freeradius => "freeradius",
            ServiceEngine::Asterisk => "asterisk",
            ServiceEngine::Stayrtr => "stayrtr",
            ServiceEngine::Flowcollector | ServiceEngine::Siem | ServiceEngine::Tacacs => "natlabb",
            ServiceEngine::Prometheus => "prometheus",
            ServiceEngine::Mosquitto => "mosquitto",
            ServiceEngine::SambaAd => "samba-ad-dc winbind krb5-user",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ServiceEngine::Nginx => "Nginx",
            ServiceEngine::Apache => "Apache",
            ServiceEngine::Bind9 => "Bind9",
            ServiceEngine::Dnsmasq => "Dnsmasq",
            ServiceEngine::Haproxy => "HAProxy",
            ServiceEngine::Postgres => "PostgreSQL",
            ServiceEngine::Squid => "Squid",
            ServiceEngine::Tinyproxy => "Tinyproxy",
            ServiceEngine::Wireguard => "WireGuard",
            ServiceEngine::Openvpn => "OpenVPN",
            ServiceEngine::Strongswan => "IPsec (strongSwan)",
            ServiceEngine::Suricata => "Suricata",
            ServiceEngine::Snort => "Snort",
            ServiceEngine::Chrony => "chrony",
            ServiceEngine::Rsyslog => "rsyslog",
            ServiceEngine::Snmpd => "snmpd",
            ServiceEngine::Netsnmp => "Net-SNMP",
            ServiceEngine::Postfix => "Postfix och Dovecot",
            ServiceEngine::Slapd => "OpenLDAP",
            ServiceEngine::Samba => "Samba (SMB)",
            ServiceEngine::Ganesha => "NFS-Ganesha (NFS)",
            ServiceEngine::Freeradius => "FreeRADIUS",
            ServiceEngine::Asterisk => "Asterisk",
            ServiceEngine::Stayrtr => "StayRTR",
            ServiceEngine::Flowcollector | ServiceEngine::Siem | ServiceEngine::Tacacs => "natlabb",
            ServiceEngine::Prometheus => "Prometheus",
            ServiceEngine::Mosquitto => "Mosquitto",
            ServiceEngine::SambaAd => "Samba AD",
        }
    }

    /// Motorns standardport (WireGuard 51820, OpenVPN 1194, annars
    /// tjänsteslagets). Används när `Service::port` är 0.
    pub fn port(self) -> u16 {
        match self {
            ServiceEngine::Wireguard => 51820,
            ServiceEngine::Openvpn => 1194,
            ServiceEngine::Strongswan => 500,
            ServiceEngine::Ganesha => 2049,
            _ => self.kind().port(),
        }
    }

    /// Slaget av tjänst motorn i första hand är.
    pub fn kind(self) -> ServiceKind {
        match self {
            ServiceEngine::Nginx | ServiceEngine::Apache => ServiceKind::Web,
            ServiceEngine::Bind9 | ServiceEngine::Dnsmasq => ServiceKind::Dns,
            ServiceEngine::Haproxy => ServiceKind::Balancer,
            ServiceEngine::Postgres => ServiceKind::Database,
            ServiceEngine::Squid | ServiceEngine::Tinyproxy => ServiceKind::Proxy,
            ServiceEngine::Wireguard | ServiceEngine::Openvpn | ServiceEngine::Strongswan => ServiceKind::Vpn,
            ServiceEngine::Suricata | ServiceEngine::Snort => ServiceKind::Ids,
            ServiceEngine::Chrony => ServiceKind::Ntp,
            ServiceEngine::Rsyslog => ServiceKind::Syslog,
            ServiceEngine::Snmpd => ServiceKind::Snmp,
            ServiceEngine::Netsnmp => ServiceKind::Monitor,
            ServiceEngine::Postfix => ServiceKind::Mail,
            ServiceEngine::Slapd => ServiceKind::Ldap,
            ServiceEngine::Samba | ServiceEngine::Ganesha => ServiceKind::Fileserver,
            ServiceEngine::Freeradius => ServiceKind::Radius,
            ServiceEngine::Flowcollector => ServiceKind::FlowCollector,
            ServiceEngine::Asterisk => ServiceKind::Pbx,
            ServiceEngine::Stayrtr => ServiceKind::Rpki,
            ServiceEngine::Siem => ServiceKind::Siem,
            ServiceEngine::Prometheus => ServiceKind::Prometheus,
            ServiceEngine::Mosquitto => ServiceKind::Mqtt,
            ServiceEngine::Tacacs => ServiceKind::Tacacs,
            ServiceEngine::SambaAd => ServiceKind::DomainController,
        }
    }

    /// Passar motorn till ett tjänsteslag? Nginx är både webbserver och
    /// lastbalanserare.
    pub fn suits(self, kind: ServiceKind) -> bool {
        match self {
            ServiceEngine::Nginx => matches!(
                kind,
                ServiceKind::Web | ServiceKind::Balancer | ServiceKind::AccessGateway | ServiceKind::Waf
            ),
            ServiceEngine::Apache => kind == ServiceKind::Web,
            ServiceEngine::Bind9 | ServiceEngine::Dnsmasq => kind == ServiceKind::Dns,
            ServiceEngine::Haproxy => kind == ServiceKind::Balancer,
            ServiceEngine::Postgres => kind == ServiceKind::Database,
            ServiceEngine::Squid | ServiceEngine::Tinyproxy => kind == ServiceKind::Proxy,
            ServiceEngine::Wireguard | ServiceEngine::Openvpn | ServiceEngine::Strongswan => {
                kind == ServiceKind::Vpn
            }
            ServiceEngine::Suricata | ServiceEngine::Snort => kind == ServiceKind::Ids,
            ServiceEngine::Chrony => kind == ServiceKind::Ntp,
            ServiceEngine::Rsyslog => kind == ServiceKind::Syslog,
            ServiceEngine::Snmpd => kind == ServiceKind::Snmp,
            ServiceEngine::Netsnmp => kind == ServiceKind::Monitor,
            ServiceEngine::Postfix => kind == ServiceKind::Mail,
            ServiceEngine::Slapd => kind == ServiceKind::Ldap,
            ServiceEngine::Samba | ServiceEngine::Ganesha => kind == ServiceKind::Fileserver,
            ServiceEngine::Freeradius => kind == ServiceKind::Radius,
            ServiceEngine::Flowcollector => kind == ServiceKind::FlowCollector,
            ServiceEngine::Asterisk => kind == ServiceKind::Pbx,
            ServiceEngine::Stayrtr => kind == ServiceKind::Rpki,
            ServiceEngine::Siem => kind == ServiceKind::Siem,
            ServiceEngine::Prometheus => kind == ServiceKind::Prometheus,
            ServiceEngine::Mosquitto => kind == ServiceKind::Mqtt,
            ServiceEngine::Tacacs => kind == ServiceKind::Tacacs,
            ServiceEngine::SambaAd => kind == ServiceKind::DomainController,
        }
    }

    /// Motorerna som passar till ett tjänsteslag.
    pub fn for_kind(kind: ServiceKind) -> Vec<ServiceEngine> {
        ServiceEngine::ALL.into_iter().filter(|e| e.suits(kind)).collect()
    }

    pub fn from_program(s: &str) -> Option<ServiceEngine> {
        ServiceEngine::ALL.into_iter().find(|e| e.program() == s)
    }
}

/// Slag av DNS-post.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum DnsRecordKind {
    #[default]
    A,
    Aaaa,
    Cname,
    Mx,
    Ptr,
}

impl DnsRecordKind {
    pub const ALL: [DnsRecordKind; 5] = [
        DnsRecordKind::A,
        DnsRecordKind::Aaaa,
        DnsRecordKind::Cname,
        DnsRecordKind::Mx,
        DnsRecordKind::Ptr,
    ];

    pub fn label(self) -> &'static str {
        match self {
            DnsRecordKind::A => "A",
            DnsRecordKind::Aaaa => "AAAA",
            DnsRecordKind::Cname => "CNAME",
            DnsRecordKind::Mx => "MX",
            DnsRecordKind::Ptr => "PTR",
        }
    }
}

/// En post i en DNS-zon, t.ex. `www` A `10.0.0.1`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct DnsRecord {
    #[serde(default)]
    pub kind: DnsRecordKind,
    /// Namnet posten gäller, t.ex. `www` eller `@` för zonen själv.
    #[serde(default)]
    pub name: String,
    /// Adressen eller målet: en IPv4-adress för A, en IPv6-adress för AAAA
    /// och ett värdnamn för CNAME, MX och PTR.
    #[serde(default)]
    pub value: String,
    /// Prioriteten för MX. 0 betyder 10.
    #[serde(default)]
    pub priority: u16,
}

/// En zon som DNS-servern svarar för. Bind9:s zonfil får också zonen SOA och NS.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Zone {
    /// Zonnamnet, t.ex. `exempel.se`.
    #[serde(default)]
    pub name: String,
    /// Primär namnserver. Tom = `ns1.<zonnamn>`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub primary: String,
    /// E-post till den ansvariga. Tom = `hostmaster.<zonnamn>`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    /// Posterna i zonen, utöver SOA och NS.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<DnsRecord>,
}

/// Hur en lastbalanserare väljer bland backend-servrarna.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum BalanceAlgorithm {
    /// Varvtur: en backend i taget, i tur och ordning.
    #[default]
    Roundrobin,
    /// Minst antal anslutningar: den backend som har minst att göra.
    Leastconn,
    /// Samma klientadress hamnar alltid på samma backend.
    Source,
}

impl BalanceAlgorithm {
    pub const ALL: [BalanceAlgorithm; 3] = [
        BalanceAlgorithm::Roundrobin,
        BalanceAlgorithm::Leastconn,
        BalanceAlgorithm::Source,
    ];

    pub fn label(self) -> &'static str {
        match self {
            BalanceAlgorithm::Roundrobin => "varvtur",
            BalanceAlgorithm::Leastconn => "minst antal anslutningar",
            BalanceAlgorithm::Source => "samma klientadress",
        }
    }
}

/// En backend-server som en lastbalanserare skickar trafiken till, t.ex.
/// `10.0.0.2` på port 80.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Backend {
    /// Serverns adress (IPv4 eller IPv6).
    #[serde(default)]
    pub address: String,
    /// Serverns port. 0 = 80.
    #[serde(default)]
    pub port: u16,
}

impl Backend {
    /// Porten, eller 80 när den är 0.
    pub fn port(&self) -> u16 {
        if self.port == 0 { 80 } else { self.port }
    }
}

/// Hur en VPN-gateway kopplas upp.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "kebab-case")]
pub enum VpnMode {
    /// Plats-till-plats: två gateways i labbet kopplas ihop.
    #[default]
    SiteToSite,
    /// Fjärråtkomst: en enskild dator kopplar upp sig mot gatewayn.
    RemoteAccess,
}

impl VpnMode {
    pub const ALL: [VpnMode; 2] = [VpnMode::SiteToSite, VpnMode::RemoteAccess];

    pub fn label(self) -> &'static str {
        match self {
            VpnMode::SiteToSite => "plats-till-plats",
            VpnMode::RemoteAccess => "fjärråtkomst",
        }
    }

    pub fn is_site_to_site(&self) -> bool {
        *self == VpnMode::SiteToSite
    }
}

/// Hur en IPsec-gateway loggar in mot den andra sidan.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "kebab-case")]
pub enum IpsecAuth {
    /// Förhandsdelad nyckel.
    #[default]
    Psk,
    /// Certifikat från labbets egen CA. Se `crate::ipsec_cert`.
    Certificate,
}

impl IpsecAuth {
    pub const ALL: [IpsecAuth; 2] = [IpsecAuth::Psk, IpsecAuth::Certificate];

    pub fn label(self) -> &'static str {
        match self {
            IpsecAuth::Psk => "delad nyckel",
            IpsecAuth::Certificate => "certifikat",
        }
    }

    pub fn is_psk(&self) -> bool {
        *self == IpsecAuth::Psk
    }
}

/// Vilket certifikat en IPsec-gateway får, för att visa vad som händer när det
/// är fel.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "kebab-case")]
pub enum IpsecCert {
    #[default]
    Normal,
    Expired,
    WrongCa,
    Revoked,
    WrongIdentity,
}

impl IpsecCert {
    pub const ALL: [IpsecCert; 5] = [
        IpsecCert::Normal,
        IpsecCert::Expired,
        IpsecCert::WrongCa,
        IpsecCert::Revoked,
        IpsecCert::WrongIdentity,
    ];

    pub fn label(self) -> &'static str {
        match self {
            IpsecCert::Normal => "giltigt",
            IpsecCert::Expired => "utgånget",
            IpsecCert::WrongCa => "annan CA",
            IpsecCert::Revoked => "spärrat",
            IpsecCert::WrongIdentity => "fel identitet",
        }
    }

    pub fn is_normal(&self) -> bool {
        *self == IpsecCert::Normal
    }
}

/// Vilket certifikat en HTTPS-tjänst får. De felaktiga visar vad en klient
/// nekar. Se `crate::webcert`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "kebab-case")]
pub enum WebCert {
    #[default]
    Normal,
    Expired,
    WrongName,
    UnknownCa,
}

impl WebCert {
    pub const ALL: [WebCert; 4] = [
        WebCert::Normal,
        WebCert::Expired,
        WebCert::WrongName,
        WebCert::UnknownCa,
    ];

    pub fn label(self) -> &'static str {
        match self {
            WebCert::Normal => "giltigt",
            WebCert::Expired => "utgånget",
            WebCert::WrongName => "fel namn",
            WebCert::UnknownCa => "okänd CA",
        }
    }

    pub fn is_normal(&self) -> bool {
        *self == WebCert::Normal
    }
}

/// Läget för en IDS/IPS-tjänst.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum IdsMode {
    /// IDS: lyssnar på ett gränssnitt och skriver larm. Trafiken påverkas inte.
    #[default]
    Ids,
    /// IPS: sitter inline via NFQUEUE och stoppar trafik som matchar en droppregel.
    Ips,
}

impl IdsMode {
    pub const ALL: [IdsMode; 2] = [IdsMode::Ids, IdsMode::Ips];

    pub fn label(self) -> &'static str {
        match self {
            IdsMode::Ids => "IDS (larm)",
            IdsMode::Ips => "IPS (stoppar)",
        }
    }

    pub fn is_ids(&self) -> bool {
        *self == IdsMode::Ids
    }
}

/// Vad en IDS/IPS-regel gör när trafiken matchar.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum IdsAction {
    /// Skriv ett larm.
    #[default]
    Alert,
    /// Skriv ett larm och stoppa paketet (bara i IPS-läge; i IDS-läge blir det ett larm).
    Drop,
}

impl IdsAction {
    pub const ALL: [IdsAction; 2] = [IdsAction::Alert, IdsAction::Drop];

    pub fn label(self) -> &'static str {
        match self {
            IdsAction::Alert => "larma",
            IdsAction::Drop => "stoppa",
        }
    }
}

/// Protokollet en IDS/IPS-regel gäller.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum IdsProto {
    Icmp,
    #[default]
    Tcp,
    Udp,
    /// All IP-trafik.
    Ip,
}

impl IdsProto {
    pub const ALL: [IdsProto; 4] = [IdsProto::Icmp, IdsProto::Tcp, IdsProto::Udp, IdsProto::Ip];

    /// Ordet i regeltexten (samma i Suricata och Snort).
    pub fn program(self) -> &'static str {
        match self {
            IdsProto::Icmp => "icmp",
            IdsProto::Tcp => "tcp",
            IdsProto::Udp => "udp",
            IdsProto::Ip => "ip",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            IdsProto::Icmp => "ICMP",
            IdsProto::Tcp => "TCP",
            IdsProto::Udp => "UDP",
            IdsProto::Ip => "IP",
        }
    }

    /// Har protokollet portar?
    pub fn has_ports(self) -> bool {
        matches!(self, IdsProto::Tcp | IdsProto::Udp)
    }
}

/// En regel i en IDS/IPS-tjänst. Reglerna skrivs som Suricata- och Snort-regler
/// (samma text för båda motorerna), se `crate::ids`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct IdsRule {
    /// Regelns namn, som står i larmet (t.ex. `ICMP-ping`).
    #[serde(default)]
    pub name: String,
    /// Av regler skrivs inte till motorn.
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub action: IdsAction,
    #[serde(default)]
    pub proto: IdsProto,
    /// Målport (TCP och UDP). 0 = alla portar.
    #[serde(default)]
    pub port: u16,
    /// Text som ska finnas i paketets innehåll (t.ex. `GET /admin`). Tom = ingen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pattern: String,
}

impl Default for IdsRule {
    fn default() -> Self {
        IdsRule {
            name: String::new(),
            enabled: true,
            action: IdsAction::default(),
            proto: IdsProto::default(),
            port: 0,
            pattern: String::new(),
        }
    }
}

/// En tjänst i en L3-nods namnrymd (t.ex. en webbserver på port 80 eller en
/// DNS-server på port 53).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Service {
    #[serde(default)]
    pub kind: ServiceKind,
    /// Motorn som kör tjänsten.
    #[serde(default)]
    pub engine: ServiceEngine,
    /// Porten tjänsten lyssnar på. 0 = tjänstens standardport (80 eller 53).
    #[serde(default)]
    pub port: u16,
    /// Egen HTML till startsidan. Tom = en enkel sida med nodens namn och IP.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub page: String,
    /// Zonerna en DNS-server svarar för. Tomt = bara vidarebefordran.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub zones: Vec<Zone>,
    /// DNS-servrar som frågor skickas vidare till när zonerna inte räcker.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwarders: Vec<String>,
    /// Adressen DNS-servern lyssnar på. Tom = alla nodens adresser.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub listen: String,
    /// DNS64-prefixet för en Bind9-server, t.ex. `fd64:ff9b::/96`. Tom =
    /// av. Se `crate::nat64`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub dns64: String,
    /// Servrarna en lastbalanserare skickar trafiken till.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backends: Vec<Backend>,
    /// Hur lastbalanseraren väljer bland backend-servrarna.
    #[serde(default)]
    pub algorithm: BalanceAlgorithm,
    /// Kontrollerar lastbalanseraren att backend-servrarna svarar? Standard: ja.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub health_check: bool,
    /// Databasens namn för en databasserver. Tom = `natlabb`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub database: String,
    /// Användaren databasservern skapar. Tom = `natlabb`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub db_user: String,
    /// Användarens lösenord. Tom = `natlabb`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub db_password: String,
    /// Nät (CIDR) som får ansluta till tjänsten. Tomt = bara lokalt för
    /// databasen och alla nät för proxyn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_networks: Vec<String>,
    /// Domäner proxyn nekar, t.ex. `exempel.se`. Tomt = inga.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_domains: Vec<String>,
    /// SQL som körs mot databasen vid start. Tom = ingen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sql: String,
    /// Läget för en VPN-gateway: plats-till-plats eller fjärråtkomst. Se
    /// `crate::vpn`.
    #[serde(default, skip_serializing_if = "VpnMode::is_site_to_site")]
    pub vpn_mode: VpnMode,
    /// Gatewayns adress i tunneln med prefix, t.ex. `10.99.0.1/24`. Tom =
    /// ingen tunneladress.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vpn_address: String,
    /// Nät (CIDR) som gatewayn routar genom tunneln, t.ex. `10.20.0.0/24`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vpn_networks: Vec<String>,
    /// För fjärråtkomst: adressen eller namnet på gatewayn en dator kopplar
    /// upp sig mot, t.ex. `10.10.0.1`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vpn_gateway: String,
    /// För IPsec: den förhandsdelade nyckeln. Tom = Nätlabb skapar en ny nyckel
    /// för varje bygge. Se `crate::ipsec`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipsec_psk: String,
    /// För IPsec: krypteringsförslaget för IKE och ESP, t.ex.
    /// `aes256-sha256-modp2048`. Tom = standardförslaget.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ipsec_proposal: String,
    /// För IPsec: inloggning med delad nyckel eller certifikat.
    #[serde(default, skip_serializing_if = "IpsecAuth::is_psk")]
    pub ipsec_auth: IpsecAuth,
    /// För IPsec med certifikat: vilket certifikat gatewayn får.
    #[serde(default, skip_serializing_if = "IpsecCert::is_normal")]
    pub ipsec_cert: IpsecCert,
    /// Läget för en IDS/IPS-tjänst: IDS (larm) eller IPS (inline, stoppar).
    #[serde(default, skip_serializing_if = "IdsMode::is_ids")]
    pub ids_mode: IdsMode,
    /// Gränssnittet en IDS lyssnar på. Tomt = `eth0`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ids_iface: String,
    /// Reglerna i en IDS/IPS-tjänst. Se `crate::ids`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ids_rules: Vec<IdsRule>,
    /// Communitysträngen för en SNMP-agent eller övervakare (hemlig). Tom =
    /// `natlabb`. Se `crate::monitor`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub community: String,
    /// Adresserna (IPv4) en övervakare frågar.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// Mappen för filserverns filer och e-postserverns brev, se
    /// `crate::svcdata`. Tom = namnges efter labbet och enheten.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data_id: String,
    /// E-postserverns domän, t.ex. `norr.lab`. Tom = `natlabb.lab`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mail_domain: String,
    /// E-postserverns brevlådor och katalog- och filserverns användare.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accounts: Vec<Account>,
    /// Katalogserverns bas-DN. Tom = `dc=natlabb,dc=lab`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_dn: String,
    /// Katalogserverns grupper.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<LdapGroup>,
    /// Filserverns utdelningar.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shares: Vec<Share>,
    /// RADIUS-serverns delade hemlighet med switcharna. Tom = `natlabb`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub radius_secret: String,
    /// TACACS+-serverns användare, grupper och nyckel.
    #[serde(default, skip_serializing_if = "crate::aaa::TacacsConfig::is_empty")]
    pub tacacs: crate::aaa::TacacsConfig,
    /// RADIUS-serverns MAC-adresser som får logga in utan 802.1X.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mac_accounts: Vec<MacAccount>,
    /// MQTT-mäklaren: tillåt anslutningar utan användare.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mqtt_anonymous: bool,
    /// MQTT-mäklarens ACL. Tom = alla inloggade får allt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mqtt_acl: Vec<crate::iot::MqttAcl>,
    /// MQTT-mäklarens regler.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mqtt_rules: Vec<crate::iot::MqttRule>,
    /// Telefonväxelns ringgrupp: numret som ringer alla telefoner på en gång.
    /// Tomt = ingen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ring_group: String,
    /// RPKI-serverns ROA:er. Se `crate::rpki`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roas: Vec<crate::rpki::Roa>,
    /// Svarar webbservern (eller lastbalanseraren) också på HTTPS (port 443)
    /// med ett certifikat från labbets CA? Se `crate::webcert`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub https: bool,
    /// Vilket certifikat HTTPS får.
    #[serde(default, skip_serializing_if = "WebCert::is_normal")]
    pub web_cert: WebCert,
    /// DNS-server med Bind9: signera zonerna med DNSSEC. Se `crate::dnssec`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dnssec_sign: bool,
    /// Signera med utgångna signaturer, så att valideringen misslyckas.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dnssec_broken: bool,
    /// DNS-server med Bind9: validera svaren för labbets signerade zoner.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dnssec_validate: bool,
    /// Åtkomstgatewayens användare och program, se `crate::zerotrust`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zt: Option<Box<crate::zerotrust::ZtConfig>>,
    /// Webbrandväggens inställningar (se `crate::waf`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waf: Option<Box<crate::waf::WafConfig>>,
    /// DNS-serverns DoT, DoH och kanariedomän (se `crate::kryptdns`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_tls: Option<Box<crate::kryptdns::DnsTls>>,
    /// SIEM:ets regler. Tomt = de förvalda, se `crate::siem::rules`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub siem_rules: Vec<crate::siem::Rule>,
    /// Domänkontrollantens domän, se `crate::ad`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ad: Option<Box<crate::ad::AdConfig>>,
    /// Filservern (Samba) går med i den här domänen. Tom = fristående.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ad_realm: String,
    /// Inställningarna för en Prometheus-server, se `crate::matvarden`.
    #[serde(default, skip_serializing_if = "crate::matvarden::PromSettings::is_default")]
    pub prometheus: crate::matvarden::PromSettings,
}

impl Default for Service {
    fn default() -> Self {
        Service {
            kind: ServiceKind::default(),
            engine: ServiceEngine::default(),
            port: 0,
            page: String::new(),
            zones: Vec::new(),
            forwarders: Vec::new(),
            listen: String::new(),
            backends: Vec::new(),
            algorithm: BalanceAlgorithm::default(),
            health_check: true,
            database: String::new(),
            db_user: String::new(),
            db_password: String::new(),
            allowed_networks: Vec::new(),
            blocked_domains: Vec::new(),
            sql: String::new(),
            vpn_mode: VpnMode::default(),
            vpn_address: String::new(),
            vpn_networks: Vec::new(),
            vpn_gateway: String::new(),
            ipsec_psk: String::new(),
            ipsec_proposal: String::new(),
            ipsec_auth: IpsecAuth::Psk,
            ipsec_cert: IpsecCert::Normal,
            ids_mode: IdsMode::default(),
            ids_iface: String::new(),
            ids_rules: Vec::new(),
            community: String::new(),
            targets: Vec::new(),
            data_id: String::new(),
            mail_domain: String::new(),
            accounts: Vec::new(),
            base_dn: String::new(),
            groups: Vec::new(),
            shares: Vec::new(),
            radius_secret: String::new(),
            tacacs: Default::default(),
            mac_accounts: Vec::new(),
            ring_group: String::new(),
            roas: Vec::new(),
            mqtt_anonymous: false,
            mqtt_acl: Vec::new(),
            mqtt_rules: Vec::new(),
            dns64: String::new(),
            https: false,
            web_cert: WebCert::Normal,
            dnssec_sign: false,
            dnssec_broken: false,
            dnssec_validate: false,
            zt: None,
            waf: None,
            dns_tls: None,
            siem_rules: Vec::new(),
            prometheus: Default::default(),
            ad: None,
            ad_realm: String::new(),
        }
    }
}

/// Ett konto i en tjänst: en brevlåda på e-postservern eller en användare i
/// katalogservern.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Account {
    /// Inloggningsnamnet, t.ex. `anna`.
    pub name: String,
    /// Fullständigt namn. Tomt = inloggningsnamnet.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub full_name: String,
    /// Lösenordet. Tomt = `natlabb`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    /// VLAN som RADIUS-servern ger användaren. Bara för RADIUS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
    /// Nivå för administratörsinloggning på routrar och switchar, 0-15. Bara
    /// för RADIUS; utan nivå går det inte att logga in på en enhet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<u8>,
}

/// En utdelning på filservern.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Share {
    /// Namnet, t.ex. `delad`.
    pub name: String,
    /// Bara läsning.
    #[serde(default, skip_serializing_if = "is_false")]
    pub read_only: bool,
    /// Användarna som får använda den (tom = alla). Gäller inte NFS.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
}

/// En grupp i katalogservern.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct LdapGroup {
    pub name: String,
    /// Användarnamnen som ingår.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Node {
    pub id: NodeId,
    /// Namnet är också namnrymdens, bryggans eller TAP-enhetens namn.
    pub name: String,
    pub kind: NodeKind,
    /// Position på ritytan (i ritytans koordinater).
    pub pos: [f32; 2],
    /// Förinställning från paletten (t.ex. webbserver). Den styr namn, ikon och
    /// standardvärden, inte beteendet: det som byggs står i `ns` och på
    /// gränssnitten. Gamla labbfiler saknar fältet och läses som `None`.
    #[serde(default, skip_serializing_if = "Appliance::is_none")]
    pub appliance: Appliance,
    /// Noden kör LLDP (`lldpd`), se `crate::lldp`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub lldp: bool,
    /// Flödesexport till en insamlare, se `crate::flode`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow_export: Option<FlowExport>,
    /// Mätvärden till Prometheus, se `crate::matvarden`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<crate::matvarden::Metrics>,
    /// SSH till kommandoraden på routrar och switchar, se `crate::ssh`.
    #[serde(default, skip_serializing_if = "Ssh::is_empty")]
    pub ssh: Ssh,
    /// För `Pc`, `Router` och `Host`.
    #[serde(default)]
    pub ns: NsConfig,
    /// För `Switch` och `OvsSwitch`.
    #[serde(default)]
    pub switch: SwitchConfig,
    /// För `Vm`.
    #[serde(default)]
    pub vm: VmConfig,
    /// För `Azure`.
    #[serde(default, skip_serializing_if = "AzureConfig::is_empty")]
    pub azure: AzureConfig,
    /// För `Aws`.
    #[serde(default, skip_serializing_if = "AwsConfig::is_empty")]
    pub aws: AwsConfig,
    /// För `Container`.
    #[serde(default, skip_serializing_if = "ContainerConfig::is_empty")]
    pub container: ContainerConfig,
    /// Datorn noden ligger på (`Topology::machines`). `None` = den här.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<u32>,
    /// Nyckelkedjor och MKA-policyer för MACsec, se `crate::macsec`.
    #[serde(default, skip_serializing_if = "crate::macsec::Mka::is_empty")]
    pub mka: crate::macsec::Mka,
}

/// SSH till kommandoraden: avstängt tills `enabled` sätts, och bara för
/// de här användarna (se `crate::ssh`). Lösenorden är labbhemligheter.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Ssh {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<SshUser>,
    /// Lösenordet för `enable` över SSH. Tomt = `enable` går inte för den
    /// som inte redan har nivå 15.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub enable_secret: String,
    /// `ip scp server enable`: running-config går att hämta och slå ihop.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub scp: bool,
    /// Inloggning mot TACACS+ och RADIUS (se `crate::aaa`).
    #[serde(default, skip_serializing_if = "crate::aaa::Aaa::is_empty")]
    pub aaa: crate::aaa::Aaa,
    /// `netconf-yang`: NETCONF över SSH (se `crate::prognat`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub netconf: bool,
    /// `restconf`: RESTCONF över HTTPS.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restconf: bool,
    /// `gnxi`: gNMI över gRPC med TLS.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub gnmi: bool,
}

impl Ssh {
    pub fn is_empty(&self) -> bool {
        *self == Ssh::default()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct SshUser {
    pub name: String,
    #[serde(default)]
    pub password: String,
    /// 15 ger `#` direkt, lägre ger `>` (som `username ... privilege N`).
    #[serde(default = "ssh_privilege", skip_serializing_if = "ssh_default_privilege")]
    pub privilege: u8,
    /// Publika nycklar, OpenSSH-rader (se `crate::ssh::pubkey`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
}

fn ssh_privilege() -> u8 {
    1
}

fn ssh_default_privilege(v: &u8) -> bool {
    *v == 1
}

/// Vilket containerprogram som kör containern.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    #[default]
    Docker,
    Podman,
}

impl Engine {
    pub const ALL: [Engine; 2] = [Engine::Docker, Engine::Podman];

    /// Programmets namn, som också är kommandot (`docker`, `podman`).
    pub fn program(self) -> &'static str {
        match self {
            Engine::Docker => "docker",
            Engine::Podman => "podman",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Engine::Docker => "Docker",
            Engine::Podman => "Podman",
        }
    }

    pub fn from_program(s: &str) -> Option<Engine> {
        Engine::ALL.into_iter().find(|e| e.program() == s)
    }
}

/// En Docker- eller Podman-container i labbet. Adresser, gateway och rutter
/// ligger som för en `Pc` på portarna och i `Node::ns`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct ContainerConfig {
    #[serde(default)]
    pub engine: Engine,
    /// Avbild, t.ex. `alpine:latest` eller `nginx`. Krävs om `existing` är falskt.
    #[serde(default)]
    pub image: String,
    /// Kommando som ersätter avbildens (`docker run IMAGE <command...>`).
    /// Tomt = avbildens eget.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// Containerns namn hos Docker/Podman. Tomt = nodens namn.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Sant = containern finns redan och skapades inte av Nätlabb. Den kopplas
    /// bara in och ut, och tas aldrig bort.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub existing: bool,
    /// Satt = containern är en Kubernetes-nod (k3s), se `crate::k8s`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k8s: Option<crate::k8s::K8sNode>,
    /// Sant = containern är Grafana, se `crate::matvarden::grafana`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub grafana: bool,
}

impl ContainerConfig {
    pub fn is_empty(&self) -> bool {
        *self == ContainerConfig::default()
    }
}

/// En Azure-VM som kopplas in i nätet. Allt utom `addrs`, `routes` och
/// `port` fylls i av programmet när användaren väljer en VM i listan från
/// `az vm list` och trycker på Anslut.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct AzureConfig {
    /// Prenumerationens id (`az account show --query id`). Tom = den som är vald i az.
    #[serde(default)]
    pub subscription: String,
    #[serde(default)]
    pub resource_group: String,
    /// VM:ens namn i Azure.
    #[serde(default)]
    pub vm_name: String,
    /// VM:ens publika IP-adress (tunnelns andra ände). Uppdateras vid Anslut.
    #[serde(default)]
    pub public_ip: String,
    /// Labbadresser inuti Azure-VM:en, på dess VXLAN-gränssnitt
    /// (`vx-natlabb`), t.ex. `192.168.1.50/24`.
    #[serde(default)]
    pub addrs: Vec<String>,
    /// Extra rutter inuti Azure-VM:en, t.ex. `192.168.2.0/24 via 192.168.1.1`.
    /// Aldrig en standardrutt: då tappar VM:en kontakten med internet och Azure.
    #[serde(default)]
    pub routes: Vec<String>,
    /// UDP-port för WireGuard i Azure-VM:en. 0 = `azure::DEFAULT_PORT`.
    #[serde(default)]
    pub port: u16,
    /// Azure-VM:ens publika WireGuard-nyckel. Sätts av Anslut; tom = inte ansluten än.
    #[serde(default)]
    pub remote_pubkey: String,
}

impl AzureConfig {
    pub fn is_empty(&self) -> bool {
        *self == AzureConfig::default()
    }

    /// Har användaren valt en VM i Azure?
    pub fn chosen(&self) -> bool {
        !self.vm_name.is_empty() && !self.resource_group.is_empty()
    }

    /// Är Azure-sidan förberedd (nycklar utbytta)? Först då kan tunneln byggas.
    pub fn connected(&self) -> bool {
        self.chosen() && !self.remote_pubkey.is_empty() && !self.public_ip.is_empty()
    }
}

/// En EC2-instans som kopplas in i nätet, på samma sätt som `AzureConfig`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct AwsConfig {
    /// Profil i AWS CLI. Tom = den som gäller annars (`default` eller `AWS_PROFILE`).
    #[serde(default)]
    pub profile: String,
    /// Region, t.ex. `eu-north-1`. Tom = profilens.
    #[serde(default)]
    pub region: String,
    /// Instansens id, `i-...`.
    #[serde(default)]
    pub instance_id: String,
    /// Name-taggen, bara för att visa.
    #[serde(default)]
    pub name: String,
    /// Publik IPv4-adress (tunnelns andra ände). Uppdateras vid Anslut.
    #[serde(default)]
    pub public_ip: String,
    /// Labbadresser på instansens VXLAN-gränssnitt (`vx-natlabb`).
    #[serde(default)]
    pub addrs: Vec<String>,
    /// Extra rutter i instansen. Aldrig en standardrutt.
    #[serde(default)]
    pub routes: Vec<String>,
    /// UDP-port för WireGuard i instansen. 0 = `cloud::DEFAULT_PORT`.
    #[serde(default)]
    pub port: u16,
    /// Instansens publika WireGuard-nyckel. Sätts av Anslut; tom = inte ansluten än.
    #[serde(default)]
    pub remote_pubkey: String,
}

impl AwsConfig {
    pub fn is_empty(&self) -> bool {
        *self == AwsConfig::default()
    }

    /// Har användaren valt en instans?
    pub fn chosen(&self) -> bool {
        !self.instance_id.is_empty()
    }

    /// Är instansen förberedd (nycklar utbytta)? Först då kan tunneln byggas.
    pub fn connected(&self) -> bool {
        self.chosen() && !self.remote_pubkey.is_empty() && !self.public_ip.is_empty()
    }
}

/// Det tunneln behöver veta om en molnmaskin, vilket moln det än är.
#[derive(Clone, Copy, Debug)]
pub struct CloudLink<'a> {
    pub public_ip: &'a str,
    pub remote_pubkey: &'a str,
    pub addrs: &'a [String],
    pub routes: &'a [String],
    pub port: u16,
    pub chosen: bool,
    pub connected: bool,
}

impl Node {
    /// Molninställningen för en Azure-VM eller EC2-instans.
    pub fn cloud(&self) -> Option<CloudLink<'_>> {
        match self.kind {
            NodeKind::Azure => {
                let c = &self.azure;
                Some(CloudLink {
                    public_ip: &c.public_ip,
                    remote_pubkey: &c.remote_pubkey,
                    addrs: &c.addrs,
                    routes: &c.routes,
                    port: c.port,
                    chosen: c.chosen(),
                    connected: c.connected(),
                })
            }
            NodeKind::Aws => {
                let c = &self.aws;
                Some(CloudLink {
                    public_ip: &c.public_ip,
                    remote_pubkey: &c.remote_pubkey,
                    addrs: &c.addrs,
                    routes: &c.routes,
                    port: c.port,
                    chosen: c.chosen(),
                    connected: c.connected(),
                })
            }
            _ => None,
        }
    }

    /// Labbadresserna inuti molnmaskinen.
    pub fn cloud_addrs_mut(&mut self) -> Option<&mut Vec<String>> {
        match self.kind {
            NodeKind::Azure => Some(&mut self.azure.addrs),
            NodeKind::Aws => Some(&mut self.aws.addrs),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct NsConfig {
    /// IoT-enhet: en sensor eller ett styrdon som pratar MQTT. Se `crate::iot`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iot: Option<crate::iot::IotConfig>,
    /// Styrenhet (PLC) med en Modbus-server. Se `crate::modbus`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plc: Option<crate::modbus::PlcConfig>,
    /// Operatörspanel (HMI) som läser styrenheterna.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmi: Option<crate::modbus::HmiConfig>,
    /// Modbusfilter framför styrenheterna.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modbus_filter: Option<crate::modbus::FilterConfig>,
    /// Zonen enligt Purdue-modellen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purdue: Option<crate::modbus::zones::Zone>,
    /// IP-telefon: namnrymden kör en SIP-klient. Se `crate::voip`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<crate::voip::PhoneConfig>,
    /// `net.ipv4.ip_forward`. Sant som standard för `Router`.
    #[serde(default)]
    pub forwarding: bool,
    /// Stäng av IPv6 så att fångsterna blir rena.
    #[serde(default = "yes")]
    pub disable_ipv6: bool,
    /// Standardgateway, t.ex. `10.10.110.1`. Tom = ingen.
    #[serde(default)]
    pub gateway: String,
    /// Standardgateway för IPv6, t.ex. `fd00:10::1`. Tom = ingen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway6: String,
    #[serde(default)]
    pub routes: Vec<Route>,
    /// Skilda routingtabeller i noden. Se `crate::vrf`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vrfs: Vec<crate::vrf::Vrf>,
    /// Internetlänkar (två leverantörer). Se `crate::wan`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wan: Option<crate::wan::Wan>,
    /// Regler för policybaserad routing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy: Vec<crate::wan::PolicyRule>,
    /// route-map för policybaserad routing (`ip policy`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_maps: Vec<crate::wan::routemap::RouteMap>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_policy: Vec<crate::wan::routemap::IfPolicy>,
    /// `ip domain-name`: sökdomänen i nodens `resolv.conf`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub domain_name: String,
    /// Bryggans namn i en `Host`. Tom = `br0`.
    #[serde(default)]
    pub bridge: String,
    /// VXLAN-tunnlar i en `Host`.
    #[serde(default)]
    pub vxlans: Vec<Vxlan>,
    /// Brandväggsregler för nftables, i `nft`-syntax (t.ex. en hel
    /// `table inet nordvik { ... }`). Tom = inga regler.
    #[serde(default)]
    pub nft: String,
    /// Zoner i den virtuella brandväggen: ett namn och gränssnitten som hör
    /// dit. Se `crate::firewall`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall_zones: Vec<FirewallZone>,
    /// Reglerna i den virtuella brandväggen, i den ordning de gäller. Se
    /// `crate::firewall`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall_rules: Vec<FirewallRule>,
    /// Access-listor, se `crate::acl`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acls: Vec<crate::acl::Acl>,
    /// Vilken lista som ligger på vilket gränssnitt, in eller ut.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acl_bind: Vec<crate::acl::AclBind>,
    /// IPv6-access-listor, se `crate::acl::v6`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acls6: Vec<crate::acl::v6::Acl6>,
    /// `ipv6 traffic-filter`: högst en IPv6-lista per gränssnitt och riktning.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acl6_bind: Vec<crate::acl::AclBind>,
    /// Listan som säger vilka källor NAT översätter
    /// (`ip nat inside source list`). Tom = alla.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nat_list: String,
    /// KällNAT (masquerade) ut genom det här gränssnittet, t.ex. `eth1`.
    /// Tomt = ingen NAT. Se `crate::nat`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nat_iface: String,
    /// Portvidarebefordran (DNAT) från WAN-gränssnittet till en intern
    /// adress och port. Se `crate::nat`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<ForwardPort>,
    /// Standardbrandvägg: tillåt etablerade förbindelser och trafik inifrån,
    /// neka in från WAN-gränssnittet utom vidarebefordrade portar. Kräver
    /// `nat_iface`. Se `crate::nat`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub firewall: bool,
    /// Maskering även av IPv6 (NAT66) ut genom `nat_iface`. Se `crate::nat`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub nat66: bool,
    /// NAT64 (IPv6 till IPv4) med `tayga`, se `crate::nat64`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat64: Option<crate::nat64::Nat64>,
    /// Bara för `Host`: värden är datorn själv (värdens egen namnrymd), som
    /// Göteborg i Nordvik. Ingen namnrymd skapas, och gränssnitten hamnar
    /// direkt på datorn. Routning och vidarebefordran rörs inte.
    #[serde(default)]
    pub in_root: bool,
    /// DHCP-servrar i den här namnrymden, en per gränssnitt (t.ex. en per
    /// VLAN-subgränssnitt på en router). Byggs som en `dnsmasq` per nod, se `crate::dhcp`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dhcp_servers: Vec<DhcpServer>,
    /// DHCP-relä (ip helper-address): vidarebefordrar DHCP från `ifaces` till `server`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhcp_relay: Option<DhcpRelay>,
    /// Router advertisements och DHCPv6 per gränssnitt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ra: Vec<RaServer>,
    /// DHCPv6 med prefixdelegering, leverantörens sida. Se `crate::pd`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pd_server: Option<crate::pd::PdServer>,
    /// Kundens sida: begär ett prefix och delar upp det på LAN-portarna.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pd_client: Option<crate::pd::PdClient>,
    /// Gästportal per gränssnitt, se `crate::gastportal`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub portals: Vec<crate::gastportal::Portal>,
    /// Namnservrarna i nodens egen `resolv.conf`. Planen skriver dem till
    /// `/etc/netns/<nod>/resolv.conf`, som `ip netns exec` använder i nodens
    /// namnrymd; datorns egen `/etc/resolv.conf` rörs aldrig. Tomt = ingen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nameservers: Vec<String>,
    /// Hur namnservrarna frågas: vanlig DNS, DoT eller DoH (se `crate::kryptdns`).
    #[serde(default, skip_serializing_if = "crate::kryptdns::DnsVia::is_plain")]
    pub dns_via: crate::kryptdns::DnsVia,
    /// Routerns regler för DNS: spärr och omstyrning (se `crate::kryptdns`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_policy: Option<Box<crate::kryptdns::DnsPolicy>>,
    /// Datorn är med i domänen (Active Directory) med det här namnet. Tom =
    /// inte med. Se `crate::ad`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ad_realm: String,
    /// Tidsservrar (IPv4) noden synkar mot med en egen `chronyd`, som aldrig
    /// ändrar klockan. Se `crate::ntp`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ntp_servers: Vec<String>,
    /// Loggservern (IPv4) noden skickar tjänsteloggarna och
    /// gränssnittshändelserna till. Tom = inga loggar skickas. Se `crate::syslog`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub syslog_server: String,
    /// Skicka loggarna med TCP i stället för UDP.
    #[serde(default, skip_serializing_if = "is_false")]
    pub syslog_tcp: bool,
    /// Tjänster som körs i nodens namnrymd (t.ex. en webbserver). De startas
    /// efter adresserna och rutterna, se `crate::services`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<Service>,
    /// Dynamisk routing (OSPF, BGP och RIP) med FRR, se `crate::frr`.
    #[serde(default, skip_serializing_if = "crate::frr::Routing::is_empty")]
    pub routing: crate::frr::Routing,
    /// Virtuella gatewayadresser med VRRP (keepalived), se `crate::vrrp`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vrrp: Vec<crate::vrrp::VrrpInstance>,
    /// EIGRP med Nätlabbs egen tjänst, se `crate::eigrp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eigrp: Option<crate::eigrp::Eigrp>,
    /// Virtuella gatewayadresser med HSRP, se `crate::hsrp`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hsrp: Vec<crate::hsrp::HsrpGroup>,
    /// PPPoE-uppringning (kundrouter), se `crate::pppoe`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pppoe: Option<crate::pppoe::PppoeClient>,
    /// PPPoE-leverantör, se `crate::pppoe`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pppoe_server: Option<crate::pppoe::PppoeServer>,
    /// GRE-tunnlar, se `crate::gre`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gre: Vec<crate::gre::Gre>,
    /// DMVPN (nav eller kontor).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dmvpn: Option<crate::dmvpn::Dmvpn>,
    /// Trådlös accesspunkt (på en värd), se `crate::wifi`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ap: Option<crate::wifi::ApConfig>,
}

/// En DHCP-server på ett gränssnitt i en namnrymd.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct DhcpServer {
    /// Gränssnittet den svarar på, t.ex. `eth0` eller `eth0.10`. Gränssnittet
    /// måste ha en adress i samma nät som poolen.
    pub iface: String,
    /// Första och sista adressen som delas ut, t.ex. `192.168.10.100`–`192.168.10.150`.
    pub pool_start: String,
    pub pool_end: String,
    /// Standardgateway till klienterna (DHCP-option 3). Tom = ingen.
    #[serde(default)]
    pub gateway: String,
    /// DNS-servrar till klienterna (option 6).
    #[serde(default)]
    pub dns: Vec<String>,
    /// Lånetid i sekunder. 0 = `crate::dhcp::DEFAULT_LEASE` (en timme).
    #[serde(default)]
    pub lease_secs: u32,
    /// Nätverksstart (PXE): startfil över TFTP till klienterna i poolen. Se
    /// `crate::pxe`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pxe: Option<PxeBoot>,
}

/// Vad en virtuell maskin startar över nätet. Se `crate::pxe`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct PxeBoot {
    /// Linuxkärnan på datorn. Tom = den inbyggda testavbilden.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kernel: String,
    /// Initrd på datorn. Tom = ingen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub initrd: String,
    /// Kärnans argument. Tomt = `console=ttyS0`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cmdline: String,
}

/// Router advertisements (och vid behov DHCPv6) på ett gränssnitt. Prefixet
/// tas ur gränssnittets egen IPv6-adress, som måste vara ett /64.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct RaServer {
    /// Gränssnittet routern annonserar på, t.ex. `eth0` eller `eth0.10`.
    pub iface: String,
    /// Sant: adresserna delas ut med DHCPv6 ur poolen. Falskt: klienterna
    /// väljer själva sin adress (SLAAC).
    #[serde(default)]
    pub dhcp6: bool,
    /// Första och sista adressen som delas ut med DHCPv6, t.ex. `fd00:10::100`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pool_start: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pool_end: String,
    /// DNS-servrar (IPv6) till klienterna. Tom = ingen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<String>,
    /// Lånetid i sekunder. 0 = `crate::dhcp::DEFAULT_LEASE` (en timme).
    #[serde(default)]
    pub lease_secs: u32,
}

/// Hur ett gränssnitt får sin IPv6-adress av sig självt.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Auto6 {
    /// Bara de fasta adresserna.
    #[default]
    Off,
    /// Adressen bildas av routerns router advertisements.
    Slaac,
    /// Adressen hämtas med DHCPv6.
    Dhcp6,
}

impl Auto6 {
    pub fn is_off(&self) -> bool {
        *self == Auto6::Off
    }

    /// Namnet i gränssnittet och i felmeddelanden.
    pub fn label(self) -> &'static str {
        match self {
            Auto6::Off => "Av",
            Auto6::Slaac => "SLAAC",
            Auto6::Dhcp6 => "DHCPv6",
        }
    }
}

/// DHCP-relä (som `ip helper-address` i Cisco).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct DhcpRelay {
    /// Gränssnitten där klienterna finns.
    pub ifaces: Vec<String>,
    /// DHCP-serverns adress.
    pub server: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_true(b: &bool) -> bool {
    *b
}

fn yes() -> bool {
    true
}

impl Default for NsConfig {
    fn default() -> Self {
        NsConfig {
            phone: None,
            iot: None,
            plc: None,
            hmi: None,
            modbus_filter: None,
            purdue: None,
            forwarding: false,
            disable_ipv6: true,
            gateway: String::new(),
            gateway6: String::new(),
            routes: Vec::new(),
            bridge: String::new(),
            vxlans: Vec::new(),
            nft: String::new(),
            firewall_zones: Vec::new(),
            firewall_rules: Vec::new(),
            acls: Vec::new(),
            acl_bind: Vec::new(),
            acls6: Vec::new(),
            acl6_bind: Vec::new(),
            nat_list: String::new(),
            nat_iface: String::new(),
            forwards: Vec::new(),
            firewall: false,
            nat66: false,
            nat64: None,
            in_root: false,
            dhcp_servers: Vec::new(),
            dhcp_relay: None,
            ra: Vec::new(),
            pd_server: None,
            pd_client: None,
            portals: Vec::new(),
            nameservers: Vec::new(),
            dns_via: Default::default(),
            dns_policy: None,
            ad_realm: String::new(),
            ntp_servers: Vec::new(),
            syslog_server: String::new(),
            syslog_tcp: false,
            services: Vec::new(),
            routing: Default::default(),
            vrrp: Vec::new(),
            eigrp: None,
            hsrp: Vec::new(),
            vrfs: Vec::new(),
            wan: None,
            policy: Vec::new(),
            route_maps: Vec::new(),
            ip_policy: Vec::new(),
            domain_name: String::new(),
            pppoe: None,
            pppoe_server: None,
            gre: Vec::new(),
            dmvpn: None,
            ap: None,
        }
    }
}

/// Är texten en IPv6-adress, med eller utan prefix?
pub fn is_v6(s: &str) -> bool {
    let ip = s.trim().split('/').next().unwrap_or("").trim();
    ip.parse::<std::net::Ipv6Addr>().is_ok()
}

impl NsConfig {
    pub fn bridge_name(&self) -> &str {
        if self.bridge.trim().is_empty() {
            "br0"
        } else {
            self.bridge.trim()
        }
    }
}

/// En vidarebefordrad port (DNAT) i en router.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct ForwardPort {
    /// Protokollet som porten gäller.
    #[serde(default)]
    pub proto: ForwardProto,
    /// Porten på WAN-sidan. 0 = ingen regel.
    #[serde(default)]
    pub external: u16,
    /// Den interna adressen, t.ex. `10.0.0.10` eller `fd00:10::10`.
    #[serde(default)]
    pub to: String,
    /// Den interna porten. 0 = samma som `external`.
    #[serde(default)]
    pub internal: u16,
}

impl ForwardPort {
    /// Den interna porten som DNAT skriver: `internal`, annars `external`.
    pub fn port(&self) -> u16 {
        if self.internal == 0 {
            self.external
        } else {
            self.internal
        }
    }

    /// Adressen, om den är en välformad IPv4-adress.
    pub fn addr(&self) -> Option<std::net::Ipv4Addr> {
        self.to.trim().parse().ok()
    }

    /// Adressen, om den är en IPv6-adress som går att skicka vidare till
    /// (inte länklokal, loopback, multicast eller `::`). Får stå inom
    /// hakparenteser.
    pub fn addr6(&self) -> Option<std::net::Ipv6Addr> {
        let s = self.to.trim();
        let s = s.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(s);
        let a: std::net::Ipv6Addr = s.parse().ok()?;
        let bad = a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_unicast_link_local();
        (!bad).then_some(a)
    }
}

/// Åtgärden i en brandväggsregel eller en zons standardpolicy.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum FirewallAction {
    /// Släpp igenom paketet (`accept`).
    Allow,
    /// Släpp paketet utan svar (`drop`). Standard: neka det ingen regel tillåter.
    #[default]
    Deny,
    /// Avvisa paketet med ett felmeddelande (`reject`).
    Reject,
}

impl FirewallAction {
    pub const ALL: [FirewallAction; 3] = [
        FirewallAction::Allow,
        FirewallAction::Deny,
        FirewallAction::Reject,
    ];

    /// Verdict som nftables skriver (`accept`, `drop` eller `reject`).
    pub fn program(self) -> &'static str {
        match self {
            FirewallAction::Allow => "accept",
            FirewallAction::Deny => "drop",
            FirewallAction::Reject => "reject",
        }
    }

    /// Namnet i gränssnittet.
    pub fn label(self) -> &'static str {
        match self {
            FirewallAction::Allow => "tillåt",
            FirewallAction::Deny => "neka",
            FirewallAction::Reject => "avvisa",
        }
    }
}

/// Protokollet i en brandväggsregel.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum FirewallProto {
    /// Alla protokoll (porten gäller då inte).
    #[default]
    Any,
    Tcp,
    Udp,
    Icmp,
}

impl FirewallProto {
    pub const ALL: [FirewallProto; 4] = [
        FirewallProto::Any,
        FirewallProto::Tcp,
        FirewallProto::Udp,
        FirewallProto::Icmp,
    ];

    /// Namnet som nftables skriver (`tcp`, `udp`, `icmp`). Tomt för alla.
    pub fn program(self) -> &'static str {
        match self {
            FirewallProto::Any => "",
            FirewallProto::Tcp => "tcp",
            FirewallProto::Udp => "udp",
            FirewallProto::Icmp => "icmp",
        }
    }

    /// Använder protokollet portar?
    pub fn has_ports(self) -> bool {
        matches!(self, FirewallProto::Tcp | FirewallProto::Udp)
    }

    /// Namnet i gränssnittet.
    pub fn label(self) -> &'static str {
        match self {
            FirewallProto::Any => "Alla",
            FirewallProto::Tcp => "TCP",
            FirewallProto::Udp => "UDP",
            FirewallProto::Icmp => "ICMP",
        }
    }
}

/// En zon i den virtuella brandväggen: ett namn och gränssnitten som hör dit.
/// Trafik inifrån zonen som ingen regel matchar får zonens `policy`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct FirewallZone {
    /// Namnet, t.ex. `inside`, `outside` eller `dmz`.
    pub name: String,
    /// Gränssnitten i zonen, t.ex. `eth0` eller `eth0.10`.
    #[serde(default)]
    pub ifaces: Vec<String>,
    /// Standardåtgärden för trafik inifrån zonen. Se `crate::firewall`.
    #[serde(default)]
    pub policy: FirewallAction,
}

/// En regel i den virtuella brandväggen. Ett tomt fält matchar allt.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct FirewallRule {
    /// Zonen eller gränssnittet trafiken kommer in ifrån. Tomt = alla.
    #[serde(default)]
    pub in_zone: String,
    /// Zonen eller gränssnittet trafiken går ut genom. Tomt = alla.
    #[serde(default)]
    pub out_zone: String,
    /// Källadress eller nät, t.ex. `10.0.0.0/24`. Tomt = alla.
    #[serde(default)]
    pub source: String,
    /// Måladress eller nät, t.ex. `10.1.0.10`. Tomt = alla.
    #[serde(default)]
    pub destination: String,
    /// Protokollet regeln gäller. `Any` matchar alla.
    #[serde(default)]
    pub proto: FirewallProto,
    /// Målporten för TCP och UDP. 0 = alla portar.
    #[serde(default)]
    pub port: u16,
    /// Vad som händer med paket som matchar regeln.
    #[serde(default)]
    pub action: FirewallAction,
    /// Logga paket som matchar regeln.
    #[serde(default, skip_serializing_if = "is_false")]
    pub log: bool,
}

/// Protokollet i en vidarebefordrad port.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
#[serde(rename_all = "lowercase")]
pub enum ForwardProto {
    #[default]
    Tcp,
    Udp,
}

impl ForwardProto {
    pub const ALL: [ForwardProto; 2] = [ForwardProto::Tcp, ForwardProto::Udp];

    /// Namnet som nftables skriver (`tcp`, `udp`).
    pub fn program(self) -> &'static str {
        match self {
            ForwardProto::Tcp => "tcp",
            ForwardProto::Udp => "udp",
        }
    }

    /// Namnet i gränssnittet.
    pub fn label(self) -> &'static str {
        match self {
            ForwardProto::Tcp => "TCP",
            ForwardProto::Udp => "UDP",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Route {
    /// Mål, t.ex. `10.10.120.0/24`.
    pub dest: String,
    /// Nästa hopp, t.ex. `10.10.110.1`. Tom = direkt via `dev`.
    #[serde(default)]
    pub via: String,
    /// Gränssnitt. Tom = låt kärnan välja.
    #[serde(default)]
    pub dev: String,
    /// VRF:en rutten hör till. Tom = den vanliga tabellen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vrf: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Vxlan {
    /// Gränssnittets namn, t.ex. `vxlan0`.
    pub name: String,
    /// VNI, t.ex. 110.
    pub vni: u32,
    /// UDP-port. Linux väljer 8472 om den inte anges, så den skrivs alltid ut.
    #[serde(default = "vxlan_port")]
    pub dstport: u16,
    /// Egen adress i underlay, t.ex. `10.0.0.1`.
    pub local: String,
    /// Andra värdens adress i underlay, t.ex. `10.0.0.2`.
    pub remote: String,
    /// Underlay-gränssnittet, t.ex. `ul-a`.
    pub dev: String,
    /// Koppla tunneln till värdens brygga. (På en switch är tunneln alltid
    /// en port i switchen.)
    #[serde(default = "yes")]
    pub bridged: bool,
    /// På en Open vSwitch: tunnelportens VLAN, t.ex. `Access(110)` så att
    /// otaggade ramar i VNI:t hamnar i VLAN 110.
    #[serde(default)]
    pub vlan: VlanMode,
}

fn vxlan_port() -> u16 {
    4789
}

impl Default for Vxlan {
    fn default() -> Self {
        Vxlan {
            name: "vxlan0".into(),
            vni: 110,
            dstport: 4789,
            local: String::new(),
            remote: String::new(),
            dev: String::new(),
            bridged: true,
            vlan: VlanMode::None,
        }
    }
}

/// VLAN-namnen sparas som en lista: heltalsnycklar i ett JSON-objekt går inte
/// att läsa tillbaka genom en märkt uppräkning.
mod vlan_pairs {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S: Serializer>(m: &BTreeMap<u16, String>, s: S) -> Result<S::Ok, S::Error> {
        m.iter().collect::<Vec<_>>().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<u16, String>, D::Error> {
        Ok(Vec::<(u16, String)>::deserialize(d)?.into_iter().collect())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct SwitchConfig {
    /// VLAN-namn (`vlan 10` / `name Kontor`).
    #[serde(
        default,
        skip_serializing_if = "std::collections::BTreeMap::is_empty",
        with = "vlan_pairs"
    )]
    pub vlan_names: std::collections::BTreeMap<u16, String>,
    /// Spanning tree på Linuxbryggan eller i Open vSwitch.
    #[serde(default)]
    pub stp: bool,
    /// RSTP i stället för STP. På en Linuxbrygga sköts det av `crate::rstpd`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub rstp: bool,
    /// MSTP: instanser över olika VLAN (kräver `stp` och `rstp`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mstp: Option<crate::mstp::Mstp>,
    /// `crate::qinq`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub qinq: bool,
    /// Bryggprioritet (0 till 61440 i steg om 4096; lägst blir rot).
    /// `None` = kärnans standard (32768).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    /// Forward delay i sekunder (4 till 30). `None` = 15. Kort tid gör att
    /// portarna öppnar fortare i ett labb.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_delay: Option<u8>,
    /// VXLAN-tunnlar som är portar i switchen (switchen ligger i värdens
    /// namnrymd, så `local` och `dev` hör till datorn själv). I Open vSwitch
    /// blir de `type=vxlan`-portar, som `vx-bos` i Nordvik.
    #[serde(default)]
    pub vxlans: Vec<Vxlan>,
    /// Switchens inställningar för 802.1X, se `crate::dot1x`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dot1x: Option<Dot1x>,
    /// Portspeglingssessioner (SPAN), se `crate::span`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<Mirror>,
    /// DHCP snooping och ARP-inspektion, se `crate::snoop`. `None` = av.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snooping: Option<Snooping>,
    /// IGMP/MLD snooping och querier, se `crate::mcast`. `None` = kärnans
    /// eller Open vSwitchs standard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multicast: Option<crate::mcast::McastSwitch>,
}

/// Portskyddet på en switch: DHCP snooping med ARP-inspektion, RA Guard och
/// DHCPv6 Guard, med gemensamma betrodda portar.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Snooping {
    /// DHCP snooping och ARP-inspektion (IPv4).
    #[serde(default = "yes", skip_serializing_if = "is_yes")]
    pub ipv4: bool,
    /// Kasta router advertisements och redirect från obetrodda portar.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ra_guard: bool,
    /// Kasta det en DHCPv6-server skickar från obetrodda portar.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dhcp6_guard: bool,
    /// Portarna (mot DHCP-server, relä eller upplänk) vars trafik får passera.
    #[serde(default)]
    pub trusted: Vec<String>,
    /// Högsta antal ARP- och DHCP-paket per sekund från en obetrodd port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<u32>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_yes(b: &bool) -> bool {
    *b
}

impl Default for Snooping {
    fn default() -> Self {
        Snooping {
            ipv4: true,
            ra_guard: false,
            dhcp6_guard: false,
            trusted: Vec::new(),
            rate_limit: None,
        }
    }
}

impl Snooping {
    /// Är inget av skydden påslaget?
    pub fn is_off(&self) -> bool {
        !(self.ipv4 || self.ra_guard || self.dhcp6_guard)
    }
}

/// Vilken riktning på en källport som speglas, sett från switchen.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum MirrorDirection {
    /// Ramarna som kommer in i porten.
    In,
    /// Ramarna som skickas ut på porten.
    Out,
    #[default]
    Both,
}

impl MirrorDirection {
    pub const ALL: [MirrorDirection; 3] = [MirrorDirection::Both, MirrorDirection::In, MirrorDirection::Out];

    pub fn label(self) -> &'static str {
        match self {
            MirrorDirection::In => "in",
            MirrorDirection::Out => "ut",
            MirrorDirection::Both => "in och ut",
        }
    }

    pub fn incoming(self) -> bool {
        self != MirrorDirection::Out
    }

    pub fn outgoing(self) -> bool {
        self != MirrorDirection::In
    }
}

/// En källport i en portspegling: portens gränssnittsnamn på switchen (för ett
/// bond bondets eller en av kablarnas namn).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct MirrorSource {
    pub port: String,
    #[serde(default)]
    pub direction: MirrorDirection,
}

/// En portspegling: trafiken på källportarna kopieras till målporten.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Mirror {
    #[serde(default)]
    pub sources: Vec<MirrorSource>,
    #[serde(default)]
    pub target: String,
    /// Får målporten bära vanlig trafik också? Av: bara kopiorna.
    #[serde(default, skip_serializing_if = "is_false")]
    pub keep_traffic: bool,
}

/// Portens inställningar för nätåtkomst efter användare (`crate::nac`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct PortNac {
    /// MAC-inloggning (MAB) för enheter utan 802.1X.
    #[serde(default, skip_serializing_if = "is_false")]
    pub mab: bool,
    /// VLAN för den som varken svarar på 802.1X eller godkänns med MAC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_vlan: Option<u16>,
    /// VLAN efter en nekad inloggning. `None` = porten förblir spärrad.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_vlan: Option<u16>,
    /// Sekunder utan 802.1X innan MAC-inloggning eller gäst-VLAN. `None` = 10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait: Option<u16>,
}

impl PortNac {
    pub fn is_empty(&self) -> bool {
        *self == PortNac::default()
    }
}

/// En enhet som får logga in med bara sin MAC-adress (MAB).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct MacAccount {
    /// Adressen, `aa:bb:cc:dd:ee:ff`.
    pub mac: String,
    /// Fritt namn, t.ex. `skrivare`. Skrivs aldrig i serverns filer.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
}

/// Switchens management för 802.1X.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Dot1x {
    /// Managementadressen med prefix, t.ex. `10.0.0.250/24`.
    #[serde(default)]
    pub address: String,
    /// RADIUS-serverns adress.
    #[serde(default)]
    pub server: String,
    /// Delad hemlighet med servern. Tom = `natlabb`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret: String,
    /// VLAN för managementbenet. `None` = bryggans vanliga.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vlan: Option<u16>,
}

/// En datorns 802.1X-inloggning på ett gränssnitt.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct EapLogin {
    pub identity: String,
    /// Lösenordet. Tomt = `natlabb`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct VmConfig {
    /// Diskavbild för QEMU (qcow2, img, iso). Tom = programmet startar
    /// ingen VM, men TAP-gränssnittet skapas så att en egen VM kan använda det.
    #[serde(default)]
    pub disk: String,
    #[serde(default = "vm_mem")]
    pub memory_mb: u32,
    /// MAC-adress för VM:ens nätverkskort. Tom = räknas fram från nodens id.
    #[serde(default)]
    pub mac: String,
    /// Extra argument till QEMU.
    #[serde(default)]
    pub extra_args: String,
    /// Färdig avbild som programmet laddar ner och startar (id i
    /// `vm::catalog()`, t.ex. `"cirros"`). Tom = använd `disk`, eller ingen VM
    /// alls om även `disk` är tom (bara TAP-gränssnittet skapas).
    #[serde(default)]
    pub image: String,
    /// Gästens egna adresser med prefix, sätts med cloud-init. Tom = DHCP.
    #[serde(default)]
    pub addrs: Vec<String>,
    /// Gästens standardgateway. Tom = ingen.
    #[serde(default)]
    pub gateway: String,
    /// Inloggning i gästen (cloud-init). Tom = `natlabb`.
    #[serde(default)]
    pub user: String,
    /// Lösenord i gästen (cloud-init). Tom = `natlabb`.
    #[serde(default)]
    pub password: String,
    /// Antal processorer. 0 = 1.
    #[serde(default)]
    pub cpus: u32,
    /// Visa VM:ens skärm i ett eget fönster. Falskt = textkonsol i programmet.
    #[serde(default)]
    pub graphical: bool,
    /// Starta från nätverket (PXE) i stället för från disken. Se `crate::pxe`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub netboot: bool,
    /// Ett riktigt nätverkssystem, se `crate::vmsys`. Då får maskinen en port
    /// per kabel med adresserna på kabeländen, och `password` är
    /// administratörens lösenord. `None` = en vanlig VM.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<NetSystem>,
}

/// Nätverkssystemet i en VM.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum NetSystem {
    Mikrotik,
    Opnsense,
    Vyos,
}

impl VmConfig {
    pub fn user_or_default(&self) -> &str {
        if self.user.trim().is_empty() {
            "natlabb"
        } else {
            self.user.trim()
        }
    }

    pub fn password_or_default(&self) -> &str {
        if self.password.is_empty() {
            "natlabb"
        } else {
            &self.password
        }
    }
}

fn vm_mem() -> u32 {
    1024
}

impl Default for VmConfig {
    fn default() -> Self {
        VmConfig {
            disk: String::new(),
            memory_mb: 1024,
            mac: String::new(),
            extra_args: String::new(),
            image: String::new(),
            addrs: Vec::new(),
            gateway: String::new(),
            user: String::new(),
            password: String::new(),
            cpus: 0,
            graphical: false,
            netboot: false,
            system: None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Link {
    pub id: LinkId,
    pub a: Endpoint,
    pub b: Endpoint,
    /// Fördröjning, jitter, förlust och bandbredd (samma åt båda hållen).
    /// `None` = en vanlig kabel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netem: Option<Netem>,
    /// Kabeln ingår i ett bond med de andra kablarna mellan samma enheter, se
    /// `crate::bond`. `None` = en egen kabel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bond: Option<BondMode>,
    /// Gruppen mot två switchar (MLAG) som kabeln ingår i, se `crate::bond`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mlag: Option<u32>,
    /// MACsec på kabeln, se `crate::macsec`. `None` = okrypterad.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macsec: Option<crate::macsec::Macsec>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Endpoint {
    pub node: NodeId,
    pub iface: Iface,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Iface {
    /// Gränssnittets namn, högst 15 tecken.
    pub name: String,
    /// Adresser med prefix, t.ex. `10.10.110.10/24`.
    #[serde(default)]
    pub addrs: Vec<String>,
    /// MTU. `None` = kärnans standard (1500).
    #[serde(default)]
    pub mtu: Option<u32>,
    /// I en `Host`: koppla gränssnittet till värdens brygga.
    #[serde(default)]
    pub bridged: bool,
    /// På en port i en switch: VLAN-läget (`bridge vlan` i en Linuxbrygga,
    /// `tag`/`trunks` i Open vSwitch). `None` betyder otaggad i en
    /// Linuxbrygga och trunk för alla VLAN i Open vSwitch.
    #[serde(default)]
    pub vlan: VlanMode,
    /// Otaggat (native) VLAN på en trunkport i en Linuxbrygga: ramar utan
    /// tagg hör till det VLAN:et. `None` = inget. Används inte i Open vSwitch.
    #[serde(default)]
    pub native_vlan: Option<u16>,
    /// Slå på gränssnittet. Sant som standard; falskt för att öva felsökning.
    #[serde(default = "yes")]
    pub up: bool,
    /// VLAN-subgränssnitt på det här gränssnittet (router på en pinne):
    /// `ip link add link trunk name trunk.10 type vlan id 10`.
    #[serde(default)]
    pub vlans: Vec<SubIface>,
    /// Hämta adressen med DHCP (en DHCP-klient startas i namnrymden när
    /// nätet byggs). `addrs` används inte då.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dhcp: bool,
    /// Få en IPv6-adress av routern (SLAAC eller DHCPv6).
    #[serde(default, skip_serializing_if = "Auto6::is_off")]
    pub auto6: Auto6,
    /// Port security på en port i en switch. `None` = av: porten lär sig
    /// alla MAC-adresser som vanligt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port_security: Option<PortSecurity>,
    /// Kräv 802.1X-inloggning på en port i en switch.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dot1x: bool,
    /// Logga in med 802.1X på det här gränssnittet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eap: Option<EapLogin>,
    /// Nätåtkomst på en port med 802.1X: MAC-inloggning, gäst-VLAN och
    /// VLAN efter nekad inloggning. Se `crate::nac`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nac: Option<PortNac>,
    /// Fast MAC-adress på gränssnittet i en dator eller router. Tom = kärnan
    /// väljer en ny vid varje bygge.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mac: String,
    /// Portens kostnad i spanning tree. `None` = efter hastigheten.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stp_cost: Option<u32>,
    /// Portens prioritet i spanning tree (0 till 240 i steg om 16). `None` = 128.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stp_priority: Option<u8>,
    /// QoS-klasser för det som skickas ut här (router, dator, värd, tjänst).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qos: Option<crate::qos::Qos>,
    /// VRF:en gränssnittet hör till, i en dator, router eller värd. Tom =
    /// den vanliga tabellen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vrf: String,
    /// Gränssnittet är trådlöst: länken går till en accesspunkt och byggs
    /// inte som en kabel. Se `crate::wifi`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi: Option<crate::wifi::WifiLogin>,
    /// Röst-VLAN på en accessport i en switch: telefonens trafik går taggad i
    /// det, datorn bakom telefonen otaggad i portens VLAN. Se `crate::voip`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_vlan: Option<u16>,
    /// Fri text om porten (`description`), t.ex. namnet i en importerad
    /// inställning. Påverkar inte bygget.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// Port security på en switchport: vilka MAC-adresser som får använda porten
/// och vad som händer med de andra.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PortSecurity {
    /// Högsta antal MAC-adresser på porten, statiska inräknade (1 till 4096).
    #[serde(default = "one_mac")]
    pub max_macs: u16,
    /// Tillåtna MAC-adresser, utöver de som porten lär sig.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed: Vec<String>,
    /// Sant = lärda adresser ligger kvar (sticky). Falskt = de glöms efter
    /// en stund utan trafik.
    #[serde(default)]
    pub sticky: bool,
    /// Vad som händer när en främmande MAC-adress hörs på porten.
    #[serde(default)]
    pub violation: PortSecurityAction,
}

fn one_mac() -> u16 {
    1
}

impl Default for PortSecurity {
    fn default() -> Self {
        PortSecurity {
            max_macs: 1,
            allowed: Vec::new(),
            sticky: false,
            violation: PortSecurityAction::Protect,
        }
    }
}

/// Åtgärden vid en överträdelse av port security.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum PortSecurityAction {
    /// Släpp paketet utan att räkna eller logga det.
    #[default]
    Protect,
    /// Släpp paketet, räkna det och logga det.
    Restrict,
    /// Stäng av porten (tills den återställs).
    Shutdown,
}

impl PortSecurityAction {
    pub const ALL: [PortSecurityAction; 3] = [
        PortSecurityAction::Protect,
        PortSecurityAction::Restrict,
        PortSecurityAction::Shutdown,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PortSecurityAction::Protect => "skydda",
            PortSecurityAction::Restrict => "begränsa",
            PortSecurityAction::Shutdown => "stäng av porten",
        }
    }
}

/// En MAC-adress med sex grupper om två hexadecimala siffror, t.ex.
/// `aa:bb:cc:dd:ee:ff`.
pub fn mac_ok(s: &str) -> bool {
    let s = s.trim();
    s.len() == 17
        && s.split(':').count() == 6
        && s.split(':')
            .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// MAC-adressen med små bokstäver, eller `None` om den inte är välformad.
pub fn mac_normalized(s: &str) -> Option<String> {
    mac_ok(s).then(|| s.trim().to_ascii_lowercase())
}

/// Ett VLAN-subgränssnitt, `<gränssnitt>.<vid>`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct SubIface {
    pub vid: u16,
    /// Avstängt (`shutdown` på ett SVI).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub down: bool,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default)]
    pub mtu: Option<u32>,
    /// VRF:en undergränssnittet hör till. Tom = den vanliga tabellen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vrf: String,
}

impl SubIface {
    /// Namnet i kärnan, t.ex. `trunk.110`.
    pub fn name(&self, parent: &str) -> String {
        format!("{parent}.{}", self.vid)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub enum VlanMode {
    /// Ingen VLAN-inställning: otaggad port i en Linuxbrygga, men trunk för
    /// alla VLAN i Open vSwitch.
    #[default]
    None,
    /// Accessport i ett VLAN (`tag=110`, `bridge vlan ... pvid untagged`).
    Access(u16),
    /// Trunk som bär de angivna VLAN:en taggade (`trunks=110,120`). I en
    /// Linuxbrygga kan ett av dem vara otaggat, se `Iface::native_vlan`.
    Trunk(Vec<u16>),
}

/// Var ett gränssnitt hamnar i kärnan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    /// Namnrymd, eller `None` för värdens egen.
    pub ns: Option<String>,
    /// Gränssnittets namn.
    pub ifname: String,
}

impl Node {
    /// Namnrymden nodens egna gränssnitt ligger i: nodens namn för `Pc`,
    /// `Router` och `Host`, men `None` (värdens egen) för en `Host` med
    /// `in_root`, för switchar, VM och befintliga gränssnitt.
    pub fn netns(&self) -> Option<&str> {
        if !self.kind.has_netns() || (self.kind == NodeKind::Host && self.ns.in_root) {
            None
        } else {
            Some(self.name.as_str())
        }
    }

    /// Har noden en namnrymd i planen (skapad med `ip netns add`, eller
    /// inkopplad med `ip netns attach` för en `Container`)? Steg som bara
    /// gäller själva skapandet ska också titta på `attaches_netns`.
    pub fn creates_netns(&self) -> bool {
        self.netns().is_some()
    }

    /// Kopplas namnrymden in från en container (`ip netns attach`) i stället
    /// för att skapas? Den lever då så länge containern lever, och dess
    /// veth-par måste tas bort uttryckligen vid nedrivning.
    pub fn attaches_netns(&self) -> bool {
        self.kind == NodeKind::Container
    }

    /// Nätverkssystemet i en VM, se `crate::vmsys`.
    pub fn system(&self) -> Option<NetSystem> {
        self.vm.system.filter(|_| self.kind == NodeKind::Vm)
    }

    /// Containerns namn hos Docker/Podman (`container.name` eller nodens namn).
    pub fn container_name(&self) -> &str {
        if self.container.name.is_empty() {
            &self.name
        } else {
            &self.container.name
        }
    }

    /// Ligger nodens gränssnitt någonstans (namnrymd eller värdens egen)
    /// där de kan ha adresser? Sant för `Pc`, `Router` och `Host`.
    pub fn is_l3(&self) -> bool {
        self.kind.has_netns()
    }
}

impl Topology {
    pub fn node(&self, id: NodeId) -> Option<&Node> {
        self.nodes.iter().find(|n| n.id == id)
    }

    pub fn node_mut(&mut self, id: NodeId) -> Option<&mut Node> {
        self.nodes.iter_mut().find(|n| n.id == id)
    }

    pub fn link(&self, id: LinkId) -> Option<&Link> {
        self.links.iter().find(|l| l.id == id)
    }

    pub fn link_mut(&mut self, id: LinkId) -> Option<&mut Link> {
        self.links.iter_mut().find(|l| l.id == id)
    }

    pub fn alloc_id(&mut self) -> u32 {
        let id = self.next_id.max(1);
        self.next_id = id + 1;
        id
    }

    /// Har noden en egen IPv6-inställning: en adress på något gränssnitt
    /// eller subgränssnitt, en IPv6-gateway eller en IPv6-rutt?
    pub fn uses_ipv6(&self, id: NodeId) -> bool {
        let Some(n) = self.node(id) else { return false };
        !n.ns.ra.is_empty()
            || crate::evpn_gw::uses_ipv6(n)
            || n.ns.vrrp.iter().any(|v| is_v6(&v.address))
            || is_v6(&n.ns.gateway6)
            || is_v6(&n.ns.gateway)
            || n.ns.nat66
            || crate::mpls::of(n).is_some_and(|m| !m.loopback6.trim().is_empty())
            || n.ns.gre.iter().any(|g| !g.address6.trim().is_empty())
            || n.ns.dmvpn.as_ref().is_some_and(|d| !d.address6.trim().is_empty())
            || n.ns.forwards.iter().any(|f| f.addr6().is_some())
            || n.ns.routes.iter().any(|r| is_v6(&r.dest) || is_v6(&r.via))
            || self.links_of(id).filter_map(|l| l.ends_for(id)).any(|(ep, _)| {
                !ep.iface.auto6.is_off()
                    || ep.iface.addrs.iter().any(|a| is_v6(a))
                    || ep.iface.vlans.iter().any(|v| v.addrs.iter().any(|a| is_v6(a)))
            })
    }

    /// Ska planen ställa in IPv6 i noden: den använder IPv6, har en egen
    /// namnrymd och IPv6 är inte avstängt.
    pub fn ipv6_on(&self, id: NodeId) -> bool {
        self.node(id)
            .is_some_and(|n| n.creates_netns() && !n.ns.disable_ipv6)
            && self.uses_ipv6(id)
    }

    /// Länkar som går till en nod.
    /// Byggs noden av den delplan ritningen står för? Alltid utan `here`.
    pub fn is_here(&self, id: NodeId) -> bool {
        self.here
            .is_none_or(|m| crate::machines::machine_of(self, id) == m)
    }

    pub fn links_of(&self, id: NodeId) -> impl Iterator<Item = &Link> {
        self.links
            .iter()
            .filter(move |l| l.a.node == id || l.b.node == id)
    }

    /// Ett ledigt nodnamn med kindens prefix, t.ex. `pc3`.
    pub fn fresh_name(&self, kind: NodeKind) -> String {
        let p = kind.name_prefix();
        (1..)
            .map(|i| format!("{p}{i}"))
            .find(|n| !self.nodes.iter().any(|x| &x.name == n))
            .unwrap()
    }

    /// Lägger till en nod med vettiga standardvärden och returnerar dess id.
    pub fn add_node(&mut self, kind: NodeKind, pos: [f32; 2]) -> NodeId {
        let id = self.alloc_id();
        let name = self.fresh_name(kind);
        let mut ns = NsConfig::default();
        if kind == NodeKind::Router {
            ns.forwarding = true;
        }
        self.nodes.push(Node {
            id,
            name,
            kind,
            pos,
            appliance: Appliance::None,
            lldp: false,
            flow_export: None,
            ssh: Default::default(),
            metrics: None,
            ns,
            switch: SwitchConfig::default(),
            vm: VmConfig::default(),
            azure: AzureConfig::default(),
            aws: AwsConfig::default(),
            container: if kind == NodeKind::Container {
                ContainerConfig {
                    image: "alpine:latest".into(),
                    ..ContainerConfig::default()
                }
            } else {
                ContainerConfig::default()
            },
            machine: None,
            mka: Default::default(),
        });
        id
    }

    /// Lägger till noden för en förinställning (t.ex. en webbserver) med dess
    /// standardvärden. Nodens typ och det som byggs styrs av `ns`, inte av
    /// `appliance`, så planen behöver inte känna till förinställningen.
    pub fn add_appliance(&mut self, appliance: Appliance, pos: [f32; 2]) -> NodeId {
        let id = self.add_node(appliance.node_kind(), pos);
        // Den första noden i ett kluster blir server, resten agenter.
        let has_server = crate::k8s::server(self, crate::k8s::DEFAULT_CLUSTER).is_some();
        let name = (appliance == Appliance::Kubernetes).then(|| {
            (1..)
                .map(|i| format!("k8s{i}"))
                .find(|n| !self.nodes.iter().any(|x| &x.name == n))
                .unwrap()
        });
        if let Some(n) = self.node_mut(id) {
            n.appliance = appliance;
            appliance.configure(n);
            if let Some(name) = name {
                n.name = name;
            }
            if has_server && let Some(k) = &mut n.container.k8s {
                k.role = crate::k8s::Role::Agent;
            }
        }
        if appliance == Appliance::Iptelefon {
            crate::voip::number_new_phone(self, id);
        }
        id
    }

    /// Tar bort en nod och alla dess länkar.
    pub fn remove_node(&mut self, id: NodeId) {
        self.nodes.retain(|n| n.id != id);
        self.links.retain(|l| l.a.node != id && l.b.node != id);
        if let Some(s) = &mut self.sdwan {
            s.forget(id);
        }
    }

    pub fn remove_link(&mut self, id: LinkId) {
        crate::bond::before_remove(self, id);
        self.links.retain(|l| l.id != id);
    }

    /// Lägger till en kabel mellan två noder, med automatiska
    /// gränssnittsnamn. Kontrollerar inte om kopplingen är giltig; det gör
    /// `validate`.
    pub fn add_link(&mut self, a: NodeId, b: NodeId) -> LinkId {
        let id = self.alloc_id();
        let name_a = self.default_ifname(a, b, id);
        let name_b = self.default_ifname(b, a, id);
        let bridged = |t: &Topology, n: NodeId, other: NodeId| {
            // I en värd kopplas kablar mot maskiner till bryggan, kablar mot
            // andra värdar och routrar är underlay.
            t.node(n).is_some_and(|x| x.kind == NodeKind::Host)
                && t.node(other).is_some_and(|o| {
                    matches!(
                        o.kind,
                        NodeKind::Pc
                            | NodeKind::Container
                            | NodeKind::Vm
                            | NodeKind::Switch
                            | NodeKind::OvsSwitch
                    )
                })
        };
        let a_bridged = bridged(self, a, b);
        let b_bridged = bridged(self, b, a);
        let (bond, mlag) = crate::bond::inherited(self, a, b);
        self.links.push(Link {
            id,
            netem: None,
            bond,
            mlag,
            macsec: None,
            a: Endpoint {
                node: a,
                iface: Iface {
                    name: name_a,
                    bridged: a_bridged,
                    up: true,
                    ..Default::default()
                },
            },
            b: Endpoint {
                node: b,
                iface: Iface {
                    name: name_b,
                    bridged: b_bridged,
                    up: true,
                    ..Default::default()
                },
            },
        });
        // Till en accesspunkt kopplas allt in i bryggan, och en dator blir
        // trådlös om den inte redan är det.
        let is_ap = |t: &Topology, n: NodeId| t.node(n).is_some_and(|x| x.ns.ap.is_some());
        for (ap, other) in [(a, b), (b, a)] {
            if !is_ap(self, ap) {
                continue;
            }
            if let Some(l) = self.link_mut(id) {
                let ep = if l.a.node == ap { &mut l.a } else { &mut l.b };
                ep.iface.bridged = true;
            }
            let wireless = self.node(other).is_some_and(|n| n.kind == NodeKind::Pc)
                && !self.links_of(other).any(|l| l.is_radio());
            if wireless {
                crate::wifi::set_radio(self, id, true);
            }
        }
        id
    }

    /// Standardnamn för gränssnittet på `node` i en ny länk mot `peer`.
    ///
    /// - I en namnrymd: `eth0`, `eth1` ... (första lediga i noden).
    /// - På en switch: `v-<peer>` om det får plats och är ledigt, annars
    ///   `v<länkid>-<switch>` avkortat till 15 tecken.
    /// - VM: `tap-<vm>`. Befintligt gränssnitt: nodens namn.
    pub fn default_ifname(&self, node: NodeId, peer: NodeId, link_id: LinkId) -> String {
        let Some(n) = self.node(node) else {
            return format!("if{link_id}");
        };
        let peer_name = self.node(peer).map(|p| p.name.as_str()).unwrap_or("x");
        let used = self.used_ifnames_root();
        match n.kind {
            NodeKind::Pc | NodeKind::Router | NodeKind::Host | NodeKind::Container => {
                let taken: Vec<&str> = self
                    .links_of(node)
                    .map(|l| {
                        if l.a.node == node {
                            l.a.iface.name.as_str()
                        } else {
                            l.b.iface.name.as_str()
                        }
                    })
                    .collect();
                (0..)
                    .map(|i| format!("eth{i}"))
                    .find(|c| !taken.contains(&c.as_str()))
                    .unwrap()
            }
            NodeKind::Switch | NodeKind::OvsSwitch => {
                let first = format!("v-{peer_name}");
                if first.len() <= MAX_IFNAME && !used.contains(&first) {
                    first
                } else {
                    let mut s = format!("v{link_id}-{}", n.name);
                    s.truncate(MAX_IFNAME);
                    s
                }
            }
            NodeKind::Vm => {
                let mut s = format!("tap-{}", n.name);
                s.truncate(MAX_IFNAME);
                // Ett nätverkssystem har en port per kabel: tap1-namn, tap2-namn ...
                let taken: Vec<&str> = self
                    .links_of(node)
                    .filter_map(|l| l.ends_for(node))
                    .map(|(e, _)| e.iface.name.as_str())
                    .collect();
                if n.system().is_some() && taken.contains(&s.as_str()) {
                    s = (1..)
                        .map(|i| {
                            let mut s = format!("tap{i}-{}", n.name);
                            s.truncate(MAX_IFNAME);
                            s
                        })
                        .find(|c| !taken.contains(&c.as_str()))
                        .unwrap_or(s);
                }
                s
            }
            NodeKind::External => n.name.clone(),
            NodeKind::Azure | NodeKind::Aws => {
                let mut s = format!("vx-{}", n.name);
                s.truncate(MAX_IFNAME);
                s
            }
        }
    }

    /// Namn som redan används i värdens namnrymd (switchar och deras portar).
    pub fn used_ifnames_root(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .nodes
            .iter()
            .filter(|n| n.kind.is_switch())
            .map(|n| n.name.clone())
            .collect();
        for l in &self.links {
            for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
                if let Some(p) = self.placement(ep, peer)
                    && p.ns.is_none()
                {
                    v.push(p.ifname);
                }
            }
        }
        v
    }

    /// Var gränssnittet för änden `ep` (med motsatt ände `peer`) hamnar.
    /// `None` för VM-/kortsidan av en länk, som inte har något eget
    /// gränssnitt (det finns bara ett, och det tillhör `peer`).
    pub fn placement(&self, ep: &Endpoint, peer: &Endpoint) -> Option<Placement> {
        let n = self.node(ep.node)?;
        let p = self.node(peer.node)?;
        // Accesspunktens ände av en trådlös länk har inget eget gränssnitt:
        // alla datorer delar dess radiokort.
        if n.kind.is_single_iface() || peer.iface.wifi.is_some() {
            return None;
        }
        // Den här änden. Är den andra sidan en VM eller ett befintligt kort
        // används deras gränssnittsnamn.
        let ifname = if p.kind.is_single_iface() {
            peer.iface.name.clone()
        } else {
            ep.iface.name.clone()
        };
        let ns = n.netns().map(String::from);
        Some(Placement { ns, ifname })
    }

    /// Namnrymden en nod lever i (`None` = värdens).
    pub fn node_ns(&self, id: NodeId) -> Option<String> {
        let n = self.node(id)?;
        if n.kind == NodeKind::Vm || n.kind.is_cloud() {
            // En VM:s TAP (och en molnmaskins VXLAN-enhet) ligger hos den andra sidan.
            let l = self.links_of(id).next()?;
            let other = self.node(l.other(id))?;
            return other.netns().map(String::from);
        }
        n.netns().map(String::from)
    }
}

impl Link {
    /// Är länken trådlös (ingen kabel)?
    pub fn is_radio(&self) -> bool {
        self.a.iface.wifi.is_some() || self.b.iface.wifi.is_some()
    }

    /// Kabelns egenskaper, om något värde är satt.
    pub fn netem_active(&self) -> Option<Netem> {
        self.netem.filter(|n| !n.is_empty())
    }

    /// Änden på `node` och den andra änden.
    pub fn ends_for(&self, node: NodeId) -> Option<(&Endpoint, &Endpoint)> {
        if self.a.node == node {
            Some((&self.a, &self.b))
        } else if self.b.node == node {
            Some((&self.b, &self.a))
        } else {
            None
        }
    }

    pub fn other(&self, node: NodeId) -> NodeId {
        if self.a.node == node {
            self.b.node
        } else {
            self.a.node
        }
    }
}

impl VmConfig {
    /// MAC-adress: den angivna, eller en lokalt administrerad adress
    /// räknad från nodens id (52:54:00 är QEMU:s prefix).
    pub fn mac_for(&self, id: NodeId) -> String {
        if !self.mac.trim().is_empty() {
            return self.mac.trim().to_string();
        }
        format!("52:54:00:4e:{:02x}:{:02x}", (id >> 8) & 0xff, id & 0xff)
    }

    /// MAC-adressen för port `port` (0 är den första) i ett nätverkssystem.
    pub fn mac_for_port(&self, id: NodeId, port: usize) -> String {
        if port == 0 {
            return self.mac_for(id);
        }
        format!(
            "52:54:00:{:02x}:{:02x}:{:02x}",
            0x4e + port as u64,
            (id >> 8) & 0xff,
            id & 0xff
        )
    }
}

impl Topology {
    pub fn to_json(&self) -> anyhow::Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(s: &str) -> anyhow::Result<Self> {
        Ok(serde_json::from_str(s)?)
    }

    /// Läser en labbfil, även en skyddad (se [`crate::skydd`]).
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        crate::skydd::load(path)
    }

    /// Sparar labbfilen som den är: skyddad förblir skyddad.
    pub fn save(&self, path: &std::path::Path) -> anyhow::Result<()> {
        crate::skydd::save_as_is(path, self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_names() {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::OvsSwitch, [0.0, 0.0]);
        let fil = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(fil).unwrap().name = "fil".into();
        let l = t.add_link(sw, fil);
        let l = t.link(l).unwrap();
        assert_eq!(l.a.iface.name, "v-fil");
        assert_eq!(l.b.iface.name, "eth0");
    }

    #[test]
    fn vm_placement_uses_tap_name() {
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let vm = t.add_node(NodeKind::Vm, [0.0, 0.0]);
        let id = t.add_link(sw, vm);
        let l = t.link(id).unwrap().clone();
        let p = t.placement(&l.a, &l.b).unwrap();
        assert_eq!(
            p,
            Placement {
                ns: None,
                ifname: "tap-vm1".into()
            }
        );
        assert!(t.placement(&l.b, &l.a).is_none());
    }

    #[test]
    fn gamla_labb_saknar_tjanster() {
        // En labbfil från före tjänsterna: inga `services` och ingen `appliance`.
        let s = r#"{"name":"gammal","nodes":[{"id":1,"name":"pc1","kind":"Pc","pos":[0.0,0.0],
            "ns":{"gateway":""}}],"links":[],"next_id":2}"#;
        let t = Topology::from_json(s).unwrap();
        let n = t.node(1).unwrap();
        assert!(n.ns.services.is_empty());
        assert_eq!(n.appliance, Appliance::None);
        // Standardvärdena skrivs inte ut, så filen blir som förut.
        let out = t.to_json().unwrap();
        assert!(!out.contains("services") && !out.contains("appliance"));
    }

    #[test]
    fn tjanster_och_forinstallningar() {
        let mut t = Topology::default();
        let id = t.add_appliance(Appliance::Webbserver, [1.0, 2.0]);
        let n = t.node(id).unwrap();
        assert_eq!(n.kind, NodeKind::Pc);
        assert_eq!(n.appliance, Appliance::Webbserver);
        assert_eq!(
            n.ns.services,
            vec![Service {
                kind: ServiceKind::Web,
                engine: ServiceEngine::Nginx,
                ..Service::default()
            }]
        );
        // Förinställningen ändrar ingen typ och inga gränssnitt.
        assert_eq!(t.links_of(id).count(), 0);
        let s = t.to_json().unwrap();
        assert_eq!(Topology::from_json(&s).unwrap(), t);
        assert!(s.contains("\"appliance\": \"webbserver\""));
        // En vanlig nod har ingen förinställning och inga tjänster.
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        assert_eq!(t.node(pc).unwrap().appliance, Appliance::None);
        assert!(t.node(pc).unwrap().ns.services.is_empty());
    }

    #[test]
    fn dns_forinstallningen_skapar_en_dns_tjanst() {
        let mut t = Topology::default();
        let id = t.add_appliance(Appliance::Dns, [1.0, 2.0]);
        let n = t.node(id).unwrap();
        assert_eq!(n.kind, NodeKind::Pc);
        assert_eq!(n.appliance, Appliance::Dns);
        assert_eq!(
            n.ns.services,
            vec![Service {
                kind: ServiceKind::Dns,
                engine: ServiceEngine::Bind9,
                ..Service::default()
            }]
        );
        // Förinställningen syns i paletten med ett eget namn.
        assert_eq!(Appliance::Dns.label(), "DNS-server");
        assert_eq!(Appliance::Dns.node_kind(), NodeKind::Pc);
        assert!(Appliance::ALL.contains(&Appliance::Dns));
        let s = t.to_json().unwrap();
        assert!(s.contains("\"appliance\": \"dns\""));
        assert_eq!(Topology::from_json(&s).unwrap(), t);
    }

    #[test]
    fn lastbalanserarforinstallningen_skapar_en_lastbalanserare() {
        let mut t = Topology::default();
        let id = t.add_appliance(Appliance::Lastbalanserare, [1.0, 2.0]);
        let n = t.node(id).unwrap();
        assert_eq!(n.kind, NodeKind::Pc);
        assert_eq!(n.appliance, Appliance::Lastbalanserare);
        assert_eq!(
            n.ns.services,
            vec![Service {
                kind: ServiceKind::Balancer,
                engine: ServiceEngine::Haproxy,
                ..Service::default()
            }]
        );
        // Förinställningen har ett eget namn i paletten och en egen ikon.
        assert_eq!(Appliance::Lastbalanserare.label(), "Lastbalanserare");
        assert_eq!(Appliance::Lastbalanserare.node_kind(), NodeKind::Pc);
        assert!(Appliance::ALL.contains(&Appliance::Lastbalanserare));
        let s = t.to_json().unwrap();
        assert!(s.contains("\"appliance\": \"lastbalanserare\""));
        assert_eq!(Topology::from_json(&s).unwrap(), t);
    }

    #[test]
    fn databasforinstallningen_skapar_en_databasserver() {
        let mut t = Topology::default();
        let id = t.add_appliance(Appliance::Databasserver, [1.0, 2.0]);
        let n = t.node(id).unwrap();
        assert_eq!(n.kind, NodeKind::Pc);
        assert_eq!(n.appliance, Appliance::Databasserver);
        assert_eq!(
            n.ns.services,
            vec![Service {
                kind: ServiceKind::Database,
                engine: ServiceEngine::Postgres,
                database: "natlabb".into(),
                db_user: "natlabb".into(),
                db_password: "natlabb".into(),
                ..Service::default()
            }]
        );
        assert_eq!(Appliance::Databasserver.label(), "Databasserver");
        assert_eq!(Appliance::Databasserver.node_kind(), NodeKind::Pc);
        assert!(Appliance::ALL.contains(&Appliance::Databasserver));
        let s = t.to_json().unwrap();
        assert!(s.contains("\"appliance\": \"databasserver\""));
        assert!(s.contains("\"database\": \"natlabb\""));
        assert_eq!(Topology::from_json(&s).unwrap(), t);
    }

    #[test]
    fn proxyforinstallningen_skapar_en_proxyserver() {
        let mut t = Topology::default();
        let id = t.add_appliance(Appliance::Proxyserver, [1.0, 2.0]);
        let n = t.node(id).unwrap();
        assert_eq!(n.kind, NodeKind::Pc);
        assert_eq!(n.appliance, Appliance::Proxyserver);
        assert_eq!(
            n.ns.services,
            vec![Service {
                kind: ServiceKind::Proxy,
                engine: ServiceEngine::Squid,
                ..Service::default()
            }]
        );
        assert!(Appliance::ALL.contains(&Appliance::Proxyserver));
        assert_eq!(Appliance::Proxyserver.label(), "Proxyserver");
        assert_eq!(Appliance::Proxyserver.node_kind(), NodeKind::Pc);
        assert_eq!(Appliance::Proxyserver.help().0, "dator som förmedlar trafik");
        let s = t.to_json().unwrap();
        assert!(s.contains("\"appliance\": \"proxyserver\""));
        assert!(s.contains("\"kind\": \"proxy\"") && s.contains("\"engine\": \"squid\""));
        assert_eq!(Topology::from_json(&s).unwrap(), t);
    }

    #[test]
    fn linuxrouterforinstallningen_skapar_en_router_med_nat() {
        let mut t = Topology::default();
        let id = t.add_appliance(Appliance::Linuxrouter, [1.0, 2.0]);
        let n = t.node(id).unwrap();
        assert_eq!(n.kind, NodeKind::Router);
        assert_eq!(n.appliance, Appliance::Linuxrouter);
        assert!(n.ns.forwarding && n.ns.firewall);
        assert_eq!(n.ns.nat_iface, "eth1");
        assert!(n.ns.forwards.is_empty());
        assert_eq!(Appliance::Linuxrouter.label(), "Linux-router");
        assert_eq!(Appliance::Linuxrouter.help().0, "router med NAT och brandvägg");
        assert_eq!(Appliance::Linuxrouter.node_kind(), NodeKind::Router);
        assert!(Appliance::ALL.contains(&Appliance::Linuxrouter));
        let s = t.to_json().unwrap();
        assert!(s.contains("\"appliance\": \"linuxrouter\""));
        assert_eq!(Topology::from_json(&s).unwrap(), t);
    }

    #[test]
    fn brandvaggsforinstallningen_skapar_zoner_och_regler() {
        let mut t = Topology::default();
        let id = t.add_appliance(Appliance::Brandvagg, [1.0, 2.0]);
        let n = t.node(id).unwrap();
        assert_eq!(n.kind, NodeKind::Router);
        assert_eq!(n.appliance, Appliance::Brandvagg);
        assert!(n.ns.forwarding);
        // Brandväggen behöver ingen NAT.
        assert!(n.ns.nat_iface.is_empty() && !n.ns.firewall);
        assert_eq!(
            n.ns.firewall_zones,
            vec![
                FirewallZone {
                    name: "inside".into(),
                    ifaces: vec!["eth0".into()],
                    policy: FirewallAction::Allow,
                },
                FirewallZone {
                    name: "outside".into(),
                    ifaces: vec!["eth1".into()],
                    policy: FirewallAction::Deny,
                },
            ]
        );
        assert_eq!(n.ns.firewall_rules.len(), 2);
        assert_eq!(n.ns.firewall_rules[0].in_zone, "inside");
        assert_eq!(n.ns.firewall_rules[0].out_zone, "outside");
        assert_eq!(n.ns.firewall_rules[0].action, FirewallAction::Allow);
        assert!(!n.ns.firewall_rules[0].log);
        assert_eq!(n.ns.firewall_rules[1].in_zone, "outside");
        assert_eq!(n.ns.firewall_rules[1].action, FirewallAction::Deny);
        assert!(n.ns.firewall_rules[1].log);
        // Reglerna skrivs i tabellen som liveinfon läser.
        assert!(crate::firewall::table(n).contains("comment \"regel 1\""));
        assert_eq!(Appliance::Brandvagg.label(), "Brandvägg");
        assert_eq!(Appliance::Brandvagg.help().0, "router med zoner och regler");
        assert_eq!(Appliance::Brandvagg.node_kind(), NodeKind::Router);
        assert!(Appliance::ALL.contains(&Appliance::Brandvagg));
        let s = t.to_json().unwrap();
        assert!(s.contains("\"appliance\": \"brandvagg\""));
        assert_eq!(Topology::from_json(&s).unwrap(), t);
    }

    #[test]
    fn portvidarebefordran_och_standardvardena() {
        let f = ForwardPort::default();
        assert_eq!(f.proto, ForwardProto::Tcp);
        assert_eq!((f.external, f.port(), f.internal), (0, 0, 0));
        assert!(f.addr().is_none());
        let f = ForwardPort {
            external: 8080,
            to: "10.0.0.10".into(),
            ..ForwardPort::default()
        };
        // Port 0 internt betyder samma port som på WAN-sidan.
        assert_eq!(f.port(), 8080);
        assert_eq!(f.addr().unwrap().to_string(), "10.0.0.10");
        assert_eq!(ForwardProto::Udp.program(), "udp");
        assert_eq!(ForwardProto::ALL.len(), 2);
        // Gamla labbfiler saknar fälten, och tomma värden skrivs inte ut.
        let old = r#"{"name":"gammal","nodes":[{"id":1,"name":"r1","kind":"Router",
            "pos":[0.0,0.0],"ns":{"gateway":""}}],"links":[],"next_id":2}"#;
        let t = Topology::from_json(old).unwrap();
        let n = t.node(1).unwrap();
        assert!(n.ns.nat_iface.is_empty() && n.ns.forwards.is_empty() && !n.ns.firewall);
        let out = t.to_json().unwrap();
        assert!(!out.contains("nat_iface") && !out.contains("forwards") && !out.contains("firewall"));
        let s = serde_json::to_string(&ForwardPort {
            proto: ForwardProto::Udp,
            external: 53,
            to: "10.0.0.53".into(),
            internal: 5353,
        })
        .unwrap();
        assert_eq!(
            serde_json::from_str::<ForwardPort>(&s).unwrap(),
            ForwardPort {
                proto: ForwardProto::Udp,
                external: 53,
                to: "10.0.0.53".into(),
                internal: 5353
            }
        );
    }

    #[test]
    fn brandvaggens_forinstallningar_och_standardvardena() {
        // Ett paket som ingen regel tillåter nekas.
        assert_eq!(FirewallAction::default(), FirewallAction::Deny);
        assert_eq!(FirewallAction::Allow.program(), "accept");
        assert_eq!(FirewallAction::Deny.program(), "drop");
        assert_eq!(FirewallAction::Reject.program(), "reject");
        assert_eq!(
            [
                FirewallAction::Allow.label(),
                FirewallAction::Deny.label(),
                FirewallAction::Reject.label()
            ],
            ["tillåt", "neka", "avvisa"]
        );
        assert_eq!(FirewallAction::ALL.len(), 3);
        // Alla protokoll matchar allt och använder ingen port.
        assert_eq!(FirewallProto::default(), FirewallProto::Any);
        assert_eq!(
            [
                FirewallProto::Any.program(),
                FirewallProto::Tcp.program(),
                FirewallProto::Udp.program(),
                FirewallProto::Icmp.program()
            ],
            ["", "tcp", "udp", "icmp"]
        );
        assert!(FirewallProto::Tcp.has_ports() && FirewallProto::Udp.has_ports());
        assert!(!FirewallProto::Any.has_ports() && !FirewallProto::Icmp.has_ports());
        assert_eq!(
            [
                FirewallProto::Any.label(),
                FirewallProto::Tcp.label(),
                FirewallProto::Udp.label(),
                FirewallProto::Icmp.label()
            ],
            ["Alla", "TCP", "UDP", "ICMP"]
        );
        assert_eq!(FirewallProto::ALL.len(), 4);
        let z = FirewallZone::default();
        assert!(z.name.is_empty() && z.ifaces.is_empty() && z.policy == FirewallAction::Deny);
        let r = FirewallRule::default();
        assert!(r.in_zone.is_empty() && r.out_zone.is_empty());
        assert!(r.source.is_empty() && r.destination.is_empty());
        assert_eq!(
            (r.proto, r.port, r.action, r.log),
            (FirewallProto::Any, 0, FirewallAction::Deny, false)
        );
        // Gamla labbfiler saknar fälten, och tomma värden skrivs inte ut.
        let old = r#"{"name":"gammal","nodes":[{"id":1,"name":"fw1","kind":"Router",
            "pos":[0.0,0.0],"ns":{"gateway":""}}],"links":[],"next_id":2}"#;
        let t = Topology::from_json(old).unwrap();
        let n = t.node(1).unwrap();
        assert!(n.ns.firewall_zones.is_empty() && n.ns.firewall_rules.is_empty());
        let out = t.to_json().unwrap();
        assert!(!out.contains("firewall_zones") && !out.contains("firewall_rules"));
        // Zoner och regler skrivs ut och läses tillbaka likadant.
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let n = t.node_mut(id).unwrap();
        n.ns.firewall_zones = vec![FirewallZone {
            name: "inside".into(),
            ifaces: vec!["eth0".into()],
            policy: FirewallAction::Allow,
        }];
        n.ns.firewall_rules = vec![FirewallRule {
            in_zone: "inside".into(),
            proto: FirewallProto::Tcp,
            port: 443,
            action: FirewallAction::Allow,
            log: true,
            ..FirewallRule::default()
        }];
        let s = t.to_json().unwrap();
        assert!(s.contains("\"firewall_zones\"") && s.contains("\"firewall_rules\""));
        assert!(s.contains("\"policy\": \"allow\""));
        assert!(s.contains("\"proto\": \"tcp\"") && s.contains("\"log\": true"));
        assert_eq!(Topology::from_json(&s).unwrap(), t);
    }

    #[test]
    fn databasmotorn_och_standardvardena() {
        assert!(ServiceEngine::Postgres.suits(ServiceKind::Database));
        assert!(!ServiceEngine::Postgres.suits(ServiceKind::Web));
        assert!(!ServiceEngine::Nginx.suits(ServiceKind::Database));
        assert_eq!(
            ServiceEngine::for_kind(ServiceKind::Database),
            vec![ServiceEngine::Postgres]
        );
        assert_eq!(
            ServiceEngine::from_program("postgres"),
            Some(ServiceEngine::Postgres)
        );
        assert_eq!(ServiceEngine::Postgres.package(), "postgresql");
        assert_eq!(ServiceEngine::Postgres.label(), "PostgreSQL");
        assert_eq!(ServiceEngine::Postgres.kind(), ServiceKind::Database);
        assert_eq!(ServiceKind::Database.port(), 5432);
        assert_eq!(ServiceKind::Database.label(), "databasservern");
        // En gammal tjänst utan databaskfälten får tomma standardvärden,
        // och de skrivs inte ut när de är tomma.
        let old = r#"{"kind":"database","engine":"postgres","port":0,"page":""}"#;
        let s: Service = serde_json::from_str(old).unwrap();
        assert!(s.database.is_empty() && s.db_user.is_empty());
        assert!(s.db_password.is_empty() && s.allowed_networks.is_empty());
        assert!(s.sql.is_empty());
        let out = serde_json::to_string(&s).unwrap();
        assert!(!out.contains("\"database\":"));
    }

    #[test]
    fn dns_tjansten_och_posterna() {
        // Motorerna passar bara till sitt eget tjänsteslag.
        assert_eq!(
            ServiceEngine::for_kind(ServiceKind::Web),
            vec![ServiceEngine::Nginx, ServiceEngine::Apache]
        );
        assert_eq!(
            ServiceEngine::for_kind(ServiceKind::Dns),
            vec![ServiceEngine::Bind9, ServiceEngine::Dnsmasq]
        );
        assert_eq!(ServiceEngine::from_program("named"), Some(ServiceEngine::Bind9));
        assert_eq!(
            ServiceEngine::from_program("dnsmasq"),
            Some(ServiceEngine::Dnsmasq)
        );
        assert_eq!(ServiceEngine::Bind9.package(), "bind9");
        assert_eq!(ServiceEngine::Dnsmasq.package(), "dnsmasq");
        assert_eq!(ServiceKind::Web.port(), 80);
        assert_eq!(ServiceKind::Dns.port(), 53);
        assert_eq!(ServiceKind::Dns.label(), "DNS-servern");
        assert_eq!(DnsRecordKind::Aaaa.label(), "AAAA");
        assert_eq!(DnsRecordKind::Ptr.label(), "PTR");
        // En DNS-tjänst med zoner överlever en JSON-runda.
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(id).unwrap().ns.services = vec![Service {
            kind: ServiceKind::Dns,
            engine: ServiceEngine::Bind9,
            listen: "10.0.0.53".into(),
            forwarders: vec!["10.0.0.1".into()],
            zones: vec![Zone {
                name: "exempel.se".into(),
                records: vec![DnsRecord {
                    kind: DnsRecordKind::A,
                    name: "www".into(),
                    value: "10.0.0.2".into(),
                    priority: 0,
                }],
                ..Zone::default()
            }],
            ..Service::default()
        }];
        let s = t.to_json().unwrap();
        assert!(s.contains("\"kind\": \"dns\"") && s.contains("\"engine\": \"bind9\""));
        assert!(s.contains("\"zones\"") && s.contains("\"forwarders\""));
        assert!(s.contains("\"listen\": \"10.0.0.53\""));
        assert_eq!(Topology::from_json(&s).unwrap(), t);
        // En gammal fil utan de nya fälten får tomma standardvärden.
        let old = r#"{"kind":"dns","engine":"dnsmasq","port":0,"page":""}"#;
        let s: Service = serde_json::from_str(old).unwrap();
        assert!(s.zones.is_empty() && s.forwarders.is_empty());
        assert!(s.listen.is_empty());
    }

    #[test]
    fn lastbalanseraren_och_backendarna() {
        // Nginx passar både webbservern och lastbalanseraren, HAProxy bara
        // lastbalanseraren.
        assert!(ServiceEngine::Nginx.suits(ServiceKind::Web));
        assert!(ServiceEngine::Nginx.suits(ServiceKind::Balancer));
        assert!(ServiceEngine::Haproxy.suits(ServiceKind::Balancer));
        assert!(!ServiceEngine::Haproxy.suits(ServiceKind::Web));
        assert!(!ServiceEngine::Apache.suits(ServiceKind::Balancer));
        assert!(!ServiceEngine::Bind9.suits(ServiceKind::Balancer));
        assert_eq!(
            ServiceEngine::for_kind(ServiceKind::Balancer),
            vec![ServiceEngine::Nginx, ServiceEngine::Haproxy]
        );
        assert_eq!(
            ServiceEngine::from_program("haproxy"),
            Some(ServiceEngine::Haproxy)
        );
        assert_eq!(ServiceEngine::Haproxy.package(), "haproxy");
        assert_eq!(ServiceEngine::Haproxy.label(), "HAProxy");
        assert_eq!(ServiceEngine::Haproxy.kind(), ServiceKind::Balancer);
        assert_eq!(ServiceKind::Balancer.port(), 80);
        assert_eq!(ServiceKind::Balancer.label(), "lastbalanseraren");
        assert_eq!(BalanceAlgorithm::Leastconn.label(), "minst antal anslutningar");
        assert_eq!(BalanceAlgorithm::Source.label(), "samma klientadress");
        // Backendens port 0 betyder 80.
        let b = Backend {
            address: "10.0.0.2".into(),
            port: 0,
        };
        assert_eq!(b.port(), 80);
        assert_eq!(
            Backend {
                port: 8080,
                ..b.clone()
            }
            .port(),
            8080
        );
        // Standardvärdena för en ny tjänst: inga backends, varvtur och
        // hälsokontroll på.
        let s = Service::default();
        assert!(s.backends.is_empty());
        assert_eq!(s.algorithm, BalanceAlgorithm::Roundrobin);
        assert!(s.health_check);
        // En lastbalanserare med backends överlever en JSON-runda.
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(id).unwrap().ns.services = vec![Service {
            kind: ServiceKind::Balancer,
            engine: ServiceEngine::Haproxy,
            backends: vec![
                b.clone(),
                Backend {
                    address: "fd00::2".into(),
                    port: 8080,
                },
            ],
            algorithm: BalanceAlgorithm::Source,
            health_check: false,
            ..Service::default()
        }];
        let s = t.to_json().unwrap();
        assert!(s.contains("\"kind\": \"balancer\"") && s.contains("\"engine\": \"haproxy\""));
        assert!(s.contains("\"backends\"") && s.contains("\"algorithm\": \"source\""));
        assert!(s.contains("\"health_check\": false"));
        assert_eq!(Topology::from_json(&s).unwrap(), t);
        // En gammal fil utan de nya fälten får inga backends, varvtur och
        // hälsokontroll på.
        let old = r#"{"kind":"balancer","engine":"haproxy","port":0,"page":""}"#;
        let s: Service = serde_json::from_str(old).unwrap();
        assert!(s.backends.is_empty());
        assert_eq!(s.algorithm, BalanceAlgorithm::Roundrobin);
        assert!(s.health_check);
    }

    #[test]
    fn proxyservern_och_motorerna() {
        // Squid och Tinyproxy passar bara proxyservern.
        assert!(ServiceEngine::Squid.suits(ServiceKind::Proxy));
        assert!(ServiceEngine::Tinyproxy.suits(ServiceKind::Proxy));
        assert!(!ServiceEngine::Squid.suits(ServiceKind::Web));
        assert!(!ServiceEngine::Nginx.suits(ServiceKind::Proxy));
        assert_eq!(
            ServiceEngine::for_kind(ServiceKind::Proxy),
            vec![ServiceEngine::Squid, ServiceEngine::Tinyproxy]
        );
        assert_eq!(ServiceEngine::from_program("squid"), Some(ServiceEngine::Squid));
        assert_eq!(
            ServiceEngine::from_program("tinyproxy"),
            Some(ServiceEngine::Tinyproxy)
        );
        assert_eq!(ServiceEngine::Squid.package(), "squid");
        assert_eq!(ServiceEngine::Tinyproxy.package(), "tinyproxy");
        assert_eq!(ServiceEngine::Squid.label(), "Squid");
        assert_eq!(ServiceEngine::Tinyproxy.label(), "Tinyproxy");
        assert_eq!(ServiceEngine::Squid.kind(), ServiceKind::Proxy);
        assert_eq!(ServiceEngine::Tinyproxy.kind(), ServiceKind::Proxy);
        assert_eq!(ServiceKind::Proxy.port(), 3128);
        assert_eq!(ServiceKind::Proxy.label(), "proxyservern");
        // En proxy med nät och blockerade domäner överlever en JSON-runda.
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.node_mut(id).unwrap().ns.services = vec![Service {
            kind: ServiceKind::Proxy,
            engine: ServiceEngine::Tinyproxy,
            allowed_networks: vec!["10.70.0.0/24".into()],
            blocked_domains: vec!["exempel.se".into()],
            ..Service::default()
        }];
        let s = t.to_json().unwrap();
        assert!(s.contains("\"kind\": \"proxy\"") && s.contains("\"engine\": \"tinyproxy\""));
        assert!(s.contains("\"blocked_domains\""));
        assert_eq!(Topology::from_json(&s).unwrap(), t);
        // En gammal fil utan de nya fälten får tomma standardvärden.
        let old = r#"{"kind":"proxy","engine":"squid","port":0,"page":""}"#;
        let s: Service = serde_json::from_str(old).unwrap();
        assert!(s.allowed_networks.is_empty() && s.blocked_domains.is_empty());
    }

    #[test]
    fn port_security_json() {
        let mut t = Topology::default();
        let s = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let p = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let l = t.add_link(s, p);
        t.link_mut(l).unwrap().a.iface.port_security = Some(PortSecurity {
            max_macs: 2,
            allowed: vec!["02:00:00:00:00:AA".into()],
            sticky: true,
            violation: PortSecurityAction::Shutdown,
        });
        let json = t.to_json().unwrap();
        assert!(json.contains("\"port_security\"") && json.contains("\"shutdown\""));
        assert_eq!(Topology::from_json(&json).unwrap(), t);
        // En gammal fil utan fältet läses som "port security av".
        let old: Iface = serde_json::from_str(r#"{"name":"eth0"}"#).unwrap();
        assert!(old.port_security.is_none());
        assert_eq!(PortSecurity::default().max_macs, 1);
        assert_eq!(PortSecurity::default().violation, PortSecurityAction::Protect);
        assert_eq!(PortSecurityAction::Restrict.label(), "begränsa");
    }

    #[test]
    fn mac_addresses_normalize() {
        assert!(mac_ok("aa:bb:cc:dd:ee:ff"));
        assert!(mac_ok("AA:BB:CC:DD:EE:FF"));
        assert!(!mac_ok("aa:bb:cc:dd:ee"));
        assert!(!mac_ok("aa:bb:cc:dd:ee:zz"));
        assert_eq!(
            mac_normalized("AA:BB:CC:DD:EE:FF").as_deref(),
            Some("aa:bb:cc:dd:ee:ff")
        );
        assert_eq!(mac_normalized("inte-en-mac"), None);
    }

    #[test]
    fn idsforinstallningen_och_motorerna() {
        // Suricata och Snort passar bara IDS/IPS-tjänsten.
        for e in [ServiceEngine::Suricata, ServiceEngine::Snort] {
            assert!(e.suits(ServiceKind::Ids));
            assert!(!e.suits(ServiceKind::Web));
            assert_eq!(e.kind(), ServiceKind::Ids);
        }
        assert!(!ServiceEngine::Squid.suits(ServiceKind::Ids));
        assert_eq!(
            ServiceEngine::for_kind(ServiceKind::Ids),
            vec![ServiceEngine::Suricata, ServiceEngine::Snort]
        );
        assert_eq!(
            ServiceEngine::from_program("suricata"),
            Some(ServiceEngine::Suricata)
        );
        assert_eq!(ServiceEngine::from_program("snort"), Some(ServiceEngine::Snort));
        assert_eq!(ServiceEngine::Suricata.package(), "suricata");
        assert_eq!(ServiceEngine::Snort.package(), "snort");
        assert_eq!(ServiceEngine::Suricata.label(), "Suricata");
        assert_eq!(ServiceKind::Ids.label(), "IDS/IPS-tjänsten");
        assert!(ServiceKind::ALL.contains(&ServiceKind::Ids));
        // Paletten skapar en router med vidarebefordran och en IDS med standardreglerna.
        let mut t = Topology::default();
        let id = t.add_appliance(Appliance::Ids, [1.0, 2.0]);
        let n = t.node(id).unwrap();
        assert_eq!(n.kind, NodeKind::Router);
        assert_eq!(n.appliance, Appliance::Ids);
        assert!(n.ns.forwarding);
        assert_eq!(
            n.ns.services,
            vec![Service {
                kind: ServiceKind::Ids,
                engine: ServiceEngine::Suricata,
                ids_rules: crate::ids::default_rules(),
                ..Service::default()
            }]
        );
        assert!(Appliance::ALL.contains(&Appliance::Ids));
        assert_eq!(Appliance::Ids.label(), "IDS/IPS");
        assert_eq!(Appliance::Ids.node_kind(), NodeKind::Router);
        assert!(!Appliance::Ids.help().0.is_empty());
        // Läge, gränssnitt och regler överlever en JSON-runda, och reglerna får
        // standardvärden för det som saknas.
        t.node_mut(id).unwrap().ns.services[0].ids_mode = IdsMode::Ips;
        t.node_mut(id).unwrap().ns.services[0].ids_iface = "eth1".into();
        t.node_mut(id).unwrap().ns.services[0].ids_rules[1].enabled = false;
        let s = t.to_json().unwrap();
        assert!(s.contains("\"appliance\": \"ids\""));
        assert!(s.contains("\"kind\": \"ids\"") && s.contains("\"engine\": \"suricata\""));
        assert!(s.contains("\"ids_mode\": \"ips\"") && s.contains("\"ids_iface\": \"eth1\""));
        assert_eq!(Topology::from_json(&s).unwrap(), t);
        let r: IdsRule = serde_json::from_str(r#"{"name":"x"}"#).unwrap();
        assert_eq!(
            (r.enabled, r.action, r.proto, r.port),
            (true, IdsAction::Alert, IdsProto::Tcp, 0)
        );
        // En gammal fil utan de nya fälten får standardvärden.
        let old = r#"{"kind":"ids","engine":"snort","port":0,"page":""}"#;
        let s: Service = serde_json::from_str(old).unwrap();
        assert_eq!(
            (s.ids_mode, s.ids_iface.as_str(), s.ids_rules.len()),
            (IdsMode::Ids, "", 0)
        );
    }

    #[test]
    fn json_roundtrip() {
        let mut t = Topology::default();
        let a = t.add_node(NodeKind::Host, [1.0, 2.0]);
        let b = t.add_node(NodeKind::Pc, [3.0, 4.0]);
        t.add_link(a, b);
        let s = t.to_json().unwrap();
        assert_eq!(Topology::from_json(&s).unwrap(), t);
    }
}

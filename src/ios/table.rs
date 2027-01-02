//! Den enda kommandotabellen: hjälpen (`?`), Tab och körningen läser här, och
//! Handbokens tabell kontrolleras mot den.
//!
//! Syntaxen är ord för ord: `<...>` är ett värde, `{a|b}` ett av orden och
//! `[...]` kan utelämnas.

use super::{Env, Mode, Reply, aaa, acl, config, macsec, routemap, show, ssh, switching, tunnel};
use crate::model::NodeKind;

/// Lägena som bitar.
pub mod mode {
    pub const USER: u32 = 1;
    pub const PRIV: u32 = 2;
    pub const CONFIG: u32 = 4;
    pub const IF: u32 = 8;
    pub const VLAN: u32 = 16;
    pub const OSPF: u32 = 32;
    pub const BGP: u32 = 64;
    pub const RIP: u32 = 128;
    pub const DHCP: u32 = 256;
    pub const VRF: u32 = 512;
    pub const LINE: u32 = 1024;
    pub const ACL: u32 = 2048;
    pub const RMAP: u32 = 8192;
    pub const SVI: u32 = 4096;
    pub const CHAIN: u32 = 1 << 14;
    pub const CHAINUSER: u32 = 1 << 15;
    pub const SERVER: u32 = 1 << 16;
    pub const GROUP: u32 = 1 << 17;
    pub const KEYCHAIN: u32 = 1 << 18;
    pub const MKA: u32 = 1 << 19;
    pub const EIGRP: u32 = 1 << 20;
    pub const EXEC: u32 = USER | PRIV;
    pub const SUB: u32 = IF
        | VLAN
        | OSPF
        | BGP
        | RIP
        | DHCP
        | VRF
        | LINE
        | ACL
        | RMAP
        | SVI
        | CHAIN
        | CHAINUSER
        | SERVER
        | GROUP
        | KEYCHAIN
        | MKA
        | EIGRP;
}
use mode::*;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dev {
    Any,
    Router,
    Switch,
}

impl Dev {
    pub fn allows(self, kind: NodeKind) -> bool {
        match self {
            Dev::Any => true,
            Dev::Router => !kind.is_switch(),
            Dev::Switch => kind.is_switch(),
        }
    }

    /// Ordet i tabellen i handboken.
    pub fn label(self) -> &'static str {
        match self {
            Dev::Any => "båda",
            Dev::Router => "router",
            Dev::Switch => "switch",
        }
    }
}

pub(crate) type Run = fn(&mut Env<'_, '_>, &[String]) -> Result<Reply, String>;

pub struct Cmd {
    pub modes: u32,
    pub dev: Dev,
    pub syntax: &'static str,
    pub help: &'static str,
    /// Ändrar ritningen eller filen (nekas vid bara läsning).
    pub writes: bool,
    pub(crate) run: Run,
}

const fn cmd(modes: u32, dev: Dev, syntax: &'static str, help: &'static str, run: Run) -> Cmd {
    Cmd {
        modes,
        dev,
        syntax,
        help,
        writes: false,
        run,
    }
}

/// Ett kommando som ändrar ritningen eller filen.
const fn set(modes: u32, dev: Dev, syntax: &'static str, help: &'static str, run: Run) -> Cmd {
    Cmd {
        modes,
        dev,
        syntax,
        help,
        writes: true,
        run,
    }
}

use Dev::{Any, Router, Switch};

/// Alla kommandon. Ordningen avgör vid lika träff, och är tabellen i handboken.
#[rustfmt::skip]
pub static COMMANDS: &[Cmd] = &[
    // Lägen.
    cmd(EXEC, Any, "enable", "Privilegierat läge (#)", config::enable),
    cmd(PRIV, Any, "disable", "Tillbaka till användarläget (>)", config::disable),
    set(PRIV, Any, "configure terminal", "Ändra ritningen", config::configure),
    cmd(EXEC, Any, "exit", "Stäng kommandoraden", config::close),
    cmd(EXEC, Any, "logout", "Stäng kommandoraden", config::close),
    cmd(CONFIG | SUB, Any, "exit", "Ett läge upp", config::exit),
    cmd(CONFIG | SUB, Any, "end", "Tillbaka till #", config::end),
    cmd(CONFIG | SUB, Any, "do <line>", "Kör ett kommando från # härifrån", config::nothing),
    set(PRIV, Any, "write [memory]", "Spara labbfilen", config::write),
    set(PRIV, Any, "copy running-config startup-config", "Spara labbfilen", config::write),
    cmd(EXEC, Any, "terminal length <num>", "Rader per sida över SSH (0: allt på en gång)", ssh::terminal_length),
    cmd(EXEC, Any, "terminal width <num>", "Ingen verkan: raderna bryts inte", ssh::terminal_width),

    // Prova nätet.
    cmd(EXEC, Any, "ping <host> [repeat <num>]", "Skicka ICMP från enheten", show::ping),
    cmd(EXEC, Any, "traceroute <host>", "Visa vägen till en adress", show::traceroute),

    // show.
    cmd(EXEC, Any, "show version", "Enheten och programmets version", show::version),
    cmd(EXEC, Any, "show history", "Raderna du har skrivit", show::history),
    cmd(PRIV, Any, "show running-config", "Ritningens inställningar för enheten", show::running),
    cmd(EXEC, Any, "show ip interface brief", "Gränssnitt, adresser och läge", show::ip_brief),
    cmd(EXEC, Any, "show ipv6 interface brief", "Gränssnitt och IPv6-adresser", show::ipv6_brief),
    cmd(EXEC, Any, "show interfaces", "Alla gränssnitt med räknare", show::interfaces),
    cmd(EXEC, Router, "show dmvpn", "DMVPN-grannarna", tunnel::show_dmvpn),
    cmd(EXEC, Router, "show ip nhrp", "NHRP-cachen och genvägarna", tunnel::show_nhrp),
    cmd(EXEC, Router, "show ipv6 nhrp", "NHRP-cachen för IPv6", tunnel::show_nhrp6),
    cmd(EXEC, Router, "show interfaces tunnel", "Tunnlarna med räknare", tunnel::show),
    cmd(EXEC, Router, "show sdwan", "SD-WAN: tunnlar och vald väg", tunnel::show_sdwan),
    cmd(EXEC, Any, "show interfaces <if>", "Ett gränssnitt med räknare", show::interfaces),
    cmd(EXEC, Switch, "show interfaces trunk", "Trunkportarna och deras VLAN", show::trunks),
    cmd(EXEC, Any, "show ip route [vrf <name>]", "Routingtabellen (på en switch: dess routers)", show::ip_route),
    cmd(EXEC, Router, "show ipv6 route", "Routingtabellen för IPv6", show::ipv6_route),
    cmd(EXEC, Router, "show arp", "ARP-tabellen", show::arp),
    cmd(EXEC, Router, "show ip arp", "ARP-tabellen", show::arp),
    cmd(EXEC, Switch, "show mac address-table", "Inlärda MAC-adresser", show::mac_table),
    cmd(EXEC, Switch, "show vlan [brief]", "VLAN och deras portar", show::vlans),
    cmd(EXEC, Any, "show lldp neighbors", "Grannar som LLDP har hört", show::lldp),
    cmd(EXEC, Any, "show macsec summary", "MACsec-portarna, chiffer och räknare", macsec::show_summary),
    cmd(EXEC, Any, "show mka sessions", "Nyckelförhandlingen på MACsec-portarna", macsec::show_sessions),
    cmd(EXEC, Any, "show wlan summary", "Labbets trådlösa nät", show::wlan::summary),
    cmd(EXEC, Any, "show wireless client summary", "Trådlösa datorer och deras accesspunkt", show::wlan::clients),
    cmd(EXEC, Switch, "show spanning-tree mst", "MSTP: roll och läge per instans", show::mst),
    cmd(EXEC, Switch, "show spanning-tree", "Rotbrygga och portarnas läge", show::spanning_tree),
    cmd(EXEC, Any, "show ip flow export", "Flödesexporten och dess räknare", show::flow::export),
    cmd(EXEC, Any, "show ip cache flow", "Flödena enheten har exporterat (5 min)", show::flow::cache),
    cmd(EXEC, Any, "show flow top", "Största avsändare, mottagare och portar (5 min)", show::flow::top),
    cmd(EXEC, Router, "show segment-routing mpls", "Nod-SID med etikett och väg", show::sr::segment_routing),
    cmd(EXEC, Router, "show segment-routing traffic-eng policy", "SR-policyer och deras läge", show::sr::policies),
    cmd(EXEC, Router, "show mpls forwarding-table", "Etiketterna i LFIB", show::sr::forwarding_table),
    cmd(EXEC, Router, "show ip ospf neighbor", "OSPF-grannarna", show::ospf_neighbors),
    cmd(EXEC, Router, "show ip bgp summary", "BGP-sessionerna", show::bgp_summary),
    cmd(EXEC, Router, "show rpki prefix-table", "ROA:erna från RPKI-servern", show::rpki_table),
    cmd(EXEC, Router, "show rpki cache-connection", "Kontakten med RPKI-servern", show::rpki_cache),
    cmd(EXEC, Router, "show bgp ipv4 unicast rpki {invalid|valid|notfound}", "BGP-rutter efter ursprungskontrollen", show::rpki_routes),
    cmd(EXEC, Router, "show ip eigrp neighbors", "EIGRP-grannarna", show::eigrp::neighbors),
    cmd(EXEC, Router, "show ip eigrp topology", "EIGRP:s topologitabell", show::eigrp::topology),
    cmd(EXEC, Router, "show ip eigrp interfaces", "Gränssnitten i EIGRP", show::eigrp::interfaces),
    cmd(EXEC, Router, "show ip rip neighbors", "Routrarna RIP har hört", show::rip_neighbors),
    cmd(EXEC, Any, "show etherchannel summary", "Bond och deras kablar", show::etherchannel),
    cmd(EXEC, Router, "show ip nat translations", "Aktiva NAT-översättningar", show::nat_translations),
    cmd(EXEC, Router, "show dns policy", "Spärr och omstyrning av DNS, och vem som försökt", show::dns_policy),
    cmd(EXEC, Any, "show access-lists [<name>]", "Access-listorna med träffar", acl::show_lists),
    cmd(EXEC, Any, "show ip access-lists [<name>]", "Access-listorna med träffar", acl::show_lists),
    cmd(EXEC, Any, "show ip interface [<if>]", "Gränssnitt med access-listor", acl::ip_interface),
    set(PRIV, Any, "clear access-list counters", "Nollställ träffräknarna", acl::clear),
    cmd(EXEC, Any, "show ipv6 access-list [<name>]", "IPv6-access-listorna med träffar", acl::show_lists6),
    set(PRIV, Any, "clear ipv6 access-list [<name>]", "Nollställ IPv6-räknarna", acl::clear6),
    cmd(EXEC, Any, "show standby [brief]", "HSRP-grupperna (virtuell gateway)", show::standby),
    cmd(EXEC, Any, "show vrrp [brief]", "VRRP-grupperna", show::vrrp),
    cmd(EXEC, Router, "show ip dhcp binding", "Utdelade DHCP-adresser", show::dhcp_bindings),
    cmd(EXEC, Router, "show ip admission", "Gästportalens inloggade", show::admission),
    cmd(EXEC, Router, "show ip dhcp pool", "DHCP-poolerna", show::dhcp_pools),
    cmd(EXEC, Switch, "show ip dhcp snooping", "DHCP snooping och betrodda portar", show::snooping),
    cmd(EXEC, Switch, "show ipv6 nd raguard", "RA Guard, DHCPv6 Guard och kastade paket", show::ra_guard),
    cmd(EXEC, Switch, "show monitor session", "Portspeglingen", show::monitor),
    cmd(EXEC, Router, "show vrf", "VRF:erna och deras gränssnitt", show::vrfs),
    cmd(EXEC, Any, "show route-map [<name>]", "route-maps för policyrouting och BGP, med träffar", routemap::show_route_map),
    cmd(EXEC, Any, "show ip policy", "Gränssnitten med ip policy", routemap::show_ip_policy),
    cmd(EXEC, Any, "show clock", "Datorns klocka", switching::clock),
    cmd(EXEC, Any, "show users", "Vem som är inloggad", ssh::show_users),
    cmd(EXEC, Any, "show ssh", "SSH-sessionerna", ssh::show_ssh),
    cmd(EXEC, Any, "show ip ssh", "Är SSH på?", ssh::show_ip_ssh),
    cmd(EXEC, Any, "show lldp", "Är LLDP på?", switching::lldp_status),
    cmd(EXEC, Any, "show ipv6 interface", "Se show ipv6 interface brief", ssh::show_ipv6_interface),
    cmd(EXEC, Any, "show cdp", "CDP finns inte i Nätlabb", ssh::show_cdp),
    cmd(EXEC, Any, "show cdp neighbors", "Grannar (LLDP, annars ritningens kablar)", switching::cdp),
    cmd(EXEC, Any, "show interfaces description", "Portarnas läge och texter", switching::descriptions),
    cmd(EXEC, Switch, "show interfaces switchport", "Portarnas VLAN-läge i ritningen", switching::switchport),
    cmd(EXEC, Switch, "show port-security", "Portar med port security", switching::port_security_table),
    cmd(EXEC, Switch, "show authentication sessions [interface <if>]", "Vem som är inloggad på portarna", show::auth_sessions),
    cmd(EXEC, Switch, "show dot1x all", "Portarna med 802.1X", show::dot1x_all),

    // MACsec.
    set(CONFIG, Any, "key chain <name> macsec", "Nyckelkedja för MACsec", macsec::key_chain),
    set(CONFIG, Any, "no key chain <name>", "Ta bort nyckelkedjan", macsec::no_key_chain),
    set(KEYCHAIN, Any, "key <name>", "Nyckelns namn (CKN, hex)", macsec::key),
    set(KEYCHAIN, Any, "key-string <name>", "Nyckeln (CAK, 32 eller 64 hex)", macsec::key_string),
    set(CONFIG, Any, "mka policy <name>", "MKA-policy", macsec::mka_policy),
    set(CONFIG, Any, "no mka policy <name>", "Ta bort MKA-policyn", macsec::no_mka_policy),
    set(MKA, Any, "macsec-cipher-suite {gcm-aes-128|gcm-aes-256}", "Chiffer (256 ger fasta nycklar)", macsec::policy_cipher),
    set(MKA, Any, "replay-protection window-size <num>", "Replay-skydd", macsec::policy_window),
    set(MKA, Any, "no replay-protection", "Inget replay-skydd", macsec::policy_no_replay),
    set(MKA, Any, "integrity-only", "Signera utan att kryptera", macsec::policy_integrity),
    set(MKA, Any, "no integrity-only", "Kryptera", macsec::policy_no_integrity),
    set(IF, Any, "macsec", "MACsec på kabeln", macsec::enable),
    set(IF, Any, "no macsec", "Ingen MACsec", macsec::disable),
    set(IF, Any, "macsec encrypt", "Kryptera ramarna", macsec::encrypt),
    set(IF, Any, "no macsec encrypt", "Bara signera", macsec::no_encrypt),
    set(IF, Any, "macsec cipher-suite {gcm-aes-128|gcm-aes-256}", "Chiffer", macsec::cipher),
    set(IF, Any, "macsec replay-protection window-size <num>", "Replay-skydd", macsec::window),
    set(IF, Any, "no macsec replay-protection", "Inget replay-skydd", macsec::no_replay),
    set(IF, Any, "mka policy <name>", "Använd MKA-policyn", macsec::policy),
    set(IF, Any, "mka pre-shared-key key-chain <name>", "Nyckel ur en nyckelkedja", macsec::key_chain_use),
    set(IF, Any, "mka pre-shared-key ckn <name> cak <name>", "Nyckel för den här änden", macsec::pre_shared),
    set(IF, Any, "no mka pre-shared-key", "Ta bort portens nyckel", macsec::no_pre_shared),

    // Globalt.
    set(CONFIG, Any, "hostname <name>", "Byt namn på enheten", config::hostname),
    cmd(CONFIG, Any, "interface <if>", "Ställ in ett gränssnitt", config::interface),
    cmd(CONFIG, Switch, "vlan <num>", "VLAN (finns när en port använder det)", config::vlan),
    cmd(CONFIG, Switch, "interface vlan <num>", "SVI: switchens adress i ett VLAN", switching::interface_vlan),
    set(CONFIG, Switch, "no interface vlan <num>", "Ta bort ett SVI", switching::no_interface_vlan),
    set(CONFIG, Switch, "ip routing", "Ruttning mellan SVI:erna", switching::switch_routing),
    set(CONFIG, Switch, "no ip routing", "Ingen ruttning mellan SVI:erna", switching::no_switch_routing),
    set(CONFIG, Switch, "ip default-gateway <ip>", "Switchens standardgateway", switching::switch_gateway),
    set(CONFIG, Switch, "no ip default-gateway", "Ta bort standardgatewayen", switching::no_switch_gateway),
    set(CONFIG, Any, "route-map <name> [{permit|deny}] [<num>]", "Rad i en route-map (permit 10)", routemap::route_map),
    set(CONFIG, Any, "no route-map <name> [{permit|deny}] [<num>]", "Ta bort en rad eller hela route-mapen", routemap::no_route_map),
    set(CONFIG, Router, "ip domain-name <name>", "Sökdomänen för namnuppslag", switching::domain_name),
    set(CONFIG, Router, "no ip domain-name", "Ingen sökdomän", switching::no_domain_name),
    cmd(CONFIG, Any, "ip domain-lookup", "Ingen verkan", switching::domain_lookup),
    cmd(CONFIG, Any, "no ip domain-lookup", "Ingen verkan", switching::domain_lookup),
    set(CONFIG, Router, "ip route <ip> <ip> <ip>", "Statisk rutt via nästa hopp", config::ip_route),
    set(CONFIG, Router, "ip route <ip> <ip> <if>", "Statisk rutt ut genom ett gränssnitt", config::ip_route),
    set(CONFIG, Router, "no ip route <ip> <ip>", "Ta bort rutter till nätet", config::no_ip_route),
    set(CONFIG, Router, "no ip route <ip> <ip> <ip>", "Ta bort en statisk rutt", config::no_ip_route),
    set(CONFIG, Router, "no ip route <ip> <ip> <if>", "Ta bort en statisk rutt", config::no_ip_route),
    set(CONFIG, Router, "ipv6 route <prefix6> <ip6>", "Statisk IPv6-rutt", config::ipv6_route),
    set(CONFIG, Router, "no ipv6 route <prefix6> <ip6>", "Ta bort en IPv6-rutt", config::no_ipv6_route),
    set(CONFIG, Any, "ip flow-export destination <ip>", "Skicka flöden till insamlaren", config::flow::destination),
    set(CONFIG, Any, "ip flow-export destination <ip> <num>", "Skicka flöden till insamlaren (port 2055)", config::flow::destination),
    set(CONFIG, Any, "ip flow-export version {9|10|ipfix}", "NetFlow v9 eller IPFIX", config::flow::version),
    set(CONFIG, Any, "no ip flow-export destination", "Sluta exportera flöden", config::flow::no_destination),
    set(IF, Any, "ip flow ingress", "Mät inkommande trafik på gränssnittet", config::flow::ingress),
    set(IF, Any, "no ip flow ingress", "Mät inte gränssnittet", config::flow::no_ingress),
    set(CONFIG, Any, "lldp run", "Slå på LLDP (grannupptäckt)", config::lldp_run),
    set(CONFIG, Any, "no lldp run", "Stäng av LLDP", config::no_lldp_run),
    set(CONFIG, Router, "ip routing", "Vidarebefordra IPv4 mellan näten", config::ip_routing),
    set(CONFIG, Router, "no ip routing", "Vidarebefordra inte", config::no_ip_routing),
    set(CONFIG, Router, "ipv6 unicast-routing", "Slå på IPv6 och vidarebefordran", config::ipv6_routing),
    set(CONFIG, Router, "ip default-gateway <ip>", "Standardgateway", config::default_gateway),
    set(CONFIG, Router, "no ip default-gateway", "Ta bort standardgatewayen", config::no_default_gateway),
    cmd(CONFIG, Router, "router ospf <num>", "OSPF", config::router_ospf),
    set(CONFIG, Router, "no router ospf <num>", "Stäng av OSPF", config::no_router_ospf),
    cmd(CONFIG, Router, "router bgp <num>", "BGP", config::router_bgp),
    set(CONFIG, Router, "no router bgp <num>", "Stäng av BGP", config::no_router_bgp),
    cmd(CONFIG, Router, "router eigrp <num>", "EIGRP", config::eigrp::router),
    set(CONFIG, Router, "no router eigrp <num>", "Stäng av EIGRP", config::eigrp::no_router),
    set(IF, Router, "ip hello-interval eigrp <num> <num>", "Sekunder mellan EIGRP:s hello", config::eigrp::hello),
    set(IF, Router, "ip hold-time eigrp <num> <num>", "Hold-tiden grannen får", config::eigrp::hold),
    set(IF, Router, "delay <num>", "EIGRP:s delay i tiotal mikrosekunder", config::eigrp::delay),
    set(IF, Router, "bandwidth <num>", "Bandbredd i kbit/s för EIGRP:s metrik", config::eigrp::bandwidth),
    cmd(CONFIG, Router, "router rip", "RIP version 2", config::router_rip),
    set(CONFIG, Router, "no router rip", "Stäng av RIP", config::no_router_rip),
    set(CONFIG, Router, "vrf definition <name>", "Skapa en VRF", config::vrf_definition),
    set(CONFIG, Router, "ip vrf <name>", "Skapa en VRF", config::vrf_definition),
    set(CONFIG, Router, "no vrf definition <name>", "Ta bort en VRF", config::no_vrf_definition),
    set(CONFIG, Router, "no ip vrf <name>", "Ta bort en VRF", config::no_vrf_definition),
    set(CONFIG, Any, "access-list <num> {permit|deny|remark} <line>", "En rad i en numrerad access-lista", acl::numbered),
    set(CONFIG, Any, "no access-list <num>", "Ta bort en numrerad access-lista", acl::no_numbered),
    set(CONFIG, Any, "ip access-list {standard|extended} <name>", "Gå in i en namngiven access-lista", acl::named),
    set(CONFIG, Any, "no ip access-list {standard|extended} <name>", "Ta bort en access-lista", acl::no_named),
    set(CONFIG, Any, "ip access-list resequence <name> <num> <num>", "Numrera om raderna", acl::resequence),
    set(CONFIG, Router, "ipv6 access-list <name>", "Gå in i en IPv6-access-lista", acl::named6),
    set(CONFIG, Router, "no ipv6 access-list <name>", "Ta bort en IPv6-access-lista", acl::no_named6),
    set(ACL, Any, "sequence <num> {permit|deny|remark} <line>", "En rad med radnummer (IPv6)", acl::entry),
    set(ACL, Any, "no sequence <num>", "Ta bort en rad (IPv6)", acl::no_seq),
    set(IF | SVI, Any, "ipv6 traffic-filter <name> {in|out}", "Lägg en IPv6-access-lista på gränssnittet", acl::group6),
    set(IF | SVI, Any, "no ipv6 traffic-filter <name> {in|out}", "Ta bort IPv6-access-listan", acl::no_group6),
    set(ACL, Any, "permit <line>", "Tillåt det som matchar", acl::entry),
    set(ACL, Any, "deny <line>", "Neka det som matchar", acl::entry),
    set(ACL, Any, "remark <line>", "En anmärkning i listan", acl::entry),
    set(ACL, Any, "<num> {permit|deny|remark} <line>", "En rad med radnummer", acl::entry),
    set(ACL, Any, "no <num>", "Ta bort en rad", acl::no_seq),
    set(ACL, Any, "no {permit|deny|remark} <line>", "Ta bort raden med det innehållet", acl::no_entry),
    set(IF | SVI, Any, "ip access-group <name> {in|out}", "Lägg en access-lista på gränssnittet", acl::group),
    set(IF | SVI, Any, "no ip access-group <name> {in|out}", "Ta bort access-listan", acl::no_group),
    set(CONFIG, Router, "no interface <name>", "Ta bort en tunnel", tunnel::remove),
    set(IF, Router, "tunnel source <name>", "Tunnelns egen ände: port eller adress", tunnel::source),
    set(IF, Router, "tunnel destination <ip>", "Den andra sidans adress i underlaget", tunnel::destination),
    set(IF, Router, "tunnel mode gre ip", "GRE punkt till punkt", tunnel::mode_gre),
    set(IF, Router, "tunnel mode gre multipoint", "mGRE för DMVPN", tunnel::mode_multipoint),
    set(IF, Router, "ip nhrp network-id <num>", "NHRP:s nät-id, samma i hela nätet", tunnel::network_id),
    set(IF, Router, "ip nhrp holdtime <num>", "Hur länge en registrering gäller", tunnel::holdtime),
    set(IF, Router, "ip nhrp authentication <name>", "NHRP-lösenord, högst 8 tecken", tunnel::authentication),
    set(IF, Router, "ip nhrp redirect", "Navet: säg till om genvägar", tunnel::redirect),
    set(IF, Router, "ip nhrp shortcut", "Kontor: använd genvägar", tunnel::shortcut),
    set(IF, Router, "ip nhrp nhs <ip> nbma <ip>", "Kontor: navets inre adress och adress i underlaget", tunnel::nhs),
    set(IF, Router, "tunnel key <num>", "GRE-nyckel, samma i båda ändar", tunnel::key),
    set(IF, Router, "no tunnel key", "Ingen GRE-nyckel", tunnel::no_key),
    set(IF, Router, "ip mtu <num>", "Tunnelns MTU", tunnel::mtu),
    set(IF, Router, "tunnel protection ipsec shared-key <name>", "Kryptera tunneln med IPsec", tunnel::protection),
    set(IF, Router, "no tunnel protection", "Ingen kryptering", tunnel::no_protection),
    set(CONFIG, Router, "ip nat inside source list <name> interface <if> overload", "NAT ut genom gränssnittet", config::nat_overload),
    set(CONFIG, Router, "no ip nat inside source list <name> interface <if> overload", "Stäng av NAT", config::no_nat_overload),
    set(CONFIG, Router, "ip nat inside source static {tcp|udp} <ip> <num> interface <if> <num>", "Portvidarebefordran in", config::nat_static),
    set(CONFIG, Router, "no ip nat inside source static {tcp|udp} <ip> <num> interface <if> <num>", "Ta bort en portvidarebefordran", config::no_nat_static),
    cmd(CONFIG, Router, "ip dhcp pool <name>", "DHCP-pool", config::dhcp_pool),
    set(CONFIG, Router, "no ip dhcp pool <name>", "Ta bort DHCP-poolen", config::no_dhcp_pool),
    set(CONFIG, Router, "ip dhcp excluded-address <ip> [<ip>]", "Adresser poolen inte delar ut", config::dhcp_excluded),
    set(CONFIG, Switch, "ip dhcp snooping", "Kasta DHCP-svar från obetrodda portar", config::snooping),
    set(CONFIG, Switch, "no ip dhcp snooping", "Stäng av DHCP snooping", config::no_snooping),
    set(CONFIG, Switch, "ipv6 nd raguard", "Kasta routerannonser från obetrodda portar", config::ra_guard),
    set(CONFIG, Switch, "no ipv6 nd raguard", "Stäng av RA Guard", config::no_ra_guard),
    set(CONFIG, Switch, "ipv6 dhcp guard", "Kasta DHCPv6-svar från obetrodda portar", config::dhcp6_guard),
    set(CONFIG, Switch, "no ipv6 dhcp guard", "Stäng av DHCPv6 Guard", config::no_dhcp6_guard),
    set(CONFIG, Router, "ip name-server <ip> [<ip>]", "Enhetens namnservrar", config::name_server),
    set(CONFIG, Router, "no ip name-server", "Inga namnservrar", config::no_name_server),
    set(CONFIG, Router, "ntp server <ip>", "Synka mot en tidsserver", config::ntp_server),
    set(CONFIG, Router, "no ntp server <ip>", "Sluta synka mot servern", config::no_ntp_server),
    set(CONFIG, Router, "logging host <ip>", "Skicka loggar till servern", config::logging_host),
    set(CONFIG, Router, "no logging host", "Skicka inga loggar", config::no_logging_host),
    set(CONFIG, Switch, "spanning-tree mode {pvst|rapid-pvst}", "STP eller RSTP", config::stp_mode),
    set(CONFIG, Switch, "spanning-tree vlan <vlans>", "Slå på spanning tree", config::stp_on),
    set(CONFIG, Switch, "no spanning-tree vlan <vlans>", "Stäng av spanning tree", config::stp_off),
    set(CONFIG, Switch, "spanning-tree vlan <vlans> priority <num>", "Bryggprioritet", config::stp_priority),
    set(CONFIG, Switch, "spanning-tree vlan <vlans> forward-time <num>", "Forward delay i sekunder", config::stp_forward),
    set(CONFIG, Switch, "monitor session <num> source interface <if> [{rx|tx|both}]", "Spegla en port", config::monitor_source),
    set(CONFIG, Switch, "monitor session <num> destination interface <if>", "Porten som får kopiorna", config::monitor_destination),
    set(CONFIG, Switch, "no monitor session <num>", "Ta bort speglingen", config::no_monitor),
    cmd(CONFIG, Any, "line {console|vty} <num> [<num>]", "Linje (vty: inloggning över SSH)", ssh::line_mode),
    cmd(LINE, Any, "login local", "Ingen verkan: SSH frågar alltid efter en användare", ssh::login_local),
    set(LINE, Any, "transport input {ssh|none}", "SSH på eller av", ssh::transport_input),
    set(CONFIG, Any, "username <name> [privilege <num>] {secret|password} <line>", "Användare för SSH (privilege 15 ger #)", ssh::username),
    set(CONFIG, Any, "no username <name>", "Ta bort en användare", ssh::no_username),
    set(CONFIG, Any, "enable secret <line>", "Lösenordet för enable över SSH", ssh::enable_secret),
    set(CONFIG, Any, "no enable secret", "Inget enable-lösenord", ssh::no_enable_secret),
    cmd(CONFIG, Any, "ip ssh version <num>", "Ingen verkan: alltid version 2", ssh::ssh_version),
    cmd(CONFIG, Any, "crypto key generate rsa", "Ingen verkan: Nätlabb skapar värdnycklarna", ssh::generate_key),
    cmd(CONFIG, Any, "crypto key generate rsa modulus <num>", "Ingen verkan: Nätlabb skapar värdnycklarna", ssh::generate_key),
    cmd(CONFIG, Any, "crypto key generate rsa general-keys modulus <num>", "Ingen verkan: Nätlabb skapar värdnycklarna", ssh::generate_key),

    // Publika nycklar, scp och AAA.
    set(CONFIG, Any, "username <name> privilege <num>", "Nivån för en användare med nyckel", aaa::username_privilege),
    cmd(CONFIG, Any, "ip ssh pubkey-chain", "Publika nycklar för SSH", aaa::pubkey_chain),
    cmd(CHAIN, Any, "username <name>", "Användaren vars nycklar ställs in", aaa::chain_user),
    set(CHAIN, Any, "no username <name>", "Ta bort användarens nycklar", aaa::no_chain_user),
    cmd(CHAINUSER, Any, "key-string", "Klistra in en publik nyckel, sedan exit", aaa::key_string),
    set(CHAINUSER, Any, "no key-string", "Ta bort användarens nycklar", aaa::no_key_string),
    set(CONFIG, Any, "ip scp server enable", "scp av running-config", aaa::scp_on),
    set(CONFIG, Any, "no ip scp server enable", "Ingen scp", aaa::scp_off),
    set(CONFIG, Any, "netconf-yang", "NETCONF över SSH", ssh::netconf_on),
    set(CONFIG, Any, "no netconf-yang", "Ingen NETCONF", ssh::netconf_off),
    set(CONFIG, Any, "restconf", "RESTCONF över HTTPS", ssh::restconf_on),
    set(CONFIG, Any, "no restconf", "Ingen RESTCONF", ssh::restconf_off),
    set(CONFIG, Any, "gnxi", "gNMI med TLS", ssh::gnxi_on),
    set(CONFIG, Any, "no gnxi", "Ingen gNMI", ssh::gnxi_off),
    set(CONFIG, Any, "aaa new-model", "Slå på AAA", aaa::new_model),
    set(CONFIG, Any, "no aaa new-model", "Stäng av AAA och ta bort dess inställningar", aaa::no_new_model),
    set(CONFIG, Any, "tacacs server <name>", "En TACACS+-server", aaa::tacacs_server),
    set(CONFIG, Any, "no tacacs server <name>", "Ta bort servern", aaa::no_tacacs_server),
    set(CONFIG, Any, "radius server <name>", "En RADIUS-server", aaa::radius_server),
    set(CONFIG, Any, "no radius server <name>", "Ta bort servern", aaa::no_radius_server),
    set(SERVER, Any, "address ipv4 <ip>", "Serverns adress", aaa::server_address),
    set(SERVER, Any, "address ipv4 <ip> auth-port <num> acct-port <num>", "Adress och portar (RADIUS)", aaa::server_address_ports),
    set(SERVER, Any, "port <num>", "Serverns port", aaa::server_port),
    set(SERVER, Any, "key <line>", "Den delade nyckeln", aaa::server_key),
    set(CONFIG, Any, "aaa group server {tacacs+|radius} <name>", "En grupp av servrar", aaa::group),
    set(CONFIG, Any, "no aaa group server {tacacs+|radius} <name>", "Ta bort gruppen", aaa::no_group),
    set(GROUP, Any, "server name <name>", "Servern i gruppen", aaa::group_server),
    set(CONFIG, Any, "aaa authentication login default <line>", "Var inloggningen prövas", aaa::authentication_login),
    set(CONFIG, Any, "no aaa authentication login default", "Bara lokala användare", aaa::no_authentication_login),
    set(CONFIG, Any, "aaa authorization exec default <line>", "Var nivån bestäms", aaa::authorization_exec),
    set(CONFIG, Any, "no aaa authorization exec default", "Ingen prövning av nivån", aaa::no_authorization_exec),
    set(CONFIG, Any, "aaa authorization commands <num> default <line>", "Var kommandon prövas", aaa::authorization_commands),
    set(CONFIG, Any, "no aaa authorization commands <num> default", "Ingen prövning av kommandon", aaa::no_authorization_commands),
    set(CONFIG, Any, "aaa accounting exec default start-stop group <name>", "Bokför inloggningar", aaa::accounting_exec),
    set(CONFIG, Any, "no aaa accounting exec default", "Bokför inte inloggningar", aaa::no_accounting_exec),
    set(CONFIG, Any, "aaa accounting commands <num> default start-stop group <name>", "Bokför kommandon", aaa::accounting_commands),
    set(CONFIG, Any, "no aaa accounting commands <num> default", "Bokför inte kommandon", aaa::no_accounting_commands),
    cmd(EXEC, Any, "show aaa servers", "AAA-servrarna", aaa::show_aaa_servers),
    cmd(EXEC, Any, "show accounting", "Loggen över vem som körde vad (SSH)", aaa::show_accounting),
    cmd(EXEC, Any, "show ip ssh pubkey-chain", "Publika nycklar", aaa::show_pubkey_chain),

    // Gränssnitt.
    set(IF, Router, "ip address <ip> <ip> [secondary]", "Adress och nätmask", config::ip_address),
    set(IF, Router, "no ip address", "Ta bort IPv4-adresserna", config::no_ip_address),
    set(IF, Router, "ipv6 address <prefix6>", "IPv6-adress med prefix", config::ipv6_address),
    set(IF, Router, "no ipv6 address", "Ta bort IPv6-adresserna", config::no_ipv6_address),
    set(IF, Any, "shutdown", "Stäng av porten", config::shutdown),
    set(IF, Any, "no shutdown", "Slå på porten", config::no_shutdown),
    set(IF, Any, "mtu <num>", "MTU i byte", config::mtu),
    set(IF, Any, "description <line>", "Text om porten", config::description),
    set(IF, Any, "no description", "Ta bort texten", config::no_description),
    set(IF, Router, "vrf forwarding <name>", "Lägg gränssnittet i en VRF", config::vrf_forwarding),
    set(IF, Router, "ip vrf forwarding <name>", "Lägg gränssnittet i en VRF", config::vrf_forwarding),
    set(IF, Router, "no vrf forwarding", "Tillbaka till den vanliga tabellen", config::no_vrf_forwarding),
    set(IF, Router, "no ip vrf forwarding", "Tillbaka till den vanliga tabellen", config::no_vrf_forwarding),
    set(IF, Router, "encapsulation dot1q <num>", "Undergränssnittets VLAN", config::encapsulation),
    set(IF, Router, "ip helper-address <ip>", "Skicka DHCP vidare till servern", config::helper_address),
    set(IF, Router, "no ip helper-address <ip>", "Sluta skicka DHCP vidare", config::no_helper_address),
    set(IF, Router, "ip ospf cost <num>", "Kostnad i OSPF", config::ospf_cost),
    set(IF, Router, "ip ospf hello-interval <num>", "Hello-tid (gäller hela routern)", config::ospf_hello),
    set(IF, Router, "ip ospf <num> area <host>", "Gränssnittet i en OSPF-area", config::ospf_area),
    cmd(IF, Router, "ip nat {inside|outside}", "Behövs inte: se ip nat inside source", config::nat_side),
    set(IF, Switch, "switchport mode {access|trunk}", "Access- eller trunkport", config::switchport_mode),
    set(IF, Switch, "no switchport mode", "Portens vanliga VLAN-läge", config::no_switchport_mode),
    set(IF, Switch, "switchport access vlan <num>", "Portens VLAN", config::access_vlan),
    set(IF, Switch, "no switchport access vlan", "Tillbaka till VLAN 1", config::no_access_vlan),
    set(IF, Switch, "switchport voice vlan <num>", "Röst-VLAN för en IP-telefon", config::voice_vlan),
    set(IF, Switch, "no switchport voice vlan", "Inget röst-VLAN", config::no_voice_vlan),
    set(IF, Switch, "switchport trunk allowed vlan <vlans>", "VLAN som får gå i trunken", config::trunk_allowed),
    set(IF, Switch, "switchport trunk allowed vlan {add|remove} <vlans>", "Lägg till eller ta bort VLAN i trunken", config::trunk_change),
    set(IF, Switch, "switchport trunk native vlan <num>", "Otaggat VLAN i trunken", config::native_vlan),
    set(IF, Switch, "no switchport trunk native vlan", "Inget otaggat VLAN", config::no_native_vlan),
    set(IF, Switch, "switchport port-security", "Bara kända MAC-adresser", config::port_security),
    set(IF, Switch, "switchport port-security maximum <num>", "Högst så många adresser", config::port_security_max),
    set(IF, Switch, "switchport port-security mac-address sticky", "Lärda adresser ligger kvar", config::port_security_sticky),
    set(IF, Switch, "switchport port-security mac-address <mac>", "En tillåten adress", config::port_security_mac),
    set(IF, Switch, "switchport port-security violation {protect|restrict|shutdown}", "Vad en främmande adress leder till", config::port_security_violation),
    set(IF, Switch, "no switchport port-security", "Stäng av port security", config::no_port_security),
    set(IF, Switch, "spanning-tree cost <num>", "Portens kostnad", config::stp_cost),
    set(IF, Switch, "spanning-tree port-priority <num>", "Portens prioritet", config::stp_port_priority),
    set(IF, Any, "channel-group <num> mode {active|passive}", "LACP-bond med kablarna mot samma enhet", config::channel_group),
    set(IF, Any, "no channel-group", "Vanliga kablar igen", config::no_channel_group),
    set(IF, Switch, "dot1x port-control auto", "Kräv 802.1X-inloggning", config::dot1x),
    set(IF, Switch, "no dot1x port-control", "Inget krav på inloggning", config::no_dot1x),
    set(IF, Switch, "authentication port-control auto", "Kräv 802.1X-inloggning", config::dot1x),
    set(IF, Switch, "no authentication port-control", "Inget krav på inloggning", config::no_dot1x),
    cmd(IF, Switch, "dot1x pae authenticator", "Portens roll i 802.1X", config::pae),
    set(IF, Switch, "mab", "MAC-inloggning för enheter utan 802.1X", config::mab),
    set(IF, Switch, "no mab", "Ingen MAC-inloggning", config::no_mab),
    set(IF, Switch, "authentication event no-response action authorize vlan <num>", "Gäst-VLAN", config::guest_vlan),
    set(IF, Switch, "no authentication event no-response", "Inget gäst-VLAN", config::no_guest_vlan),
    set(IF, Switch, "authentication event fail action authorize vlan <num>", "VLAN efter nekad inloggning", config::fail_vlan),
    set(IF, Switch, "no authentication event fail", "Spärrad efter nekad inloggning", config::no_fail_vlan),
    set(IF, Switch, "ip dhcp snooping trust", "Betrodd port", config::trust),
    set(IF, Switch, "no ip dhcp snooping trust", "Obetrodd port", config::no_trust),
    set(IF, Switch, "ip dhcp snooping limit rate <num>", "Paket per sekund (gäller hela switchen)", config::rate_limit),

    set(IF, Router, "ip policy route-map <name>", "Policybaserad routing för det som kommer in", routemap::ip_policy),
    set(IF, Router, "no ip policy route-map <name>", "Ta bort ip policy", routemap::no_ip_policy),
    set(IF, Any, "speed <num>", "Kabelns bandbredd i Mbit/s", switching::speed),
    set(IF, Any, "speed auto", "Ingen begränsning", switching::speed),
    set(IF, Any, "no speed", "Ingen begränsning", switching::no_speed),

    // SVI.
    set(SVI, Switch, "ip address <ip> <ip> [secondary]", "SVI:ts adress", switching::svi_address),
    set(SVI, Switch, "no ip address", "Ta bort IPv4-adresserna", switching::no_svi_address),
    set(SVI, Switch, "ip helper-address <ip>", "Skicka DHCP vidare till servern", switching::svi_helper),
    set(SVI, Switch, "no ip helper-address <ip>", "Sluta skicka DHCP vidare", switching::no_svi_helper),
    set(SVI, Switch, "shutdown", "Stäng av SVI:t", switching::svi_shutdown),
    set(SVI, Switch, "no shutdown", "Slå på SVI:t", switching::svi_no_shutdown),
    set(SVI, Switch, "ip policy route-map <name>", "Policybaserad routing för det som kommer in", routemap::ip_policy),
    set(SVI, Switch, "no ip policy route-map <name>", "Ta bort ip policy", routemap::no_ip_policy),

    // HSRP (standby).
    set(IF | SVI, Any, "standby version <num>", "HSRP version 1 eller 2", switching::standby_version),
    set(IF | SVI, Any, "standby <num> ip <ip>", "Virtuell adress (HSRP)", switching::standby_ip),
    set(IF | SVI, Any, "standby <num> priority <num>", "Högst prioritet blir Active", switching::standby_priority),
    set(IF | SVI, Any, "standby <num> preempt [delay minimum <num>]", "Ta över från lägre prioritet", switching::standby_preempt),
    set(IF | SVI, Any, "no standby <num> preempt", "Ta inte över av sig självt", switching::no_standby_preempt),
    set(IF | SVI, Any, "standby <num> timers <num> <num>", "Hello- och holdtid i sekunder", switching::standby_timers),
    set(IF | SVI, Any, "standby <num> authentication <name>", "Lösenord för gruppen", switching::standby_auth),
    set(IF | SVI, Any, "standby <num> authentication text <name>", "Lösenord för gruppen", switching::standby_auth),
    set(IF | SVI, Any, "standby <num> track <if> [decrement <num>]", "Sänk prioriteten om gränssnittet går ner", switching::standby_track),
    set(IF | SVI, Any, "no standby <num>", "Ta bort gruppen", switching::no_standby),

    // VRRP.
    set(IF | SVI, Any, "vrrp <num> ip <ip>", "Virtuell adress", switching::vrrp_ip),
    set(IF | SVI, Any, "vrrp <num> priority <num>", "Högst prioritet tar adressen", switching::vrrp_priority),
    set(IF | SVI, Any, "vrrp <num> preempt", "Ta tillbaka rollen", switching::vrrp_preempt),
    set(IF | SVI, Any, "no vrrp <num> preempt", "Ta inte tillbaka rollen", switching::no_vrrp_preempt),
    set(IF | SVI, Any, "vrrp <num> timers advertise <num>", "Sekunder mellan annonseringarna", switching::vrrp_timers),
    set(IF | SVI, Any, "vrrp <num> track <if>", "Lämna rollen om gränssnittet går ner", switching::vrrp_track),
    set(IF | SVI, Any, "no vrrp <num>", "Ta bort gruppen", switching::no_vrrp),

    // route-map.
    set(RMAP, Any, "match ip address <line>", "Träffa det access-listan släpper igenom", routemap::match_address),
    set(RMAP, Any, "no match ip address", "Träffa allt", routemap::no_match_address),
    set(RMAP, Any, "match ip dscp <line>", "Träffa DSCP (tal eller ef, af21, cs3)", routemap::match_dscp),
    set(RMAP, Any, "match dscp <line>", "Träffa DSCP", routemap::match_dscp),
    set(RMAP, Any, "no match ip dscp", "Alla DSCP", routemap::no_match_dscp),
    set(RMAP, Any, "no match dscp", "Alla DSCP", routemap::no_match_dscp),
    set(RMAP, Any, "set ip next-hop <ip>", "Skicka dit, före routingtabellen", routemap::set_next_hop),
    set(RMAP, Any, "no set ip next-hop", "Inget nästa hopp", routemap::no_set_next_hop),
    set(RMAP, Any, "set ip default next-hop <ip>", "Skicka dit när bara standardrutten passar", routemap::set_default_next_hop),
    set(RMAP, Any, "no set ip default next-hop", "Inget standardhopp", routemap::no_set_default_next_hop),
    set(RMAP, Any, "set interface <name>", "Null0: kasta paketet", routemap::set_interface),
    set(RMAP, Any, "no set interface", "Kasta inte", routemap::no_set_interface),

    // VLAN.
    set(VLAN, Switch, "name <name>", "VLAN:ets namn", switching::vlan_name),
    set(VLAN, Switch, "no name", "Inget namn", switching::no_vlan_name),

    // OSPF.
    set(OSPF, Router, "network <ip> <ip> area <host>", "Gränssnitten i nätet deltar", config::ospf_network),
    set(OSPF, Router, "no network <ip> <ip> area <host>", "Gränssnitten i nätet deltar inte", config::no_ospf_network),
    set(OSPF, Router, "router-id <ip>", "Router-id", config::ospf_router_id),
    set(OSPF, Router, "passive-interface <if>", "Annonsera men sök inga grannar", config::ospf_passive),
    set(OSPF, Router, "no passive-interface <if>", "Sök grannar igen", config::ospf_active),
    set(OSPF, Router, "default-information originate", "Annonsera standardrutten", config::ospf_default),
    set(OSPF, Router, "no default-information originate", "Annonsera inte standardrutten", config::no_ospf_default),

    // BGP.
    set(BGP, Router, "neighbor <host> remote-as <num>", "Grannens AS", config::bgp_neighbor),
    set(BGP, Router, "neighbor <host> next-hop-self", "Sätt egen adress som nästa hopp", config::bgp_next_hop_self),
    set(BGP, Router, "neighbor <host> password <name>", "Sessionens lösenord", config::bgp_password),
    set(BGP, Router, "no neighbor <host>", "Ta bort grannen", config::no_bgp_neighbor),
    set(BGP, Router, "network <ip> mask <ip>", "Annonsera nätet", config::bgp_network),
    set(BGP, Router, "no network <ip> mask <ip>", "Sluta annonsera nätet", config::no_bgp_network),
    set(BGP, Router, "network <prefix6>", "Annonsera IPv6-nätet", config::bgp_network),
    set(BGP, Router, "bgp router-id <ip>", "Router-id", config::bgp_router_id),
    set(BGP, Router, "bgp rpki server <host>", "Fråga den här RPKI-servern", config::rpki_server),
    set(BGP, Router, "no bgp rpki server <host>", "Sluta fråga servern", config::no_rpki_server),
    set(BGP, Router, "bgp rpki {mark|reject|prefer}", "Markera, neka ogiltiga eller föredra giltiga", config::rpki_mode),
    set(BGP, Router, "no bgp rpki", "Ingen ursprungskontroll", config::no_rpki),
    set(BGP, Router, "redistribute {connected|ospf}", "Annonsera anslutna nät eller OSPF:s", config::redistribute),
    set(BGP, Router, "no redistribute {connected|ospf}", "Sluta annonsera dem", config::no_redistribute),

    set(OSPF, Router, "segment-routing mpls", "Segment Routing i stället för LDP", config::sr::segment_routing),
    set(OSPF, Router, "no segment-routing mpls", "LDP delar ut etiketterna igen", config::sr::no_segment_routing),

    // EIGRP.
    set(EIGRP, Router, "network <ip> [<ip>]", "Näten som deltar, med jokertecken", config::eigrp::network),
    set(EIGRP, Router, "no network <ip> [<ip>]", "Ta bort ett nät", config::eigrp::no_network),
    set(EIGRP, Router, "passive-interface <if>", "Annonsera men sök inga grannar här", config::eigrp::passive),
    set(EIGRP, Router, "no passive-interface <if>", "Sök grannar här igen", config::eigrp::active),
    set(EIGRP, Router, "eigrp router-id <ip>", "Router-id", config::eigrp::router_id),
    set(EIGRP, Router, "no eigrp router-id", "Automatiskt router-id", config::eigrp::no_router_id),
    set(EIGRP, Router, "redistribute {connected|static}", "Annonsera anslutna nät eller statiska rutter", config::eigrp::redistribute),
    set(EIGRP, Router, "no redistribute {connected|static}", "Sluta annonsera dem", config::eigrp::no_redistribute),
    set(EIGRP, Router, "variance <num>", "Även dyrare vägar", config::eigrp::variance),
    set(EIGRP, Router, "maximum-paths <num>", "Högst så många vägar per nät", config::eigrp::maximum_paths),
    cmd(EIGRP, Router, "no auto-summary", "Näten slås aldrig ihop här", config::nothing),

    // RIP.
    set(RIP, Router, "network <ip>", "Gränssnitten i nätet deltar", config::rip_network),
    set(RIP, Router, "no network <ip>", "Gränssnitten i nätet deltar inte", config::no_rip_network),
    set(RIP, Router, "passive-interface <if>", "Annonsera men skicka inget här", config::rip_passive),
    set(RIP, Router, "no passive-interface <if>", "Skicka uppdateringar här igen", config::rip_active),
    set(RIP, Router, "timers basic <num>", "Sekunder mellan uppdateringarna", config::rip_timers),
    cmd(RIP, Router, "version 2", "Alltid version 2 här", config::nothing),
    cmd(RIP, Router, "no auto-summary", "Näten slås aldrig ihop här", config::nothing),

    // DHCP-pool.
    set(DHCP, Router, "network <ip> <ip>", "Poolens nät och mask", config::pool_network),
    set(DHCP, Router, "default-router <ip>", "Klienternas gateway", config::pool_router),
    set(DHCP, Router, "dns-server <ip> [<ip>]", "Klienternas DNS-servrar", config::pool_dns),
    set(DHCP, Router, "lease <num> [<num>] [<num>]", "Lånetid: dagar, timmar, minuter", config::pool_lease),
];

/// Förklaringen till ett värde i hjälpen.
pub(crate) fn param_help(word: &str) -> Option<&'static str> {
    Some(match word {
        "<if>" => "Gränssnitt, t.ex. Gi0/0 eller eth0",
        "<ip>" => "IPv4-adress eller mask",
        "<ip6>" => "IPv6-adress",
        "<prefix6>" => "IPv6-nät med prefix",
        "<num>" => "Tal",
        "<name>" => "Namn",
        "<vlans>" => "VLAN, t.ex. 10,20-25",
        "<mac>" => "MAC-adress",
        "<host>" => "Adress eller enhetens namn",
        "<line>" => "Resten av raden",
        _ => return None,
    })
}

/// Förklaringen till ett ord som inleder flera kommandon.
pub(crate) fn word_help(word: &str) -> Option<&'static str> {
    Some(match word {
        "show" => "Visa läget i det byggda nätet",
        "ip" => "IPv4",
        "ipv6" => "IPv6",
        "no" => "Ta bort eller slå av",
        "interface" => "Gränssnitt",
        "interfaces" => "Gränssnitt",
        "switchport" => "Portens roll i switchen",
        "router" => "Dynamisk routing",
        "route-map" => "Policybaserad routing",
        "match" => "Vad raden träffar",
        "set" => "Vad raden gör",
        "standby" => "VRRP (virtuell gateway)",
        "vrrp" => "VRRP (virtuell gateway)",
        "segment-routing" => "Segment Routing",
        "spanning-tree" => "Spanning tree",
        "monitor" => "Portspegling",
        "vrf" => "Skilda routingtabeller",
        "neighbor" => "BGP-granne",
        "bgp" => "BGP",
        "network" => "Nät som är med",
        _ => return None,
    })
}

/// Kända kommandon som inte finns i Nätlabb, och varför.
const UNSUPPORTED: &[(&str, &str)] = &[
    ("match length", "Paketlängden går inte att välja väg efter här."),
    ("ip address dhcp", "Välj DHCP på gränssnittet i inspektorn."),
    ("enable password", "Använd enable secret."),
    ("service", ""),
    ("banner", ""),
    ("crypto", "VPN och IPsec ställs in i inspektorn."),
    ("snmp-server", "SNMP ställs in som tjänst i inspektorn."),
    ("reload", "Riv och bygg nätet i programmet."),
    ("erase", ""),
    ("debug", ""),
    ("undebug", ""),
    ("duplex", "Kablarna är alltid full duplex."),
    (
        "bandwidth",
        "Den styr bara mått i Cisco; verklig bandbredd sätts med speed eller på kabeln.",
    ),
    ("router isis", ""),
    ("address-family", ""),
    ("rd", ""),
    (
        "clock",
        "Klockan är datorns och ändras inte härifrån; show clock visar den.",
    ),
    ("show flash", ""),
    (
        "show startup-config",
        "Labbfilen är det som sparas, med write memory.",
    ),
    ("copy", "Bara copy running-config startup-config."),
];

/// Är raden ett känt kommando som saknas? Orden får vara förkortade.
pub(crate) fn unsupported(mode: &Mode, words: Vec<String>) -> Option<&'static str> {
    if *mode == Mode::Line {
        return Some("Linjer har bara login local och transport input; exit går tillbaka.");
    }
    UNSUPPORTED.iter().find_map(|(pattern, why)| {
        let p: Vec<&str> = pattern.split(' ').collect();
        (words.len() >= p.len()
            && p.iter()
                .zip(&words)
                .all(|(full, w)| full.starts_with(w.as_str()) && (w.len() >= 2 || full.len() == w.len())))
        .then_some(*why)
    })
}

/// Lägenas namn i handbokens tabell.
fn mode_names(bits: u32) -> String {
    if bits == CONFIG | SUB {
        return "alla config-lägen".into();
    }
    [
        (USER, ">"),
        (PRIV, "#"),
        (CONFIG, "config"),
        (IF, "config-if"),
        (VLAN, "config-vlan"),
        (OSPF, "router ospf"),
        (KEYCHAIN, "config-keychain"),
        (MKA, "config-mka-policy"),
        (BGP, "router bgp"),
        (RIP, "router rip"),
        (EIGRP, "router eigrp"),
        (DHCP, "dhcp-config"),
        (VRF, "config-vrf"),
        (LINE, "config-line"),
        (ACL, "config-nacl"),
        (RMAP, "config-route-map"),
        (SVI, "config-if (vlan)"),
        (CHAIN, "ssh-pubkey-chain"),
        (CHAINUSER, "ssh-pubkey-user"),
        (SERVER, "config-server"),
        (GROUP, "config-sg"),
    ]
    .iter()
    .filter(|(b, _)| bits & b != 0)
    .map(|(_, n)| *n)
    .collect::<Vec<_>>()
    .join(", ")
}

/// Handbokens tabell över kommandona.
pub fn readme_table() -> String {
    let mut out = String::from("| Kommando | Läge | Enhet | Vad det gör |\n| --- | --- | --- | --- |\n");
    for c in COMMANDS {
        out.push_str(&format!(
            "| `{}` | {} | {} | {} |\n",
            c.syntax.replace('|', "\\|"),
            mode_names(c.modes),
            c.dev.label(),
            c.help
        ));
    }
    out
}

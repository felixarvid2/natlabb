//! Läser gränssnittens läge och räknare, så att ritytan kan visa länkar
//! som uppe/nere och blinka när trafik går.

use std::collections::HashMap;

/// (namnrymd eller `None` för värdens, gränssnittsnamn).
pub type IfKey = (Option<String>, String);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IfStatus {
    /// `UP`, `DOWN`, `LOWERLAYERDOWN`, `UNKNOWN` ...
    pub operstate: String,
    pub admin_up: bool,
    pub mtu: u32,
    pub mac: String,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub type StatusMap = HashMap<IfKey, IfStatus>;

/// Argumentlistan som läser alla gränssnitt i en namnrymd som JSON:
/// `ip -j -s link show` eller `ip -n <ns> -j -s link show`.
pub fn query_argv(ns: Option<&str>) -> Vec<String> {
    let mut v = vec!["ip".to_string()];
    if let Some(ns) = ns {
        v.push("-n".into());
        v.push(ns.into());
    }
    v.extend(["-j", "-s", "link", "show"].map(String::from));
    v
}

fn counter(v: &serde_json::Value, dir: &str, field: &str) -> u64 {
    v.get(dir)
        .and_then(|d| d.get(field))
        .and_then(|x| x.as_u64())
        .unwrap_or(0)
}

/// Tolkar utdatan från `query_argv` och lägger in den i `map`.
/// Ogiltig indata ignoreras.
pub fn parse_into(map: &mut StatusMap, ns: Option<&str>, json: &str) {
    let Ok(serde_json::Value::Array(items)) = serde_json::from_str::<serde_json::Value>(json) else {
        return;
    };
    for it in items {
        let Some(name) = it.get("ifname").and_then(|x| x.as_str()) else {
            continue;
        };
        let stats = it
            .get("stats64")
            .or_else(|| it.get("stats"))
            .cloned()
            .unwrap_or_default();
        let st = IfStatus {
            operstate: it
                .get("operstate")
                .and_then(|x| x.as_str())
                .unwrap_or("UNKNOWN")
                .to_string(),
            admin_up: it
                .get("flags")
                .and_then(|f| f.as_array())
                .is_some_and(|f| f.iter().any(|x| x.as_str() == Some("UP"))),
            mtu: it.get("mtu").and_then(|x| x.as_u64()).unwrap_or(0) as u32,
            mac: it
                .get("address")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            rx_packets: counter(&stats, "rx", "packets"),
            tx_packets: counter(&stats, "tx", "packets"),
            rx_bytes: counter(&stats, "rx", "bytes"),
            tx_bytes: counter(&stats, "tx", "bytes"),
        };
        map.insert((ns.map(String::from), name.to_string()), st);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"[{"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,"qdisc":"noqueue","operstate":"UNKNOWN","linkmode":"DEFAULT","group":"default","txqlen":1000,"link_type":"loopback","address":"00:00:00:00:00:00","broadcast":"00:00:00:00:00:00","stats64":{"rx":{"bytes":26136973,"packets":1828,"errors":0,"dropped":0,"over_errors":0,"multicast":0},"tx":{"bytes":26136973,"packets":1828,"errors":0,"dropped":0,"carrier_errors":0,"collisions":0}}},{"ifindex":2,"ifname":"ifb0","flags":["BROADCAST","NOARP"],"mtu":1500,"qdisc":"noop","operstate":"DOWN","linkmode":"DEFAULT","group":"default","txqlen":32,"link_type":"ether","address":"22:f2:60:40:be:0b","broadcast":"ff:ff:ff:ff:ff:ff","stats64":{"rx":{"bytes":0,"packets":0,"errors":0,"dropped":0,"over_errors":0,"multicast":0},"tx":{"bytes":0,"packets":0,"errors":0,"dropped":0,"carrier_errors":0,"collisions":0}}},{"ifindex":4,"ifname":"eth0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],"mtu":1400,"qdisc":"pfifo_fast","operstate":"UP","linkmode":"DEFAULT","group":"default","txqlen":1000,"link_type":"ether","address":"02:fc:00:00:00:01","broadcast":"ff:ff:ff:ff:ff:ff","stats64":{"rx":{"bytes":2647187544,"packets":192351,"errors":0,"dropped":0,"over_errors":0,"multicast":0},"tx":{"bytes":7294088,"packets":44421,"errors":0,"dropped":0,"carrier_errors":0,"collisions":0}}}]"#;

    #[test]
    fn argv() {
        assert_eq!(query_argv(None), ["ip", "-j", "-s", "link", "show"]);
        assert_eq!(
            query_argv(Some("pc1")),
            ["ip", "-n", "pc1", "-j", "-s", "link", "show"]
        );
    }

    #[test]
    fn parses_sample() {
        let mut m = StatusMap::new();
        parse_into(&mut m, None, SAMPLE);
        assert_eq!(m.len(), 3);
        let eth = &m[&(None, "eth0".to_string())];
        assert_eq!(eth.operstate, "UP");
        assert!(eth.admin_up);
        assert_eq!(eth.mtu, 1400);
        assert_eq!(eth.mac, "02:fc:00:00:00:01");
        assert_eq!((eth.rx_packets, eth.rx_bytes), (192351, 2647187544));
        assert_eq!((eth.tx_packets, eth.tx_bytes), (44421, 7294088));
        let ifb = &m[&(None, "ifb0".to_string())];
        assert!(!ifb.admin_up);
        assert_eq!(ifb.operstate, "DOWN");
    }

    #[test]
    fn namespace_key_and_stats_fallback() {
        let mut m = StatusMap::new();
        let j = r#"[{"ifname":"e0","operstate":"UP","flags":["UP"],"mtu":1500,"address":"aa:bb:cc:dd:ee:ff","stats":{"rx":{"packets":5,"bytes":6},"tx":{"packets":7,"bytes":8}}}]"#;
        parse_into(&mut m, Some("pc1"), j);
        let s = &m[&(Some("pc1".to_string()), "e0".to_string())];
        assert_eq!((s.rx_packets, s.rx_bytes, s.tx_packets, s.tx_bytes), (5, 6, 7, 8));
    }

    #[test]
    fn garbage_is_ignored() {
        let mut m = StatusMap::new();
        for g in ["", "inte json", "{}", "[1,2,{\"x\":1}]", "null"] {
            parse_into(&mut m, None, g);
        }
        assert!(m.is_empty());
    }
}

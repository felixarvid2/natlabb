//! `natlabb flode-insamlare`: tar emot NetFlow v9, IPFIX och sFlow i sin nods
//! namnrymd och skriver en begränsad tidsserie till `floden.json`.
//!
//! `natlabb flode-rela` lämnar Open vSwitchs sFlow vidare: `ovs-vswitchd` kör
//! utanför labbets namnrymder, så den skickar till en loopbackadress på datorn
//! och reläet lägger datagrammet i insamlarens namnrymd. Inget lyssnar på
//! datorns egna nät.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use super::daemon::{self, now_ms};
use super::proto::{self, DATAGRAM_MAX, Templates};
use super::{BUCKET_SECS, Exporter, NETFLOW_PORT, SFLOW_PORT, Snapshot};

/// Hinkar som sparas (30 minuter).
const BUCKETS: u64 = 30 * 60 / BUCKET_SECS;
/// Olika flöden, poster per hink och avsändare.
const KEYS_MAX: usize = 3000;
const PER_BUCKET: usize = 200;
const EXPORTERS_MAX: usize = 64;

/// Insamlarens minne.
/// (avsändare, flöde) till byte och paket.
type Counts = HashMap<(u16, u32), (u64, u64)>;

#[derive(Default)]
pub struct Store {
    templates: Templates,
    keys: Vec<proto::Tuple>,
    index: HashMap<proto::Tuple, u32>,
    /// Hink (Unixsekunder / [`BUCKET_SECS`]) till (avsändare, flöde) till byte och paket.
    buckets: BTreeMap<u64, Counts>,
    exporters: Vec<Exporter>,
    pub started_ms: u64,
    /// Datagram som inte gick att tolka, och flöden som inte fick plats.
    pub bad: u64,
    pub overflow: u64,
}

impl Store {
    fn exporter(&mut self, addr: IpAddr, domain: u32, sflow: bool) -> Option<u16> {
        let found = self
            .exporters
            .iter()
            .position(|e| e.addr == addr && e.domain == domain && e.sflow == sflow);
        if let Some(i) = found {
            return Some(i as u16);
        }
        if self.exporters.len() >= EXPORTERS_MAX {
            return None;
        }
        self.exporters.push(Exporter {
            addr,
            domain,
            sflow,
            ..Exporter::default()
        });
        Some(self.exporters.len() as u16 - 1)
    }

    fn key(&mut self, t: proto::Tuple) -> Option<u32> {
        if let Some(&k) = self.index.get(&t) {
            return Some(k);
        }
        if self.keys.len() >= KEYS_MAX {
            self.compact();
        }
        if self.keys.len() >= KEYS_MAX {
            return None;
        }
        let k = self.keys.len() as u32;
        self.keys.push(t);
        self.index.insert(t, k);
        Some(k)
    }

    /// Glömmer flöden som inte längre finns i någon hink.
    fn compact(&mut self) {
        let mut new = vec![None; self.keys.len()];
        let mut keys = Vec::new();
        for b in self.buckets.values_mut() {
            *b = b
                .drain()
                .map(|((e, k), v)| {
                    let n = *new[k as usize].get_or_insert_with(|| {
                        keys.push(self.keys[k as usize]);
                        keys.len() as u32 - 1
                    });
                    ((e, n), v)
                })
                .collect();
        }
        self.index = keys.iter().enumerate().map(|(i, t)| (*t, i as u32)).collect();
        self.keys = keys;
    }

    fn prune(&mut self, now: u64) {
        let oldest = (now / 1000 / BUCKET_SECS).saturating_sub(BUCKETS);
        self.buckets.retain(|&b, _| b >= oldest);
    }

    /// Ett datagram från `from`, mottaget vid `now` (Unix, ms).
    pub fn datagram(&mut self, data: &[u8], from: IpAddr, sflow: bool, now: u64) {
        let parsed = if sflow {
            proto::sflow(data)
        } else {
            proto::netflow(data, from, &mut self.templates)
        };
        let Ok(parsed) = parsed else {
            self.bad += 1;
            return;
        };
        let Some(e) = self.exporter(from, parsed.domain, sflow) else {
            self.overflow += 1;
            return;
        };
        self.prune(now);
        let x = &mut self.exporters[usize::from(e)];
        x.datagrams += 1;
        x.records += parsed.records.len() as u64;
        x.unknown += u64::from(parsed.unknown);
        x.last_ms = now;
        for r in parsed.records {
            self.exporters[usize::from(e)].bytes =
                self.exporters[usize::from(e)].bytes.saturating_add(r.bytes);
            let Some(k) = self.key(r.tuple) else {
                self.overflow += 1;
                continue;
            };
            self.add(e, k, r, now);
        }
    }

    /// Lägger postens byte jämnt över tiden flödet pågick.
    fn add(&mut self, e: u16, k: u32, r: proto::Record, now: u64) {
        let width = BUCKET_SECS * 1000;
        let start = now.saturating_sub(r.first_ago_ms);
        let end = now.saturating_sub(r.last_ago_ms).max(start);
        let (a, b) = (start / width, end / width);
        let span = (end - start).max(1);
        let (mut bytes, mut packets) = (r.bytes, r.packets);
        for i in a..=b {
            let share = |total: u64| {
                if i == b {
                    return u64::MAX;
                }
                let part = ((i + 1) * width).min(end) - (i * width).max(start);
                (u128::from(total) * u128::from(part) / u128::from(span)) as u64
            };
            let (db, dp) = (share(r.bytes).min(bytes), share(r.packets).min(packets));
            bytes -= db;
            packets -= dp;
            let bucket = self.buckets.entry(i).or_default();
            if bucket.len() >= PER_BUCKET && !bucket.contains_key(&(e, k)) {
                self.overflow += 1;
                continue;
            }
            let v = bucket.entry((e, k)).or_default();
            v.0 = v.0.saturating_add(db);
            v.1 = v.1.saturating_add(dp);
        }
    }

    pub fn snapshot(&mut self, now: u64) -> Snapshot {
        self.prune(now);
        self.compact();
        Snapshot {
            time_ms: now,
            started_ms: self.started_ms,
            bad: self.bad,
            overflow: self.overflow,
            exporters: self.exporters.clone(),
            keys: self
                .keys
                .iter()
                .map(|t| (t.src, t.dst, t.proto, t.sport, t.dport, t.dscp))
                .collect(),
            buckets: self
                .buckets
                .iter()
                .map(|(&b, v)| {
                    let mut rows: Vec<(u16, u32, u64, u64)> =
                        v.iter().map(|(&(e, k), &(by, p))| (e, k, by, p)).collect();
                    rows.sort_unstable();
                    (b * BUCKET_SECS, rows)
                })
                .collect(),
        }
    }
}

fn bind(port: u16) -> anyhow::Result<UdpSocket> {
    // Dubbla stackar när IPv6 finns, annars bara IPv4.
    let socket = UdpSocket::bind(("::", port))
        .or_else(|_| UdpSocket::bind(("0.0.0.0", port)))
        .with_context(|| format!("port {port}/udp är upptagen"))?;
    socket.set_nonblocking(true)?;
    daemon::socket_option(
        socket.as_raw_fd(),
        libc::SOL_SOCKET,
        libc::SO_RCVBUFFORCE,
        4 << 20,
    );
    Ok(socket)
}

/// Huvudprogrammet för `natlabb flode-insamlare KATALOG`.
pub fn main(args: &[String]) -> anyhow::Result<()> {
    let [dir] = args else {
        bail!("flode-insamlare tar en tjänstekatalog");
    };
    if !crate::services::dir_ok(dir) {
        bail!("otillåten katalog");
    }
    daemon::create_dir(dir)?;
    let netflow = bind(NETFLOW_PORT)?;
    let sflow = bind(SFLOW_PORT)?;
    let file = daemon::open(dir, "floden.json")?;
    let mut store = Store {
        started_ms: now_ms(),
        ..Store::default()
    };
    let write = |store: &mut Store| {
        daemon::rewrite(
            &file,
            &serde_json::to_string(&store.snapshot(now_ms())).unwrap_or_default(),
        );
    };
    write(&mut store);
    daemon::background(dir)?;
    let mut buf = vec![0u8; DATAGRAM_MAX + 1];
    let mut next = Instant::now();
    loop {
        daemon::wait(&[netflow.as_raw_fd(), sflow.as_raw_fd()], 500);
        for (socket, is_sflow) in [(&netflow, false), (&sflow, true)] {
            for _ in 0..500 {
                let Ok((n, from)) = socket.recv_from(&mut buf) else {
                    break;
                };
                store.datagram(&buf[..n], from.ip().to_canonical(), is_sflow, now_ms());
            }
        }
        if Instant::now() >= next {
            next = Instant::now() + Duration::from_secs(2);
            write(&mut store);
        }
    }
}

/// Huvudprogrammet för `natlabb flode-rela KATALOG ID PORT NS`.
pub fn relay_main(args: &[String]) -> anyhow::Result<()> {
    let a = super::RelayArgs::parse(args).context("ogiltiga argument")?;
    daemon::create_dir(&a.dir)?;
    // Lyssnaren skapas före bytet av namnrymd och ligger kvar på datorns loopback.
    let inside = UdpSocket::bind((Ipv4Addr::LOCALHOST, a.port))
        .with_context(|| format!("port {}/udp på loopback är upptagen", a.port))?;
    daemon::socket_option(
        inside.as_raw_fd(),
        libc::SOL_SOCKET,
        libc::SO_RCVBUFFORCE,
        4 << 20,
    );
    daemon::enter(&a.ns)?;
    let [.., hi, lo] = a.id.to_be_bytes();
    let out = UdpSocket::bind((Ipv4Addr::new(127, 1, hi, lo), 0))?;
    let to = SocketAddr::from((Ipv4Addr::LOCALHOST, SFLOW_PORT));
    daemon::background(&a.dir)?;
    let mut buf = vec![0u8; DATAGRAM_MAX + 1];
    loop {
        let Ok((n, _)) = inside.recv_from(&mut buf) else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        // Bara sFlow v5 inom storleken lämnas vidare.
        if n <= DATAGRAM_MAX && buf[..n].starts_with(&5u32.to_be_bytes()) {
            let _ = out.send_to(&buf[..n], to);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::{Export, Tuple, encode};

    fn flow(dport: u16, bytes: u64) -> Export {
        Export {
            tuple: Tuple {
                src: "10.0.0.1".parse().unwrap(),
                dst: "10.0.0.2".parse().unwrap(),
                proto: 6,
                sport: 4000,
                dport,
                dscp: 0,
            },
            bytes,
            packets: 10,
            first_ms: 0,
            last_ms: 10_000,
        }
    }

    fn total(s: &Snapshot) -> u64 {
        s.buckets.iter().flat_map(|b| &b.1).map(|r| r.2).sum()
    }

    #[test]
    fn byte_sprids_over_tiden_och_gamla_glommas() {
        let mut s = Store::default();
        let now = 1_700_000_000_000;
        let d = encode(9, 5, 1, 10_000, now, &[flow(80, 1_000_003)]);
        s.datagram(&d, "10.0.0.254".parse().unwrap(), false, now);
        s.datagram(b"skrap", "10.0.0.254".parse().unwrap(), false, now);
        let snap = s.snapshot(now);
        assert_eq!(total(&snap), 1_000_003);
        assert!(snap.buckets.len() >= 2, "{:?}", snap.buckets);
        assert_eq!((snap.bad, snap.exporters.len()), (1, 1));
        assert_eq!(snap.exporters[0].domain, 5);
        let later = s.snapshot(now + 31 * 60 * 1000);
        assert!(later.buckets.is_empty() && later.keys.is_empty());
    }

    #[test]
    fn minnet_har_tak() {
        let mut s = Store::default();
        let now = 1_700_000_000_000;
        for i in 0..KEYS_MAX as u16 + 500 {
            let d = encode(9, 5, 1, 10_000, now, &[flow(i, 100)]);
            s.datagram(&d, "10.0.0.254".parse().unwrap(), false, now);
        }
        let snap = s.snapshot(now);
        assert!(snap.keys.len() <= KEYS_MAX);
        assert!(snap.buckets.iter().all(|b| b.1.len() <= PER_BUCKET));
        assert!(snap.overflow > 0);
        for i in 0..200u32 {
            let d = encode(9, i, 1, 10_000, now, &[flow(1, 100)]);
            s.datagram(&d, IpAddr::from([10, 1, 0, i as u8]), false, now);
        }
        assert_eq!(s.snapshot(now).exporters.len(), EXPORTERS_MAX);
    }
}

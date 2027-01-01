use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use super::proto::{Action, Machine, Opcode, Packet, Settings, decode, encode};
use super::*;

fn packet(v2: bool) -> Packet {
    Packet {
        v2,
        opcode: Opcode::Hello,
        state: State::Active,
        hello: 3,
        hold: 10,
        priority: 110,
        group: if v2 { 300 } else { 1 },
        auth: b"cisco".to_vec(),
        vip: Ipv4Addr::new(10, 0, 0, 254),
    }
}

#[test]
fn paketen_gar_fram_och_tillbaka() {
    for v2 in [false, true] {
        let p = packet(v2);
        let bytes = encode(&p, [2, 0, 0, 0, 0, 1]);
        assert_eq!(bytes.len(), if v2 { 52 } else { 20 });
        assert_eq!(decode(&bytes), Some(p));
    }
    // Version 1 byte för byte (RFC 2281).
    assert_eq!(
        encode(&packet(false), [0; 6]),
        [
            0, 0, 16, 3, 10, 110, 1, 0, b'c', b'i', b's', b'c', b'o', 0, 0, 0, 10, 0, 0, 254
        ]
    );
}

#[test]
fn skrap_kastas_utan_panik() {
    for v2 in [false, true] {
        let good = encode(&packet(v2), [0; 6]);
        for len in 0..good.len() {
            // Version 2 utan lösenordsdelen (42 byte) går att läsa, men har
            // inget lösenord och godtas därför inte av tjänsten.
            if v2 && len == 42 {
                assert!(decode(&good[..len]).is_some_and(|p| p.auth.is_empty()));
                continue;
            }
            assert_eq!(decode(&good[..len]), None, "{v2} {len}");
        }
        for i in 0..good.len() {
            for b in [0u8, 1, 40, 255] {
                let mut bad = good.clone();
                bad[i] = b;
                let _ = decode(&bad);
            }
        }
    }
    assert_eq!(decode(&[0; 4096]), None);
    assert_eq!(decode(&[1, 200, 0]), None);
    assert_eq!(decode(&[3, 8, 0, 0, 0, 0, 0, 0, 0, 0]), None);
    let mut seed = 1u32;
    for _ in 0..20_000 {
        let mut b = Vec::new();
        for _ in 0..(seed % 80) {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            b.push((seed >> 16) as u8);
        }
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let _ = decode(&b);
    }
}

const R1: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const R2: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);

/// Två routrar på samma nät, i steg om 100 ms.
struct Lan {
    now: Instant,
    m: [Machine; 2],
    /// Sänder och tar emot routern?
    alive: [bool; 2],
    has_vip: [bool; 2],
}

impl Lan {
    fn new(preempt: [bool; 2], priority: [u8; 2]) -> Lan {
        let now = Instant::now();
        let make = |i: usize, ip| {
            let mut m = Machine::new(
                Settings {
                    hello: Duration::from_secs(1),
                    hold: Duration::from_secs(3),
                    preempt: preempt[i],
                    preempt_delay: Duration::ZERO,
                },
                (priority[i], ip),
                now,
            );
            m.up(now);
            m
        };
        Lan {
            now,
            m: [make(0, R1), make(1, R2)],
            alive: [true; 2],
            has_vip: [false; 2],
        }
    }

    fn act(&mut self, from: usize, actions: Vec<Action>) {
        for a in actions {
            match a {
                Action::Take => self.has_vip[from] = true,
                Action::Release => self.has_vip[from] = false,
                Action::Send(op) => {
                    let to = 1 - from;
                    if self.alive[to] && self.alive[from] {
                        let (state, me) = (self.m[from].state, self.m[from].me);
                        let more = self.m[to].receive(op, state, me, self.now);
                        self.act(to, more);
                    }
                }
            }
        }
    }

    fn run(&mut self, secs: u64) {
        for _ in 0..secs * 10 {
            self.now += Duration::from_millis(100);
            for i in 0..2 {
                if self.alive[i] {
                    let a = self.m[i].tick(self.now);
                    self.act(i, a);
                }
            }
        }
    }

    fn states(&self) -> (State, State) {
        (self.m[0].state, self.m[1].state)
    }
}

#[test]
fn hogst_prioritet_blir_aktiv_och_den_andra_standby() {
    for priority in [[110, 100], [100, 110], [100, 100]] {
        let mut lan = Lan::new([false; 2], priority);
        lan.run(20);
        let want = if priority[0] > priority[1] {
            (State::Active, State::Standby)
        } else {
            // Lika prioritet: högst adress vinner.
            (State::Standby, State::Active)
        };
        assert_eq!(lan.states(), want, "{priority:?}");
        assert_eq!(lan.has_vip.iter().filter(|v| **v).count(), 1);
    }
}

#[test]
fn standby_tar_over_och_preempt_tar_tillbaka() {
    for preempt in [false, true] {
        let mut lan = Lan::new([preempt, false], [110, 100]);
        lan.run(20);
        // Den aktiva försvinner tyst.
        lan.alive[0] = false;
        lan.run(5);
        assert_eq!(lan.m[1].state, State::Active);
        // Och kommer tillbaka från början.
        lan.m[0].down();
        lan.has_vip[0] = false;
        lan.alive[0] = true;
        lan.m[0].up(lan.now);
        lan.run(20);
        let want = if preempt {
            (State::Active, State::Standby)
        } else {
            (State::Standby, State::Active)
        };
        assert_eq!(lan.states(), want, "preempt {preempt}");
        assert_eq!(lan.has_vip.iter().filter(|v| **v).count(), 1);
    }
}

#[test]
fn avsked_ger_over_direkt_och_bevakning_kraver_preempt() {
    let mut lan = Lan::new([false, true], [110, 100]);
    lan.run(20);
    // Prioriteten sjunker (bevakad länk): standby har preempt och tar över.
    lan.m[0].me.0 = 90;
    lan.run(3);
    assert_eq!(lan.states(), (State::Speak, State::Active));
    lan.run(10);
    assert_eq!(lan.states(), (State::Standby, State::Active));
    let a = lan.m[1].down();
    assert_eq!(a, [Action::Send(Opcode::Resign), Action::Release]);
    // Avskedet gör standby till aktiv utan att vänta.
    lan.has_vip[1] = false;
    let more = lan.m[0].receive(Opcode::Resign, State::Active, (100, R2), lan.now);
    lan.act(0, more);
    assert_eq!(lan.m[0].state, State::Active);
}

#[test]
fn tva_aktiva_blir_en() {
    let mut lan = Lan::new([false; 2], [110, 100]);
    // Skilda nät: båda blir aktiva.
    lan.alive = [true, false];
    lan.run(10);
    lan.alive = [false, true];
    lan.run(10);
    assert_eq!(lan.states(), (State::Active, State::Active));
    lan.alive = [true; 2];
    lan.run(10);
    assert_eq!(lan.states(), (State::Active, State::Standby));
    assert_eq!(lan.has_vip, [true, false]);
}

fn group(address: &str) -> HsrpGroup {
    HsrpGroup {
        address: address.into(),
        group: 1,
        ..HsrpGroup::default()
    }
}

#[test]
fn mac_grans_och_kontroll() {
    assert_eq!(mac_text(virtual_mac(false, 1)), "00:00:0c:07:ac:01");
    assert_eq!(mac_text(virtual_mac(true, 1)), "00:00:0c:9f:f0:01");
    assert_eq!(mac_text(virtual_mac(true, 4095)), "00:00:0c:9f:ff:ff");
    assert!(check(&group("10.0.0.254/24")).is_ok());
    for bad in [
        group("10.0.0.254"),
        group("fd00::1/64"),
        group("224.0.0.1/24"),
        HsrpGroup {
            group: 256,
            ..group("10.0.0.254/24")
        },
        HsrpGroup {
            password: "niotecken".into(),
            ..group("10.0.0.254/24")
        },
        HsrpGroup {
            hello: 5,
            hold: 5,
            ..group("10.0.0.254/24")
        },
        HsrpGroup {
            iface: "eth0; reboot".into(),
            ..group("10.0.0.254/24")
        },
    ] {
        assert!(check(&bad).is_err(), "{bad:?}");
    }
    let old: HsrpGroup = serde_json::from_str(r#"{"address":"10.0.0.254/24"}"#).unwrap();
    assert_eq!((old.priority, old.preempt, old.v2), (100, false, false));
}

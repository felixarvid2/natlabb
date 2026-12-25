use super::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn inst(id: u16, vlans: &[u16]) -> Instance {
    Instance {
        id,
        vlans: vlans.to_vec(),
        priority: None,
    }
}

#[test]
fn md5_och_hmac_ger_kanda_varden() {
    assert_eq!(hex(&md5(b"")), "D41D8CD98F00B204E9800998ECF8427E");
    assert_eq!(hex(&md5(b"abc")), "900150983CD24FB0D6963F7D28E17F72");
}

#[test]
fn summan_ger_kanda_varden() {
    // De värden som switchar visar: inga VLAN mappade, och alla till MSTI 1.
    assert_eq!(hex(&digest(&[])), "AC36177F50283CD4B83821D8AB26DE62");
    let all: Vec<u16> = (1..=4094).collect();
    assert_eq!(hex(&digest(&[inst(1, &all)])), "E13A80F11ED0856ACD4EE3476941C73B");
}

#[test]
fn installningarna_kontrolleras() {
    let mut m = Mstp {
        region: "lab".into(),
        revision: 1,
        instances: vec![inst(1, &[10]), inst(2, &[20])],
    };
    assert!(m.errors().is_empty());
    m.instances[1].vlans = vec![10];
    m.instances[0].priority = Some(100);
    m.region = "a b".into();
    assert_eq!(m.errors().len(), 3, "{:?}", m.errors());
}

/// En länk mellan två bryggor: (brygga, port).
type End = (usize, usize);

struct Net {
    bridges: Vec<Node>,
    links: Vec<(End, End)>,
}

enum Node {
    Mst(Box<MstBridge>),
    Rstp(Box<Bridge>),
}

fn mac(n: usize) -> [u8; 6] {
    [2, 0, 0, 0, 0, n as u8 + 1]
}

fn config(n: usize, priority: u16) -> BridgeConfig {
    BridgeConfig {
        mac: mac(n),
        priority,
        hello: 2,
        max_age: 20,
        forward_delay: 15,
        force_stp: false,
    }
}

impl Net {
    fn new(bridges: Vec<Node>, links: Vec<(End, End)>) -> Net {
        let mut net = Net { bridges, links };
        let mut count = vec![0usize; net.bridges.len()];
        for (a, b) in &net.links {
            count[a.0] = count[a.0].max(a.1 + 1);
            count[b.0] = count[b.0].max(b.1 + 1);
        }
        for (n, b) in net.bridges.iter_mut().enumerate() {
            for p in 0..count[n] {
                let cfg = PortConfig {
                    number: p as u16 + 1,
                    priority: 128,
                    cost: 2000,
                };
                match b {
                    Node::Mst(b) => {
                        b.add_port(cfg);
                        b.set_link(p, true);
                    }
                    Node::Rstp(b) => {
                        b.add_port(cfg);
                        b.set_link(p, true);
                    }
                }
            }
        }
        net
    }

    fn peer(&self, e: End) -> Option<End> {
        self.links.iter().find_map(|(a, b)| {
            if *a == e {
                Some(*b)
            } else if *b == e {
                Some(*a)
            } else {
                None
            }
        })
    }

    /// Levererar allt som skickats tills nätet är tyst.
    fn deliver(&mut self) {
        for _ in 0..1000 {
            let mut frames: Vec<(End, Vec<u8>)> = Vec::new();
            for (n, b) in self.bridges.iter_mut().enumerate() {
                match b {
                    Node::Mst(b) => {
                        for o in b.take_output() {
                            if let Output::Send(p, f) = o {
                                frames.push(((n, p), f.bytes(mac(n))));
                            }
                        }
                    }
                    Node::Rstp(b) => {
                        for o in b.take_output() {
                            if let rstp::Output::Send(p, f) = o {
                                frames.push(((n, p), f.frame(mac(n))));
                            }
                        }
                    }
                }
            }
            if frames.is_empty() {
                return;
            }
            for (from, f) in frames {
                let Some((n, p)) = self.peer(from) else { continue };
                match &mut self.bridges[n] {
                    Node::Mst(b) => b.receive_frame(p, &f),
                    Node::Rstp(b) => {
                        if let Some(x) = Bpdu::parse(&f) {
                            b.receive(p, &x);
                        }
                    }
                }
            }
        }
    }

    fn run(&mut self, seconds: usize) {
        for _ in 0..seconds {
            self.deliver();
            for b in &mut self.bridges {
                match b {
                    Node::Mst(b) => b.tick(),
                    Node::Rstp(b) => b.tick(),
                }
            }
        }
        self.deliver();
    }

    fn state(&self, e: End, msti: u16) -> State {
        match &self.bridges[e.0] {
            Node::Mst(b) => b.state(e.1, msti),
            Node::Rstp(b) => b.state(e.1),
        }
    }

    /// Länkarna som bär trafik i instansen.
    fn open(&self, msti: u16) -> Vec<bool> {
        self.links
            .iter()
            .map(|(a, b)| {
                self.state(*a, msti) == State::Forwarding && self.state(*b, msti) == State::Forwarding
            })
            .collect()
    }

    fn mst(&self, n: usize) -> &MstBridge {
        match &self.bridges[n] {
            Node::Mst(b) => b,
            Node::Rstp(_) => panic!("inte MSTP"),
        }
    }
}

/// Triangeln 0-1, 0-2, 1-2 med två instanser: 1 har rot i brygga 1, 2 i
/// brygga 2.
fn triangle(third: Option<Node>) -> Net {
    let mst = |n: usize, cist: u16, p1: u16, p2: u16| {
        let mut m = Mstp {
            region: "lab".into(),
            revision: 1,
            instances: vec![inst(1, &[10]), inst(2, &[20])],
        };
        m.instances[0].priority = Some(p1);
        m.instances[1].priority = Some(p2);
        Node::Mst(Box::new(MstBridge::new(config(n, cist), &m)))
    };
    Net::new(
        vec![
            mst(0, 4096, 32768, 32768),
            mst(1, 32768, 4096, 32768),
            third.unwrap_or_else(|| mst(2, 32768, 32768, 4096)),
        ],
        vec![((0, 0), (1, 0)), ((0, 1), (2, 0)), ((1, 1), (2, 1))],
    )
}

#[test]
fn instanserna_far_var_sin_vag() {
    let mut net = triangle(None);
    net.run(40);
    for n in 0..3 {
        assert_eq!(net.mst(n).msti_root(1).unwrap().1, n == 1, "brygga {n}");
        assert_eq!(net.mst(n).msti_root(2).unwrap().1, n == 2, "brygga {n}");
        assert!(!net.mst(n).is_boundary(0));
    }
    // CIST (rot 0) spärrar 1-2, instans 1 (rot 1) spärrar 0-2 och instans 2
    // (rot 2) spärrar 0-1.
    assert_eq!(net.open(0), [true, true, false]);
    assert_eq!(net.open(1), [true, false, true]);
    assert_eq!(net.open(2), [false, true, true]);

    // En bruten länk: instansen tar den andra vägen.
    for e in [(0, 0), (1, 0)] {
        let Node::Mst(b) = &mut net.bridges[e.0] else {
            panic!()
        };
        b.set_link(e.1, false);
    }
    net.links.remove(0);
    net.run(20);
    assert_eq!(net.open(0), [true, true]);
    assert_eq!(net.open(1), [true, true]);
}

#[test]
fn vanlig_rstp_vid_regionens_grans() {
    let mut net = triangle(Some(Node::Rstp(Box::new(Bridge::new(config(2, 32768))))));
    net.run(40);
    let m = net.mst(0);
    assert!(!m.is_boundary(0) && m.is_boundary(1));
    assert!(net.mst(1).is_boundary(1));
    // Mot RSTP-switchen gäller samma träd för alla instanser, och ingen
    // instans får en loop: i varje instans är precis två länkar öppna.
    for msti in [0, 1, 2] {
        let open = net.open(msti).iter().filter(|x| **x).count();
        assert_eq!(open, 2, "instans {msti}: {:?}", net.open(msti));
    }
    let Node::Rstp(r) = &net.bridges[2] else { panic!() };
    assert_eq!(mac_of(r.root_id()), mac(0));
}

#[test]
fn en_annan_region_ar_en_grans() {
    let other = Mstp {
        region: "annan".into(),
        revision: 1,
        instances: vec![inst(1, &[10]), inst(2, &[20])],
    };
    let mut net = triangle(Some(Node::Mst(Box::new(MstBridge::new(
        config(2, 32768),
        &other,
    )))));
    net.run(40);
    assert!(net.mst(2).is_boundary(0) && net.mst(2).is_boundary(1));
    assert!(net.mst(0).is_boundary(1));
    for msti in [0, 1, 2] {
        let open = net.open(msti).iter().filter(|x| **x).count();
        assert_eq!(open, 2, "instans {msti}: {:?}", net.open(msti));
    }
}

#[test]
fn bpdu_fram_och_tillbaka() {
    let mut net = triangle(None);
    net.run(40);
    let Node::Mst(b) = &net.bridges[1] else { panic!() };
    let Frame::Mst(sent) = b.compose(1) else {
        panic!("inte MST")
    };
    let f = sent.frame(mac(1));
    let got = MstBpdu::parse(&f).unwrap();
    assert_eq!(got, sent);
    // 17 byte huvud, 38 byte RST-del, 64 byte tillägg och två instanser.
    assert_eq!(f.len(), 17 + 38 + 64 + 2 * 16);
    // En switch utan MSTP läser den som RSTP med regionens rot som brygga.
    let plain = Bpdu::parse(&f).unwrap();
    assert_eq!(plain.kind, Kind::Rst);
    assert_eq!(mac_of(plain.bridge), mac(0));
    assert!(MstBpdu::parse(&f[..60]).is_none());
}

#[test]
fn netlinkmeddelandena() {
    assert_eq!(enable_message(5).len(), 16 + 4 + 12 + 4 + 12);
    assert_eq!(map_message(5, 10, 1).len(), 8 + 4 + 8 + 8);
    assert_eq!(
        state_message(5, 1, State::Discarding).len(),
        16 + 4 + 4 + 4 + 8 + 8
    );
}

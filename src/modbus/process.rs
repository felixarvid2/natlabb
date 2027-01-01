//! Processen i en styrenhet: vattentank, transportband eller värme. Den
//! simuleras i fasta steg, så att en skrivning får en synlig följd.
//!
//! Registren har samma upplägg i alla tre: spole 0 är automatik, spole 1 är
//! styrdonet (pump, motor, värmare), hållregister 0 är börvärdet.

use crate::modbus::ProcessKind;
use crate::modbus::proto::{ILLEGAL_ADDRESS, ILLEGAL_VALUE, Request, pack};

/// Så långt går processen i varje steg.
pub const STEP_MS: u64 = 200;

/// Vilken tabell ett register ligger i.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Table {
    /// Spole: en bit som går att skriva (funktion 1, 5, 15).
    Coil,
    /// Diskret ingång: en bit som bara går att läsa (funktion 2).
    Discrete,
    /// Hållregister: ett tal som går att skriva (funktion 3, 6, 16).
    Holding,
    /// Ingångsregister: ett tal som bara går att läsa (funktion 4).
    Input,
}

impl Table {
    pub const ALL: [Table; 4] = [Table::Coil, Table::Discrete, Table::Holding, Table::Input];

    /// Ordet i kommandoraden och protokollet mellan programmen.
    pub fn word(self) -> &'static str {
        match self {
            Table::Coil => "coil",
            Table::Discrete => "discrete",
            Table::Holding => "holding",
            Table::Input => "input",
        }
    }

    pub fn from_word(s: &str) -> Option<Table> {
        Table::ALL.into_iter().find(|t| t.word() == s)
    }

    pub fn label(self) -> &'static str {
        match self {
            Table::Coil => "spole",
            Table::Discrete => "diskret ingång",
            Table::Holding => "hållregister",
            Table::Input => "ingångsregister",
        }
    }

    pub fn writable(self) -> bool {
        matches!(self, Table::Coil | Table::Holding)
    }

    pub fn read_fc(self) -> u8 {
        match self {
            Table::Coil => 1,
            Table::Discrete => 2,
            Table::Holding => 3,
            Table::Input => 4,
        }
    }

    pub fn read(self, addr: u16, count: u16) -> Request {
        let fc = self.read_fc();
        match self {
            Table::Coil | Table::Discrete => Request::ReadBits { fc, addr, count },
            _ => Request::ReadRegs { fc, addr, count },
        }
    }

    /// Skrivningen av `values`: 5 eller 6 för ett värde, annars 15 eller 16.
    /// `None` för en tabell som bara går att läsa, eller utan värden.
    pub fn write(self, addr: u16, values: &[u16]) -> Option<Request> {
        match (self, values) {
            (_, []) => None,
            (Table::Coil, [v]) => Some(Request::WriteCoil { addr, on: *v != 0 }),
            (Table::Coil, v) => Some(Request::WriteCoils {
                addr,
                values: v.iter().map(|x| *x != 0).collect(),
            }),
            (Table::Holding, [v]) => Some(Request::WriteReg { addr, value: *v }),
            (Table::Holding, v) => Some(Request::WriteRegs {
                addr,
                values: v.to_vec(),
            }),
            _ => None,
        }
    }
}

/// En rad i registerkartan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reg {
    pub name: &'static str,
    pub label: &'static str,
    pub table: Table,
    pub addr: u16,
    pub unit: &'static str,
    /// Tillåtna värden vid skrivning.
    pub min: u16,
    pub max: u16,
}

const fn reg(name: &'static str, label: &'static str, table: Table, addr: u16, unit: &'static str) -> Reg {
    Reg {
        name,
        label,
        table,
        addr,
        unit,
        min: 0,
        max: match table {
            Table::Coil | Table::Discrete => 1,
            _ => u16::MAX,
        },
    }
}

const fn limited(mut r: Reg, min: u16, max: u16) -> Reg {
    r.min = min;
    r.max = max;
    r
}

use Table::{Coil, Discrete, Holding, Input};

const TANK: &[Reg] = &[
    reg("auto", "Automatik", Coil, 0, ""),
    reg("pump", "Pump", Coil, 1, ""),
    reg("utlopp", "Utloppsventil", Coil, 2, ""),
    reg("nodstopp", "Nödstopp", Coil, 3, ""),
    reg("hoglarm", "Högnivålarm", Discrete, 0, ""),
    reg("pump_gar", "Pumpen går", Discrete, 1, ""),
    limited(reg("borvarde", "Börvärde nivå", Holding, 0, "%"), 0, 100),
    limited(reg("larmgrans", "Gräns för larm", Holding, 1, "%"), 10, 100),
    reg("niva", "Nivå", Input, 0, "%"),
    reg("inflode", "Inflöde", Input, 1, "l/min"),
    reg("utflode", "Utflöde", Input, 2, "l/min"),
];

const BAND: &[Reg] = &[
    reg("auto", "Automatik", Coil, 0, ""),
    reg("motor", "Motor", Coil, 1, ""),
    reg("nodstopp", "Nödstopp", Coil, 2, ""),
    reg("larm", "Band stoppat av nödstopp", Discrete, 0, ""),
    reg("motor_gar", "Motorn går", Discrete, 1, ""),
    limited(reg("borvarde", "Börvärde hastighet", Holding, 0, "%"), 0, 100),
    limited(
        reg("serie", "Lådor i en serie (0 = utan slut)", Holding, 1, "st"),
        0,
        10000,
    ),
    reg("hastighet", "Hastighet", Input, 0, "%"),
    reg("lador", "Antal lådor", Input, 1, "st"),
    reg("strom", "Motorström", Input, 2, "A"),
];

const VARME: &[Reg] = &[
    reg("auto", "Automatik", Coil, 0, ""),
    reg("varmare", "Värmare", Coil, 1, ""),
    reg("nodstopp", "Nödstopp", Coil, 2, ""),
    reg("hoglarm", "Övertemperatur", Discrete, 0, ""),
    reg("varmer", "Värmaren går", Discrete, 1, ""),
    limited(reg("borvarde", "Börtemperatur", Holding, 0, "°C"), 5, 90),
    limited(reg("larmgrans", "Gräns för larm", Holding, 1, "°C"), 30, 120),
    reg("temperatur", "Temperatur", Input, 0, "°C"),
];

/// Registerkartan för processen.
pub fn registers(kind: ProcessKind) -> &'static [Reg] {
    match kind {
        ProcessKind::Tank => TANK,
        ProcessKind::Band => BAND,
        ProcessKind::Varme => VARME,
    }
}

/// Antal register i en tabell (adresserna är 0 till antalet - 1).
pub fn size(kind: ProcessKind, table: Table) -> u16 {
    registers(kind).iter().filter(|r| r.table == table).count() as u16
}

pub fn find(kind: ProcessKind, name: &str) -> Option<&'static Reg> {
    registers(kind).iter().find(|r| r.name == name)
}

pub fn at(kind: ProcessKind, table: Table, addr: u16) -> Option<&'static Reg> {
    registers(kind)
        .iter()
        .find(|r| r.table == table && r.addr == addr)
}

/// Styrenhetens minne och processens läge.
pub struct Plant {
    pub kind: ProcessKind,
    coils: Vec<bool>,
    discrete: Vec<bool>,
    holding: Vec<u16>,
    /// Nivå i %, hastighet i % eller temperatur i grader.
    value: f64,
    /// Lådor på bandet.
    boxes: f64,
    input: Vec<u16>,
}

impl Plant {
    pub fn new(kind: ProcessKind) -> Plant {
        let mut p = Plant {
            kind,
            coils: vec![false; usize::from(size(kind, Coil))],
            discrete: vec![false; usize::from(size(kind, Discrete))],
            holding: vec![0; usize::from(size(kind, Holding))],
            value: 0.0,
            boxes: 0.0,
            input: vec![0; usize::from(size(kind, Input))],
        };
        p.coils[0] = true;
        match kind {
            ProcessKind::Tank => {
                p.coils[2] = true;
                p.holding.copy_from_slice(&[60, 90]);
                p.value = 40.0;
            }
            ProcessKind::Band => {
                p.holding.copy_from_slice(&[50, 0]);
            }
            ProcessKind::Varme => {
                p.holding.copy_from_slice(&[45, 80]);
                p.value = 20.0;
            }
        }
        p.step(0.0);
        p
    }

    /// Flyttar processen `dt` sekunder framåt.
    pub fn step(&mut self, dt: f64) {
        match self.kind {
            ProcessKind::Tank => self.tank(dt),
            ProcessKind::Band => self.band(dt),
            ProcessKind::Varme => self.heat(dt),
        }
    }

    fn tank(&mut self, dt: f64) {
        let [auto, _, _, stop] = [self.coils[0], self.coils[1], self.coils[2], self.coils[3]];
        let (setpoint, limit) = (f64::from(self.holding[0]), f64::from(self.holding[1]));
        if auto {
            if self.value < setpoint - 2.0 {
                self.coils[1] = true;
            } else if self.value > setpoint + 2.0 {
                self.coils[1] = false;
            }
            if self.value >= limit {
                self.coils[1] = false;
            }
        }
        let pump = self.coils[1] && !stop && self.value < 100.0;
        let out = self.coils[2] && !stop && self.value > 0.0;
        let inflow = if pump { 5.0 } else { 0.0 };
        let outflow = if out { 2.0 } else { 0.0 };
        self.value = (self.value + (inflow - outflow) * dt).clamp(0.0, 100.0);
        self.discrete[0] = self.value >= limit;
        self.discrete[1] = pump;
        // 1 % i tanken är 10 liter.
        self.input = vec![
            self.value.round() as u16,
            (inflow * 600.0) as u16 / 10,
            (outflow * 600.0) as u16 / 10,
        ];
    }

    fn band(&mut self, dt: f64) {
        let stop = self.coils[2];
        let (setpoint, series) = (f64::from(self.holding[0]), self.holding[1]);
        let done = series > 0 && self.boxes >= f64::from(series);
        if self.coils[0] {
            self.coils[1] = !done && setpoint > 0.0;
        }
        let run = self.coils[1] && !stop;
        let want = if run { setpoint } else { 0.0 };
        let change = 20.0 * dt;
        self.value = if stop {
            0.0
        } else if want > self.value {
            (self.value + change).min(want)
        } else {
            (self.value - change).max(want)
        };
        // En låda i sekunden vid full hastighet.
        self.boxes = (self.boxes + self.value / 100.0 * dt) % 65536.0;
        self.discrete[0] = stop;
        self.discrete[1] = self.value > 0.0;
        self.input = vec![
            self.value.round() as u16,
            self.boxes as u16,
            if self.value > 0.0 {
                (2.0 + self.value / 20.0).round() as u16
            } else {
                0
            },
        ];
    }

    fn heat(&mut self, dt: f64) {
        let stop = self.coils[2];
        let (setpoint, limit) = (f64::from(self.holding[0]), f64::from(self.holding[1]));
        if self.coils[0] {
            if self.value < setpoint - 1.0 {
                self.coils[1] = true;
            } else if self.value > setpoint + 1.0 {
                self.coils[1] = false;
            }
            if self.value >= limit {
                self.coils[1] = false;
            }
        }
        let heating = self.coils[1] && !stop;
        let change = if heating { 3.0 } else { -1.0 };
        self.value = (self.value + change * dt).clamp(20.0, 150.0);
        self.discrete[0] = self.value >= limit;
        self.discrete[1] = heating;
        self.input = vec![self.value.round() as u16];
    }

    fn range<T>(all: &[T], addr: u16, count: u16) -> Result<&[T], u8> {
        all.get(usize::from(addr)..usize::from(addr) + usize::from(count))
            .ok_or(ILLEGAL_ADDRESS)
    }

    /// Värdena i en tabell.
    pub fn values(&self, table: Table) -> Vec<u16> {
        match table {
            Coil => self.coils.iter().map(|b| u16::from(*b)).collect(),
            Discrete => self.discrete.iter().map(|b| u16::from(*b)).collect(),
            Holding => self.holding.clone(),
            Input => self.input.clone(),
        }
    }

    /// Utför förfrågan och ger svarets PDU. Felet är koden att svara med. En
    /// skrivning av flera värden sker helt eller inte alls.
    pub fn handle(&mut self, req: &Request) -> Result<Vec<u8>, u8> {
        let fc = req.fc();
        match req {
            Request::ReadBits { addr, count, .. } => {
                let all = if fc == 1 { &self.coils } else { &self.discrete };
                let bytes = pack(Self::range(all, *addr, *count)?);
                let mut pdu = vec![fc, bytes.len() as u8];
                pdu.extend(bytes);
                Ok(pdu)
            }
            Request::ReadRegs { addr, count, .. } => {
                let all = if fc == 3 { &self.holding } else { &self.input };
                let values = Self::range(all, *addr, *count)?;
                let mut pdu = vec![fc, (values.len() * 2) as u8];
                for v in values {
                    pdu.extend(v.to_be_bytes());
                }
                Ok(pdu)
            }
            _ => {
                let table = if matches!(fc, 5 | 15) { Coil } else { Holding };
                let values = req.values();
                let start = req.addr();
                for (i, v) in values.iter().enumerate() {
                    let r = u16::try_from(i)
                        .ok()
                        .and_then(|i| start.checked_add(i))
                        .and_then(|a| at(self.kind, table, a))
                        .ok_or(ILLEGAL_ADDRESS)?;
                    if !(r.min..=r.max).contains(v) {
                        return Err(ILLEGAL_VALUE);
                    }
                }
                for (i, v) in values.iter().enumerate() {
                    let a = usize::from(start) + i;
                    if table == Coil {
                        self.coils[a] = *v != 0;
                    } else {
                        self.holding[a] = *v;
                    }
                }
                self.step(0.0);
                // Svaret upprepar adressen och värdet eller antalet.
                let pdu = req.encode();
                Ok(pdu[..5].to_vec())
            }
        }
    }
}

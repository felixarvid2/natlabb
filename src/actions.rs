//! Alla kommandon på ett ställe: menyerna, kommandopaletten (Ctrl+K) och listan över
//! kortkommandon under Hjälp byggs ur samma tabell. Här finns bara data och sökningen;
//! vad ett kommando gör och när det går att välja finns i `gui/app/palette.rs`.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cmd {
    Ny,
    Oppna,
    Spara,
    SparaSom,
    SkyddaLosenord,
    SparaUtanHemligheter,
    ExporteraBild,
    ExporteraRapport,
    ImporteraClab,
    ExporteraClab,
    ImporteraCisco,
    ImporteraProjekt,
    Netbox,
    ExporteraAnsible,
    ExporteraTerraform,
    Ogonblicksbilder,
    SpelaIn,
    StoppaInspelning,
    Bokmarke,
    Inspelningar,
    Avsluta,
    Angra,
    GorOm,
    Ordna,
    TaBort,
    Bygg,
    Riv,
    Felsok,
    Paketvag,
    Hastighet,
    Trafik,
    Floden,
    Telefoni,
    ZeroTrust,
    Waf,
    Siem,
    Labbtest,
    Gaster,
    Matvarden,
    Iot,
    Modbus,
    Feltest,
    VadHander,
    Adressplan,
    Multicast,
    Sdwan,
    Uppdrag,
    EgnaUppdrag,
    Klassrum,
    Bygglogg,
    BehallVidFel,
    VisaSkript,
    ExporteraSkript,
    KorSkript,
    LasIn,
    GeAdresser,
    Azure,
    Aws,
    Containrar,
    Datorer,
    AutoAdress,
    Kontrollera,
    Oversikt,
    Grupper,
    VlanGrupper,
    Etiketter,
    Zooma,
    TemaMorkt,
    TemaLjust,
    TemaKontrast,
    SprakSystem,
    SprakSvenska,
    SprakEnglish,
    Valkommen,
    Academy,
    HjalpAzure,
    HjalpAws,
    HjalpVm,
    HjalpDhcp,
    KopplaAi,
    Om,
    Kortkommandon,
    Palett,
    VmForVana,
    Uppdatera,
    AutoUppdatera,
    /// Bara kortkommando, palett och knappen i verktygsraden.
    Assistent,
    DelaRitningen,
    AnslutDelad,
}

/// Ett kortkommando. `key` är egui:s namn på tangenten.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct Shortcut {
    pub ctrl: bool,
    pub shift: bool,
    pub key: &'static str,
}

impl Shortcut {
    pub fn label(&self) -> String {
        let mut s = String::new();
        if self.ctrl {
            s.push_str("Ctrl+");
        }
        if self.shift {
            s.push_str(tr("Skift+"));
        }
        s.push_str(if self.key == "Delete" { "Del" } else { self.key });
        s
    }
}

const fn key(key: &'static str) -> Shortcut {
    Shortcut {
        ctrl: false,
        shift: false,
        key,
    }
}

const fn ctrl(k: &'static str) -> Shortcut {
    Shortcut {
        ctrl: true,
        shift: false,
        key: k,
    }
}

const fn ctrl_shift(k: &'static str) -> Shortcut {
    Shortcut {
        ctrl: true,
        shift: true,
        key: k,
    }
}

/// Hur kommandot visas i menyn.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Button,
    /// Kryssruta: menyn ligger kvar öppen.
    Toggle,
    /// Ett av flera val (temat).
    Choice,
}

/// Vem som lyssnar på kortkommandot.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Keys {
    /// Bara när inget textfält har fokus.
    Idle,
    /// Även medan man skriver.
    Always,
    /// Ritytan själv (Del), inte menyraden.
    Canvas,
}

pub struct Def {
    pub cmd: Cmd,
    /// Stabilt namn, sparas bland de senast använda.
    pub id: &'static str,
    pub text: &'static str,
    pub shortcuts: &'static [Shortcut],
    pub keys: Keys,
    pub hover: Option<&'static str>,
    pub kind: Kind,
}

const fn d(cmd: Cmd, id: &'static str, text: &'static str) -> Def {
    Def {
        cmd,
        id,
        text,
        shortcuts: &[],
        keys: Keys::Idle,
        hover: None,
        kind: Kind::Button,
    }
}

impl Def {
    const fn short(mut self, s: &'static [Shortcut]) -> Def {
        self.shortcuts = s;
        self
    }
    const fn keys(mut self, k: Keys) -> Def {
        self.keys = k;
        self
    }
    const fn hover(mut self, h: &'static str) -> Def {
        self.hover = Some(h);
        self
    }
    const fn kind(mut self, k: Kind) -> Def {
        self.kind = k;
        self
    }

    /// Kortkommandona som de skrivs i menyn.
    pub fn shortcut_text(&self) -> String {
        let v: Vec<String> = self.shortcuts.iter().map(Shortcut::label).collect();
        v.join(" / ")
    }
}

pub const DEFS: &[Def] = &[
    d(Cmd::Ny, "ny", "Ny").short(&[ctrl("N")]),
    d(Cmd::Oppna, "oppna", "Öppna…").short(&[ctrl("O")]),
    d(Cmd::Spara, "spara", "Spara")
        .short(&[ctrl("S")])
        .keys(Keys::Always),
    d(Cmd::SparaSom, "spara_som", "Spara som…"),
    d(Cmd::SkyddaLosenord, "skydda_losenord", "Skydda med lösenord…")
        .hover("Kryptera labbfilen, byt lösenordet eller ta bort skyddet"),
    d(
        Cmd::SparaUtanHemligheter,
        "spara_utan_hemligheter",
        "Spara utan hemligheter…",
    )
    .hover("En kopia där alla lösenord och nycklar är tomma"),
    d(Cmd::ExporteraBild, "exportera_bild", "Exportera bild (SVG/PNG)…"),
    d(Cmd::ExporteraRapport, "exportera_rapport", "Exportera rapport…"),
    d(Cmd::ImporteraClab, "importera_clab", "Importera containerlab…"),
    d(Cmd::ImporteraCisco, "importera_cisco", "Importera konfiguration…"),
    d(
        Cmd::ImporteraProjekt,
        "importera_projekt",
        "Importera GNS3 eller EVE-NG…",
    ),
    d(Cmd::Netbox, "netbox", "NetBox…").hover("Hämta adressplanen ur NetBox, eller lämna labbets dit"),
    d(Cmd::ExporteraClab, "exportera_clab", "Exportera containerlab…"),
    d(Cmd::ExporteraAnsible, "exportera_ansible", "Exportera Ansible…"),
    d(
        Cmd::ExporteraTerraform,
        "exportera_terraform",
        "Exportera Terraform…",
    ),
    d(Cmd::Ogonblicksbilder, "ogonblicksbilder", "Ögonblicksbilder…"),
    d(Cmd::SpelaIn, "spela_in", "Spela in").hover("Spela in vad som händer i det byggda nätet"),
    d(Cmd::StoppaInspelning, "stoppa_inspelning", "Stoppa inspelningen"),
    d(Cmd::Bokmarke, "bokmarke", "Sätt bokmärke i inspelningen…"),
    d(Cmd::Inspelningar, "inspelningar", "Inspelningar och uppspelning…"),
    d(Cmd::Avsluta, "avsluta", "Avsluta"),
    d(Cmd::Angra, "angra", "Ångra").short(&[ctrl("Z")]),
    d(Cmd::GorOm, "gor_om", "Gör om").short(&[ctrl("Y"), ctrl_shift("Z")]),
    d(Cmd::Ordna, "ordna", "Ordna automatiskt")
        .short(&[ctrl_shift("L")])
        .hover("Lägger ut enheterna lagervis utan överlapp"),
    d(Cmd::TaBort, "ta_bort", "Ta bort markerad")
        .short(&[key("Delete")])
        .keys(Keys::Canvas),
    d(Cmd::Bygg, "bygg", "Bygg nätet").short(&[key("F5")]),
    d(Cmd::Riv, "riv", "Riv nätet"),
    d(Cmd::Felsok, "felsok", "Felsök nätet…"),
    d(Cmd::Paketvag, "paketvag", "Visa paketets väg (animering)…"),
    d(Cmd::Hastighet, "hastighet", "Mät hastighet…"),
    d(Cmd::Trafik, "trafik", "Trafik…"),
    d(Cmd::Floden, "floden", "Flöden…"),
    d(Cmd::Telefoni, "telefoni", "Telefoni…"),
    d(Cmd::ZeroTrust, "zerotrust", "Zero trust…"),
    d(Cmd::Waf, "waf", "Webbrandvägg…"),
    d(Cmd::Siem, "siem", "SIEM…"),
    d(Cmd::Labbtest, "labbtest", "Labbtester…"),
    d(Cmd::Gaster, "gaster", "Gästportal: inloggade gäster…"),
    d(Cmd::Matvarden, "matvarden", "Mätvärden…"),
    d(Cmd::Iot, "iot", "IoT…"),
    d(Cmd::Modbus, "industrinat", "Industrinät…"),
    d(Cmd::Feltest, "feltest", "Feltest…"),
    d(Cmd::VadHander, "vad_hander", "Vad händer om?…"),
    d(Cmd::Adressplan, "adressplan", "Adressplanerare…"),
    d(Cmd::Multicast, "multicast", "Prova multicast…"),
    d(Cmd::Sdwan, "sdwan", "SD-WAN…"),
    d(Cmd::Uppdrag, "uppdrag", "Felsökningsuppdrag…"),
    d(Cmd::EgnaUppdrag, "egna_uppdrag", "Egna uppdrag och slumpade fel…"),
    d(Cmd::Klassrum, "klassrum", "Klassrum (lärare)…"),
    d(Cmd::Bygglogg, "bygglogg", "Bygglogg…"),
    d(
        Cmd::BehallVidFel,
        "behall_vid_fel",
        "Behåll det som byggts om något går fel",
    )
    .kind(Kind::Toggle)
    .hover("Av: allt som byggts ångras vid ett fel. På: det ligger kvar och du kan försöka igen."),
    d(Cmd::VisaSkript, "visa_skript", "Visa skript…"),
    d(
        Cmd::ExporteraSkript,
        "exportera_skript",
        "Exportera bygg.sh och riv.sh…",
    ),
    d(Cmd::KorSkript, "kor_skript", "Kör skript…"),
    d(Cmd::LasIn, "las_in", "Läs in nätet från datorn")
        .hover("Läser av namnrymder, bryggor och Open vSwitch som finns nu och ritar upp dem"),
    d(Cmd::GeAdresser, "ge_adresser", "Ge adresser automatiskt")
        .hover("Ger alla datorer, routrar och VM:ar som saknar adress en ledig adress"),
    d(Cmd::Azure, "azure", "Azure…").hover("Logga in i Azure och koppla in dina VM:ar i nätet"),
    d(Cmd::Aws, "aws", "AWS…").hover("Koppla in dina EC2-instanser i nätet"),
    d(Cmd::Containrar, "containrar", "Containrar…")
        .hover("Docker- och Podman-containrar: lägg till en befintlig eller skapa en ny"),
    d(Cmd::DelaRitningen, "dela_ritningen", "Dela ritningen…")
        .hover("Rita tillsammans med andra, som loggar in med ssh"),
    d(Cmd::AnslutDelad, "anslut_delad", "Anslut till en delad ritning…"),
    d(Cmd::Datorer, "datorer", "Datorer…").hover("Dela labbet på flera datorer över ssh"),
    d(
        Cmd::AutoAdress,
        "auto_adress",
        "Ge nya datorer adresser automatiskt",
    )
    .kind(Kind::Toggle)
    .hover("När du drar en kabel till en switch får datorn en adress direkt"),
    d(Cmd::Kontrollera, "kontrollera", "Kontrollera"),
    d(Cmd::Oversikt, "oversikt", "Nätverksöversikt").kind(Kind::Toggle),
    d(Cmd::Grupper, "grupper", "Nät som grupper").kind(Kind::Toggle),
    d(Cmd::VlanGrupper, "vlan_grupper", "Visa VLAN-grupper").kind(Kind::Toggle),
    d(Cmd::Etiketter, "etiketter", "Etiketter på kablar").kind(Kind::Toggle),
    d(Cmd::Zooma, "zooma", "Zooma så allt syns"),
    d(Cmd::TemaMorkt, "tema_morkt", "Mörkt").kind(Kind::Choice),
    d(Cmd::TemaLjust, "tema_ljust", "Ljust").kind(Kind::Choice),
    d(Cmd::TemaKontrast, "tema_kontrast", "Hög kontrast").kind(Kind::Choice),
    d(Cmd::SprakSystem, "sprak_system", "Som systemet").kind(Kind::Choice),
    // Språken heter vad de heter på sitt eget språk.
    d(Cmd::SprakSvenska, "sprak_svenska", "Svenska").kind(Kind::Choice),
    d(Cmd::SprakEnglish, "sprak_english", "English").kind(Kind::Choice),
    d(Cmd::Valkommen, "valkommen", "Välkommen och guide"),
    d(Cmd::Academy, "academy", "Nätlabb Academy (övningar)…"),
    d(Cmd::HjalpAzure, "hjalp_azure", "Så kopplar du in Azure"),
    d(Cmd::HjalpAws, "hjalp_aws", "Så kopplar du in AWS"),
    d(Cmd::HjalpVm, "hjalp_vm", "Så kör du en VM"),
    d(Cmd::HjalpDhcp, "hjalp_dhcp", "Så fungerar DHCP i Nätlabb"),
    d(Cmd::KopplaAi, "koppla_ai", "Koppla en AI (MCP)…"),
    d(Cmd::Om, "om", "Om Nätlabb"),
    d(Cmd::Kortkommandon, "kortkommandon", "Kortkommandon"),
    d(Cmd::Palett, "palett", "Kommandopalett…").short(&[ctrl("K")]),
    d(Cmd::VmForVana, "vm_for_vana", "VM för vana: TAP och egen QEMU"),
    d(Cmd::Uppdatera, "uppdatera", "Sök efter uppdateringar"),
    d(
        Cmd::AutoUppdatera,
        "auto_uppdatera",
        "Sök efter uppdateringar automatiskt",
    )
    .kind(Kind::Toggle),
    d(Cmd::Assistent, "assistent", "Öppna eller stäng AI-assistenten")
        .short(&[ctrl("J")])
        .keys(Keys::Always),
];

pub fn def(cmd: Cmd) -> &'static Def {
    // Testet `varje_kommando_finns_i_tabellen` ser till att inget saknas.
    DEFS.iter().find(|d| d.cmd == cmd).unwrap_or(&DEFS[0])
}

/// En rad i en meny.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Item {
    Cmd(Cmd),
    Line,
    /// Undermenyn Mallar.
    Templates,
    Label(&'static str),
}

pub struct Menu {
    pub title: &'static str,
    pub items: &'static [Item],
}

use crate::i18n::tr;
use Item::{Cmd as C, Label, Line, Templates};

pub const MENUS: &[Menu] = &[
    Menu {
        title: "Arkiv",
        items: &[
            C(Cmd::Ny),
            C(Cmd::Oppna),
            C(Cmd::Spara),
            C(Cmd::SparaSom),
            C(Cmd::SkyddaLosenord),
            C(Cmd::SparaUtanHemligheter),
            Templates,
            C(Cmd::ExporteraBild),
            C(Cmd::ExporteraRapport),
            C(Cmd::ImporteraClab),
            C(Cmd::ImporteraCisco),
            C(Cmd::ImporteraProjekt),
            C(Cmd::ExporteraClab),
            C(Cmd::ExporteraAnsible),
            C(Cmd::ExporteraTerraform),
            C(Cmd::Netbox),
            C(Cmd::Ogonblicksbilder),
            Line,
            C(Cmd::DelaRitningen),
            C(Cmd::AnslutDelad),
            Line,
            C(Cmd::Avsluta),
        ],
    },
    Menu {
        title: "Redigera",
        items: &[C(Cmd::Angra), C(Cmd::GorOm), Line, C(Cmd::Ordna), C(Cmd::TaBort)],
    },
    Menu {
        title: "Nät",
        items: &[
            C(Cmd::Bygg),
            C(Cmd::Riv),
            Line,
            C(Cmd::SpelaIn),
            C(Cmd::StoppaInspelning),
            C(Cmd::Bokmarke),
            C(Cmd::Inspelningar),
            Line,
            C(Cmd::Felsok),
            C(Cmd::VadHander),
            C(Cmd::Adressplan),
            C(Cmd::Labbtest),
            C(Cmd::Gaster),
            C(Cmd::Paketvag),
            C(Cmd::Hastighet),
            C(Cmd::Trafik),
            C(Cmd::Floden),
            C(Cmd::Telefoni),
            C(Cmd::ZeroTrust),
            C(Cmd::Waf),
            C(Cmd::Siem),
            C(Cmd::Matvarden),
            C(Cmd::Iot),
            C(Cmd::Modbus),
            C(Cmd::Feltest),
            C(Cmd::Multicast),
            C(Cmd::Sdwan),
            Line,
            C(Cmd::Uppdrag),
            C(Cmd::EgnaUppdrag),
            C(Cmd::Klassrum),
            Line,
            C(Cmd::Bygglogg),
            C(Cmd::BehallVidFel),
            C(Cmd::VisaSkript),
            C(Cmd::ExporteraSkript),
            Line,
            C(Cmd::KorSkript),
            C(Cmd::LasIn),
            Line,
            C(Cmd::GeAdresser),
            C(Cmd::Azure),
            C(Cmd::Aws),
            C(Cmd::Containrar),
            C(Cmd::Datorer),
            C(Cmd::AutoAdress),
            Line,
            C(Cmd::Kontrollera),
        ],
    },
    Menu {
        title: "Visa",
        items: &[
            C(Cmd::Oversikt),
            C(Cmd::Grupper),
            C(Cmd::VlanGrupper),
            C(Cmd::Etiketter),
            C(Cmd::Zooma),
            Line,
            Label("Tema"),
            C(Cmd::TemaMorkt),
            C(Cmd::TemaLjust),
            C(Cmd::TemaKontrast),
            Line,
            Label("Språk / Language"),
            C(Cmd::SprakSystem),
            C(Cmd::SprakSvenska),
            C(Cmd::SprakEnglish),
        ],
    },
    Menu {
        title: "Hjälp",
        items: &[
            C(Cmd::Valkommen),
            C(Cmd::Academy),
            C(Cmd::HjalpAzure),
            C(Cmd::HjalpAws),
            C(Cmd::HjalpVm),
            C(Cmd::HjalpDhcp),
            C(Cmd::KopplaAi),
            Line,
            C(Cmd::Om),
            C(Cmd::Kortkommandon),
            C(Cmd::Palett),
            C(Cmd::VmForVana),
            Line,
            C(Cmd::Uppdatera),
            C(Cmd::AutoUppdatera),
        ],
    },
];

/// Tangenter och musgester som inte är egna kommandon, till listan under Hjälp.
pub const GESTURES: &[(&str, &str)] = &[
    ("Enter / Skift+Enter", "Skicka till assistenten / ny rad"),
    ("Dubbelklick på enhet", "Öppna konsol"),
    ("Högerklick", "Fler val (terminal, ping, fångst ...)"),
    ("Esc på ritytan", "Avbryt kabeln, välj Markera"),
    ("Upp / Ner och Enter i paletten", "Välj och kör"),
    ("Esc i paletten", "Stäng"),
    ("Upp / Ner i konsolen", "Bläddra i kommandohistoriken"),
    ("Ctrl+C i konsolen", "Avbryt kommandot"),
];

/// Menyn som kommandot står i.
pub fn menu_of(cmd: Cmd) -> Option<&'static str> {
    MENUS
        .iter()
        .find(|m| m.items.contains(&Item::Cmd(cmd)))
        .map(|m| m.title)
}

/// Kommandots namn utanför menyn: valen får rubriken före.
pub fn title(cmd: Cmd) -> String {
    let d = def(cmd);
    match d.kind {
        Kind::Choice if matches!(cmd, Cmd::SprakSystem | Cmd::SprakSvenska | Cmd::SprakEnglish) => {
            format!("Språk: {}", d.text)
        }
        Kind::Choice => format!("Tema: {}", d.text),
        _ => d.text.to_string(),
    }
}

/// Listan under Hjälp: tangenter och vad de gör.
pub fn key_help() -> Vec<(String, String)> {
    DEFS.iter()
        .filter(|d| !d.shortcuts.is_empty())
        .map(|d| (d.shortcut_text(), title(d.cmd)))
        .chain(GESTURES.iter().map(|(k, t)| (k.to_string(), t.to_string())))
        .collect()
}

// Sökningen.

/// Gemener utan accenter, så att "oppna" hittar "Öppna".
pub fn fold(s: &str) -> Vec<char> {
    s.chars()
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            'å' | 'ä' | 'á' | 'à' | 'â' => 'a',
            'ö' | 'ó' | 'ò' | 'ô' | 'ø' => 'o',
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'ü' | 'ú' => 'u',
            c => c,
        })
        .collect()
}

/// Poäng för ett sökord mot en text, `None` om tecknen inte finns i ordning.
fn score_word(word: &[char], text: &[char]) -> Option<i32> {
    let starts_word = |i: usize| i == 0 || !text[i - 1].is_alphanumeric();
    // Hela ordet i ett stycke går före spridda tecken.
    let whole = (0..text.len())
        .filter(|&i| text[i..].starts_with(word))
        .map(|i| {
            if i == 0 {
                1000
            } else if starts_word(i) {
                800
            } else {
                600
            }
        })
        .max();
    if whole.is_some() {
        return whole;
    }
    let mut at = 0;
    let mut score = 100;
    let mut last: Option<usize> = None;
    for &c in word {
        let i = at + text[at..].iter().position(|&t| t == c)?;
        if starts_word(i) {
            score += 10;
        }
        match last {
            Some(l) if l + 1 == i => score += 5,
            Some(l) => score -= (i - l).min(20) as i32,
            None => score -= i.min(20) as i32,
        }
        last = Some(i);
        at = i + 1;
    }
    Some(score.max(1))
}

/// Alla sökord måste finnas. Högre är bättre.
pub fn score(query: &str, text: &str) -> Option<i32> {
    let text = fold(text);
    let mut sum = 0;
    for w in query.split_whitespace() {
        sum += score_word(&fold(w), &text)?;
    }
    Some(sum)
}

/// Något att välja i paletten.
pub struct Entry {
    /// Stabil nyckel för de senast använda.
    pub key: String,
    pub text: String,
    /// Samma text på svenska när programmet är på engelska, så att sökningen hittar båda.
    pub also: String,
}

/// Index i `entries` i visningsordning. Utan sökord kommer de senast använda först
/// och resten i tabellens ordning; annars efter poäng, sedan senast använda och korthet.
pub fn search(query: &str, entries: &[Entry], recent: &[String]) -> Vec<usize> {
    let rank = |e: &Entry| recent.iter().position(|r| *r == e.key).unwrap_or(usize::MAX);
    if query.trim().is_empty() {
        let mut v: Vec<usize> = (0..entries.len()).collect();
        v.sort_by_key(|&i| (rank(&entries[i]), i));
        return v;
    }
    let mut hits: Vec<(i32, usize, usize, usize)> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| {
            let s = score(query, &e.text).max(score(query, &e.also))?;
            Some((-s, rank(e), e.text.chars().count(), i))
        })
        .collect();
    hits.sort_unstable();
    hits.into_iter().map(|h| h.3).collect()
}

/// Hur många senast använda som sparas.
pub const RECENT: usize = 8;

pub fn remember(recent: &mut Vec<String>, key: &str) {
    recent.retain(|r| r != key);
    recent.insert(0, key.to_string());
    recent.truncate(RECENT);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn inget_kortkommando_tva_ganger() {
        let mut seen = HashSet::new();
        for d in DEFS {
            for s in d.shortcuts {
                assert!(seen.insert(*s), "{} används två gånger", s.label());
            }
        }
    }

    #[test]
    fn varje_kommando_finns_i_tabellen() {
        let mut ids = HashSet::new();
        let mut cmds = HashSet::new();
        for d in DEFS {
            assert!(ids.insert(d.id), "id {} två gånger", d.id);
            assert!(cmds.insert(format!("{:?}", d.cmd)), "{:?} två gånger", d.cmd);
            assert_eq!(def(d.cmd).id, d.id);
        }
        let mut in_menus = HashSet::new();
        for m in MENUS {
            for i in m.items {
                if let Item::Cmd(c) = i {
                    assert_eq!(def(*c).cmd, *c, "{c:?} saknas i tabellen");
                    assert!(in_menus.insert(format!("{c:?}")), "{c:?} står två gånger");
                }
            }
        }
        // Bara assistenten står utanför menyerna.
        let outside: Vec<Cmd> = DEFS
            .iter()
            .filter(|d| menu_of(d.cmd).is_none())
            .map(|d| d.cmd)
            .collect();
        assert_eq!(outside, [Cmd::Assistent]);
    }

    #[test]
    fn hjalpen_listar_varje_kortkommando() {
        let help = key_help();
        for d in DEFS.iter().filter(|d| !d.shortcuts.is_empty()) {
            assert!(help.contains(&(d.shortcut_text(), title(d.cmd))));
        }
        assert_eq!(def(Cmd::GorOm).shortcut_text(), "Ctrl+Y / Ctrl+Skift+Z");
        assert_eq!(def(Cmd::TaBort).shortcut_text(), "Del");
    }

    fn entries(t: &[&str]) -> Vec<Entry> {
        t.iter()
            .map(|t| Entry {
                key: t.to_string(),
                text: t.to_string(),
                also: String::new(),
            })
            .collect()
    }

    fn found<'a>(q: &str, e: &'a [Entry], recent: &[String]) -> Vec<&'a str> {
        search(q, e, recent)
            .into_iter()
            .map(|i| e[i].text.as_str())
            .collect()
    }

    #[test]
    fn sokningen_bortser_fran_stora_bokstaver_och_accenter() {
        let e = entries(&["Öppna…", "Ångra", "Felsök nätet…"]);
        assert_eq!(found("OPPNA", &e, &[]), ["Öppna…"]);
        assert_eq!(found("angra", &e, &[]), ["Ångra"]);
        assert_eq!(found("natet fel", &e, &[]), ["Felsök nätet…"]);
        assert_eq!(found("Ånn", &e, &[]), Vec::<&str>::new());
    }

    #[test]
    fn sokningen_rangordnar() {
        let e = entries(&[
            "Visa paketets väg",
            "Exportera Ansible…",
            "Spara som…",
            "Spara",
            "Slumpade fel: pa rad",
        ]);
        // Början av texten före ett ord längre in, kortast först.
        assert_eq!(found("spa", &e, &[])[..2], ["Spara", "Spara som…"]);
        // Sammanhängande träff före spridda tecken.
        assert_eq!(found("paket", &e, &[])[0], "Visa paketets väg");
        // Otydligt: tecknen i ordning.
        assert_eq!(found("exans", &e, &[]), ["Exportera Ansible…"]);
        assert_eq!(found("zzz", &e, &[]), Vec::<&str>::new());
    }

    #[test]
    fn senast_anvanda_forst() {
        let e = entries(&["Ny", "Spara", "Bygg nätet"]);
        let mut recent = Vec::new();
        remember(&mut recent, "Spara");
        remember(&mut recent, "Bygg nätet");
        assert_eq!(found("", &e, &recent), ["Bygg nätet", "Spara", "Ny"]);
        remember(&mut recent, "Spara");
        assert_eq!(recent, ["Spara", "Bygg nätet"]);
        for i in 0..20 {
            remember(&mut recent, &i.to_string());
        }
        assert_eq!(recent.len(), RECENT);
    }
}

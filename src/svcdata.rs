//! Sparade data: filserverns filer och e-postserverns brev.
//!
//! Konfiguration, loggar och pid-filer ligger under `/run/natlabb/svc` och tas
//! bort när tjänsten byggs om. Användarnas data ligger i stället här:
//!
//! ```text
//! /var/lib/natlabb/data/<data-id>/
//!     filer/namn, shares/<utdelning>/
//!     brev/namn, mail/<domän>/<brevlåda>/ (även Dovecots index), spool/ (Postfix kö)
//!     ad/namn, private/, state/ (domändatabasen), shares/<utdelning>/
//! ```
//!
//! Katalogerna binds in över de vanliga sökvägarna i tjänstens egen
//! mountnamnrymd, så programmen och deras AppArmor-profiler ser samma sökvägar
//! som förut. Roten är bara läsbar för root. Varken rivning, ombyggnad eller
//! ångrande av ett misslyckat bygge tar bort något härifrån; det gör bara
//! [`script`] med `clear`, som användaren startar själv (knappen i inspektorn
//! eller `natlabb data clear`). AI-kopplingen (MCP) kan inte göra det.
//!
//! # Vilken tjänst hör en mapp till?
//!
//! Varje ny filserver och e-postserver får ett slumpmässigt `data_id` som
//! sparas i labbfilen (`Service::data_id`). Därför följer datan med när labbet
//! sparas under ett annat namn, flyttas eller enheten byter namn, och två labb
//! med en enhet som heter likadant ser inte varandras data. (En kopia av en
//! labbfil har samma `data_id` och delar alltså data med originalet.)
//!
//! En tjänst utan `data_id` (äldre eller handskrivna filer) får mappen
//! `<labb>+<enhet>`, där `<labb>` är samma namn som byggloggen använder
//! (filnamnet och en kontrollsumma av sökvägen). Programmet skriver in det
//! namnet som `data_id` när filen sparas ([`pin`]), så att datan följer med
//! även efter det.
//!
//! En borttagen utdelning eller brevlåda ligger kvar på disken (men delas inte
//! ut) och kommer tillbaka om den läggs till igen.

use crate::model::{Node, Service, ServiceKind, Topology};

/// Roten för sparade data.
pub const ROOT: &str = "/var/lib/natlabb/data";
/// `$0` i skriptet som listar och tömmer, så att `allow` känner igen det.
pub const SCRIPT_NAME: &str = "natlabb-data";

/// Undermappen för tjänstens slag, eller `None` om tjänsten inte har data.
pub fn kind(s: &Service) -> Option<&'static str> {
    match s.kind {
        ServiceKind::Fileserver => Some("filer"),
        ServiceKind::Mail => Some("brev"),
        ServiceKind::DomainController => Some("ad"),
        _ => None,
    }
}

/// Ett `data_id`: en enda ofarlig mappkomponent.
pub fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@' | ':' | '+'))
}

/// Ett nytt, slumpmässigt `data_id`.
pub fn new_id() -> String {
    use std::io::Read;
    let mut b = [0u8; 8];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_err()
    {
        // Utan slumpkälla används tiden.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or_default();
        b = now.to_be_bytes();
    }
    format!("d-{:016x}", u64::from_be_bytes(b))
}

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(max)
        .collect()
}

/// Mappnamnet för en tjänst: dess `data_id`, annars `<labb>+<enhet>`. `lab` är
/// labbets nyckel (se `crate::journal::lab_key`).
pub fn key(s: &Service, lab: &str, node: &str) -> String {
    if id_ok(&s.data_id) {
        return s.data_id.clone();
    }
    let lab = clean(lab, 60);
    let lab = if lab.is_empty() { "labb" } else { &lab };
    format!("{lab}+{}", clean(node, 32))
}

/// Tjänstens mapp för sparade data, om den har några.
pub fn dir(s: &Service, lab: &str, node: &str) -> Option<String> {
    Some(format!("{ROOT}/{}/{}", key(s, lab, node), kind(s)?))
}

/// Är `d` en mapp för sparade data (`ROOT/<id>/filer` eller `.../brev`)?
pub fn dir_ok(d: &str) -> bool {
    d.strip_prefix(ROOT)
        .and_then(|r| r.strip_prefix('/'))
        .and_then(|r| r.split_once('/'))
        .is_some_and(|(id, kind)| id_ok(id) && matches!(kind, "filer" | "brev" | "ad"))
}

/// Namnet `labb/enhet` som listan visar: labbets nyckel utan kontrollsumman.
pub fn label(lab: &str, node: &str) -> String {
    let stem = match lab.rsplit_once('-') {
        Some((stem, sum)) if sum.len() == 8 && sum.chars().all(|c| c.is_ascii_hexdigit()) => stem,
        _ => lab,
    };
    let stem = if stem.is_empty() { "labb" } else { stem };
    format!("{stem}/{node}")
}

/// Skriver in mappnamnet som `data_id` i de tjänster som saknar ett, så att
/// datan följer med när labbet byter namn eller enheten döps om.
pub fn pin(t: &mut Topology, lab: &str) {
    for n in &mut t.nodes {
        for s in &mut n.ns.services {
            if kind(s).is_some() && s.data_id.is_empty() {
                s.data_id = key(s, lab, &n.name);
            }
        }
    }
}

/// Fel och krockar i `data_id`, för `validate`.
pub fn problems(t: &Topology, n: &Node) -> Vec<String> {
    let mut out = Vec::new();
    for (i, s) in n.ns.services.iter().enumerate() {
        if kind(s).is_none() || s.data_id.is_empty() {
            continue;
        }
        if !id_ok(&s.data_id) {
            out.push("Tjänstens data_id är inte giltigt, så mappen namnges efter labbet och enheten.".into());
            continue;
        }
        let shared = t.nodes.iter().any(|other| {
            other
                .ns
                .services
                .iter()
                .enumerate()
                .any(|(j, o)| (other.id, j) != (n.id, i) && kind(o) == kind(s) && o.data_id == s.data_id)
        });
        if shared {
            out.push(format!(
                "En annan tjänst har samma data_id, så de delar {}. Ta bort data_id i labbfilen för \
                 den ena.",
                match s.kind {
                    ServiceKind::Mail => "brev",
                    ServiceKind::DomainController => "domän",
                    _ => "filer",
                }
            ));
        }
    }
    out
}

/// Det fasta skriptet: `list`, `info MAPP` och `clear MAPP...`.
///
/// Varje mapp har filen `namn`: `labb/enhet` och tjänstens katalog under
/// `/run`. Kör tjänsten när den töms ligger mapparna den har öppna kvar, och
/// bara innehållet tas bort. `find` och `rm` följer aldrig symboliska länkar.
pub fn script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: visar och tömmer sparade filer och brev.
set -e
r=/var/lib/natlabb/data
show() {
    [ -d "$1" ] && [ ! -L "$1" ] || return 0
    name=$(head -n 1 "$1/namn" 2>/dev/null || true)
    sum=$(find "$1" -type f ! -path "$1/namn" -printf '%s\n' | awk '{ n++; b += $1 } END { printf "%d\t%d", b, n }')
    printf '%s\t%s\t%s\n' "$1" "$name" "$sum"
}
cmd="$1"
shift
case "$cmd" in
list)
    for p in "$r"/*/filer "$r"/*/brev "$r"/*/ad; do
        show "$p"
    done
    ;;
info)
    show "$1"
    ;;
clear)
    for p in "$@"; do
        for x in "${p%/*}" "$p"; do
            [ ! -L "$x" ] || { echo "Nätlabb: $x är en symbolisk länk" >&2; exit 1; }
        done
        [ -d "$p" ] || continue
        run=$(sed -n 2p "$p/namn" 2>/dev/null || true)
        case "$run" in
        /run/natlabb/svc/*/s[0-9]*) ;;
        *) run="" ;;
        esac
        if [ -n "$run" ] && pkill -0 -F "$run/service.pid" 2>/dev/null; then
            case "$p" in
            */filer)
                for s in "$p"/shares/*; do
                    if [ -d "$s" ] && [ ! -L "$s" ]; then find "$s" -mindepth 1 -delete; fi
                done
                ;;
            */brev)
                if [ -d "$p/mail" ] && [ ! -L "$p/mail" ]; then find "$p/mail" -mindepth 1 -delete; fi
                if [ -d "$p/spool" ] && [ ! -L "$p/spool" ]; then find "$p/spool" -type f -delete; fi
                ;;
            */ad)
                echo "Nätlabb: domänen används, riv nätet först: $p" >&2
                ;;
            esac
        else
            rm -rf -- "$p"
            rmdir "${p%/*}" 2>/dev/null || true
        fi
    done
    ;;
*)
    echo "Nätlabb: okänt kommando" >&2
    exit 2
    ;;
esac
"#
}

fn argv(args: &[&str]) -> Vec<String> {
    let mut v: Vec<String> = ["sh", "-c", script(), SCRIPT_NAME].map(String::from).to_vec();
    v.extend(args.iter().map(|a| a.to_string()));
    v
}

pub fn list_argv() -> Vec<String> {
    argv(&["list"])
}

pub fn info_argv(dir: &str) -> Vec<String> {
    argv(&["info", dir])
}

pub fn clear_argv(dirs: &[&str]) -> Vec<String> {
    let mut a = argv(&["clear"]);
    a.extend(dirs.iter().map(|d| d.to_string()));
    a
}

/// En rad ur listan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub dir: String,
    /// `labb/enhet`.
    pub name: String,
    pub bytes: u64,
    pub files: u64,
}

impl Entry {
    pub fn id(&self) -> &str {
        self.dir.rsplit('/').nth(1).unwrap_or("")
    }

    pub fn kind(&self) -> &str {
        self.dir.rsplit('/').next().unwrap_or("")
    }

    /// T.ex. "3 filer, 12,4 kB".
    pub fn size(&self) -> String {
        let (v, unit) = match self.bytes {
            b if b < 1000 => return format!("{} filer, {b} byte", self.files),
            b if b < 1_000_000 => (b as f64 / 1e3, "kB"),
            b if b < 1_000_000_000 => (b as f64 / 1e6, "MB"),
            b => (b as f64 / 1e9, "GB"),
        };
        format!(
            "{} filer, {} {unit}",
            self.files,
            format!("{v:.1}").replace('.', ",")
        )
    }
}

/// Tolkar utdatan från `list` och `info`.
pub fn parse(text: &str) -> Vec<Entry> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            Some(Entry {
                dir: f.next().filter(|d| dir_ok(d))?.to_string(),
                name: f.next()?.to_string(),
                bytes: f.next()?.parse().ok()?,
                files: f.next()?.parse().ok()?,
            })
        })
        .collect()
}

/// Mapparna som `wanted` (`labb/enhet` eller ett data-id) pekar ut. Ett namn
/// som flera data-id har är tvetydigt och måste anges med id.
pub fn select<'a>(all: &'a [Entry], wanted: &str) -> Result<Vec<&'a Entry>, String> {
    let found: Vec<&Entry> = all
        .iter()
        .filter(|e| e.id() == wanted || e.name == wanted)
        .collect();
    if found.is_empty() {
        return Err(format!("Det finns inga sparade data för \"{wanted}\"."));
    }
    if found.iter().any(|e| e.id() != found[0].id()) {
        let ids: Vec<&str> = found.iter().map(|e| e.id()).collect();
        return Err(format!(
            "\"{wanted}\" finns flera gånger. Ange data-id i stället: {}.",
            ids.join(", ")
        ));
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Appliance, NodeKind, ServiceEngine};

    fn files() -> Service {
        Service {
            kind: ServiceKind::Fileserver,
            engine: ServiceEngine::Samba,
            ..Service::default()
        }
    }

    #[test]
    fn mappar_och_namn_kontrolleras() {
        let s = files();
        assert_eq!(key(&s, "Mitt labb-0011aabb", "fil1"), "Mitt_labb-0011aabb+fil1");
        assert_eq!(key(&s, "", "fil1"), "labb+fil1");
        // Vad labbet och enheten än heter blir det en enda ofarlig komponent.
        for (lab, node) in [("..", ".."), ("a/b", "../../etc"), ("", "")] {
            let d = dir(&s, lab, node).unwrap();
            assert!(dir_ok(&d), "{d}");
            assert_eq!(d.split('/').count(), ROOT.split('/').count() + 2, "{d}");
        }
        for bad in ["", "..", ".x", "a/b", "a b", "a\n"] {
            assert!(!id_ok(bad), "{bad:?}");
        }
        for bad in [
            ROOT.to_string(),
            format!("{ROOT}/x"),
            format!("{ROOT}/x/annat"),
            format!("{ROOT}/../filer"),
            format!("{ROOT}/x/filer/.."),
            format!("{ROOT}/x/filer/shares"),
            format!("{ROOT}x/y/filer"),
            "/etc/x/filer".to_string(),
        ] {
            assert!(!dir_ok(&bad), "{bad}");
        }
        assert!(dir(&Service::default(), "l", "n").is_none());
        assert_eq!(label("Mitt_labb-0011aabb", "fil1"), "Mitt_labb/fil1");
        assert_eq!(label("a-b", "fil1"), "a-b/fil1");
    }

    #[test]
    fn nya_tjanster_far_egna_id_och_gamla_fasts_vid_spara() {
        let mut t = Topology::default();
        let a = t.add_appliance(Appliance::Filserver, [0.0, 0.0]);
        let b = t.add_appliance(Appliance::Filserver, [1.0, 0.0]);
        let id = |t: &Topology, n| t.node(n).unwrap().ns.services[0].data_id.clone();
        assert!(id_ok(&id(&t, a)) && id(&t, a) != id(&t, b));
        assert!(problems(&t, t.node(a).unwrap()).is_empty());
        t.node_mut(b).unwrap().ns.services[0].data_id = id(&t, a);
        assert_eq!(problems(&t, t.node(a).unwrap()).len(), 1);

        // En gammal fil har inget id; vid spara skrivs det mappnamn den redan har.
        let c = t.add_node(NodeKind::Pc, [2.0, 0.0]);
        t.node_mut(c).unwrap().name = "gammal".into();
        t.node_mut(c).unwrap().ns.services = vec![files()];
        assert!(!serde_json::to_string(&files()).unwrap().contains("data_id"));
        let before = dir(&files(), "l-00000000", "gammal");
        pin(&mut t, "l-00000000");
        let s = &t.node(c).unwrap().ns.services[0];
        assert_eq!(dir(s, "annat-11111111", "nytt"), before);
    }

    #[test]
    fn listan_tolkas_och_tvetydiga_namn_nekas() {
        let text =
            format!("{ROOT}/d-1/filer\tlab/fil\t1500\t2\n{ROOT}/d-2/brev\tlab/fil\t0\t0\n/etc\tx\t1\t1\n");
        let all = parse(&text);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].size(), "2 filer, 1,5 kB");
        assert!(select(&all, "lab/fil").unwrap_err().contains("d-1, d-2"));
        assert_eq!(select(&all, "d-2").unwrap().len(), 1);
        assert!(select(&all, "lab/x").is_err());
    }
}

//! Nätverksstart (PXE) för virtuella maskiner.
//!
//! En DHCP-pool med `DhcpServer::pxe` får av samma `dnsmasq` en startfil och en
//! egen TFTP-rot (`--enable-tftp`, `--tftp-root`, `--dhcp-boot`). En VM med
//! `VmConfig::netboot` startar från sitt nätverkskort: QEMU:s ROM för
//! virtio-net är iPXE (paketet `ipxe-qemu`), som hämtar skriptet `boot.ipxe`
//! och kör det.
//!
//! TFTP-roten innehåller bara det som `script` lägger där:
//!
//! ```text
//! /run/natlabb/dhcp/tftp/<nod>/n<pool>/
//!     boot.ipxe          startskriptet
//!     natlabb-test.0     den inbyggda testavbilden, eller
//!     vmlinuz, initrd    kopior av filerna användaren valt på datorn
//! ```
//!
//! Datorns filsystem nås aldrig över TFTP. Valda filer måste ligga under
//! `ROOTS`, inte vara dolda, och se ut som en Linuxkärna respektive en initrd
//! (kontrolleras efter att länkar följts), så att ingen annan fil kan kopieras.
//!
//! Testavbilden är några tiotal byte maskinkod (en PXE-startfil) som skriver
//! `TEST_LINE` på första serieporten. Inget laddas ner.

use crate::model::{DhcpServer, Node, PxeBoot};
use crate::services::base64;

/// `$0` i skriptet, så att `allow` känner igen det.
pub const SCRIPT_NAME: &str = "natlabb-pxe";
/// Startfilen DHCP-servern anger.
pub const BOOT_FILE: &str = "boot.ipxe";
/// Testavbildens filnamn.
pub const TEST_FILE: &str = "natlabb-test.0";
/// Raden testavbilden skriver på serieporten.
pub const TEST_LINE: &str = "NATLABB NATSTART OK";
/// Kärnans argument när inget annat sägs.
pub const DEFAULT_CMDLINE: &str = "console=ttyS0";
/// Mapparna kärna och initrd får väljas ur.
pub const ROOTS: [&str; 7] = [
    "/boot/",
    "/home/",
    "/srv/",
    "/opt/",
    "/tmp/",
    "/var/tmp/",
    "/usr/local/",
];

/// TFTP-rötterna för nodens pooler.
pub fn node_dir(node: &str) -> String {
    format!("{}/tftp/{node}", crate::dhcp::RUN_DIR)
}

/// TFTP-roten för pool `i`.
pub fn pool_dir(node: &str, i: usize) -> String {
    format!("{}/n{i}", node_dir(node))
}

/// Är `d` en TFTP-rot (`.../tftp/<nod>/n<tal>`)?
pub fn pool_dir_ok(d: &str) -> bool {
    let Some(rest) = d
        .strip_prefix(crate::dhcp::RUN_DIR)
        .and_then(|r| r.strip_prefix("/tftp/"))
    else {
        return false;
    };
    let Some((node, pool)) = rest.split_once('/') else {
        return false;
    };
    node_name_ok(node)
        && pool
            .strip_prefix('n')
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
}

/// Är `d` nodens mapp med TFTP-rötter?
pub fn node_dir_ok(d: &str) -> bool {
    d.strip_prefix(crate::dhcp::RUN_DIR)
        .and_then(|r| r.strip_prefix("/tftp/"))
        .is_some_and(node_name_ok)
}

fn node_name_ok(n: &str) -> bool {
    !n.is_empty()
        && n != "."
        && n != ".."
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '@' | ':'))
}

/// Får filen väljas som kärna eller initrd? En absolut sökväg under `ROOTS`
/// utan dolda delar. Innehållet kontrolleras av skriptet.
pub fn path_ok(p: &str) -> bool {
    p.len() <= 512
        && !p.ends_with('/')
        && !p.chars().any(char::is_control)
        && ROOTS.iter().any(|r| p.starts_with(r))
        && p.split('/').skip(1).all(|c| !c.is_empty() && !c.starts_with('.'))
}

/// Får texten stå på kärnans rad i startskriptet? Inga tecken som iPXE tolkar.
pub fn cmdline_ok(c: &str) -> bool {
    c.len() <= 500
        && !c.starts_with('#')
        && c.chars()
            .all(|c| c.is_ascii_alphanumeric() || " =._,:/-+@%[]".contains(c))
}

/// Testavbilden: en PXE-startfil (laddas till 0000:7C00 och körs i real-läge)
/// som skriver `TEST_LINE` på COM1 och stannar.
pub fn test_image() -> Vec<u8> {
    #[rustfmt::skip]
    let mut code: Vec<u8> = vec![
        0xFA,                   // cli
        0x31, 0xC0,             // xor ax, ax
        0x8E, 0xD8,             // mov ds, ax
        0xBE, 0x22, 0x7C,       // mov si, texten (0x7C00 + 34)
        0xAC,                   // nästa: lodsb
        0x84, 0xC0,             // test al, al
        0x74, 0x12,             // jz klar
        0x88, 0xC4,             // mov ah, al
        0xBA, 0xFD, 0x03,       // mov dx, 0x3FD (radens status)
        0xEC,                   // vänta: in al, dx
        0xA8, 0x20,             // test al, 0x20 (kan sända?)
        0x74, 0xFB,             // jz vänta
        0xBA, 0xF8, 0x03,       // mov dx, 0x3F8 (COM1)
        0x88, 0xE0,             // mov al, ah
        0xEE,                   // out dx, al
        0xEB, 0xE9,             // jmp nästa
        0xF4,                   // klar: hlt
        0xEB, 0xFD,             // jmp klar
    ];
    code.extend_from_slice(format!("\r\n{TEST_LINE}\r\n\0").as_bytes());
    code
}

/// Startskriptet iPXE kör. `p` utan kärna ger testavbilden.
pub fn boot_script(p: &PxeBoot) -> String {
    if p.kernel.is_empty() {
        return format!("#!ipxe\necho Natlabb: startar testavbilden\nchain {TEST_FILE}\n");
    }
    let cmdline = if p.cmdline.trim().is_empty() {
        DEFAULT_CMDLINE
    } else if cmdline_ok(p.cmdline.trim()) {
        p.cmdline.trim()
    } else {
        ""
    };
    let mut out = format!("#!ipxe\necho Natlabb: startar fran natet\nkernel vmlinuz {cmdline}\n");
    if !p.initrd.is_empty() {
        out.push_str("initrd initrd\n");
    }
    out.push_str("boot\n");
    out
}

/// Skriptet som fyller en TFTP-rot: katalogen, startskriptet och
/// testavbilden (base64, tom utan), kärnan och initrd (sökvägar, tomma utan).
pub fn script() -> &'static str {
    r#"#!/bin/sh
# Nätlabb: fyller en TFTP-rot för nätverksstart.
set -e
umask 022
d="$1"
rm -rf "$d"
mkdir -p "$d"
printf '%s' "$2" | base64 -d >"$d/boot.ipxe"
if [ -n "$3" ]; then
    printf '%s' "$3" | base64 -d >"$d/natlabb-test.0"
fi
fail() {
    echo "Nätlabb: $1" >&2
    exit 1
}
# Öppnar filen på 3 och kontrollerar den öppnade filen, så att den inte kan
# bytas ut mellan kontrollen och kopieringen. Läses sedan genom $f.
resolve() {
    [ -f "$1" ] || fail "filen $1 finns inte"
    exec 3<"$1" || fail "filen $1 går inte att öppna"
    f="/proc/$$/fd/3"
    [ -f "$f" ] || fail "$1 är ingen vanlig fil"
    case "$(readlink -- "$f")" in
        */.*) fail "$1 leder till en dold fil" ;;
        /boot/*|/home/*|/srv/*|/opt/*|/tmp/*|/var/tmp/*|/usr/local/*) ;;
        *) fail "$1 leder utanför de tillåtna mapparna" ;;
    esac
}
if [ -n "$4" ]; then
    resolve "$4"
    [ "$(dd if="$f" bs=1 skip=514 count=4 2>/dev/null)" = HdrS ] || fail "$4 är ingen Linuxkärna"
    cp -- "$f" "$d/vmlinuz"
    chmod 444 "$d/vmlinuz"
fi
if [ -n "$5" ]; then
    resolve "$5"
    case "$(head -c 6 "$f" | od -An -tx1 | tr -d ' \n')" in
        1f8b*|fd377a585a00|28b52ffd*|303730373031|04224d18*|02214c18*|425a68*) ;;
        *) fail "$5 är ingen initrd" ;;
    esac
    cp -- "$f" "$d/initrd"
    chmod 444 "$d/initrd"
fi
"#
}

/// argv som fyller TFTP-roten för pool `i`, om den har nätverksstart.
pub fn setup_argv(n: &Node, i: usize, s: &DhcpServer) -> Option<Vec<String>> {
    let p = s.pxe.as_ref()?;
    let test = if p.kernel.is_empty() {
        crate::services::base64_bytes(&test_image())
    } else {
        String::new()
    };
    let initrd = if p.kernel.is_empty() {
        ""
    } else {
        p.initrd.as_str()
    };
    Some(
        [
            "sh",
            "-c",
            script(),
            SCRIPT_NAME,
            &pool_dir(&n.name, i),
            &base64(&boot_script(p)),
            &test,
            &p.kernel,
            initrd,
        ]
        .map(String::from)
        .to_vec(),
    )
}

/// Fel i poolens nätverksstart, som gör att den inte kan byggas.
pub fn errors(p: &PxeBoot) -> Vec<String> {
    let mut out = Vec::new();
    for (what, path) in [("Kärnan", &p.kernel), ("Initrd", &p.initrd)] {
        if !path.is_empty() && !path_ok(path) {
            out.push(format!(
                "{what} för nätverksstart ({path}) måste vara en fil med hela sökvägen under /boot, \
                 /home, /srv, /opt, /tmp, /var/tmp eller /usr/local, utan dolda mappar."
            ));
        }
    }
    if p.kernel.is_empty() && !p.initrd.is_empty() {
        out.push("En initrd för nätverksstart kräver också en kärna.".into());
    }
    if !cmdline_ok(p.cmdline.trim()) {
        out.push("Kärnans argument får bara ha bokstäver, siffror, mellanslag och =._,:/-+@%[].".into());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{NodeKind, Topology};

    fn pool(p: PxeBoot) -> DhcpServer {
        DhcpServer {
            iface: "eth0".into(),
            pool_start: "10.0.0.10".into(),
            pool_end: "10.0.0.20".into(),
            pxe: Some(p),
            ..DhcpServer::default()
        }
    }

    #[test]
    fn testavbilden_och_skriptet() {
        let img = test_image();
        assert_eq!(img[..5], [0xFA, 0x31, 0xC0, 0x8E, 0xD8]);
        // `mov si` pekar på texten direkt efter koden.
        let at = u16::from_le_bytes([img[6], img[7]]) - 0x7C00;
        assert!(img[usize::from(at)..].starts_with(b"\r\nNATLABB NATSTART OK"));
        assert!(boot_script(&PxeBoot::default()).contains("chain natlabb-test.0"));
        let p = PxeBoot {
            kernel: "/boot/vmlinuz".into(),
            initrd: "/boot/initrd.img".into(),
            cmdline: String::new(),
        };
        assert_eq!(
            boot_script(&p),
            "#!ipxe\necho Natlabb: startar fran natet\nkernel vmlinuz console=ttyS0\ninitrd initrd\nboot\n"
        );
    }

    #[test]
    fn sokvagar_och_argument() {
        for ok in ["/boot/vmlinuz-6.8", "/home/a/min kärna", "/usr/local/x/initrd.gz"] {
            assert!(path_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "vmlinuz",
            "/etc/shadow",
            "/root/x",
            "/home/a/.ssh/id",
            "/boot/../etc/shadow",
            "/boot//x",
            "/boot/x\n",
            "/proc/kcore",
        ] {
            assert!(!path_ok(bad), "{bad:?}");
        }
        assert!(cmdline_ok("console=ttyS0 root=/dev/vda ip=dhcp"));
        for bad in ["a; shell", "a && b", "${net0}", "a\nchain x", "#x"] {
            assert!(!cmdline_ok(bad), "{bad:?}");
        }
        let p = PxeBoot {
            initrd: "/etc/shadow".into(),
            ..PxeBoot::default()
        };
        assert_eq!(errors(&p).len(), 2);
        assert!(errors(&PxeBoot::default()).is_empty());
    }

    #[test]
    fn argv_och_mappar() {
        let mut t = Topology::default();
        let id = t.add_node(NodeKind::Router, [0.0, 0.0]);
        let mut n = t.node(id).unwrap().clone();
        n.name = "r1".into();
        let s = pool(PxeBoot::default());
        let a = setup_argv(&n, 0, &s).unwrap();
        assert_eq!(
            &a[..5],
            ["sh", "-c", script(), SCRIPT_NAME, "/run/natlabb/dhcp/tftp/r1/n0"]
        );
        assert_eq!(a.len(), 9);
        assert!(pool_dir_ok(&a[4]) && node_dir_ok("/run/natlabb/dhcp/tftp/r1"));
        for bad in [
            "/run/natlabb/dhcp/tftp/../n0",
            "/run/natlabb/dhcp/tftp/r1",
            "/run/natlabb/dhcp/tftp/r1/n0/x",
            "/etc",
        ] {
            assert!(!pool_dir_ok(bad), "{bad}");
        }
        assert!(setup_argv(&n, 0, &DhcpServer::default()).is_none());
        // Äldre filer påverkas inte.
        let json = serde_json::to_string(&DhcpServer::default()).unwrap();
        assert!(!json.contains("pxe"), "{json}");
    }
}

//! `dhclient` inom Ubuntus AppArmor-profil (`/etc/apparmor.d/sbin.dhclient`).
//!
//! Profilen låter `dhclient` varken köra ett eget skript eller skriva under
//! `/run/natlabb`. Därför används bara det profilen själv tillåter:
//!
//! - `-sf /bin/true`: klienten hämtar lånet men ställer inte in något,
//! - pid- och lånefiler som heter `/run/dhclient-natlabb-...`.
//!
//! Adressen och standardrutten sätts i stället av en hjälpslinga som Nätlabb
//! startar som en egen process i nodens namnrymd. Den läser det nyaste lånet
//! ur lånefilen. Innehållet kommer från en server i labbet och är inte att
//! lita på: bara rader med en fast form tas emot, adresser och tal kontrolleras
//! och inget tolkas av skalet.
//!
//! Skripten ges till `sh -c`, så att inget behöver köras från `/run` (som ofta
//! är `noexec`).

use crate::dhcp::RUN_DIR;

/// Början på klientens pid- och lånefiler. Profilen tillåter
/// `/run/dhclient*.pid` och `/run/dhclient*.lease*`.
pub const PREFIX: &str = "/run/dhclient-natlabb-";
/// Skriptet `dhclient` får: profilen nämner det som sättet att klara sig utan.
pub const NO_SCRIPT: &str = "/bin/true";
/// `$0` i hjälpslingan, så att `allow` och rivningen känner igen den.
pub const APPLY_NAME: &str = "natlabb-dhcp-apply";
/// `$0` i skriptet som stoppar klienten och slingan.
pub const STOP_NAME: &str = "natlabb-dhcp-stop";

/// Adressfamiljen: `"4"` eller `"6"`.
fn suffix(v6: bool) -> &'static str {
    if v6 { ".v6" } else { "" }
}

/// `dhclient`s filer för `iface` i `node`: (pid-fil, lånefil).
pub fn paths(node: &str, iface: &str, v6: bool) -> (String, String) {
    let base = format!("{PREFIX}{node}.{iface}{}", suffix(v6));
    (format!("{base}.pid"), format!("{base}.leases"))
}

/// Hjälpslingans pid-fil.
pub fn apply_pid(node: &str, iface: &str, v6: bool) -> String {
    format!("{RUN_DIR}/{node}.{iface}{}.apply.pid", suffix(v6))
}

/// Är `p` en av klientens filer med ändelsen `ext` (`.pid` eller `.leases`)?
pub fn path_ok(p: &str, ext: &str) -> bool {
    p.strip_prefix(PREFIX).is_some_and(|r| {
        r.len() > ext.len()
            && r.ends_with(ext)
            && r.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    })
}

/// Skalfunktionen `read_lease FAMILJ FIL`, som skriver det nyaste hela och
/// godkända lånet som `adress prefix gateway utgång` (`-` = ingen gateway,
/// utgång 0 = aldrig), eller ingenting.
pub const LEASE_PARSER: &str = r#"read_lease() {
  [ -f "$2" ] || return 0
  if [ "$1" = 4 ]; then
    set -- $(awk '
      function ip4(s,   p, n, i) {
        n = split(s, p, ".")
        if (n != 4) return 0
        for (i = 1; i <= 4; i++) if (p[i] !~ /^[0-9]+$/ || length(p[i]) > 3 || p[i] + 0 > 255) return 0
        if (p[1] + 0 == 0 || p[1] + 0 == 127 || p[1] + 0 >= 224) return 0
        return 1
      }
      function plen(s,   p, n, i, b, len, part) {
        n = split(s, p, ".")
        if (n != 4) return -1
        len = 0
        part = 0
        for (i = 1; i <= 4; i++) {
          if (p[i] !~ /^[0-9]+$/) return -1
          if (p[i] == 255) b = 8; else if (p[i] == 254) b = 7; else if (p[i] == 252) b = 6
          else if (p[i] == 248) b = 5; else if (p[i] == 240) b = 4; else if (p[i] == 224) b = 3
          else if (p[i] == 192) b = 2; else if (p[i] == 128) b = 1; else if (p[i] == 0) b = 0
          else return -1
          if (part && b > 0) return -1
          if (b < 8) part = 1
          len += b
        }
        return len
      }
      /^lease [{]$/ { open = 1; a = ""; m = "255.255.255.0"; r = "-"; e = ""; next }
      open && /^[}]$/ { A = a; M = m; R = r; E = e; open = 0; next }
      open && /^  fixed-address [0-9.]+;$/ { a = $2; sub(/;$/, "", a) }
      open && /^  option subnet-mask [0-9.]+;$/ { m = $3; sub(/;$/, "", m) }
      open && /^  option routers [0-9.,]+;$/ { r = $3; sub(/[,;].*$/, "", r); if (!ip4(r)) r = "-" }
      open && /^  expire never;$/ { e = "0" }
      open && /^  expire epoch [0-9]+;/ { e = $3; sub(/;.*$/, "", e) }
      open && /^  expire [0-6] [0-9][0-9][0-9][0-9]\/[0-9][0-9]\/[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9];$/ {
        e = $3 "T" $4; sub(/;$/, "", e)
      }
      END {
        if (A != "" && ip4(A) && plen(M) > 0 && E != "") print A, plen(M), R, E
      }
    ' "$2")
    [ $# -eq 4 ] || return 0
    case "$4" in
      *T*)
        e=$(date -u -d "$(printf '%s' "$4" | tr '/T' '- ')" +%s 2>/dev/null) || return 0
        set -- "$1" "$2" "$3" "$e"
        ;;
    esac
  else
    set -- $(awk '
      function ip6(s) {
        if (length(s) > 39 || s !~ /^[0-9a-fA-F:]+$/ || s !~ /:/) return 0
        if (s == "::" || s == "::1") return 0
        if (s ~ /^[fF][fF]/ || s ~ /^[fF][eE][89abAB]/) return 0
        return 1
      }
      /^lease6 [{]$/ { open = 1; ia = 0; best = ""; next }
      open && /^[}]$/ { A = best; E = end; open = 0; next }
      open && /^[ \t]+iaaddr [0-9a-fA-F:]+ [{]$/ { ia = 1; cur = $2; st = ""; life = ""; next }
      ia && /^[ \t]+starts [0-9]+;$/ { st = $2; sub(/;$/, "", st) }
      ia && /^[ \t]+max-life [0-9]+;$/ { life = $2; sub(/;$/, "", life) }
      ia && /^[ \t]+[}]$/ {
        ia = 0
        if (best == "" && st != "" && life + 0 > 0 && ip6(cur)) {
          best = cur
          end = (life + 0 >= 4294967295) ? 0 : st + life
        }
      }
      END { if (A != "") printf "%s 128 - %.0f\n", A, E }
    ' "$2")
    [ $# -eq 4 ] || return 0
  fi
  case "$4" in ''|*[!0-9]*) return 0 ;; esac
  printf '%s %s %s %s\n' "$1" "$2" "$3" "$4"
}
"#;

/// Hjälpslingan. Argument: familj, gränssnitt, lånefil, slingans pid-fil.
const APPLY_LOOP: &str = r#"fam="$1"; ifc="$2"; lease="$3"; pidf="$4"
set -f
apply() {
  addr=""; plen=""; gw="-"; until=0; seen=""
  drop() {
    [ -n "$addr" ] && ip "-$fam" addr del "$addr/$plen" dev "$ifc" 2>/dev/null
    [ "$gw" != - ] && ip -4 route del default via "$gw" dev "$ifc" proto dhcp 2>/dev/null
    addr=""; gw="-"; seen=""
  }
  trap 'drop; exit 0' TERM INT HUP
  while :; do
    new=$(read_lease "$fam" "$lease")
    now=$(date +%s)
    if [ -n "$new" ] && [ "$new" != "$seen" ]; then
      set -- $new
      if [ "$4" -eq 0 ] || [ "$4" -gt "$now" ]; then
        [ "$1/$2 $3" = "$addr/$plen $gw" ] || drop
        ok=1
        if [ "$fam" = 4 ]; then
          [ -n "$addr" ] || ip -4 addr flush dev "$ifc" 2>/dev/null
          ip -4 addr replace "$1/$2" dev "$ifc" || ok=0
          if [ "$3" != - ]; then
            ip -4 route replace default via "$3" dev "$ifc" proto dhcp
          fi
        else
          ip -6 addr replace "$1/$2" dev "$ifc" nodad || ok=0
        fi
        if [ "$ok" = 1 ]; then
          addr="$1"; plen="$2"; gw="$3"; until="$4"; seen="$new"
        fi
      fi
    fi
    if [ -n "$addr" ] && [ "$until" -ne 0 ] && [ "$now" -ge "$until" ]; then
      drop
    fi
    sleep 1
  done
}
# `exec` i underskalet: en omdirigering av själva funktionen sparar undan
# utdatan på en annan deskriptor, och då väntar den som startade oss.
(exec </dev/null >/dev/null 2>&1; apply) &
echo $! > "$pidf"
"#;

/// Hela skriptet för hjälpslingan.
pub fn apply_script() -> String {
    format!("{LEASE_PARSER}{APPLY_LOOP}")
}

/// Stoppar `dhclient` och hjälpslingan och tar bort filerna. Argument:
/// slingans pid-fil, klientens pid-fil, lånefilen. Processerna letas upp på
/// sina argument, inte på pid-filerna, så att de stoppas även när `dhclient`
/// inte kunde skriva sin.
pub const STOP_SCRIPT: &str = r#"apply="$1"; pid="$2"; lease="$3"
has() { tr '\0' '\n' < "/proc/$1/cmdline" 2>/dev/null | grep -qxF -- "$2"; }
running() {
  for f in $(grep -laF -e "$apply" -e "$pid" /proc/[0-9]*/cmdline 2>/dev/null); do
    p=${f#/proc/}; p=${p%/cmdline}
    if has "$p" natlabb-dhcp-apply && has "$p" "$apply"; then echo "$p"
    elif has "$p" -pf && has "$p" "$pid"; then echo "$p"
    fi
  done
}
for p in $(running); do kill "$p" 2>/dev/null; done
i=0
while [ -n "$(running)" ] && [ "$i" -lt 50 ]; do
  i=$((i + 1))
  sleep 0.1
done
for p in $(running); do kill -9 "$p" 2>/dev/null; done
rm -f "$apply" "$pid" "$lease"
exit 0
"#;

/// argv för `dhclient` (körs i nodens namnrymd).
pub fn client_argv(node: &str, iface: &str, v6: bool) -> Vec<String> {
    let (pid, leases) = paths(node, iface, v6);
    [
        "dhclient",
        if v6 { "-6" } else { "-4" },
        "-nw",
        "-pf",
        &pid,
        "-lf",
        &leases,
        "-cf",
        "/dev/null",
        "-sf",
        NO_SCRIPT,
        iface,
    ]
    .map(String::from)
    .to_vec()
}

/// argv som startar hjälpslingan (körs i nodens namnrymd).
pub fn apply_argv(node: &str, iface: &str, v6: bool) -> Vec<String> {
    let (_, leases) = paths(node, iface, v6);
    vec![
        "sh".into(),
        "-c".into(),
        apply_script(),
        APPLY_NAME.into(),
        if v6 { "6" } else { "4" }.into(),
        iface.into(),
        leases,
        apply_pid(node, iface, v6),
    ]
}

/// argv som stoppar klient och slinga (körs utanför namnrymden).
pub fn stop_argv(node: &str, iface: &str, v6: bool) -> Vec<String> {
    let (pid, leases) = paths(node, iface, v6);
    vec![
        "sh".into(),
        "-c".into(),
        STOP_SCRIPT.into(),
        STOP_NAME.into(),
        apply_pid(node, iface, v6),
        pid,
        leases,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Kör `read_lease` på en lånefil med innehållet `text`.
    fn parse(fam: &str, text: &str) -> String {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let f = std::env::temp_dir().join(format!(
            "natlabb-lease-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&f, text).unwrap();
        let o = std::process::Command::new("sh")
            .args(["-c", &format!("{LEASE_PARSER}read_lease \"$1\" \"$2\""), "t", fam])
            .arg(&f)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&f);
        assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    }

    fn lease4(addr: &str, extra: &str) -> String {
        format!(
            "lease {{\n  interface \"eth0\";\n  fixed-address {addr};\n{extra}  expire 4 2026/12/24 11:00:00;\n}}\n"
        )
    }

    #[test]
    fn newest_complete_v4_lease() {
        let opts = "  option subnet-mask 255.255.254.0;\n  option routers 10.0.0.1,10.0.0.2;\n";
        let two = lease4("10.0.0.10", "") + &lease4("10.0.0.11", opts);
        assert_eq!(parse("4", &two), "10.0.0.11 23 10.0.0.1 1798110000");
        // Ett halvskrivet lån efter det hela räknas inte.
        let partial = two.clone() + "lease {\n  fixed-address 10.9.9.9;\n";
        assert_eq!(parse("4", &partial), "10.0.0.11 23 10.0.0.1 1798110000");
        assert_eq!(parse("4", &lease4("10.0.0.10", "")), "10.0.0.10 24 - 1798110000");
        let never = "lease {\n  fixed-address 10.0.0.5;\n  expire never;\n}\n";
        assert_eq!(parse("4", never), "10.0.0.5 24 - 0");
        let epoch = "lease {\n  fixed-address 10.0.0.5;\n  expire epoch 1800000000; # x\n}\n";
        assert_eq!(parse("4", epoch), "10.0.0.5 24 - 1800000000");
        assert_eq!(parse("4", ""), "");
    }

    #[test]
    fn hostile_v4_leases() {
        for bad in [
            "300.0.0.1",
            "10.0.0",
            "127.0.0.1",
            "224.0.0.1",
            "0.0.0.0",
            "10.0.0.1 dev lo",
            "$(reboot)",
            "10.0.0.1;reboot",
        ] {
            assert_eq!(parse("4", &lease4(bad, "")), "", "{bad}");
        }
        let mask = lease4("10.0.0.10", "  option subnet-mask 255.0.255.0;\n");
        assert_eq!(parse("4", &mask), "");
        // En ogiltig gateway eller en sträng med kommandon tas inte med.
        let gw = lease4("10.0.0.10", "  option routers 999.1.1.1;\n");
        assert_eq!(parse("4", &gw), "10.0.0.10 24 - 1798110000");
        let text = lease4(
            "10.0.0.10",
            "  option domain-name \"}\\n  fixed-address 6.6.6.6; $(reboot)\";\n  option routers `id`;\n",
        );
        assert_eq!(parse("4", &text), "10.0.0.10 24 - 1798110000");
    }

    fn lease6(addr: &str, life: &str) -> String {
        format!(
            "lease6 {{\n  interface \"eth0\";\n  ia-na af:aa:a5:4d {{\n    starts 100;\n    renew 1800;\n    iaaddr {addr} {{\n      starts 1798023611;\n      preferred-life 3600;\n      max-life {life};\n    }}\n  }}\n  option dhcp6.server-id 0:1;\n}}\n"
        )
    }

    #[test]
    fn newest_v6_lease() {
        let two = lease6("fd00:2::1", "3600") + &lease6("fd00:2::14d", "3600");
        assert_eq!(parse("6", &two), "fd00:2::14d 128 - 1798027211");
        assert_eq!(parse("6", &lease6("fd00::1", "4294967295")), "fd00::1 128 - 0");
        for bad in ["::", "::1", "fe80::1", "ff02::1", "fd00::1;reboot", "$(id)"] {
            assert_eq!(parse("6", &lease6(bad, "3600")), "", "{bad}");
        }
        assert_eq!(parse("6", &lease6("fd00::1", "0")), "");
        assert_eq!(parse("6", &lease6("fd00::1", "x")), "");
    }

    /// Starten får inte hålla kvar utdatan, då väntar bygget för alltid.
    #[test]
    fn helper_releases_the_output() {
        let pid = std::env::temp_dir().join(format!("natlabb-apply-{}", std::process::id()));
        let started = std::time::Instant::now();
        let o = std::process::Command::new("sh")
            .args(["-c", &apply_script(), APPLY_NAME, "4", "lo", "/nonexistent"])
            .arg(&pid)
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        assert!(started.elapsed().as_secs() < 10);
        let helper = std::fs::read_to_string(&pid).unwrap();
        let _ = std::fs::remove_file(&pid);
        assert!(
            std::process::Command::new("kill")
                .arg(helper.trim())
                .status()
                .unwrap()
                .success()
        );
    }

    #[test]
    fn file_names() {
        let (p, l) = paths("pc1", "eth0.10", false);
        assert_eq!(p, "/run/dhclient-natlabb-pc1.eth0.10.pid");
        assert_eq!(l, "/run/dhclient-natlabb-pc1.eth0.10.leases");
        assert_eq!(
            paths("pc1", "eth0", true).0,
            "/run/dhclient-natlabb-pc1.eth0.v6.pid"
        );
        assert!(path_ok(&p, ".pid") && path_ok(&l, ".leases"));
        for bad in [
            "/run/dhclient-natlabb-.pid",
            "/run/dhclient-natlabb-a/b.pid",
            "/run/dhclient.pid",
            "/run/dhclient-natlabb-a b.pid",
        ] {
            assert!(!path_ok(bad, ".pid"), "{bad}");
        }
    }
}

//! Riktiga virtuella maskiner som programmet skapar och startar självt:
//! färdiga avbilder laddas ner en gång, varje VM får en egen disk (qcow2
//! ovanpå avbilden), cloud-init ger inloggning, värdnamn och adresser, och
//! QEMU startas med VM:ens TAP-gränssnitt. Konsolen (serieporten) kan visas
//! direkt i programmet.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, bail};

use crate::deps;
use crate::model::{Node, NodeId, NodeKind, Topology};

/// En färdig avbild i katalogen.
#[derive(Clone, Debug)]
pub struct ImageInfo {
    /// Id som sparas i `VmConfig::image`, t.ex. `"cirros"`.
    pub id: &'static str,
    /// Namn att visa, t.ex. "CirrOS 0.6 (liten testmaskin)".
    pub title: &'static str,
    /// En eller två meningar om när man väljer den.
    pub description: &'static str,
    pub url: &'static str,
    /// Ungefärlig storlek att ladda ner, i MB.
    pub size_mb: u32,
    /// Läser avbilden cloud-init (NoCloud), så att adresser och lösenord kan sättas?
    pub cloud_init: bool,
    /// Hur man loggar in, att visa för användaren (t.ex. "natlabb / natlabb").
    pub login_hint: &'static str,
    /// Minsta minne som behövs, i MB.
    pub min_memory_mb: u32,
    /// SHA-256 för filen som laddas ner. Tom = kontrolleras inte (avbilder som
    /// byts på samma adress).
    pub sha256: &'static str,
    /// Uppackning efter nedladdningen.
    pub unpack: Option<Unpack>,
}

/// Hur en nedladdad fil packas upp.
#[derive(Clone, Copy, Debug)]
pub struct Unpack {
    pub kind: UnpackKind,
    /// Den uppackade filens exakta storlek. Något annat är ett fel.
    pub size: u64,
}

#[derive(Clone, Copy, Debug)]
pub enum UnpackKind {
    /// En namngiven fil i ett zip-arkiv.
    Zip(&'static str),
    Bz2,
}

static CATALOG: [ImageInfo; 4] = [
    ImageInfo {
        id: "alpine",
        title: "Alpine Linux 3.25 (rekommenderad)",
        description: "Liten Linuxmaskin med cloud-init (ash-skal, `doas` i stället för sudo). Bra förstaval.",
        url: "https://dl-cdn.alpinelinux.org/alpine/v3.25/releases/cloud/alpine-3.25.0-x86_64-cloudinit-r0.qcow2",
        size_mb: 153,
        cloud_init: true,
        login_hint: "natlabb / natlabb",
        min_memory_mb: 256,
        sha256: "",
        unpack: None,
    },
    ImageInfo {
        id: "cirros",
        title: "CirrOS 0.6 (liten testmaskin)",
        description: "Minimal testmaskin på ungefär 20 MB som startar på under en minut. Läser inte cloud-init: adressen sätts för hand i maskinen med `sudo ip addr add 10.0.0.2/24 dev eth0`.",
        url: "https://download.cirros-cloud.net/0.6.2/cirros-0.6.2-x86_64-disk.img",
        size_mb: 21,
        cloud_init: false,
        login_hint: "cirros / gocubsgo",
        min_memory_mb: 128,
        sha256: "",
        unpack: None,
    },
    ImageInfo {
        id: "debian",
        title: "Debian 12 (bookworm)",
        description: "En vanlig Debianserver med cloud-init. Större och långsammare att starta, men lik riktiga servrar.",
        url: "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2",
        size_mb: 332,
        cloud_init: true,
        login_hint: "natlabb / natlabb",
        min_memory_mb: 512,
        sha256: "",
        unpack: None,
    },
    ImageInfo {
        id: "ubuntu",
        title: "Ubuntu 24.04 LTS",
        description: "Ubuntu Server med cloud-init. Störst av avbilderna; kräver minst 1 GB minne.",
        url: "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img",
        size_mb: 593,
        cloud_init: true,
        login_hint: "natlabb / natlabb",
        min_memory_mb: 1024,
        sha256: "",
        unpack: None,
    },
];

/// Avbilderna programmet kan ladda ner, den rekommenderade först.
pub fn catalog() -> &'static [ImageInfo] {
    &CATALOG
}

/// Avbilden med id `id`, även de för nätverkssystemen (`crate::vmsys`).
pub fn find_image(id: &str) -> Option<&'static ImageInfo> {
    CATALOG
        .iter()
        .chain(crate::vmsys::images())
        .find(|i| i.id == id.trim())
}

fn data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("natlabb")
}

/// `~/.local/share/natlabb/images`.
pub fn images_dir() -> PathBuf {
    data_dir().join("images")
}

/// `~/.local/share/natlabb/vms/<namn>`: VM:ens egen disk och cloud-init-data.
pub fn vm_dir(vm_name: &str) -> PathBuf {
    let safe: String = vm_name
        .chars()
        .map(|c| if c == '/' || c == '\\' { '_' } else { c })
        .collect();
    data_dir().join("vms").join(safe)
}

/// Var avbilden hamnar när den laddats ner (och packats upp).
pub fn image_path(img: &ImageInfo) -> PathBuf {
    let name = img.url.rsplit('/').next().unwrap_or(img.id);
    let name = match img.unpack {
        Some(_) => name.trim_end_matches(".zip").trim_end_matches(".bz2"),
        None => name,
    };
    images_dir().join(name)
}

pub fn is_downloaded(img: &ImageInfo) -> bool {
    std::fs::metadata(image_path(img))
        .is_ok_and(|m| m.is_file() && m.len() > 0 && img.unpack.is_none_or(|u| u.size == m.len()))
}

/// Storleken i `Content-Length` (den sista efter omdirigeringar), 0 om den saknas.
fn parse_content_length(headers: &str) -> u64 {
    headers
        .lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<u64>().ok())?
        })
        .rfind(|n| *n > 0)
        .unwrap_or(0)
}

/// Laddar ner avbilden (körs i en egen tråd). `progress(hämtat, totalt)` anropas
/// ungefär varje halvsekund; `totalt` är 0 om storleken inte är känd. Laddar
/// först till en `.part`-fil och byter namn när den är klar.
pub fn download_image(img: &ImageInfo, progress: &dyn Fn(u64, u64)) -> anyhow::Result<PathBuf> {
    let curl = deps::find_in_path("curl").context("Programmet curl saknas. Installera paketet curl.")?;
    std::fs::create_dir_all(images_dir()).context("Kunde inte skapa katalogen för avbilder")?;
    let dest = image_path(img);
    let part = dest.with_extension(format!(
        "{}.part",
        dest.extension().and_then(|e| e.to_str()).unwrap_or("img")
    ));
    let head = Command::new(&curl)
        .args(["-sIL", "--max-time", "30", img.url])
        .output();
    let total = head
        .map(|o| parse_content_length(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or(0);
    let _ = std::fs::remove_file(&part);
    let mut child = Command::new(&curl)
        .args([
            "-fsSL",
            "--retry",
            "3",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "-o",
        ])
        .arg(&part)
        .arg(img.url)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("Kunde inte starta curl")?;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        progress(std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0), total);
        std::thread::sleep(std::time::Duration::from_millis(500));
    };
    if !status.success() {
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            use std::io::Read;
            let _ = e.read_to_string(&mut err);
        }
        let _ = std::fs::remove_file(&part);
        bail!("Nedladdningen av {} misslyckades: {}", img.title, err.trim());
    }
    let size = std::fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
    progress(size, size.max(total));
    finish_download(img, &part, &dest)?;
    Ok(dest)
}

/// Kontrollerar summan och packar upp eller byter namn på `part`. Den
/// nedladdade filen tas bort vid fel.
fn finish_download(img: &ImageInfo, part: &Path, dest: &Path) -> anyhow::Result<()> {
    let r = (|| {
        if !img.sha256.is_empty() && crate::update::sha256_of(part)? != img.sha256 {
            bail!(
                "Kontrollsumman för {} stämmer inte. Filen har kastats; försök igen.",
                img.title
            );
        }
        match img.unpack {
            None => std::fs::rename(part, dest).context("Kunde inte byta namn på den nedladdade filen"),
            Some(u) => unpack(part, dest, u),
        }
    })();
    let _ = std::fs::remove_file(part);
    r
}

/// Packar upp till en fil med bestämt namn. Namnen i arkivet används aldrig
/// som sökvägar, så inget kan skrivas utanför avbildskatalogen, och inte mer
/// än den väntade storleken skrivs.
fn unpack(archive: &Path, dest: &Path, u: Unpack) -> anyhow::Result<()> {
    let (program, package) = match u.kind {
        UnpackKind::Zip(_) => ("unzip", "unzip"),
        UnpackKind::Bz2 => ("bzip2", "bzip2"),
    };
    let found = deps::find_in_path(program)
        .with_context(|| format!("Programmet {program} saknas. Installera paketet {package}."))?;
    let mut cmd = Command::new(found);
    match u.kind {
        UnpackKind::Zip(member) => cmd.arg("-p").arg(archive).arg(member),
        UnpackKind::Bz2 => cmd.arg("-dc").arg(archive),
    };
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("Kunde inte starta uppackningen")?;
    let tmp = dest.with_extension("tmp");
    let r = child
        .stdout
        .take()
        .context("Kunde inte läsa uppackningen")
        .and_then(|out| write_sparse(out, &tmp, u.size));
    if r.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let r = r.and_then(|()| {
        if status.success() {
            std::fs::rename(&tmp, dest).context("Kunde inte byta namn på den uppackade filen")
        } else {
            Err(anyhow::anyhow!("Uppackningen misslyckades"))
        }
    });
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// Skriver exakt `size` byte ur `from`. Block med bara nollor hoppas över, så
/// att en stor tom avbild inte tar plats på disken.
fn write_sparse(mut from: impl std::io::Read, to: &Path, size: u64) -> anyhow::Result<()> {
    use std::io::{Seek, Write};
    let mut file = std::fs::File::create(to).context("Kunde inte skapa filen")?;
    let mut block = vec![0u8; 64 * 1024];
    let mut done = 0u64;
    loop {
        let mut n = 0;
        while n < block.len() {
            match from.read(&mut block[n..])? {
                0 => break,
                k => n += k,
            }
        }
        if n == 0 {
            break;
        }
        done += n as u64;
        if done > size {
            bail!("Den uppackade filen är större än väntat");
        }
        if block[..n].iter().all(|b| *b == 0) {
            file.seek(std::io::SeekFrom::Current(n as i64))?;
        } else {
            file.write_all(&block[..n])?;
        }
    }
    if done != size {
        bail!("Den uppackade filen har fel storlek");
    }
    file.set_len(size)?;
    Ok(())
}

/// En VM som är redo att startas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    /// Hela kommandot, inklusive `ip netns exec NS` om TAP:en ligger i en namnrymd.
    /// Körs som root via hjälpprocessen.
    pub argv: Vec<String>,
    /// Startas VM:en med textkonsolen på stdin/stdout (`-nographic`)?
    pub console: bool,
    /// Hur man loggar in, att visa i konsolen.
    pub login_hint: String,
    /// Rader att skriva till kommandot direkt när det startat (lösenord ska
    /// aldrig stå på kommandoraden).
    pub input: Vec<String>,
}

/// Är filen en qcow2-avbild (annars rå)? Avgörs av de fyra första byten, `QFI\xfb`.
fn disk_format(path: &Path) -> &'static str {
    use std::io::Read;
    let mut magic = [0u8; 4];
    let ok = std::fs::File::open(path)
        .and_then(|mut f| f.read_exact(&mut magic))
        .is_ok();
    if ok && magic == *b"QFI\xfb" {
        "qcow2"
    } else {
        "raw"
    }
}

/// Citerar en text för YAML med enkla citationstecken.
fn yq(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Ett stabilt (FNV-1a) fingeravtryck av inställningarna som cloud-init läser,
/// så att en ändring ger ett nytt `instance-id` och tillämpas vid nästa start.
fn config_hash(node: &Node, mac: &str) -> String {
    let v = &node.vm;
    let text = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}",
        node.name,
        v.user_or_default(),
        v.password_or_default(),
        v.addrs.join(","),
        v.gateway.trim(),
        mac,
        v.image
    );
    let mut h: u64 = 0xcbf29ce484222325;
    for b in text.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

/// Skriver cloud-init-filerna `meta-data`, `user-data` och `network-config`
/// (NoCloud) i `dir`.
fn write_seed_files(dir: &Path, node: &Node, mac: &str) -> anyhow::Result<()> {
    let v = &node.vm;
    std::fs::create_dir_all(dir)?;
    let meta = format!(
        "instance-id: {}-{}\nlocal-hostname: {}\n",
        node.name,
        config_hash(node, mac),
        node.name
    );
    let user = format!(
        "#cloud-config\n\
         hostname: {host}\n\
         users:\n\
         \x20 - name: {user}\n\
         \x20   sudo: ALL=(ALL) NOPASSWD:ALL\n\
         {shell}\
         \x20   lock_passwd: false\n\
         \x20   plain_text_passwd: {pw}\n\
         ssh_pwauth: true\n\
         chpasswd:\n\
         \x20 expire: false\n",
        host = yq(&node.name),
        // Alpine saknar bash; där gäller avbildens eget standardskal.
        shell = match v.image.trim() {
            "debian" | "ubuntu" => "    shell: /bin/bash\n",
            // Alpine har inte sudo; gruppen wheel ger `doas`.
            "alpine" => "    groups: wheel\n",
            _ => "",
        },
        user = yq(v.user_or_default()),
        pw = yq(v.password_or_default()),
    );
    let addrs: Vec<&str> = v
        .addrs
        .iter()
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .collect();
    let mut net = format!(
        "version: 2\nethernets:\n  eth0:\n    match:\n      macaddress: {}\n    set-name: eth0\n",
        yq(mac)
    );
    if addrs.is_empty() {
        net.push_str("    dhcp4: true\n");
    } else {
        net.push_str("    dhcp4: false\n    addresses:\n");
        for a in &addrs {
            net.push_str(&format!("      - {}\n", yq(a)));
        }
        let gw = v.gateway.trim();
        if !gw.is_empty() {
            let dest = if gw.contains(':') { "::/0" } else { "0.0.0.0/0" };
            net.push_str(&format!(
                "    routes:\n      - to: {dest}\n        via: {}\n",
                yq(gw)
            ));
        }
    }
    // user-data bär VM:ens lösenord: bara ägaren får läsa.
    for (name, text) in [("meta-data", meta), ("user-data", user), ("network-config", net)] {
        let path = dir.join(name);
        let _ = std::fs::remove_file(&path);
        crate::skydd::create_new(&path, text.as_bytes(), true)?;
    }
    Ok(())
}

/// Packar `dir`s cloud-init-filer till `seed.iso` (volymnamn `cidata`).
fn make_seed_iso(dir: &Path) -> anyhow::Result<()> {
    let iso = dir.join("seed.iso");
    let _ = std::fs::remove_file(&iso);
    let run = |prog: PathBuf, args: Vec<std::ffi::OsString>| -> anyhow::Result<()> {
        let out = Command::new(&prog)
            .args(&args)
            .current_dir(dir)
            .output()
            .context("Kunde inte starta programmet")?;
        if !out.status.success() {
            bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    };
    let files = ["user-data", "meta-data", "network-config"];
    if let Some(p) = deps::find_in_path("cloud-localds") {
        let mut a: Vec<std::ffi::OsString> = vec![iso.clone().into(), "user-data".into(), "meta-data".into()];
        a.extend(["--network-config".into(), "network-config".into()]);
        return run(p, a).context("cloud-localds misslyckades");
    }
    let iso_args = |first: Vec<&str>| -> Vec<std::ffi::OsString> {
        let mut a: Vec<std::ffi::OsString> = first.into_iter().map(Into::into).collect();
        a.extend([
            "-output".into(),
            iso.clone().into(),
            "-volid".into(),
            "cidata".into(),
            "-joliet".into(),
            "-rock".into(),
        ]);
        a.extend(files.iter().map(|f| (*f).into()));
        a
    };
    if let Some(p) = deps::find_in_path("genisoimage") {
        return run(p, iso_args(vec![])).context("genisoimage misslyckades");
    }
    if let Some(p) = deps::find_in_path("xorriso") {
        return run(p, iso_args(vec!["-as", "mkisofs"])).context("xorriso misslyckades");
    }
    bail!(
        "Programmet cloud-localds saknas. Installera paketet cloud-image-utils (eller genisoimage) så kan VM:en få inloggning och adresser."
    )
}

/// QEMU-kommandot. `ns` är namnrymden TAP:en ligger i.
struct ArgvIn<'a> {
    node: &'a Node,
    id: NodeId,
    tap: &'a str,
    ns: Option<&'a str>,
    dir: &'a Path,
    min_memory_mb: u32,
    seed: bool,
    /// Har VM:en en egen disk? En VM som startar från nätet klarar sig utan.
    disk: bool,
}

fn build_argv(a: &ArgvIn) -> Vec<String> {
    let v = &a.node.vm;
    let mut argv: Vec<String> = Vec::new();
    if let Some(ns) = a.ns {
        argv.extend(["ip", "netns", "exec", ns].map(String::from));
    }
    argv.push("qemu-system-x86_64".into());
    argv.extend(["-name".to_string(), a.node.name.clone()]);
    argv.extend(["-m".to_string(), v.memory_mb.max(a.min_memory_mb).to_string()]);
    argv.extend(["-smp".to_string(), v.cpus.max(1).to_string()]);
    argv.extend(["-accel", "kvm", "-accel", "tcg"].map(String::from));
    if a.disk {
        argv.extend([
            "-drive".to_string(),
            format!(
                "file={},if=virtio,format=qcow2",
                a.dir.join("disk.qcow2").display()
            ),
        ]);
    }
    if a.seed {
        argv.extend([
            "-drive".to_string(),
            format!("file={},media=cdrom,format=raw", a.dir.join("seed.iso").display()),
        ]);
    }
    argv.extend([
        "-netdev".to_string(),
        format!("tap,id=n0,ifname={},script=no,downscript=no", a.tap),
    ]);
    // Med `bootindex=0` provar BIOS nätverkskortet (och dess iPXE) först.
    let boot = if v.netboot { ",bootindex=0" } else { "" };
    argv.extend([
        "-device".to_string(),
        format!("virtio-net-pci,netdev=n0,mac={}{boot}", v.mac_for(a.id)),
    ]);
    if v.graphical {
        argv.extend(["-display", "gtk"].map(String::from));
    } else {
        argv.extend(["-nographic", "-serial", "mon:stdio"].map(String::from));
    }
    if let Ok(extra) = shell_words::split(&v.extra_args) {
        argv.extend(extra);
    }
    argv
}

/// En ny disk ovanpå avbilden `base`.
pub(crate) fn create_overlay(base: &Path, disk: &Path) -> anyhow::Result<()> {
    let qemu_img = deps::find_in_path("qemu-img").context(
        "Programmet qemu-img saknas. Installera paketet qemu-utils (knappen under Inställningar).",
    )?;
    let out = Command::new(qemu_img)
        .args(["create", "-f", "qcow2", "-b"])
        .arg(base)
        .args(["-F", disk_format(base)])
        .arg(disk)
        .output()
        .context("Kunde inte starta qemu-img")?;
    if !out.status.success() {
        bail!(
            "qemu-img kunde inte skapa VM:ens disk: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Förbereder VM-noden `vm` (som användaren, utan root): skapar VM:ens disk
/// ovanpå avbilden om den saknas (`qemu-img create -f qcow2 -b BAS -F qcow2`),
/// skriver cloud-init-data (användare, lösenord, värdnamn = nodens namn,
/// statiska adresser och gateway för nätverkskortet med VM:ens MAC) och
/// bygger QEMU-kommandot. Fel med en tydlig svensk förklaring om något
/// saknas (avbilden inte nedladdad, qemu-img saknas, VM:en inte ansluten ...).
pub fn prepare(t: &Topology, vm: NodeId) -> anyhow::Result<Prepared> {
    let node = t.node(vm).context("Noden finns inte")?;
    if node.kind != NodeKind::Vm {
        bail!("{} är inte en virtuell maskin", node.name);
    }
    if node.vm.system.is_some() {
        return crate::vmsys::prepare(t, vm);
    }
    let Some(link) = t.links_of(vm).next() else {
        bail!("Koppla VM:en till en switch eller dator med en kabel först");
    };
    let (mine, _) = link.ends_for(vm).context("Länken saknar VM-änden")?;
    let tap = mine.iface.name.clone();
    let ns = t.node_ns(vm);

    let img = find_image(&node.vm.image);
    // En VM som startar från nätet behöver varken avbild eller disk.
    let diskless = node.vm.netboot && node.vm.image.trim().is_empty() && node.vm.disk.trim().is_empty();
    let base: PathBuf = if diskless {
        PathBuf::new()
    } else if !node.vm.disk.trim().is_empty() {
        let p = PathBuf::from(node.vm.disk.trim());
        if !p.is_file() {
            bail!("Diskfilen {} finns inte", p.display());
        }
        std::fs::canonicalize(&p)?
    } else if let Some(img) = img {
        if !is_downloaded(img) {
            bail!(
                "Avbilden är inte nedladdad ännu ({}). Ladda ner den först.",
                img.title
            );
        }
        std::fs::canonicalize(image_path(img))?
    } else if node.vm.image.trim().is_empty() {
        bail!("Välj en avbild eller en diskfil för VM:en först");
    } else {
        bail!("Okänd avbild: {}", node.vm.image);
    };

    let dir = vm_dir(&node.name);
    std::fs::create_dir_all(&dir).with_context(|| format!("Kunde inte skapa {}", dir.display()))?;
    let disk = dir.join("disk.qcow2");
    if !diskless && !disk.exists() {
        create_overlay(&base, &disk)?;
    }

    let mac = node.vm.mac_for(vm);
    let seed = !diskless && img.is_none_or(|i| i.cloud_init);
    if seed {
        write_seed_files(&dir, node, &mac)?;
        make_seed_iso(&dir)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.join("seed.iso"), std::fs::Permissions::from_mode(0o600))?;
    }
    let argv = build_argv(&ArgvIn {
        node,
        id: vm,
        tap: &tap,
        ns: ns.as_deref(),
        dir: &dir,
        min_memory_mb: img.map_or(0, |i| i.min_memory_mb),
        seed,
        disk: !diskless,
    });
    let login_hint = match img {
        Some(i) if !i.cloud_init => i.login_hint.to_string(),
        _ if seed => format!(
            "{} / {}",
            node.vm.user_or_default(),
            node.vm.password_or_default()
        ),
        _ => String::new(),
    };
    Ok(Prepared {
        argv,
        console: !node.vm.graphical,
        login_hint,
        input: Vec::new(),
    })
}

/// Tar bort VM:ens egen disk, så att den startar som ny nästa gång.
pub fn reset_disk(vm_name: &str) -> anyhow::Result<()> {
    let d = vm_dir(vm_name);
    if d.exists() {
        std::fs::remove_dir_all(&d).with_context(|| format!("Kunde inte ta bort {}", d.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("natlabb-vmtest-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn vm_topo() -> (Topology, NodeId) {
        let mut t = Topology::default();
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let vm = t.add_node(NodeKind::Vm, [0.0, 0.0]);
        t.node_mut(pc).unwrap().name = "dt-pc".into();
        t.node_mut(vm).unwrap().name = "dt-vm".into();
        t.add_link(pc, vm);
        let n = t.node_mut(vm).unwrap();
        n.vm.image = "alpine".into();
        n.vm.addrs = vec!["10.30.0.2/24".into(), " ".into()];
        n.vm.gateway = "10.30.0.1".into();
        (t, vm)
    }

    #[test]
    fn katalog() {
        let c = catalog();
        assert_eq!(c[0].id, "alpine");
        let mut ids: Vec<_> = c.iter().map(|i| i.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), c.len());
        assert!(
            c.iter()
                .all(|i| i.url.starts_with("https://") && i.size_mb > 0 && i.min_memory_mb > 0)
        );
        assert!(!find_image("cirros").unwrap().cloud_init && c[0].cloud_init);
        assert_eq!(find_image(" debian ").unwrap().id, "debian");
        assert!(find_image("nix").is_none());
        assert!(image_path(&c[0]).ends_with("alpine-3.25.0-x86_64-cloudinit-r0.qcow2"));
    }

    #[test]
    fn uppackning_kontrolleras() {
        let d = tmp("sparse");
        let data: Vec<u8> = [vec![0u8; 200_000], vec![7u8; 10], vec![0u8; 100_000]].concat();
        let f = d.join("ut");
        write_sparse(&data[..], &f, data.len() as u64).unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), data);
        assert!(write_sparse(&data[..], &f, data.len() as u64 - 1).is_err());
        assert!(write_sparse(&data[..], &f, data.len() as u64 + 1).is_err());
        // Fel summa: filen kastas och inget skrivs.
        let part = d.join("x.part");
        std::fs::write(&part, b"fel").unwrap();
        let img = find_image("mikrotik-chr").unwrap();
        if deps::find_in_path("sha256sum").is_some() {
            let e = finish_download(img, &part, &d.join("x")).unwrap_err().to_string();
            assert!(e.contains("Kontrollsumman"), "{e}");
            assert!(!part.exists() && !d.join("x").exists());
        }
        assert!(image_path(img).ends_with("chr-7.16.img"));
        assert!(image_path(find_image("opnsense-nano").unwrap()).ends_with("OPNsense-26.7-nano-amd64.img"));
        for i in crate::vmsys::images() {
            assert!(i.url.starts_with("https://") && i.sha256.len() == 64 && i.unpack.is_some());
        }
    }

    #[test]
    fn content_length() {
        let h = "HTTP/2 302\r\ncontent-length: 0\r\n\r\nHTTP/2 200\r\nContent-Length: 21430272\r\n\r\n";
        assert_eq!(parse_content_length(h), 21430272);
        assert_eq!(parse_content_length("HTTP/2 200\r\n"), 0);
    }

    #[test]
    fn diskformat() {
        let d = tmp("fmt");
        std::fs::write(d.join("a.qcow2"), b"QFI\xfb\0\0\0\x03rest").unwrap();
        std::fs::write(d.join("b.img"), b"\x7fELF....").unwrap();
        std::fs::write(d.join("c.img"), b"").unwrap();
        assert_eq!(disk_format(&d.join("a.qcow2")), "qcow2");
        assert_eq!(disk_format(&d.join("b.img")), "raw");
        assert_eq!(disk_format(&d.join("c.img")), "raw");
        assert_eq!(disk_format(&d.join("saknas")), "raw");
    }

    #[test]
    fn seedfiler() {
        let (mut t, vm) = vm_topo();
        t.node_mut(vm).unwrap().vm.password = "it's".into();
        let node = t.node(vm).unwrap().clone();
        let mac = node.vm.mac_for(vm);
        let d = tmp("seed");
        write_seed_files(&d, &node, &mac).unwrap();
        let meta = std::fs::read_to_string(d.join("meta-data")).unwrap();
        assert!(meta.starts_with("instance-id: dt-vm-") && meta.contains("local-hostname: dt-vm\n"));
        let user = std::fs::read_to_string(d.join("user-data")).unwrap();
        assert!(user.starts_with("#cloud-config\n"));
        assert!(user.contains("name: 'natlabb'") && user.contains("plain_text_passwd: 'it''s'"));
        assert!(
            user.contains("NOPASSWD:ALL")
                && user.contains("ssh_pwauth: true")
                && user.contains("expire: false")
        );
        let net = std::fs::read_to_string(d.join("network-config")).unwrap();
        assert!(net.contains(&format!("macaddress: '{mac}'")) && net.contains("set-name: eth0"));
        assert!(net.contains("- '10.30.0.2/24'") && !net.contains("dhcp4: true"));
        assert!(net.contains("to: 0.0.0.0/0") && net.contains("via: '10.30.0.1'"));
        assert!(!user.contains("shell:") && user.contains("groups: wheel"));
        let mut deb = node.clone();
        deb.vm.image = "debian".into();
        write_seed_files(&d, &deb, &mac).unwrap();
        assert!(
            std::fs::read_to_string(d.join("user-data"))
                .unwrap()
                .contains("    shell: /bin/bash\n    lock_passwd")
        );
        // Ändrade inställningar ger nytt instance-id; ingen adress ger DHCP.
        let mut n2 = node.clone();
        n2.vm.addrs.clear();
        write_seed_files(&d, &n2, &mac).unwrap();
        assert!(
            std::fs::read_to_string(d.join("network-config"))
                .unwrap()
                .contains("dhcp4: true")
        );
        assert_ne!(meta, std::fs::read_to_string(d.join("meta-data")).unwrap());
    }

    #[test]
    fn qemu_kommando() {
        let (mut t, vm) = vm_topo();
        t.node_mut(vm).unwrap().vm.extra_args = "-m 9999".into();
        let node = t.node(vm).unwrap();
        let dir = PathBuf::from("/d");
        let mk = |ns, seed| {
            build_argv(&ArgvIn {
                node,
                id: vm,
                tap: "tap-dt-vm",
                ns,
                dir: &dir,
                min_memory_mb: 2048,
                seed,
                disk: true,
            })
        };
        let a = mk(Some("dt-pc"), true);
        assert_eq!(&a[..5], ["ip", "netns", "exec", "dt-pc", "qemu-system-x86_64"]);
        let line = a.join(" ");
        assert!(line.contains("-name dt-vm -m 2048 -smp 1 -accel kvm -accel tcg"));
        assert!(line.contains("-drive file=/d/disk.qcow2,if=virtio,format=qcow2"));
        assert!(line.contains("-drive file=/d/seed.iso,media=cdrom,format=raw"));
        assert!(line.contains(&format!("-netdev tap,id=n0,ifname=tap-dt-vm,script=no,downscript=no -device virtio-net-pci,netdev=n0,mac={}", node.vm.mac_for(vm))));
        assert!(line.contains("-nographic -serial mon:stdio") && line.ends_with("-m 9999"));
        let b = mk(None, false);
        assert_eq!(b[0], "qemu-system-x86_64");
        assert!(!b.join(" ").contains("seed.iso"));
        let mut g = node.clone();
        g.vm.graphical = true;
        g.vm.cpus = 2;
        let c = build_argv(&ArgvIn {
            node: &g,
            id: vm,
            tap: "t",
            ns: None,
            dir: &dir,
            min_memory_mb: 0,
            seed: true,
            disk: true,
        });
        let l = c.join(" ");
        assert!(l.contains("-display gtk") && !l.contains("-nographic") && l.contains("-smp 2"));
    }

    #[test]
    fn natstart_utan_disk() {
        let (mut t, vm) = vm_topo();
        let n = t.node_mut(vm).unwrap();
        n.vm.image.clear();
        n.vm.netboot = true;
        n.name = format!("natlabb-pxe-{}", std::process::id());
        let p = prepare(&t, vm).unwrap();
        let line = p.argv.join(" ");
        assert!(
            line.contains(",bootindex=0") && !line.contains("-drive"),
            "{line}"
        );
        assert!(p.console);
        reset_disk(&t.node(vm).unwrap().name).unwrap();
    }

    #[test]
    fn prepare_fel() {
        let mut t = Topology::default();
        let vm = t.add_node(NodeKind::Vm, [0.0, 0.0]);
        let e = prepare(&t, vm).unwrap_err().to_string();
        assert!(e.contains("Koppla VM:en"), "{e}");
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        t.add_link(pc, vm);
        let e = prepare(&t, vm).unwrap_err().to_string();
        assert!(e.contains("Välj en avbild"), "{e}");
        assert!(prepare(&t, pc).is_err());
    }

    /// Hjälp för en verklig provkörning: `NATLABB_OUT=/katalog cargo test --lib vm::tests::skriv_provtopologi -- --ignored`
    /// skriver `topo.json` och `argv.json` (se `prepare`) i katalogen.
    #[test]
    #[ignore]
    fn skriv_provtopologi() {
        let Ok(out) = std::env::var("NATLABB_OUT") else {
            return;
        };
        let image = std::env::var("NATLABB_IMAGE").unwrap_or_else(|_| "alpine".into());
        let mut t = Topology::default();
        let sw = t.add_node(NodeKind::Switch, [0.0, 0.0]);
        let pc = t.add_node(NodeKind::Pc, [0.0, 0.0]);
        let vm = t.add_node(NodeKind::Vm, [0.0, 0.0]);
        t.node_mut(sw).unwrap().name = "dt-sw".into();
        t.node_mut(pc).unwrap().name = "dt-pc".into();
        t.node_mut(vm).unwrap().name = "dt-vm".into();
        let l1 = t.add_link(sw, pc);
        t.link_mut(l1).unwrap().b.iface.addrs = vec!["10.30.0.1/24".into()];
        t.add_link(sw, vm);
        let n = t.node_mut(vm).unwrap();
        n.vm.image = image;
        n.vm.addrs = vec!["10.30.0.2/24".into()];
        n.vm.gateway = "10.30.0.1".into();
        let out = PathBuf::from(out);
        t.save(&out.join("topo.json")).unwrap();
        let p = prepare(&t, vm).unwrap();
        std::fs::write(out.join("argv.json"), serde_json::to_string(&p.argv).unwrap()).unwrap();
        eprintln!("{}", p.login_hint);
    }

    /// Verklig nedladdning av den minsta avbilden: `NATLABB_REAL=1 cargo test --lib vm:: -- --ignored download`.
    #[test]
    #[ignore]
    fn download_cirros() {
        if std::env::var("NATLABB_REAL").is_err() {
            return;
        }
        let img = find_image("cirros").unwrap();
        let _ = std::fs::remove_file(image_path(img));
        let calls = std::cell::Cell::new(0u32);
        let last = std::cell::Cell::new((0u64, 0u64));
        let p = download_image(img, &|got, total| {
            calls.set(calls.get() + 1);
            last.set((got, total));
        })
        .unwrap();
        assert!(p.is_file() && is_downloaded(img));
        assert_eq!(last.get().0, last.get().1);
        assert!(last.get().1 > 20_000_000, "{:?}", last.get());
        assert!(!p.with_extension("img.part").exists());
    }
}

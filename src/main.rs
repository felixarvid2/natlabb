use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "natlabb", version, about = "Bygg riktiga virtuella nät i Linux")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Command>,
    /// Topologi att öppna i det grafiska programmet.
    file: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Visa skalskriptet som bygger topologin.
    Script {
        file: PathBuf,
        /// Skriv nedrivningen i stället.
        #[arg(long)]
        teardown: bool,
        /// Sätt `sudo` före varje kommando.
        #[arg(long)]
        sudo: bool,
    },
    /// Kontrollera topologin.
    Check { file: PathBuf },
    /// Bygg topologin på riktigt (kräver root).
    Apply { file: PathBuf },
    /// Riv topologin (kräver root).
    Teardown { file: PathBuf },
    /// Spara en av mallarna som fil (utan namn: lista mallarna).
    Template {
        id: Option<String>,
        out: Option<PathBuf>,
    },
    /// Läs av nätet som finns på datorn och skriv det som en topologi (kräver root).
    Discover {
        /// Skriv topologin hit i stället för till stdout.
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
    },
    /// Koppla Azure-VM:ar till nätet (kräver az; kör som vanlig användare).
    Azure {
        #[command(subcommand)]
        cmd: AzureCmd,
    },
    /// Sök efter en nyare version på GitHub och installera den.
    Update {
        /// Bara visa om det finns en nyare version.
        #[arg(long)]
        check: bool,
    },
    /// Låt en AI-assistent bygga i det öppna programmet (MCP-server på stdin/stdout).
    ///
    /// Starta den inte för hand; en AI-klient startar den. Programmet startas
    /// av servern om det inte är öppet, och AI-styrningen måste vara påslagen
    /// i programmet (Hjälp → Koppla en AI (MCP)).
    ///
    /// Claude Code:
    ///
    ///   claude mcp add natlabb -- natlabb mcp
    ///
    /// Claude Desktop, i claude_desktop_config.json:
    ///
    ///   {
    ///     "mcpServers": {
    ///       "natlabb": { "command": "natlabb", "args": ["mcp"] }
    ///     }
    ///   }
    ///
    /// Andra MCP-klienter: kommandot är `natlabb` med argumentet `mcp`
    /// (stdio-transport). Verktygen heter natlabb_get_network, natlabb_edit,
    /// natlabb_check, natlabb_build, natlabb_diagnose med flera.
    #[command(verbatim_doc_comment)]
    Mcp,
    /// Intern: hjälpprocessen som kör kommandon som root.
    #[command(hide = true)]
    Helper,
}

/// Kommandon för Azure-VM:ar (kräver az, Azure CLI).
#[derive(Subcommand)]
enum AzureCmd {
    /// Visa om az finns och vem som är inloggad.
    Status,
    /// Logga in i Azure (az login --use-device-code). Kör som vanlig användare.
    Login,
    /// Lista dina VM:ar i Azure och om de går att koppla in.
    List {
        /// Prenumeration (id eller namn). Utan: den som är vald i az.
        #[arg(long)]
        subscription: Option<String>,
    },
    /// Förbered Azure-VM:en för enheten DEVICE i FIL och spara nycklarna i filen.
    /// Bygg sedan med `sudo natlabb apply FIL`.
    Connect { file: PathBuf, device: String },
    /// Ta bort tunneln för enheten DEVICE i FIL, i Azure och i filen.
    Disconnect { file: PathBuf, device: String },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Some(c) => natlabb_cli::run(c),
        None => run_gui(cli.file),
    }
}

#[cfg(feature = "gui")]
fn run_gui(file: Option<PathBuf>) -> anyhow::Result<()> {
    natlabb::gui::run(file)
}

#[cfg(not(feature = "gui"))]
fn run_gui(_file: Option<PathBuf>) -> anyhow::Result<()> {
    anyhow::bail!("byggt utan grafiskt gränssnitt; se `natlabb --help`")
}

mod natlabb_cli {
    use super::{AzureCmd, Command};
    use anyhow::{Context, bail};
    use natlabb::model::Topology;
    use natlabb::plan::{self, Plan, PlanOptions};
    use natlabb::validate::{self, Problem, Severity};

    fn update(check: bool) -> anyhow::Result<()> {
        use natlabb::update;
        println!("Nuvarande version: {}", update::CURRENT);
        let rel = match update::fetch_latest() {
            Ok(r) => r,
            Err(e) => {
                println!("Kunde inte söka efter uppdateringar: {e}");
                return Ok(());
            }
        };
        println!("Senaste version:   {}", rel.version);
        if !update::is_newer(&rel.version, update::CURRENT) {
            println!("Du har senaste versionen.");
            return Ok(());
        }
        println!("En nyare version finns: {}", rel.html_url);
        if check {
            return Ok(());
        }
        let dir = dirs::cache_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("natlabb");
        println!("Laddar ner…");
        let deb = update::download(&rel, &dir)?;
        let argv = update::install_argv(&deb);
        // SAFETY: geteuid har inga förutsättningar.
        if unsafe { libc::geteuid() } == 0 {
            let status = std::process::Command::new(&argv[0]).args(&argv[1..]).status()?;
            if !status.success() {
                bail!("installationen misslyckades");
            }
            println!("Uppdaterad till {}. Starta om Nätlabb.", rel.version);
        } else {
            println!(
                "Kör detta som root för att installera:\n  sudo apt install {}",
                deb.display()
            );
        }
        Ok(())
    }

    /// Tabellen som `natlabb azure list` skriver.
    pub fn vm_table(vms: &[natlabb::azure::AzVm]) -> String {
        let rows: Vec<[String; 7]> = vms
            .iter()
            .map(|v| {
                [
                    v.name.clone(),
                    v.resource_group.clone(),
                    v.location.clone(),
                    v.power_state.clone(),
                    if v.public_ip.is_empty() {
                        "-".into()
                    } else {
                        v.public_ip.clone()
                    },
                    v.os_type.clone(),
                    v.problem().unwrap_or_else(|| "-".into()),
                ]
            })
            .collect();
        let head = [
            "NAMN",
            "RESURSGRUPP",
            "PLATS",
            "LÄGE",
            "PUBLIK IP",
            "OS",
            "PROBLEM",
        ]
        .map(String::from);
        let mut width = [0usize; 7];
        for r in std::iter::once(&head).chain(rows.iter()) {
            for (w, c) in width.iter_mut().zip(r) {
                *w = (*w).max(c.chars().count());
            }
        }
        let mut out = String::new();
        for r in std::iter::once(&head).chain(rows.iter()) {
            let line: Vec<String> = r
                .iter()
                .zip(width)
                .map(|(c, w)| format!("{c}{}", " ".repeat(w - c.chars().count())))
                .collect();
            out.push_str(line.join("  ").trim_end());
            out.push('\n');
        }
        out
    }

    fn azure_node(t: &Topology, device: &str) -> anyhow::Result<natlabb::model::NodeId> {
        use natlabb::model::NodeKind;
        let Some(n) = t.nodes.iter().find(|n| n.name == device) else {
            let names: Vec<&str> = t
                .nodes
                .iter()
                .filter(|n| n.kind == NodeKind::Azure)
                .map(|n| n.name.as_str())
                .collect();
            bail!(
                "det finns ingen enhet som heter \"{device}\" i filen (Azure-enheter: {})",
                if names.is_empty() {
                    "inga".into()
                } else {
                    names.join(", ")
                }
            );
        };
        if n.kind != NodeKind::Azure {
            bail!("\"{device}\" är ingen Azure-enhet utan en {}", n.kind.label());
        }
        if !n.azure.chosen() {
            bail!("\"{device}\" har ingen Azure-VM vald (resursgrupp och VM-namn saknas i filen)");
        }
        Ok(n.id)
    }

    fn need_az() -> anyhow::Result<()> {
        if !natlabb::azure::installed() {
            bail!("az (Azure CLI) finns inte.\n{}", natlabb::azure::install_help());
        }
        Ok(())
    }

    fn warn_root() {
        if unsafe { libc::geteuid() } == 0 {
            eprintln!(
                "Obs: du kör som root, så az sparar inloggningen i roots hemkatalog (/root/.azure). Kör som vanlig användare i stället."
            );
        }
    }

    fn azure(cmd: AzureCmd) -> anyhow::Result<()> {
        use natlabb::azure;
        match cmd {
            AzureCmd::Status => {
                if !azure::installed() {
                    println!("az (Azure CLI): finns inte");
                    println!("{}", azure::install_help());
                    return Ok(());
                }
                println!("az (Azure CLI): installerat");
                match azure::account()? {
                    Some(a) => {
                        println!("Inloggad som:   {}", a.user);
                        println!("Prenumeration:  {} ({})", a.subscription_name, a.subscription_id);
                    }
                    None => println!("Inte inloggad. Kör: natlabb azure login"),
                }
                Ok(())
            }
            AzureCmd::Login => {
                need_az()?;
                warn_root();
                let st = std::process::Command::new(azure::az_cmd())
                    .args(["login", "--use-device-code"])
                    .status()
                    .context("kunde inte starta az")?;
                if !st.success() {
                    bail!("inloggningen misslyckades");
                }
                if let Some(a) = azure::account()? {
                    println!("Inloggad som {} ({}).", a.user, a.subscription_name);
                }
                Ok(())
            }
            AzureCmd::List { subscription } => {
                need_az()?;
                let vms = azure::list_vms(subscription.as_deref().unwrap_or(""))?;
                if vms.is_empty() {
                    println!("Inga VM:ar i prenumerationen.");
                } else {
                    print!("{}", vm_table(&vms));
                }
                Ok(())
            }
            AzureCmd::Connect { file, device } => {
                need_az()?;
                warn_root();
                let mut t = Topology::load(&file)?;
                let id = azure_node(&t, &device)?;
                let c = azure::connect(&t, id, &|s| println!("{s}"))?;
                let n = t.node_mut(id).unwrap();
                n.azure.remote_pubkey = c.remote_pubkey;
                n.azure.public_ip = c.public_ip;
                t.save(&file)?;
                println!("Azure-sidan är klar och sparad i {}.", file.display());
                println!("Nästa steg: sudo natlabb apply {}", file.display());
                Ok(())
            }
            AzureCmd::Disconnect { file, device } => {
                need_az()?;
                warn_root();
                let mut t = Topology::load(&file)?;
                let id = azure_node(&t, &device)?;
                azure::disconnect(&t.node(id).unwrap().azure.clone(), &|s| println!("{s}"))?;
                t.node_mut(id).unwrap().azure.remote_pubkey.clear();
                t.save(&file)?;
                println!("Tunneln i Azure är borttagen och sparad i {}.", file.display());
                println!(
                    "Riv det som byggts här med: sudo natlabb teardown {}",
                    file.display()
                );
                Ok(())
            }
        }
    }

    pub fn run(c: Command) -> anyhow::Result<()> {
        match c {
            Command::Update { check } => update(check),
            Command::Azure { cmd } => azure(cmd),
            Command::Script { file, teardown, sudo } => {
                let t = Topology::load(&file)?;
                let p = if teardown {
                    plan::teardown_plan(&t)
                } else {
                    plan::build_plan(&t, &options())
                };
                print!("{}", plan::to_shell_script(&p, sudo));
                Ok(())
            }
            Command::Check { file } => {
                let t = Topology::load(&file)?;
                let problems = validate::validate(&t);
                if problems.is_empty() {
                    println!("Inga problem.");
                    return Ok(());
                }
                print_problems(&t, &problems);
                if validate::has_errors(&problems) {
                    std::process::exit(1);
                }
                Ok(())
            }
            Command::Apply { file } => {
                let t = Topology::load(&file)?;
                let problems = validate::validate(&t);
                if validate::has_errors(&problems) {
                    print_problems(&t, &problems);
                    bail!("topologin har fel; inget byggdes");
                }
                if unsafe { libc::geteuid() } != 0 {
                    bail!("Kör med sudo: sudo natlabb apply FIL");
                }
                run_plan(&plan::build_plan(&t, &options()), true)
            }
            Command::Teardown { file } => {
                let t = Topology::load(&file)?;
                if unsafe { libc::geteuid() } != 0 {
                    bail!("Kör med sudo: sudo natlabb teardown FIL");
                }
                run_plan(&plan::teardown_plan(&t), false)
            }
            Command::Template { id, out } => {
                let all = natlabb::templates::all();
                let Some(id) = id else {
                    for t in &all {
                        println!("{}  {}", t.id, t.title);
                    }
                    return Ok(());
                };
                let Some(t) = all.iter().find(|t| t.id == id) else {
                    bail!("okänd mall: {id} (kör `natlabb template` för listan)");
                };
                let json = (t.build)().to_json()?;
                match out {
                    Some(path) => std::fs::write(&path, json)
                        .with_context(|| format!("kunde inte skriva {}", path.display()))?,
                    None => println!("{json}"),
                }
                Ok(())
            }
            Command::Discover { out } => {
                if unsafe { libc::geteuid() } != 0 {
                    bail!("Kör med sudo: sudo natlabb discover");
                }
                let run = |argv: &[String]| -> natlabb::exec::Output {
                    let Some((prog, args)) = argv.split_first() else {
                        return Default::default();
                    };
                    match std::process::Command::new(prog).args(args).output() {
                        Ok(o) => natlabb::exec::Output {
                            code: o.status.code(),
                            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
                        },
                        Err(e) => natlabb::exec::Output {
                            code: None,
                            stdout: String::new(),
                            stderr: e.to_string(),
                        },
                    }
                };
                let d = natlabb::discover::discover(&run)?;
                for n in &d.notes {
                    eprintln!("Obs: {n}");
                }
                let json = d.topo.to_json()?;
                match out {
                    Some(path) => d
                        .topo
                        .save(&path)
                        .with_context(|| format!("kunde inte skriva {}", path.display()))?,
                    None => println!("{json}"),
                }
                Ok(())
            }
            Command::Mcp => natlabb::mcp::run(),
            Command::Helper => natlabb::helper::run_helper(),
        }
    }

    fn options() -> PlanOptions {
        PlanOptions::detect(std::env::var("SUDO_UID").ok().and_then(|s| s.parse().ok()))
    }

    fn print_problems(t: &Topology, problems: &[Problem]) {
        for p in problems {
            let level = if p.severity == Severity::Error {
                "FEL"
            } else {
                "VARNING"
            };
            let mut what = String::new();
            if let Some(n) = p.node.and_then(|id| t.node(id)) {
                what = format!(" [{}]", n.name);
            }
            if let Some(l) = p.link.and_then(|id| t.link(id)) {
                let name = |id| t.node(id).map(|n| n.name.as_str()).unwrap_or("?");
                what.push_str(&format!(" [länk {} - {}]", name(l.a.node), name(l.b.node)));
            }
            println!("{level}{what}: {}", p.message);
        }
    }

    /// Kör kommandona direkt som den här processen (som är root).
    fn run_plan(p: &Plan, stop_on_error: bool) -> anyhow::Result<()> {
        for cmd in p.cmds() {
            println!("$ {}", plan::cmd_line(&cmd.argv));
            let Some((prog, args)) = cmd.argv.split_first() else {
                continue;
            };
            let res = std::process::Command::new(prog).args(args).output();
            let ok = match res {
                Ok(o) => {
                    print!(
                        "{}{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    );
                    o.status.success()
                }
                Err(e) => {
                    println!("{prog}: {e}");
                    false
                }
            };
            if !ok && !cmd.ignore_error && stop_on_error {
                bail!("kommandot misslyckades: {}", plan::cmd_line(&cmd.argv));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use natlabb::azure::AzVm;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("natlabb").chain(args.iter().copied()))
    }

    #[test]
    fn azure_args() {
        assert!(matches!(
            parse(&["azure", "status"]).unwrap().cmd,
            Some(Command::Azure {
                cmd: AzureCmd::Status
            })
        ));
        assert!(matches!(
            parse(&["azure", "login"]).unwrap().cmd,
            Some(Command::Azure { cmd: AzureCmd::Login })
        ));
        match parse(&["azure", "list", "--subscription", "s1"]).unwrap().cmd {
            Some(Command::Azure {
                cmd: AzureCmd::List { subscription },
            }) => assert_eq!(subscription.as_deref(), Some("s1")),
            _ => panic!(),
        }
        match parse(&["azure", "connect", "lab.json", "az1"]).unwrap().cmd {
            Some(Command::Azure {
                cmd: AzureCmd::Connect { file, device },
            }) => {
                assert_eq!((file, device.as_str()), (PathBuf::from("lab.json"), "az1"))
            }
            _ => panic!(),
        }
        assert!(parse(&["azure", "connect", "lab.json"]).is_err());
        assert!(parse(&["azure", "disconnect", "lab.json", "az1"]).is_ok());
        assert!(parse(&["mcp"]).is_ok());
    }

    #[test]
    fn vm_table_aligns() {
        let vm = |name: &str, os: &str, state: &str, ip: &str| AzVm {
            name: name.into(),
            resource_group: "rg1".into(),
            location: "westeurope".into(),
            size: "Standard_B1s".into(),
            os_type: os.into(),
            power_state: state.into(),
            public_ip: ip.into(),
            private_ip: "10.0.0.4".into(),
        };
        let out = natlabb_cli::vm_table(&[
            vm("web1", "Linux", "VM running", "1.2.3.4"),
            vm("win", "Windows", "VM running", ""),
        ]);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("NAMN") && lines[0].contains("PROBLEM"));
        assert!(lines[1].contains("web1") && lines[1].contains("1.2.3.4"));
        // Kolumnerna börjar på samma plats på varje rad.
        let col = lines[0].find("RESURSGRUPP").unwrap();
        assert_eq!(lines[1].find("rg1"), Some(col));
        assert_eq!(lines[2].find("rg1"), Some(col));
    }
}

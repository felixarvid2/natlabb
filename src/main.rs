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
    use super::Command;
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

    pub fn run(c: Command) -> anyhow::Result<()> {
        match c {
            Command::Update { check } => update(check),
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

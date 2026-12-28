//! `natlabb netbox`: testa, hämta och lämna. Torrkörning är standard; `--utfor`
//! skriver. Token tas aldrig som argument: den läses ur den sparade filen, ur
//! en fil (`--token-fil`) eller ur stdin (`--token-stdin`).

use std::io::Read;
use std::path::PathBuf;

use anyhow::{Context, anyhow, bail};
use clap::{Args, Subcommand};

use super::lamna::{self, Options};
use super::read::{self, Scope};
use super::{Base, Client, Settings, Store, fetch_preview, hamta, token_file};
use crate::i18n::{trf, trl};
use crate::model::Topology;

#[derive(Args, Debug, Default)]
pub struct Login {
    /// NetBox adress, t.ex. https://netbox.exempel.se. Utan: den sparade.
    #[arg(long)]
    pub url: Option<String>,
    /// Läs token ur den här filen.
    #[arg(long = "token-fil", value_name = "FIL", conflicts_with = "token_stdin")]
    pub token_file: Option<PathBuf>,
    /// Läs token från stdin.
    #[arg(long = "token-stdin")]
    pub token_stdin: bool,
    /// Tillåt http://. Token går då i klartext över nätet.
    #[arg(long = "okrypterat")]
    pub plain: bool,
}

#[derive(Subcommand, Debug)]
pub enum NetboxCmd {
    /// Testa anslutningen.
    Testa {
        #[command(flatten)]
        login: Login,
        /// Spara adressen och token (0600, aldrig i labbfilen).
        #[arg(long = "spara")]
        save: bool,
    },
    /// Hämta adressplanen för en site eller ett prefix. Utan `--ut` och `--fil`
    /// visas bara vad som finns.
    Hamta {
        #[command(flatten)]
        login: Login,
        #[arg(long, conflicts_with = "prefix")]
        site: Option<String>,
        #[arg(long)]
        prefix: Option<String>,
        /// Rita en ny labbfil (skriver inte över; kräver `--utfor`).
        #[arg(long = "ut", short = 'o', value_name = "UTFIL", conflicts_with = "file")]
        out: Option<PathBuf>,
        /// Uppdatera adresserna på enheter med samma namn i labbfilen (kräver `--utfor`).
        #[arg(long = "fil", value_name = "LABB")]
        file: Option<PathBuf>,
        /// Skriv filen. Utan visas bara vad som skulle hända.
        #[arg(long = "utfor")]
        write: bool,
    },
    /// Lämna labbets prefix, VLAN och adresser till NetBox.
    Lamna {
        #[command(flatten)]
        login: Login,
        file: PathBuf,
        /// Siten som prefix, VLAN och enheter hör till.
        #[arg(long)]
        site: Option<String>,
        /// Enhetsroll för nya enheter (med `--typ` och `--site`).
        #[arg(long = "roll")]
        role: Option<String>,
        /// Enhetstyp för nya enheter (med `--roll` och `--site`).
        #[arg(long = "typ")]
        device_type: Option<String>,
        /// Skriv till NetBox. Utan görs bara en torrkörning.
        #[arg(long = "utfor")]
        write: bool,
    },
    /// Ta bort den sparade token för adressen.
    Glom {
        /// Utan: den sparade adressen.
        #[arg(long)]
        url: Option<String>,
    },
}

fn say(line: &str) {
    println!("{}", trl(line));
}

fn url_of(url: Option<&String>, saved: &Settings) -> anyhow::Result<String> {
    url.cloned()
        .or_else(|| Some(saved.url.clone()).filter(|u| !u.is_empty()))
        .context("Ange NetBox adress med --url.")
}

fn typed_token(login: &Login) -> anyhow::Result<Option<String>> {
    if let Some(path) = &login.token_file {
        return Ok(Some(token_file(path).map_err(anyhow::Error::msg)?));
    }
    if login.token_stdin {
        let mut text = String::new();
        std::io::stdin().lock().take(4096).read_to_string(&mut text)?;
        return Ok(Some(text.trim().to_string()));
    }
    Ok(None)
}

/// Ansluter; ger också den angivna token och om `http://` är valt. Valet som
/// sparats gäller bara den sparade adressen.
fn connect(store: &Store, login: &Login) -> anyhow::Result<(Client, Option<String>, bool)> {
    let saved = store.load();
    let url = url_of(login.url.as_ref(), &saved)?;
    let same = Base::parse(&url).is_ok_and(|b| b.canonical() == saved.url);
    let plain = login.plain || (saved.allow_http && same);
    let token = typed_token(login)?;
    let client = store
        .connect(&url, token.as_deref(), plain)
        .map_err(|e| anyhow!("{e}"))?;
    Ok((client, token, plain))
}

pub fn run(cmd: NetboxCmd) -> anyhow::Result<()> {
    run_with(cmd, &Store::default())
}

pub fn run_with(cmd: NetboxCmd, store: &Store) -> anyhow::Result<()> {
    let msg = anyhow::Error::msg::<String>;
    match cmd {
        NetboxCmd::Testa { login, save } => {
            let (client, token, plain) = connect(store, &login)?;
            say(&format!("Anslutningen fungerar: NetBox {}.", client.version()));
            if save {
                store
                    .save(&Settings {
                        url: client.base().canonical(),
                        allow_http: plain,
                    })
                    .map_err(msg)?;
                if let Some(t) = token {
                    store.save_token(client.base(), &t).map_err(msg)?;
                }
                say("Adressen och token är sparade (bara läsbara för dig).");
            }
        }
        NetboxCmd::Glom { url } => {
            let url = url_of(url.as_ref(), &store.load())?;
            let base = Base::parse(&url).map_err(msg)?;
            store.remove_token(&base).map_err(msg)?;
            say("Den sparade token är borttagen.");
        }
        NetboxCmd::Hamta {
            login,
            site,
            prefix,
            out,
            file,
            write,
        } => {
            let scope = Scope::new(site.as_deref(), prefix.as_deref()).map_err(msg)?;
            if write && out.is_none() && file.is_none() {
                bail!("--utfor behöver --ut UTFIL eller --fil LABB.");
            }
            let (client, ..) = connect(store, &login)?;
            if let Some(out) = out {
                let made = hamta::drawing(&read::fetch(&client, &scope).map_err(msg)?)?;
                for line in made.report.lines() {
                    say(&line);
                }
                if write {
                    create_new(&out, &made.topo)?;
                    println!("{}", trf(format!("Ritningen sparades i {}.", out.display())));
                } else {
                    say("Torrkörning: inget skrevs. Lägg till --utfor.");
                }
            } else if let Some(file) = file {
                let mut t = Topology::load(&file)?;
                let f = read::fetch(&client, &scope).map_err(msg)?;
                let (changes, notes) = hamta::changes(&t, &f);
                for c in &changes {
                    say(&c.line());
                }
                for n in &notes {
                    say(&format!("Obs: {n}"));
                }
                if changes.is_empty() {
                    say("Inga adresser skiljer sig på enheter med samma namn.");
                } else if write {
                    let n = hamta::apply(&mut t, &changes);
                    t.save(&file)?;
                    println!("{}", trf(format!("Ändrade {n} adresser i {}.", file.display())));
                } else {
                    say("Torrkörning: inget skrevs. Lägg till --utfor.");
                }
            } else {
                for line in fetch_preview(&client, &Topology::default(), &scope).map_err(msg)? {
                    say(&line);
                }
            }
        }
        NetboxCmd::Lamna {
            login,
            file,
            site,
            role,
            device_type,
            write,
        } => {
            let t = Topology::load(&file)?;
            let options = Options {
                site: site.unwrap_or_default(),
                role: role.unwrap_or_default(),
                device_type: device_type.unwrap_or_default(),
            };
            let (client, ..) = connect(store, &login)?;
            let plan = lamna::plan(&client, &t, &options).map_err(msg)?;
            for line in plan.lines() {
                say(&line);
            }
            if !write {
                say("Torrkörning: inget skrevs. Lägg till --utfor.");
            } else if plan.writes() {
                let done = lamna::execute(&client, &plan).map_err(msg)?;
                say(&format!("Skrivet till NetBox: {} ändringar.", done.len()));
            } else {
                say("Det finns ingenting att skriva.");
            }
        }
    }
    Ok(())
}

/// Skriver en ny fil; en befintlig skrivs aldrig över.
fn create_new(path: &std::path::Path, t: &Topology) -> anyhow::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("kunde inte skapa {}", path.display()))?;
    f.write_all(t.to_json()?.as_bytes())?;
    Ok(())
}

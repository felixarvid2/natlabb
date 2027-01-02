use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "natlabb", version, about = "Bygg riktiga virtuella nät i Linux")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Command>,
    /// Topologi att öppna i det grafiska programmet.
    file: Option<PathBuf>,
    /// Läs lösenordet till en skyddad labbfil ur FIL (- = stdin, första raden).
    #[arg(long, global = true, value_name = "FIL")]
    losenordsfil: Option<PathBuf>,
}

#[derive(Subcommand, Debug)]
enum AdressplanCmd {
    /// Kalkylator: visa nätadress, broadcast, mask m.m. och dela nätet i delar.
    Rakna {
        /// Nätet, t.ex. 10.0.0.0/22.
        net: String,
        /// Dela i så många delar.
        #[arg(long = "dela", value_name = "N")]
        parts: Option<u32>,
    },
}

/// Egna typer i en låda håller nere stacken när kommandoraden tolkas.
#[derive(clap::Args, Debug)]
struct AdressplanArgs {
    #[command(subcommand)]
    cmd: Option<AdressplanCmd>,
    /// Labbfilen.
    file: Option<PathBuf>,
    /// Nätet att dela upp (kan anges flera gånger). Ett IPv6-block ger ett /64 per nät.
    #[arg(long = "nat", value_name = "NÄT")]
    nets: Vec<String>,
    /// Gatewayen sist i varje nät i stället för först.
    #[arg(long = "gateway-sist")]
    gateway_last: bool,
    /// /31 på länkarna mellan routrar i stället för /30.
    #[arg(long = "lank31")]
    link31: bool,
    /// Lägg en routers nät intill varandra så att de går att slå ihop.
    #[arg(long = "gruppera")]
    group: bool,
    /// Lämna ett lika stort ledigt nät efter varje.
    #[arg(long = "reserv")]
    gap: bool,
    /// Segment som ska behålla sina adresser (namnet i förslaget).
    #[arg(long = "las", value_name = "NAMN")]
    locked: Vec<String>,
    /// Segment som är låsta från början (publika, överlappande) men ska få nya adresser.
    #[arg(long = "las-upp", value_name = "NAMN")]
    unlocked: Vec<String>,
    /// Skriv resultatet som JSON.
    #[arg(long)]
    json: bool,
    /// Skriv planen som CSV hit (skriver inte över).
    #[arg(long = "csv", value_name = "UTFIL")]
    csv: Option<PathBuf>,
    /// Skriv en labbrapport med de nya adresserna hit (skriver inte över).
    #[arg(long = "rapport", value_name = "UTFIL")]
    report: Option<PathBuf>,
    /// Lägg in adresserna och skriv ritningen till --ut.
    #[arg(long = "anvand", requires = "out")]
    apply: bool,
    /// Filen den ändrade ritningen skrivs till (skriver inte över).
    #[arg(long = "ut", short = 'o', value_name = "UTFIL")]
    out: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
struct WhatIfArgs {
    file: PathBuf,
    /// Det som försvinner (kan anges flera gånger).
    #[arg(long = "utan", value_name = "NAMN", required_unless_present = "weak")]
    without: Vec<String>,
    /// Lista de enda felpunkterna.
    #[arg(long = "svaga-punkter")]
    weak: bool,
    /// Skriv resultatet som JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand)]
enum SamtidCmd {
    /// Deltagarna i den delade ritningen och deras roller.
    Lista,
}

#[derive(Subcommand)]
enum Command {
    /// Skydda labbfilen med ett lösenord (eller byt det): hela labbet krypteras.
    Skydda {
        file: PathBuf,
        /// Skriv till en ny fil i stället för att ändra FIL.
        #[arg(long = "ut", short = 'o', value_name = "UTFIL")]
        out: Option<PathBuf>,
        /// Det nya lösenordet ur en fil (- = stdin). Utan: frågas det två gånger.
        #[arg(long = "nytt-losenordsfil", value_name = "FIL")]
        new_password_file: Option<PathBuf>,
    },
    /// Ta bort skyddet: filen blir klartext igen.
    #[command(name = "oppna-skydd")]
    OppnaSkydd {
        file: PathBuf,
        /// Skriv till en ny fil i stället för att ändra FIL.
        #[arg(long = "ut", short = 'o', value_name = "UTFIL")]
        out: Option<PathBuf>,
    },
    /// Spara en kopia där alla lösenord och nycklar är tomma.
    #[command(name = "utan-hemligheter")]
    UtanHemligheter {
        file: PathBuf,
        /// Filen för kopian (skriver inte över).
        #[arg(long = "ut", short = 'o', value_name = "UTFIL")]
        out: PathBuf,
    },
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
    /// Visa vad ett bygge (eller en uppdatering) skulle göra, utan att köra något: det som
    /// skapas, ändras och tas bort, risker och kommandona.
    Plan {
        file: PathBuf,
        /// Det som redan är byggt (en tidigare version av topologin): visa uppdateringen därifrån.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Läs också av datorn (kräver root): namn som redan finns och vad Nätlabb äger.
        #[arg(long)]
        live: bool,
        /// Visa inte kommandona.
        #[arg(long)]
        no_commands: bool,
    },
    /// Bygg topologin på riktigt (kräver root). Misslyckas ett kommando ångras det som byggts.
    Apply {
        file: PathBuf,
        /// Visa bara vad som skulle köras (kräver inte root).
        #[arg(long)]
        dry_run: bool,
        /// Låt det som byggts ligga kvar om något misslyckas (fortsätt sedan med --resume).
        #[arg(long)]
        keep_on_error: bool,
        /// Försök igen från kommandot som misslyckades i förra körningen (efter --keep-on-error).
        #[arg(long)]
        resume: bool,
        /// Uppdatera ett byggt nät i stället för att bygga från noll: FIL är det nya, detta det som är byggt.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Bekräfta utan att fråga (annars frågar CLI:t före riskfyllda eller borttagande ändringar).
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Riv topologin (kräver root). Rör bara det Nätlabb själv skapat (märkt med `natlabb`).
    Teardown {
        file: PathBuf,
        /// Riv också det som saknar märke, t.ex. labb byggda av Nätlabb 0.4.0.
        #[arg(long)]
        force: bool,
        /// Visa bara vad som skulle rivas och vad som lämnas kvar.
        #[arg(long)]
        dry_run: bool,
    },
    /// Delad ritning: koppla stdin och stdout till den ritning som delas här.
    /// Körs av gästen genom ssh, och går att låsa en nyckel till med
    /// `command="natlabb samtid-bro",restrict` i authorized_keys.
    #[command(name = "samtid-bro")]
    SamtidBro,
    /// Delad ritning: `natlabb samtid lista` visar vilka som är med.
    Samtid {
        #[command(subcommand)]
        cmd: SamtidCmd,
    },
    /// Datorerna i ett labb på flera datorer.
    Machines {
        #[command(subcommand)]
        cmd: MachinesCmd,
    },
    /// Visa journalen över de senaste körningarna för topologin (byggen, uppdateringar, nedrivningar).
    Journal {
        file: PathBuf,
        /// Så många körningar (nyast först).
        #[arg(short = 'n', long, default_value_t = 5)]
        last: usize,
        /// Visa alla kommandon i den senaste körningen.
        #[arg(long)]
        details: bool,
    },
    /// Skriv en labbrapport som fristående HTML (utskriftsvänlig; lösenord och nycklar tas inte med).
    Report {
        file: PathBuf,
        /// Skriv rapporten hit. Utan: bredvid FIL med ändelsen .html.
        #[arg(long = "ut", short = 'o', value_name = "UTFIL")]
        out: Option<PathBuf>,
        /// Ta med händelserna i inspelningen med det här namnet.
        #[arg(long = "inspelning", value_name = "NAMN")]
        recording: Option<String>,
        /// Ta med en tabell över näten (adressplanen).
        #[arg(long = "adressplan")]
        nets: bool,
        /// Ta med de enda felpunkterna.
        #[arg(long = "svaga-punkter")]
        weak: bool,
    },
    /// Lista och visa inspelningar av det byggda nätet.
    Inspelning {
        #[command(subcommand)]
        cmd: RecordingCmd,
    },
    /// Spela in ett byggt nät i några sekunder. Kräver root.
    #[command(name = "spela-in")]
    Record {
        file: PathBuf,
        /// Hur länge.
        #[arg(long = "sekunder", value_name = "N")]
        seconds: u64,
    },
    /// Läser ett byggt Kubernetes-kluster, t.ex. `natlabb kubectl FIL k3s -- get pods -A`.
    /// Bara läsande kommandon; ändra klustret i serverns konsol. Kräver root.
    Kubectl {
        /// Labbfilen.
        file: PathBuf,
        /// Klustrets namn (oftast `k3s`).
        cluster: String,
        /// Argumenten till kubectl, efter `--`.
        #[arg(last = true, required = true)]
        args: Vec<String>,
    },
    /// Provar på riktigt om en app i ett byggt Kubernetes-kluster når en annan,
    /// och säger vad ritningen säger. Kräver root.
    K8sProva {
        /// Labbfilen.
        file: PathBuf,
        /// Klustrets namn (oftast `k3s`).
        cluster: String,
        /// Appen försöket görs från (avbilden behöver wget).
        from: String,
        /// Appen försöket går till.
        to: String,
    },
    /// Filer och brev som filservrar och e-postservrar har sparat (kräver root).
    Data {
        #[command(subcommand)]
        cmd: DataCmd,
    },
    /// Ögonblicksbilder: spara ritningen och nätets läge och jämför senare.
    Snapshot {
        #[command(subcommand)]
        cmd: SnapshotCmd,
    },
    /// Skriv ritningen för containerlab eller Ansible (lösenord tas inte med).
    Export {
        #[command(subcommand)]
        cmd: ExportCmd,
    },
    /// Gör en ritning av en fil från ett annat verktyg (containerlab, GNS3, EVE-NG),
    /// eller av inställningar från Cisco, Junos och RouterOS. Lösenord och nycklar tas
    /// aldrig med.
    #[command(args_conflicts_with_subcommands = true)]
    Import {
        #[command(subcommand)]
        cmd: Option<ImportCmd>,
        /// Filer eller mappar med inställningar, eller projekt (.gns3, .gns3project,
        /// .unl eller zip från EVE-NG).
        files: Vec<PathBuf>,
        /// Format för filerna. Utan (`auto`) känns varje fils format igen.
        #[arg(long = "fran", value_name = "FORMAT", default_value = "auto",
              value_parser = ["auto", "cisco", "junos", "routeros"])]
        from: String,
        /// Skriv ritningen hit (skriver inte över). Utan: till stdout.
        #[arg(long = "ut", short = 'o', value_name = "UTFIL")]
        out: Option<PathBuf>,
    },
    /// Gör en ritning av Ciscos `show running-config` (IOS och IOS-XE).
    /// Lösenord och nycklar tas aldrig med. Inget byggs.
    ImportCisco {
        /// Filer eller mappar, även med `show cdp neighbors detail`.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Skriv ritningen hit (skriver inte över). Utan: till stdout.
        #[arg(long = "ut", short = 'o', value_name = "UTFIL")]
        out: Option<PathBuf>,
    },
    /// Adressplaneraren: dela upp ett nät efter antal enheter i ritningens nät och visa
    /// förslaget, t.ex. `natlabb adressplan FIL --nat 10.10.0.0/16`. Ingen ändring utan --anvand.
    #[command(args_conflicts_with_subcommands = true)]
    Adressplan(Box<AdressplanArgs>),
    /// Vad slutar fungera om en kabel, enhet eller ett gränssnitt försvinner? Räknas i
    /// ritningen, inget byggs. T.ex. `--utan r1`, `--utan "r1 eth0"` eller `--utan sw1-sw2`.
    #[command(name = "vad-hander-om")]
    WhatIf(Box<WhatIfArgs>),
    /// NetBox: hämta adressplanen till ritningen och lämna labbets dit.
    Netbox {
        #[command(subcommand)]
        cmd: natlabb::netbox::cli::NetboxCmd,
    },
    /// Egna uppdrag och prov (.natuppdrag): visa, börja och rätta.
    Uppdrag {
        #[command(subcommand)]
        cmd: UppdragCmd,
    },
    /// Klassrumsläget: rätta en mapp med inlämningar och gör elevfiler.
    Klassrum {
        #[command(subcommand)]
        cmd: KlassrumCmd,
    },
    /// Slumpa ett felsökningsuppdrag och skriv det som en uppdragsfil.
    Ovning {
        /// latt, medel eller svar.
        #[arg(long = "svarighet", default_value = "latt")]
        level: String,
        /// Fröet: samma frö och svårighet ger samma uppdrag. Utan: slumpas.
        #[arg(long = "fro")]
        seed: Option<u64>,
        /// Bygg på den här mallen (se natlabb template) i stället för en som fröet väljer.
        #[arg(long = "mall")]
        template: Option<String>,
        /// Skriv uppdraget hit (skriver inte över).
        #[arg(long = "ut", short = 'o', value_name = "UTFIL")]
        out: PathBuf,
    },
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
    /// Visa routingtabellen för enheten DEVICE: den verkliga om nätet är byggt (kräver root), annars den som ritningen ger.
    Routes { file: PathBuf, device: String },
    /// Visa MAC-adresstabellen för switchen SWITCH i det byggda nätet (kräver root).
    Mac { file: PathBuf, switch: String },
    /// Återställ en port security-port i det byggda nätet (kräver root): tömmer de
    /// inlärda adresserna, nollställer överträdelserna och slår på porten igen.
    PortReset {
        file: PathBuf,
        /// Switchen som porten sitter i.
        switch: String,
        /// Porten på switchen, t.ex. v-pc1.
        iface: String,
    },
    /// Följ ett paket från enheten FROM till enheten eller adressen TO och visa var det stannar och varför.
    Trace {
        file: PathBuf,
        from: String,
        to: String,
        /// Jämför också med det byggda nätet (kräver root).
        #[arg(long)]
        live: bool,
    },
    /// Visa en IPsec-gateways certifikat i det byggda nätet, och spara labbets CA-certifikat (kräver root).
    IpsecCa {
        file: PathBuf,
        /// IPsec-gatewayn.
        device: String,
        /// Skriv CA-certifikatet (offentligt) till filen.
        #[arg(long = "ut", value_name = "FIL")]
        out: Option<PathBuf>,
    },
    /// Visa byte och tappade paket per QoS-klass i det byggda nätet (kräver root).
    Qos { file: PathBuf },
    /// Mät hastigheten mellan två enheter i det byggda nätet med iperf3 (kräver root).
    Speedtest {
        file: PathBuf,
        /// Enheten som mäter.
        #[arg(long = "fran", value_name = "ENHET")]
        from: String,
        /// Enheten som tar emot.
        #[arg(long = "till", value_name = "ENHET")]
        to: String,
        /// UDP i stället för TCP.
        #[arg(long)]
        udp: bool,
        /// Åt vilket håll datat skickas: fram, bak eller bada.
        #[arg(long = "riktning", default_value = "fram", value_parser = ["fram", "bak", "bada"])]
        direction: String,
        /// Parallella strömmar (1-16).
        #[arg(long = "strommar", default_value_t = 1)]
        streams: u32,
        /// Sekunder per riktning (3-60).
        #[arg(long = "tid", default_value_t = 10)]
        seconds: u32,
        /// Målhastighet för UDP i Mbit/s, sammanlagt.
        #[arg(long, default_value_t = 10.0)]
        mbit: f64,
        /// Skriv resultatet som JSON.
        #[arg(long)]
        json: bool,
    },
    /// Leta fel i hela nätet och föreslå åtgärder (ändrar ingenting).
    Troubleshoot {
        file: PathBuf,
        /// Jämför också med det byggda nätet (kräver root).
        #[arg(long)]
        live: bool,
    },
    /// Koppla Azure-VM:ar till nätet (kräver az; kör som vanlig användare).
    Azure {
        #[command(subcommand)]
        cmd: AzureCmd,
    },
    /// Koppla EC2-instanser i AWS till nätet (kräver aws; kör som vanlig användare).
    Aws {
        #[command(subcommand)]
        cmd: AwsCmd,
    },
    /// Feltest i det byggda nätet (kräver root): inför ett fel, mät avbrottet och återställ.
    ///
    ///   natlabb faulttest LAB.json --fel "kabel sw1:eth1" --mellan pc1,pc2
    ///
    /// Fel: `kabel ENHET:PORT`, `kabel A-B`, `switch NAMN`, `router NAMN` eller
    /// `tjanst ENHET:TJÄNST` (vrrp, hsrp, ospfd, bgpd, nginx ...). keepalived kraschar
    /// (SIGKILL) om inte `stoppa ENHET:vrrp` anges; `krascha ENHET:ospfd` kraschar
    /// en routingdemon. Felet återställs efter feltiden, även om kommandot avbryts.
    #[command(verbatim_doc_comment)]
    Faulttest {
        file: PathBuf,
        /// Felet (kan anges flera gånger). Utan `--fel` listas felen som finns.
        #[arg(long)]
        fel: Vec<String>,
        /// Enheterna som ska nå varandra, t.ex. pc1,pc2 (kan anges flera gånger).
        #[arg(long)]
        mellan: Vec<String>,
        /// Prova också en tjänst, t.ex. srv:nginx (kan anges flera gånger). Stoppade tjänster
        /// provas alltid.
        #[arg(long)]
        tjanst: Vec<String>,
        /// Så många sekunder felet är kvar.
        #[arg(long, default_value_t = natlabb::faulttest::DEFAULT_SECS)]
        sekunder: u32,
        /// Skriv resultatet som JSON.
        #[arg(long)]
        json: bool,
        /// Spara resultatet med det här namnet (bredvid FIL) och jämför med förra.
        #[arg(long)]
        spara: Option<String>,
        /// Med --spara: ta med körningen i labbrapporten.
        #[arg(long, requires = "spara")]
        rapport: bool,
    },
    /// Docker- och Podman-containrar som kan vara enheter i labbet.
    Container {
        #[command(subcommand)]
        cmd: ContainerCmd,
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
    /// AI-assistenten från kommandoraden.
    ///
    ///   natlabb ai --check ["FRÅGA"]   prova den valda motorn
    ///   natlabb ai FIL "FRÅGA"         låt AI:n arbeta på ritningen i FIL
    ///   natlabb ai key TJÄNST          spara en API-nyckel (visas inte)
    #[command(verbatim_doc_comment)]
    Ai {
        /// FIL "FRÅGA", key TJÄNST, eller med --check en fråga.
        args: Vec<String>,
        /// Prova anslutningen; inget får ändras och inga verktyg godkänns.
        #[arg(long)]
        check: bool,
        /// Spara ändringarna utan att fråga.
        #[arg(long, short = 'y')]
        yes: bool,
        /// system, lokal, egen eller en tjänst (t.ex. openrouter).
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        model: Option<String>,
        /// Med key: ta bort nyckeln.
        #[arg(long)]
        remove: bool,
        /// Ledtrådar och rättning i stället för svar: FIL ["FRÅGA"]. Ändrar inget.
        #[arg(long, conflicts_with_all = ["check", "yes", "remove"])]
        handledare: bool,
        /// Med --handledare: lektionen i Academy som rättas, t.ex. bygg-1.
        #[arg(long, requires = "handledare")]
        lektion: Option<String>,
    },
    /// Kommandorad (IOS-lik) mot en router eller switch i FIL.
    ///
    /// På en terminal fungerar Tab, ? och pil upp; annars läses kommandona
    /// från stdin. show läser det byggda nätet (kräver sudo), configure
    /// ändrar ritningen, och filen sparas vid write memory.
    #[command(verbatim_doc_comment)]
    Kommandorad {
        file: PathBuf,
        device: String,
        /// Bara läsning: configure och write nekas.
        #[arg(long = "lasning")]
        read_only: bool,
        /// Bygg ändringen i det byggda nätet vid write memory (kräver root).
        #[arg(long = "bygg", conflicts_with = "read_only")]
        build: bool,
        /// Med --bygg: godkänn riskfyllda och borttagande ändringar utan att fråga.
        #[arg(long, requires = "build")]
        yes: bool,
    },
    /// Intern: hjälpprocessen som kör kommandon som root.
    #[command(hide = true)]
    Helper,
    /// Intern: RSTP-tjänsten för en Linuxbrygga.
    #[command(hide = true)]
    Rstpd {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: EIGRP-tjänsten för en router.
    #[command(hide = true, name = "eigrp-vakt")]
    EigrpVakt {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: HSRP-tjänsten för en router.
    #[command(hide = true, name = "hsrp-vakt")]
    HsrpVakt {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: vakten för nätåtkomst efter användare på en switch.
    #[command(hide = true, name = "nac-vakt")]
    NacVakt {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: flödesinsamlaren (NetFlow, IPFIX, sFlow) i en nods namnrymd.
    #[command(hide = true, name = "siem-samlare")]
    SiemSamlare { args: Vec<String> },
    #[command(hide = true, name = "siem-kalla")]
    SiemKalla { args: Vec<String> },
    #[command(hide = true, name = "siem-switch")]
    SiemSwitch { args: Vec<String> },
    #[command(hide = true, name = "flode-insamlare")]
    FlodeInsamlare {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: skickar flöden från en nods eller switchs gränssnitt.
    #[command(hide = true, name = "flode-export")]
    FlodeExport {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: lämnar Open vSwitchs sFlow vidare till insamlaren.
    #[command(hide = true, name = "flode-rela")]
    FlodeRela {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: startar och stoppar `lldpd` och läser grannarna.
    #[command(hide = true)]
    Lldp {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: skickar ett märkt UDP-datagram åt labbtesterna.
    #[command(hide = true)]
    UdpProv {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: tjänsten för DHCP snooping och ARP-inspektion.
    #[command(hide = true)]
    Snoopd {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: sänder eller tar emot en multicastström (se `natlabb multicast`).
    #[command(hide = true)]
    Mcast {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: kör en VM med ett nätverkssystem och äger serieporten.
    #[command(hide = true, name = "vmsys-kor")]
    VmsysKor {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Sänd en multicastström i det byggda nätet och räkna vad mottagarna får (kräver root).
    Multicast {
        file: PathBuf,
        /// Enheten som sänder.
        #[arg(long = "fran", value_name = "ENHET")]
        from: String,
        /// Enheterna som tar emot, med komma emellan.
        #[arg(long = "till", value_name = "ENHET", value_delimiter = ',', required = true)]
        to: Vec<String>,
        /// Gruppen (239/8, 232/8 eller 224.0.1.x).
        #[arg(long = "grupp", default_value = natlabb::stream::DEFAULT_GROUP)]
        group: String,
        /// Paket per sekund (1-1000).
        #[arg(long = "takt", default_value_t = 50)]
        pps: u32,
        /// Sekunder (1-60).
        #[arg(long = "tid", default_value_t = 10)]
        seconds: u32,
        #[arg(long)]
        json: bool,
    },
    /// Trafikgeneratorn: webb, samtal, video, nedladdningar, DNS och säkerhetskopiering
    /// samtidigt mellan enheterna i det byggda nätet, med takt, svarstid, förlust,
    /// jitter och samtalskvalitet per ström (kräver root).
    Trafik {
        file: PathBuf,
        /// kontor, skola, hemma eller eget (filens strömmar). Utan: det som sparats i filen,
        /// annars kontor.
        #[arg(long = "profil", value_parser = ["kontor", "skola", "hemma", "eget"])]
        profile: Option<String>,
        /// lag, normal eller hog.
        #[arg(long = "intensitet", value_parser = ["lag", "normal", "hog"])]
        intensity: Option<String>,
        /// Sekunder (3-3600).
        #[arg(long = "tid", default_value_t = 30)]
        seconds: u32,
        /// Skriv resultatet som JSON.
        #[arg(long)]
        json: bool,
    },
    /// Flöden i det byggda nätet: topplistor och vem som pratar med vem, ur
    /// flödesinsamlaren (kräver root).
    Flode {
        file: PathBuf,
        /// Senaste minuterna (1-30).
        #[arg(long = "minuter", default_value_t = 5)]
        minutes: u32,
        /// Bara flöden till eller från enheten.
        #[arg(long = "nod")]
        node: Option<String>,
        /// Skriv resultatet som JSON.
        #[arg(long)]
        json: bool,
    },
    /// Ring från en IP-telefon till en annan i det byggda nätet och mät förlust,
    /// jitter, tur och retur och MOS (kräver root).
    Ring {
        file: PathBuf,
        /// Telefonen som ringer (namn eller nummer).
        #[arg(long = "fran")]
        from: String,
        /// Telefonen, ringgruppen eller testnumret (*43 eko, *44 tal) som rings.
        #[arg(long = "till")]
        to: String,
        /// Sekunder (1-60).
        #[arg(long = "tid", default_value_t = 10)]
        seconds: u32,
        /// Skriv resultatet som JSON.
        #[arg(long)]
        json: bool,
    },
    /// Mätvärden ur Prometheus i det byggda nätet (kräver root). Utan --fraga
    /// visas larmen och de färdiga frågorna.
    Matt {
        file: PathBuf,
        /// En fråga i PromQL, t.ex. natlabb_interface_up.
        #[arg(long = "fraga")]
        query: Option<String>,
        /// Tidsserie så många minuter bakåt (1-1440) i stället för värdet nu.
        #[arg(long = "minuter")]
        minutes: Option<u32>,
        /// Skriv resultatet som JSON.
        #[arg(long)]
        json: bool,
    },
    /// IoT: sensorer och styrdon i det byggda nätet, deras värden, eller ett
    /// kommando till ett styrdon (kräver root för kommandon).
    Iot {
        file: PathBuf,
        /// Styrdonet som får kommandot.
        #[arg(long = "till", requires = "command")]
        to: Option<String>,
        /// Kommandot: on, off, lock, unlock, open eller close.
        #[arg(long = "kommando", requires = "to")]
        command: Option<String>,
        /// Skriv resultatet som JSON.
        #[arg(long)]
        json: bool,
    },
    /// Webbrandväggen: händelser och regler i det byggda nätet (kräver root).
    Waf {
        file: PathBuf,
        /// Kör den fasta provlistan mot webbrandväggen.
        #[arg(long = "prova")]
        probe: bool,
        /// Datorn att prova från.
        #[arg(long = "fran", requires = "probe")]
        from: Option<String>,
        /// Skriv resultatet som JSON.
        #[arg(long)]
        json: bool,
    },
    /// Krypterad DNS: valen i ritningen och vem som försökt gå förbi reglerna.
    Kryptdns {
        file: PathBuf,
        /// Läs försöken på routrarna i det byggda nätet (kräver root).
        #[arg(long = "forsok")]
        attempts: bool,
        /// Skriv resultatet som JSON.
        #[arg(long)]
        json: bool,
    },
    #[command(hide = true, name = "waf-logg")]
    WafLogg { args: Vec<String> },
    /// Zero trust: vem får öppna vad genom åtkomstgatewayen, och vad den har
    /// beslutat i det byggda nätet (kräver root).
    Zerotrust {
        file: PathBuf,
        /// Prova en användares åtkomst till ett program.
        #[arg(long = "prova", num_args = 2, value_names = ["ANVANDARE", "PROGRAM"])]
        probe: Vec<String>,
        /// Datorn att prova från, när användaren har flera.
        #[arg(long = "dator", requires = "probe")]
        device: Option<String>,
        /// Skriv resultatet som JSON.
        #[arg(long)]
        json: bool,
    },
    /// Kör labbtesterna. Utgångskod 0: allt godkänt, 1: något underkänt, 2: gick inte att prova.
    Test {
        file: PathBuf,
        /// Prova bara mot ritningen, inte det byggda nätet.
        #[arg(long = "ritning")]
        drawing_only: bool,
        /// Skriv resultatet som JSON.
        #[arg(long)]
        json: bool,
        /// Skriv också resultatet som JUnit-XML.
        #[arg(long, value_name = "UTFIL")]
        junit: Option<PathBuf>,
        /// Kör bara testet med det här numret eller namnet.
        #[arg(long = "bara", value_name = "NAMN")]
        only: Option<String>,
    },
    /// SIEM: händelser och larm i det byggda nätet.
    Siem {
        file: PathBuf,
        /// Visa larmen med händelserna bakom dem.
        #[arg(long = "larm")]
        alarms: bool,
        /// Bara händelser med den här texten.
        #[arg(long = "sok")]
        search: Option<String>,
        /// Bara de senaste minuterna.
        #[arg(long = "minuter", default_value_t = 0)]
        minutes: u32,
        /// Skriv resultatet som JSON.
        #[arg(long)]
        json: bool,
    },
    /// Intern: mätexportören i en nods namnrymd.
    #[command(hide = true, name = "matvarden")]
    Matvarden {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: frågar Prometheus i en namnrymd.
    #[command(hide = true, name = "matvarden-api")]
    MatvardenApi {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: skriver Grafanas datakälla, paneler och lösenord.
    #[command(hide = true, name = "grafana-forbered")]
    GrafanaForbered {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Kör SSH-servern för labbet utan fönster (Ctrl+C avslutar).
    SshServer { file: PathBuf },
    /// Skriv en main.tf (Terraform eller OpenTofu) för enheterna med restconf på.
    Terraform { file: PathBuf, dir: PathBuf },
    /// Reläet för SSH i en enhets namnrymd (startas av planen).
    #[command(hide = true, name = "ssh-aaa")]
    SshAaa { args: Vec<String> },
    #[command(hide = true, name = "tacacs-server")]
    TacacsServer { args: Vec<String> },
    #[command(hide = true, name = "ssh-rela")]
    SshRela {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Intern: vidarekopplar 127.0.0.1 till Grafana i labbet.
    #[command(hide = true, name = "grafana-vidare")]
    GrafanaVidare {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// DHCPv6-PD: delegerade prefix och uppdelningen i det byggda nätet (kräver root).
    Pd {
        file: PathBuf,
        /// Skriv som JSON.
        #[arg(long)]
        json: bool,
    },
    /// SRv6: locatorer, SID och vägar ur ritningen.
    Srv6 {
        file: PathBuf,
        /// Skriv som JSON.
        #[arg(long)]
        json: bool,
    },
    /// SD-WAN: tunnlarnas mätvärden, vald väg per klass och byten.
    Sdwan {
        file: PathBuf,
        /// Skriv som JSON.
        #[arg(long)]
        json: bool,
    },
    /// Intern: SD-WAN-agenten i en routers namnrymd.
    #[command(hide = true, name = "sdwan-agent")]
    SdwanAgent { dir: String },
    /// Intern: trafikgeneratorns mottagare i en enhets namnrymd.
    #[command(hide = true, name = "trafik-svar")]
    TrafikSvar,
    /// Intern: styr en IP-telefon inne i dess namnrymd.
    #[command(hide = true, name = "telefon-agent")]
    TelefonAgent,
    /// Intern: gör talet en IP-telefon skickar.
    #[command(hide = true, name = "telefon-ljud")]
    TelefonLjud { dir: String, number: String },
    /// Gästportalen: inloggade gäster, frånkoppling och besökskoder.
    Gastportal {
        #[command(subcommand)]
        cmd: GastportalCmd,
    },
    /// Intern: IoT-enheternas klient och regelmotor i en namnrymd.
    #[command(hide = true, name = "iot-agent")]
    IotAgent { args: Vec<String> },
    /// Industrinät: styrenheter, värden och zoner (läsning och skrivning kräver sudo).
    Modbus {
        #[command(subcommand)]
        cmd: ModbusCmd,
    },
    /// Intern: styrenheten, panelen och filtret i en namnrymd.
    #[command(hide = true, name = "modbus-agent")]
    ModbusAgent { args: Vec<String> },
    /// Intern: trafikgeneratorns klient i en enhets namnrymd.
    #[command(hide = true, name = "trafik-klient")]
    TrafikKlient,
    /// Intern: skapar eller tar bort ett simulerat radiokort.
    #[command(hide = true, name = "wifi-radio")]
    WifiRadio { args: Vec<String> },
}

#[derive(Subcommand)]
enum GastportalCmd {
    /// Visa de inloggade gästerna i det byggda nätet (kräver sudo).
    Lista {
        file: PathBuf,
        /// Skriv som JSON.
        #[arg(long)]
        json: bool,
    },
    /// Koppla från en gäst (kräver sudo).
    KopplaFran {
        file: PathBuf,
        router: String,
        adress: std::net::Ipv4Addr,
    },
    /// Skapa besökskoder och spara dem i filen. Bygg om efteråt.
    Koder {
        file: PathBuf,
        router: String,
        /// Gränssnittet, när routern har flera portaler.
        #[arg(long = "granssnitt")]
        iface: Option<String>,
        /// Antal koder.
        #[arg(long = "antal", default_value_t = 1)]
        count: usize,
        /// Koderna går bara att använda en gång.
        #[arg(long = "engangs")]
        single: bool,
        /// Sista dagen koderna gäller, ÅÅÅÅ-MM-DD.
        #[arg(long = "giltig-till", default_value = "")]
        until: String,
    },
    /// Intern: portalens program i routerns namnrymd.
    #[command(hide = true)]
    Server { dir: String },
    /// Intern: de inloggade som JSON.
    #[command(hide = true)]
    Visa { dir: String },
    /// Intern: kopplar från en gäst.
    #[command(hide = true)]
    Koppla { dir: String, iface: String, ip: String },
}

#[derive(Subcommand)]
enum ModbusCmd {
    /// Värdena i styrenheterna, hämtade av operatörspanelerna, och loggarna.
    Status {
        file: PathBuf,
        /// Skriv som JSON.
        #[arg(long)]
        json: bool,
    },
    /// Zonerna och vilka flöden mellan dem som ritningen släpper.
    Zoner { file: PathBuf },
    /// Läs register från en enhet i ritningen till en annan.
    Las {
        file: PathBuf,
        /// Enheten som frågar, till exempel kontorsdatorn.
        node: String,
        /// Styrenheten eller Modbusfiltret (namn eller adress i ritningen).
        target: String,
        /// Registrets namn, eller tabell:adress (coil, discrete, holding, input).
        register: String,
        /// Antal register.
        #[arg(long = "antal", default_value_t = 1)]
        count: u16,
        #[arg(long)]
        port: Option<u16>,
    },
    /// Skriv register från en enhet i ritningen till en annan.
    Skriv {
        file: PathBuf,
        /// Enheten som skriver.
        node: String,
        /// Styrenheten eller Modbusfiltret.
        target: String,
        /// Registrets namn, eller tabell:adress.
        register: String,
        #[arg(required = true)]
        values: Vec<u16>,
        #[arg(long)]
        port: Option<u16>,
    },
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

/// Profil och region för `natlabb aws`.
#[derive(clap::Args)]
struct AwsPlace {
    /// Profil i AWS CLI. Utan: den som gäller annars.
    #[arg(long)]
    profile: Option<String>,
    /// Region, t.ex. eu-north-1. Utan: profilens.
    #[arg(long)]
    region: Option<String>,
}

/// Kommandon för EC2-instanser (kräver aws, AWS CLI).
#[derive(Subcommand)]
enum AwsCmd {
    /// Visa om aws finns och vem som är inloggad.
    Status {
        #[command(flatten)]
        place: AwsPlace,
    },
    /// Logga in med AWS IAM Identity Center (aws sso login). Kör som vanlig användare.
    Login {
        #[arg(long)]
        profile: Option<String>,
    },
    /// Lista dina EC2-instanser och om de går att koppla in.
    List {
        #[command(flatten)]
        place: AwsPlace,
    },
    /// Förbered instansen för enheten DEVICE i FIL och spara nycklarna i filen.
    /// Frågar först, eftersom en UDP-port öppnas. Bygg sedan med `sudo natlabb apply FIL`.
    Connect {
        file: PathBuf,
        device: String,
        /// Öppna porten utan att fråga.
        #[arg(long)]
        yes: bool,
    },
    /// Ta bort tunneln för enheten DEVICE i FIL, i AWS och i filen.
    Disconnect { file: PathBuf, device: String },
}

#[derive(Subcommand)]
enum KlassrumCmd {
    /// Rätta alla inlämningar (.natsvar) i MAPP mot lärarfilen UPPDRAG.
    Ratta {
        uppdrag: PathBuf,
        mapp: PathBuf,
        /// Skriv resultatet som JSON.
        #[arg(long, conflicts_with = "csv")]
        json: bool,
        /// Skriv resultatet som CSV.
        #[arg(long)]
        csv: bool,
        /// Skriv också en HTML-rapport hit (skriver inte över).
        #[arg(long)]
        html: Option<PathBuf>,
    },
    /// Skriv elevfilen av lärarfilen UPPDRAG till UT (skriver inte över).
    Elevfil { uppdrag: PathBuf, ut: PathBuf },
}

#[derive(Subcommand)]
enum UppdragCmd {
    /// Visa vad uppdraget går ut på och vad ett bygge av det kör. Ledtrådar visas inte.
    Visa { file: PathBuf },
    /// Skriv uppgiftens startnät som labbfil (skriver inte över).
    Start {
        file: PathBuf,
        out: PathBuf,
        /// Vilken uppgift, från 1.
        #[arg(long = "uppgift", default_value_t = 1)]
        task: usize,
    },
    /// Skriv en inlämning till läraren: en labbfil per uppgift, i ordning.
    LamnaIn {
        file: PathBuf,
        #[arg(required = true)]
        labs: Vec<PathBuf>,
        /// Inlämningsfilen (.natsvar, skriver inte över).
        #[arg(long = "ut")]
        out: PathBuf,
        /// Ditt namn (får utelämnas).
        #[arg(long = "namn", default_value = "")]
        name: String,
        /// Svar på frågorna, i ordning.
        #[arg(long = "svar")]
        answers: Vec<String>,
        /// Ta med resultat från det byggda nätet (kräver root).
        #[arg(long)]
        live: bool,
    },
    /// Rätta labbfilen LAB mot uppgiftens mål.
    Check {
        file: PathBuf,
        lab: PathBuf,
        /// Vilken uppgift, från 1.
        #[arg(long = "uppgift", default_value_t = 1)]
        task: usize,
        /// Pröva också i det byggda nätet (kräver root).
        #[arg(long)]
        live: bool,
    },
}

/// Kommandon för inspelningar. De ligger i `<labbfilen>.inspelning/`.
#[derive(Subcommand)]
enum RecordingCmd {
    /// Lista inspelningarna bredvid labbfilen.
    #[command(name = "lista")]
    List { file: PathBuf },
    /// Visa händelserna i en inspelning (filen som `lista` anger).
    #[command(name = "visa")]
    Show {
        file: PathBuf,
        /// Visa också skillnaden vid den här tiden, i sekunder från början.
        #[arg(long = "tid", value_name = "SEK")]
        time: Option<f64>,
        #[arg(long)]
        json: bool,
    },
}

/// Kommandon för ögonblicksbilder. Bilderna ligger i `<FIL>.ogonblick/`.
#[derive(Subcommand)]
enum SnapshotCmd {
    /// Spara en bild (med sudo tas även det byggda nätets läge med).
    Save { file: PathBuf, name: String },
    /// Lista bilderna.
    List { file: PathBuf },
    /// Jämför bilden A med bilden B, eller med läget nu.
    Diff {
        file: PathBuf,
        a: String,
        b: Option<String>,
    },
    /// Skriv bildens ritning till FIL (den gamla sparas först som en egen bild).
    Restore {
        file: PathBuf,
        name: String,
        /// Bygg också skillnaden mot den ritning som FIL hade (kräver root).
        #[arg(long)]
        apply: bool,
        /// Bekräfta utan att fråga.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Ta bort en bild.
    Delete { file: PathBuf, name: String },
}

#[derive(Subcommand)]
enum ExportCmd {
    /// En containerlab-fil (.clab.yml).
    Clab {
        file: PathBuf,
        /// Skriv hit i stället för till stdout.
        #[arg(long = "ut", short = 'o', value_name = "UTFIL")]
        out: Option<PathBuf>,
    },
    /// Inventory, playbook och exempelfil för hemligheterna.
    Ansible {
        file: PathBuf,
        /// Katalogen att skriva i. Utan: FIL med ändelsen -ansible.
        #[arg(long = "ut", short = 'o', value_name = "KATALOG")]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ImportCmd {
    /// En containerlab-fil. Inget i filen körs.
    Clab {
        file: PathBuf,
        /// Skriv ritningen hit (skriver inte över). Utan: till stdout.
        #[arg(long = "ut", short = 'o', value_name = "UTFIL")]
        out: Option<PathBuf>,
    },
}

/// Kommandon för sparade data.
#[derive(Subcommand)]
enum DataCmd {
    /// Visa vad som är sparat: labb/enhet, data-id, slag och storlek.
    List,
    /// Ta bort sparade filer och brev för en eller flera enheter.
    Clear {
        /// `labb/enhet` eller data-id, som `natlabb data list` visar.
        #[arg(required = true)]
        names: Vec<String>,
        /// Ta bort utan att fråga.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

/// Kommandon för containrar (Docker och Podman).
#[derive(Subcommand)]
enum MachinesCmd {
    /// Visa datorerna och vad som ligger på dem.
    List { file: PathBuf },
    /// Anslut till varje dator med ssh och sudo och kontrollera att versionen är densamma.
    Check { file: PathBuf },
}

#[derive(Subcommand)]
enum ContainerCmd {
    /// Lista containrarna som Docker och Podman har (kräver root, som bygget).
    /// Kolumnen NATLABB visar märket på containrar som Nätlabb skapat.
    List {
        /// Bara den här motorn. Utan: båda.
        #[arg(long, value_parser = ["docker", "podman"])]
        engine: Option<String>,
    },
    /// Visa avbilderna som gränssnittet föreslår.
    Images,
}

fn main() -> std::process::ExitCode {
    natlabb::i18n::set(natlabb::i18n::from_env(natlabb::i18n::saved()));
    let cli = parse_args();
    let password_file = cli.losenordsfil;
    let done = match cli.cmd {
        // Byter själv lösenord och behöver veta vilken fil som gavs.
        Some(Command::Skydda {
            file,
            out,
            new_password_file,
        }) => {
            natlabb::skydd::cli::install_source(password_file.clone());
            natlabb::skydd::cli::protect(
                &file,
                out.as_deref(),
                password_file.as_deref(),
                new_password_file.as_deref(),
            )
        }
        Some(c) => {
            natlabb::skydd::cli::install_source(password_file);
            natlabb_cli::run(c)
        }
        None => run_gui(cli.file),
    };
    match done {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {}", error_text(&e));
            std::process::ExitCode::FAILURE
        }
    }
}

/// Argumenten, med hjälpen på det valda språket.
fn parse_args() -> Cli {
    let mut cmd = Cli::command();
    if natlabb::i18n::english() {
        cmd = translate_help(cmd);
    }
    let matches = cmd.get_matches_mut();
    Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.format(&mut cmd).exit())
}

/// Byter ut hjälptexterna i hela trädet av kommandon mot översättningarna.
fn translate_help(mut c: clap::Command) -> clap::Command {
    let t = |s: &clap::builder::StyledStr| natlabb::i18n::trl(&s.to_string()).into_owned();
    if let Some(s) = c.get_about().map(t) {
        c = c.about(s);
    }
    if let Some(s) = c.get_long_about().map(t) {
        c = c.long_about(s);
    }
    c.mut_args(|mut a| {
        if let Some(s) = a.get_help().map(t) {
            a = a.help(s);
        }
        if let Some(s) = a.get_long_help().map(t) {
            a = a.long_help(s);
        }
        let name = a
            .get_value_names()
            .and_then(|n| n.first())
            .and_then(|n| english_value_name(n));
        match name {
            Some(n) => a.value_name(n),
            None => a,
        }
    })
    .mut_subcommands(translate_help)
}

/// Platshållarna i hjälpen (`--ut <UTFIL>`).
fn english_value_name(name: &str) -> Option<&'static str> {
    Some(match name {
        "UTFIL" => "OUTFILE",
        "ENHET" => "DEVICE",
        "FIL" => "FILE",
        "KATALOG" => "DIR",
        _ => return None,
    })
}

/// Felet och dess orsaker, på det valda språket. Samma form som `main` skriver
/// ett `Err` i.
fn error_text(e: &anyhow::Error) -> String {
    let chain: Vec<String> = e
        .chain()
        .map(|c| natlabb::i18n::trl(&c.to_string()).into_owned())
        .collect();
    let mut out = chain.first().cloned().unwrap_or_default();
    let causes = chain.get(1..).unwrap_or_default();
    if !causes.is_empty() {
        out.push_str("\n\nCaused by:");
        for (i, c) in causes.iter().enumerate() {
            let number = if causes.len() > 1 {
                format!("{i}: ")
            } else {
                String::new()
            };
            out.push_str(&format!("\n    {number}{c}"));
        }
    }
    out
}

#[cfg(feature = "gui")]
fn run_gui(file: Option<PathBuf>) -> anyhow::Result<()> {
    natlabb::gui::run(file)
}

#[cfg(not(feature = "gui"))]
fn run_gui(_file: Option<PathBuf>) -> anyhow::Result<()> {
    anyhow::bail!("byggt utan grafiskt gränssnitt; se `natlabb --help`")
}

/// `println!` och `eprintln!` på det valda språket.
macro_rules! say {
    () => {
        println!()
    };
    ($($arg:tt)*) => {
        println!("{}", natlabb::i18n::trf(format!($($arg)*)))
    };
}

macro_rules! say_err {
    ($($arg:tt)*) => {
        eprintln!("{}", natlabb::i18n::trf(format!($($arg)*)))
    };
}

mod natlabb_cli {
    use super::{
        AdressplanCmd, AwsCmd, AzureCmd, Command, ContainerCmd, DataCmd, ExportCmd, ImportCmd, KlassrumCmd,
        MachinesCmd, RecordingCmd, SamtidCmd, SnapshotCmd, UppdragCmd,
    };
    use anyhow::{Context, bail};
    use natlabb::backend::{LinuxBackend, local_runner};
    use natlabb::i18n::{english, tr, trf, trl};
    use natlabb::model::{NodeKind, Topology};
    use natlabb::plan::{self, Plan, PlanOptions};
    use natlabb::preview;
    use natlabb::validate::{self, Problem, Severity};

    fn ai_cmd(
        args: &[String],
        check: bool,
        yes: bool,
        provider: Option<&str>,
        model: Option<&str>,
        remove: bool,
    ) -> anyhow::Result<()> {
        use natlabb::assistant::cli;
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        if !check && let ["key", p] = words.as_slice() {
            return cli::key(p, remove);
        }
        let settings = cli::settings(provider, model)?;
        match (check, words.as_slice()) {
            (true, []) => cli::check(&settings, None),
            (true, [q]) => cli::check(&settings, Some(q)),
            (false, [file, q]) => cli::file(&settings, std::path::Path::new(file), q, yes),
            _ => bail!("ange FIL och \"FRÅGA\", key TJÄNST eller --check [\"FRÅGA\"]"),
        }
    }

    fn tutor_cmd(
        args: &[String],
        provider: Option<&str>,
        model: Option<&str>,
        lesson: Option<&str>,
    ) -> anyhow::Result<()> {
        use natlabb::assistant::cli;
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        let (file, question) = match words.as_slice() {
            [file] => (*file, None),
            [file, q] => (*file, Some(*q)),
            _ => bail!("ange FIL och eventuellt \"FRÅGA\""),
        };
        let settings = cli::settings(provider, model)?;
        cli::tutor(&settings, std::path::Path::new(file), question, lesson)
    }

    fn update(check: bool) -> anyhow::Result<()> {
        use natlabb::update;
        say!("Nuvarande version: {}", update::CURRENT);
        let rel = match update::fetch_latest() {
            Ok(r) => r,
            Err(e) => {
                say!("Kunde inte söka efter uppdateringar: {e}");
                return Ok(());
            }
        };
        say!("Senaste version:   {}", rel.version);
        if !update::is_newer(&rel.version, update::CURRENT) {
            say!("Du har senaste versionen.");
            return Ok(());
        }
        say!("En nyare version finns: {}", rel.html_url);
        if let Some(help) = natlabb::deps::Packages::detect().update_help() {
            say!("{help}");
            return Ok(());
        }
        if check {
            return Ok(());
        }
        let dir = dirs::cache_dir()
            .unwrap_or_else(std::env::temp_dir)
            .join("natlabb");
        say!("Laddar ner…");
        let deb = update::download(&rel, &dir)?;
        let argv = update::install_argv(&deb);
        // SAFETY: geteuid har inga förutsättningar.
        if unsafe { libc::geteuid() } == 0 {
            let status = std::process::Command::new(&argv[0]).args(&argv[1..]).status()?;
            if !status.success() {
                bail!("installationen misslyckades");
            }
            say!("Uppdaterad till {}. Starta om Nätlabb.", rel.version);
        } else {
            say!(
                "Kör detta som root för att installera:\n  sudo apt install {}",
                deb.display()
            );
        }
        Ok(())
    }

    /// Kör ett kommando som den här processen (som måste vara root) och ger stdout.
    fn local_run(argv: &[String]) -> anyhow::Result<String> {
        let Some((prog, args)) = argv.split_first() else {
            bail!("tomt kommando");
        };
        if let Err(e) = natlabb::allow::check(argv) {
            bail!("Nekad av säkerhetsregel: {e}");
        }
        let o = std::process::Command::new(prog).args(args).output()?;
        if !o.status.success() {
            bail!("{}", String::from_utf8_lossy(&o.stderr).trim());
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    }

    /// En körare för labbet: den här datorns kommandon körs här, de andra
    /// datorernas genom `ssh`.
    fn runner_for(topos: &[&Topology]) -> natlabb::backend::Runner {
        natlabb::machines::runner(topos, local_runner())
    }

    /// Vissa kommandon kör bara på den här datorn; i ett delat labb finns de i
    /// programmets fönster.
    fn only_here(t: &Topology, what: &str) -> anyhow::Result<()> {
        if natlabb::machines::used(t) {
            bail!("{what} på kommandoraden går inte när labbet ligger på flera datorer.");
        }
        Ok(())
    }

    /// Som [`local_run`], men frågorna går till nodens dator.
    fn run_in(t: &Topology) -> impl Fn(&[String]) -> anyhow::Result<String> + use<> {
        let run = runner_for(&[t]);
        move |argv: &[String]| {
            let o = run(&natlabb::plan::Cmd::read(argv.to_vec()))?;
            if !o.ok() {
                bail!("{}", o.stderr.trim());
            }
            Ok(o.stdout)
        }
    }

    fn machines_cmd(cmd: MachinesCmd) -> anyhow::Result<()> {
        use natlabb::machines::{self, LOCAL};
        match cmd {
            MachinesCmd::List { file } => {
                let t = Topology::load(&file)?;
                for m in std::iter::once(LOCAL).chain(t.machines.iter().map(|m| m.id)) {
                    let nodes: Vec<&str> = t
                        .nodes
                        .iter()
                        .filter(|n| n.machine.unwrap_or(LOCAL) == m)
                        .map(|n| n.name.as_str())
                        .collect();
                    let at = t.machines.iter().find(|x| x.id == m);
                    say!(
                        "{}: adress {}, ssh {}, noder: {}",
                        machines::name_of(&t, m),
                        at.map_or(t.local_address.as_str(), |x| x.address.as_str()),
                        at.map_or("-", |x| x.ssh.as_str()),
                        if nodes.is_empty() {
                            tr("inga").to_string()
                        } else {
                            nodes.join(", ")
                        }
                    );
                }
                Ok(())
            }
            MachinesCmd::Check { file } => {
                let t = Topology::load(&file)?;
                if t.machines.is_empty() {
                    say!("Labbet har inga andra datorer.");
                    return Ok(());
                }
                let fleet = machines::Fleet::new(&[&t]);
                let mut failed = 0;
                for m in &t.machines {
                    match fleet.connect(m.id) {
                        Ok(_) => say!(
                            "{}: svarar, samma version ({}).",
                            m.name,
                            env!("CARGO_PKG_VERSION")
                        ),
                        Err(e) => {
                            failed += 1;
                            say!("{e}");
                        }
                    }
                }
                if failed > 0 {
                    bail!("{failed} dator(er) går inte att använda");
                }
                Ok(())
            }
        }
    }

    fn is_root() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    fn live_state(t: &Topology) -> anyhow::Result<natlabb::inspect::LiveState> {
        if !is_root() {
            bail!("Kör med sudo för att läsa det byggda nätet: sudo natlabb ... --live");
        }
        let live = natlabb::inspect::collect(t, &run_in(t));
        if !live.missing_ns.is_empty() {
            say_err!(
                "Obs: nätet är inte (helt) byggt; namnrymder som saknas: {}",
                live.missing_ns.join(", ")
            );
        }
        Ok(live)
    }

    /// En tabell med kolumnrubriker, kolumnerna lika breda.
    pub fn text_table(head: &[&str], rows: &[Vec<String>]) -> String {
        let head: Vec<std::borrow::Cow<str>> = head.iter().map(|h| trl(h)).collect();
        let head: Vec<&str> = head.iter().map(|h| &**h).collect();
        let mut width: Vec<usize> = head.iter().map(|h| h.chars().count()).collect();
        for r in rows {
            for (w, c) in width.iter_mut().zip(r) {
                *w = (*w).max(c.chars().count());
            }
        }
        let line = |cells: Vec<&str>| {
            let l: Vec<String> = cells
                .iter()
                .zip(&width)
                .map(|(c, w)| format!("{c}{}", " ".repeat(w - c.chars().count())))
                .collect();
            format!("{}\n", l.join("  ").trim_end())
        };
        let mut out = line(head);
        for r in rows {
            out.push_str(&line(r.iter().map(String::as_str).collect()));
        }
        out
    }

    /// Tabellen som `natlabb container list` skriver.
    pub fn container_table(list: &[natlabb::container::ContainerInfo]) -> String {
        let rows: Vec<Vec<String>> = list
            .iter()
            .map(|c| {
                vec![
                    c.name.clone(),
                    c.engine.program().to_string(),
                    c.image.clone(),
                    c.state.clone(),
                    c.natlabb.clone().unwrap_or_else(|| "-".into()),
                ]
            })
            .collect();
        text_table(
            &[tr("NAMN"), tr("MOTOR"), tr("AVBILD"), tr("LÄGE"), "NATLABB"],
            &rows,
        )
    }

    fn kubectl(file: &std::path::Path, cluster: &str, args: Vec<String>) -> anyhow::Result<()> {
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb kubectl FIL KLUSTER -- get pods");
        }
        let t = Topology::load(file)?;
        let Some(server) = natlabb::k8s::server(&t, cluster) else {
            bail!("Klustret {cluster} har ingen server.");
        };
        let argv = natlabb::k8s::kubectl_argv(server.container.engine, server.container_name(), &args);
        if natlabb::allow::check(&argv).is_err() {
            bail!(
                "Bara läsande kubectl (get, describe, logs, top, explain) går härifrån. Ändra klustret i serverns konsol."
            );
        }
        print!("{}", local_run(&argv)?);
        Ok(())
    }

    fn k8s_prova(file: &std::path::Path, cluster: &str, from: &str, to: &str) -> anyhow::Result<()> {
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb k8s-prova FIL KLUSTER FRÅN TILL");
        }
        let t = Topology::load(file)?;
        let run = |argv: Vec<String>| {
            if let Err(e) = natlabb::allow::check(&argv) {
                return natlabb::exec::Output {
                    code: None,
                    stdout: String::new(),
                    stderr: e,
                };
            }
            match std::process::Command::new(&argv[0]).args(&argv[1..]).output() {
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
        let p = natlabb::k8s::probe(&t, cluster, from, to, &run)
            .map_err(|e| anyhow::anyhow!(trl(&e).into_owned()))?;
        println!("{}", trl(&p.message));
        Ok(())
    }

    fn container(cmd: ContainerCmd) -> anyhow::Result<()> {
        use natlabb::model::Engine;
        match cmd {
            ContainerCmd::Images => {
                let rows: Vec<Vec<String>> = natlabb::container::CATALOG
                    .iter()
                    .map(|(i, d)| vec![i.to_string(), trl(d).into_owned()])
                    .collect();
                print!("{}", text_table(&[tr("AVBILD"), tr("BESKRIVNING")], &rows));
                Ok(())
            }
            ContainerCmd::List { engine } => {
                if !is_root() {
                    bail!(
                        "Kör med sudo, så att du ser samma containrar som labbet: sudo natlabb container list"
                    );
                }
                let engines: Vec<Engine> = match engine.as_deref().and_then(Engine::from_program) {
                    Some(e) => vec![e],
                    None => Engine::ALL.to_vec(),
                };
                let mut all = Vec::new();
                for e in engines {
                    if natlabb::deps::find_in_path(e.program()).is_none() {
                        say_err!("{} finns inte installerat; hoppar över.", e.label());
                        continue;
                    }
                    match local_run(&natlabb::container::ps_argv(e)) {
                        Ok(out) => all.extend(natlabb::container::parse_ps(e, &out)),
                        Err(err) => say_err!("{}: {err:#}", e.label()),
                    }
                }
                if all.is_empty() {
                    say!("Inga containrar.");
                } else {
                    print!("{}", container_table(&all));
                }
                Ok(())
            }
        }
    }

    pub fn routes_table(routes: &[natlabb::inspect::RouteEntry]) -> String {
        // VRF-kolumnen visas bara när någon rutt ligger i en VRF.
        let vrfs = routes.iter().any(|r| !r.table.is_empty() && r.table != "main");
        let mut rows: Vec<Vec<String>> = routes
            .iter()
            .map(|r| {
                vec![
                    r.dst.clone(),
                    if r.via.is_empty() {
                        "-".into()
                    } else {
                        r.via.clone()
                    },
                    r.dev.clone(),
                    trl(r.source()).into_owned(),
                    r.metric.map(|m| m.to_string()).unwrap_or_else(|| "-".into()),
                ]
            })
            .collect();
        let mut head = vec![
            tr("MÅL"),
            tr("NÄSTA HOPP"),
            tr("UT PÅ"),
            tr("KÄLLA"),
            tr("METRIK"),
        ];
        if vrfs {
            head.push("VRF");
            for (row, r) in rows.iter_mut().zip(routes) {
                row.push(if r.table == "main" {
                    "-".into()
                } else {
                    r.table.clone()
                });
            }
        }
        text_table(&head, &rows)
    }

    pub fn fdb_table(fdb: &[natlabb::inspect::FdbEntry]) -> String {
        use natlabb::inspect::FdbKind;
        let rows: Vec<Vec<String>> = fdb
            .iter()
            .map(|e| {
                vec![
                    e.mac.clone(),
                    e.vlan.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
                    e.port.clone(),
                    match e.kind {
                        FdbKind::Dynamic => tr("dynamisk"),
                        FdbKind::Static => tr("statisk"),
                        FdbKind::Local => tr("egen"),
                    }
                    .to_string(),
                    e.age_secs.map(|a| format!("{a} s")).unwrap_or_else(|| "-".into()),
                ]
            })
            .collect();
        text_table(&["MAC", "VLAN", tr("PORT"), tr("TYP"), tr("ÅLDER")], &rows)
    }

    fn find_device(t: &Topology, name: &str) -> anyhow::Result<natlabb::model::NodeId> {
        match t.nodes.iter().find(|n| n.name == name) {
            Some(n) => Ok(n.id),
            None => {
                let names: Vec<&str> = t.nodes.iter().map(|n| n.name.as_str()).collect();
                bail!(
                    "det finns ingen enhet som heter \"{name}\" (finns: {})",
                    names.join(", ")
                )
            }
        }
    }

    fn routes(file: &std::path::Path, device: &str) -> anyhow::Result<()> {
        let t = Topology::load(file)?;
        let id = find_device(&t, device)?;
        let node = t.node(id).unwrap();
        if !node.kind.has_netns() {
            bail!(
                "\"{device}\" är en {} och har ingen egen routingtabell",
                node.kind.label()
            );
        }
        if is_root() {
            let live = natlabb::inspect::collect(&t, &run_in(&t));
            let key = node.netns().unwrap_or("");
            if let Some(ns) = live.ns.get(key)
                && !ns.routes.is_empty()
            {
                say!("Routingtabell för {device} (från det byggda nätet):");
                print!("{}", routes_table(&ns.routes));
                return Ok(());
            }
            say_err!("Obs: nätet är inte byggt; visar tabellen som ritningen ger.");
        }
        say!("Routingtabell för {device} (enligt ritningen):");
        print!("{}", routes_table(&natlabb::pathtrace::model_routes(&t, id)));
        Ok(())
    }

    fn mac(file: &std::path::Path, switch: &str) -> anyhow::Result<()> {
        let t = Topology::load(file)?;
        let id = find_device(&t, switch)?;
        let node = t.node(id).unwrap();
        if !node.kind.is_switch() {
            bail!("\"{switch}\" är en {}, inte en switch", node.kind.label());
        }
        if !is_root() {
            bail!(
                "Kör med sudo för att läsa MAC-tabellen: sudo natlabb mac {} {switch}",
                file.display()
            );
        }
        let out = run_in(&t)(&natlabb::inspect::fdb_argv(node))
            .context("kunde inte läsa MAC-tabellen (är nätet byggt?)")?;
        let fdb = natlabb::inspect::parse_fdb(node, &out)?;
        if fdb.is_empty() {
            say!("MAC-tabellen i {switch} är tom. Skicka lite trafik (ping) och försök igen.");
        } else {
            say!("MAC-adresstabell för {switch}:");
            print!("{}", fdb_table(&fdb));
        }
        Ok(())
    }

    fn port_reset(file: &std::path::Path, switch: &str, iface: &str) -> anyhow::Result<()> {
        let t = Topology::load(file)?;
        let id = find_device(&t, switch)?;
        if !is_root() {
            bail!(
                "Kör med sudo för att återställa porten: sudo natlabb port-reset {} {switch} {iface}",
                file.display()
            );
        }
        let Some(cmds) = natlabb::portsecurity::reset_argv(&t, id, iface) else {
            bail!("\"{iface}\" är ingen port security-port i {switch}");
        };
        for argv in cmds {
            local_run(&argv).with_context(|| format!("kunde inte köra {}", argv.join(" ")))?;
        }
        say!("Porten {iface} i {switch} är återställd.");
        Ok(())
    }

    fn trace(file: &std::path::Path, from: &str, to: &str, live: bool) -> anyhow::Result<()> {
        let t = Topology::load(file)?;
        let id = find_device(&t, from)?;
        let state = if live { Some(live_state(&t)?) } else { None };
        let found = natlabb::pathtrace::trace(&t, id, to, state.as_ref())?;
        print!("{}", trl(&natlabb::pathtrace::report(&t, &found)));
        Ok(())
    }

    fn troubleshoot(file: &std::path::Path, live: bool) -> anyhow::Result<()> {
        let t = Topology::load(file)?;
        let state = if live { Some(live_state(&t)?) } else { None };
        let findings = natlabb::pathtrace::troubleshoot(&t, state.as_ref());
        if findings.is_empty() {
            say!("Inga fel hittades.");
        } else {
            print!("{}", trl(&natlabb::pathtrace::report_findings(&t, &findings)));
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
                    v.problem().map_or_else(|| "-".into(), |p| trl(&p).into_owned()),
                ]
            })
            .collect();
        let head = [
            tr("NAMN"),
            tr("RESURSGRUPP"),
            tr("PLATS"),
            tr("LÄGE"),
            tr("PUBLIK IP"),
            "OS",
            tr("PROBLEM"),
        ];
        columns(head, &rows)
    }

    /// Rader under rubriker, med jämna kolumner.
    fn columns<const N: usize>(head: [&str; N], rows: &[[String; N]]) -> String {
        let head = head.map(String::from);
        let mut width = [0usize; N];
        for r in std::iter::once(&head).chain(rows) {
            for (w, c) in width.iter_mut().zip(r) {
                *w = (*w).max(c.chars().count());
            }
        }
        let mut out = String::new();
        for r in std::iter::once(&head).chain(rows) {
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

    /// Tabellen som `natlabb aws list` skriver.
    pub fn instance_table(list: &[natlabb::aws::Instance]) -> String {
        let dash = |s: &str| {
            if s.is_empty() {
                "-".to_string()
            } else {
                s.to_string()
            }
        };
        let rows: Vec<[String; 9]> = list
            .iter()
            .map(|i| {
                [
                    dash(&i.name),
                    i.id.clone(),
                    i.state.clone(),
                    dash(&i.instance_type),
                    dash(&i.public_ip),
                    dash(&i.private_ip),
                    dash(&i.vpc_id),
                    dash(&i.system),
                    i.problem().map_or_else(|| "-".into(), |p| trl(&p).into_owned()),
                ]
            })
            .collect();
        let head = [
            tr("NAMN"),
            "ID",
            tr("LÄGE"),
            tr("TYP"),
            tr("PUBLIK IP"),
            tr("PRIVAT IP"),
            "VPC",
            tr("SYSTEM"),
            tr("PROBLEM"),
        ];
        columns(head, &rows)
    }

    fn azure_node(t: &Topology, device: &str) -> anyhow::Result<natlabb::model::NodeId> {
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
                    tr("inga").into()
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
            say_err!(
                "Obs: du kör som root, så az sparar inloggningen i roots hemkatalog (/root/.azure). Kör som vanlig användare i stället."
            );
        }
    }

    fn aws_node(t: &Topology, device: &str) -> anyhow::Result<natlabb::model::NodeId> {
        let Some(n) = t.nodes.iter().find(|n| n.name == device) else {
            let names: Vec<&str> = t
                .nodes
                .iter()
                .filter(|n| n.kind == NodeKind::Aws)
                .map(|n| n.name.as_str())
                .collect();
            bail!(
                "det finns ingen enhet som heter \"{device}\" i filen (AWS-enheter: {})",
                if names.is_empty() {
                    tr("inga").into()
                } else {
                    names.join(", ")
                }
            );
        };
        if n.kind != NodeKind::Aws {
            bail!("\"{device}\" är ingen AWS-enhet utan en {}", n.kind.label());
        }
        if !n.aws.chosen() {
            bail!("\"{device}\" har ingen instans vald (instans-id saknas i filen)");
        }
        Ok(n.id)
    }

    fn need_aws() -> anyhow::Result<()> {
        if !natlabb::aws::installed() {
            bail!("{}", natlabb::aws::install_help());
        }
        Ok(())
    }

    fn aws(cmd: AwsCmd) -> anyhow::Result<()> {
        use natlabb::aws;
        match cmd {
            AwsCmd::Status { place } => {
                if !aws::installed() {
                    say!("AWS CLI (aws): finns inte");
                    say!("{}", aws::install_help());
                    return Ok(());
                }
                say!("AWS CLI (aws): installerat");
                let (p, r) = (
                    place.profile.unwrap_or_default(),
                    place.region.unwrap_or_default(),
                );
                match aws::identity(&p, &r) {
                    Ok(i) => {
                        say!("Konto:          {}", i.account);
                        say!("Inloggad som:   {}", i.arn);
                    }
                    Err(e) => {
                        say!("Inte inloggad: {e:#}");
                        say!("{}", aws::login_help());
                    }
                }
                Ok(())
            }
            AwsCmd::Login { profile } => {
                need_aws()?;
                if unsafe { libc::geteuid() } == 0 {
                    bail!("Nätlabb kör aldrig aws som root. Kör det som din vanliga användare.");
                }
                say!("{}", aws::login_help());
                let mut c = std::process::Command::new(aws::aws_cmd());
                c.args(["sso", "login"]);
                if let Some(p) = profile {
                    if !aws::valid_profile(&p) {
                        bail!("Profilnamnet `{}` är inte tillåtet.", aws::clean(&p));
                    }
                    c.arg(format!("--profile={p}"));
                }
                if !c.status().context("kunde inte starta aws")?.success() {
                    bail!("inloggningen misslyckades");
                }
                Ok(())
            }
            AwsCmd::List { place } => {
                need_aws()?;
                let list = aws::list_instances(
                    place.profile.as_deref().unwrap_or(""),
                    place.region.as_deref().unwrap_or(""),
                )?;
                if list.is_empty() {
                    say!("Inga instanser i regionen.");
                } else {
                    print!("{}", instance_table(&list));
                }
                say!("Startade instanser kostar pengar hos AWS.");
                Ok(())
            }
            AwsCmd::Connect { file, device, yes } => {
                need_aws()?;
                let mut t = Topology::load(&file)?;
                let id = aws_node(&t, &device)?;
                let question = aws::port_question(&t.node(id).unwrap().aws);
                if !yes && !confirm(&question) {
                    say!("{}", question);
                    bail!("Inget ändrades. Kör med --yes för att öppna porten utan att fråga.");
                }
                let c = aws::connect(&t, id, &|s| say!("{s}"))?;
                let n = t.node_mut(id).unwrap();
                n.aws.remote_pubkey = c.remote_pubkey;
                n.aws.public_ip = c.public_ip;
                t.save(&file)?;
                say!("AWS-sidan är klar och sparad i {}.", file.display());
                say!("Nästa steg: sudo natlabb apply {}", file.display());
                Ok(())
            }
            AwsCmd::Disconnect { file, device } => {
                need_aws()?;
                let mut t = Topology::load(&file)?;
                let id = aws_node(&t, &device)?;
                aws::disconnect(&t.node(id).unwrap().aws.clone(), &|s| say!("{s}"))?;
                t.node_mut(id).unwrap().aws.remote_pubkey.clear();
                t.save(&file)?;
                say!("Tunneln i AWS är borttagen och sparad i {}.", file.display());
                say!(
                    "Riv det som byggts här med: sudo natlabb teardown {}",
                    file.display()
                );
                Ok(())
            }
        }
    }

    fn azure(cmd: AzureCmd) -> anyhow::Result<()> {
        use natlabb::azure;
        match cmd {
            AzureCmd::Status => {
                if !azure::installed() {
                    say!("az (Azure CLI): finns inte");
                    say!("{}", azure::install_help());
                    return Ok(());
                }
                say!("az (Azure CLI): installerat");
                match azure::account()? {
                    Some(a) => {
                        say!("Inloggad som:   {}", a.user);
                        say!("Prenumeration:  {} ({})", a.subscription_name, a.subscription_id);
                    }
                    None => say!("Inte inloggad. Kör: natlabb azure login"),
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
                    say!("Inloggad som {} ({}).", a.user, a.subscription_name);
                }
                Ok(())
            }
            AzureCmd::List { subscription } => {
                need_az()?;
                let vms = azure::list_vms(subscription.as_deref().unwrap_or(""))?;
                if vms.is_empty() {
                    say!("Inga VM:ar i prenumerationen.");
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
                let c = azure::connect(&t, id, &|s| say!("{s}"))?;
                let n = t.node_mut(id).unwrap();
                n.azure.remote_pubkey = c.remote_pubkey;
                n.azure.public_ip = c.public_ip;
                t.save(&file)?;
                say!("Azure-sidan är klar och sparad i {}.", file.display());
                say!("Nästa steg: sudo natlabb apply {}", file.display());
                Ok(())
            }
            AzureCmd::Disconnect { file, device } => {
                need_az()?;
                warn_root();
                let mut t = Topology::load(&file)?;
                let id = azure_node(&t, &device)?;
                azure::disconnect(&t.node(id).unwrap().azure.clone(), &|s| say!("{s}"))?;
                t.node_mut(id).unwrap().azure.remote_pubkey.clear();
                t.save(&file)?;
                say!("Tunneln i Azure är borttagen och sparad i {}.", file.display());
                say!(
                    "Riv det som byggts här med: sudo natlabb teardown {}",
                    file.display()
                );
                Ok(())
            }
        }
    }

    fn data(cmd: DataCmd) -> anyhow::Result<()> {
        use natlabb::svcdata;
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb data ...");
        }
        let exec = |argv: Vec<String>| -> anyhow::Result<String> {
            let o = std::process::Command::new(&argv[0]).args(&argv[1..]).output()?;
            if !o.status.success() {
                bail!("{}", String::from_utf8_lossy(&o.stderr).trim());
            }
            Ok(String::from_utf8_lossy(&o.stdout).into_owned())
        };
        let all = svcdata::parse(&exec(svcdata::list_argv())?);
        match cmd {
            DataCmd::List => {
                if all.is_empty() {
                    say!("Inga sparade filer eller brev.");
                }
                for e in &all {
                    println!(
                        "{}  [{}]  {}  {}  {}",
                        e.name,
                        e.id(),
                        trl(e.kind()),
                        e.size(),
                        e.dir
                    );
                }
            }
            DataCmd::Clear { names, yes } => {
                let mut dirs: Vec<&str> = Vec::new();
                for name in &names {
                    for e in svcdata::select(&all, name).map_err(anyhow::Error::msg)? {
                        say!("Tas bort: {} {} ({})  {}", e.name, e.kind(), e.size(), e.dir);
                        dirs.push(&e.dir);
                    }
                }
                if !yes && !confirm("Ta bort? Det går inte att ångra.") {
                    bail!("Inget togs bort. Kör med --yes för att ta bort utan att fråga.");
                }
                exec(svcdata::clear_argv(&dirs))?;
                say!("Borttaget.");
            }
        }
        Ok(())
    }

    pub fn run(c: Command) -> anyhow::Result<()> {
        match c {
            // Hanteras i `main`, som har lösenordsfilen.
            Command::Skydda { .. } => unreachable!("hanteras i main"),
            Command::OppnaSkydd { file, out } => natlabb::skydd::cli::unprotect(&file, out.as_deref()),
            Command::UtanHemligheter { file, out } => natlabb::skydd::cli::strip(&file, &out),
            Command::Update { check } => update(check),
            Command::Aws { cmd } => aws(cmd),
            Command::Azure { cmd } => azure(cmd),
            Command::Container { cmd } => container(cmd),
            Command::Data { cmd } => data(cmd),
            Command::Kubectl { file, cluster, args } => kubectl(&file, &cluster, args),
            Command::K8sProva {
                file,
                cluster,
                from,
                to,
            } => k8s_prova(&file, &cluster, &from, &to),
            Command::Routes { file, device } => routes(&file, &device),
            Command::Mac { file, switch } => mac(&file, &switch),
            Command::PortReset { file, switch, iface } => port_reset(&file, &switch, &iface),
            Command::Trace { file, from, to, live } => trace(&file, &from, &to, live),
            Command::Troubleshoot { file, live } => troubleshoot(&file, live),
            Command::IpsecCa { file, device, out } => {
                if !is_root() {
                    bail!("Kör med sudo: sudo natlabb ipsec-ca FIL ENHET");
                }
                let t = Topology::load(&file)?;
                let Some(n) = t.nodes.iter().find(|n| n.name == device) else {
                    bail!("Det finns ingen enhet som heter {device}.");
                };
                let Some(i) = natlabb::ipsec::service_index(n) else {
                    bail!("{device} är ingen IPsec-gateway.");
                };
                let text = local_run(&natlabb::ipsec::list_sas_argv(&n.name, &n.ns.services[i], i))?;
                let Some(c) = natlabb::ipsec_cert::cert_info(&text) else {
                    bail!("{device} har inget certifikat. Välj inloggning med certifikat och bygg nätet.");
                };
                say!("Ämne: {}\nUtfärdare: {}", c.subject, c.issuer);
                say!("Giltigt till: {}\nSHA-256: {}", c.not_after, c.fingerprint);
                if let Some(why) = natlabb::ipsec_cert::failure_reason(&text) {
                    say!("Senaste fel: {why}");
                }
                if let Some(path) = out {
                    std::fs::write(&path, c.ca_pem)?;
                    say!("CA-certifikatet sparat i {}.", path.display());
                }
                Ok(())
            }
            Command::Qos { file } => {
                if !is_root() {
                    bail!("Kör med sudo: sudo natlabb qos FIL");
                }
                let t = Topology::load(&file)?;
                let mut found = false;
                for l in &t.links {
                    for (ep, peer) in [(&l.a, &l.b), (&l.b, &l.a)] {
                        let (Some(q), Some(p)) = (&ep.iface.qos, t.placement(ep, peer)) else {
                            continue;
                        };
                        let Some(ns) = p.ns else { continue };
                        found = true;
                        let out = local_run(&natlabb::qos::show_argv(&ns, &p.ifname))?;
                        say!("{ns} {}:", p.ifname);
                        let rows: Vec<Vec<String>> = natlabb::qos::parse_stats(&out)
                            .into_iter()
                            .map(|s| {
                                vec![
                                    q.class_name(s.id).unwrap_or("?").to_string(),
                                    s.bytes.to_string(),
                                    s.packets.to_string(),
                                    s.dropped.to_string(),
                                ]
                            })
                            .collect();
                        print!(
                            "{}",
                            text_table(&[tr("Klass"), tr("Byte"), tr("Paket"), tr("Tappade")], &rows)
                        );
                    }
                }
                if !found {
                    say!("Ritningen har ingen QoS.");
                }
                Ok(())
            }
            Command::Speedtest {
                file,
                from,
                to,
                udp,
                direction,
                streams,
                seconds,
                mbit,
                json,
            } => {
                use natlabb::speedtest::{self, Direction, Options};
                let options = Options {
                    udp,
                    direction: match direction.as_str() {
                        "bak" => Direction::Reverse,
                        "bada" => Direction::Both,
                        _ => Direction::Forward,
                    },
                    streams,
                    seconds,
                    udp_kbit: (mbit * 1000.0) as u32,
                };
                options.check().map_err(anyhow::Error::msg)?;
                if !is_root() {
                    bail!("Kör med sudo: sudo natlabb speedtest FIL --fran A --till B");
                }
                let t = Topology::load(&file)?;
                only_here(&t, "Hastighetstestet")?;
                let never = std::sync::atomic::AtomicBool::new(false);
                let r = speedtest::test(&speedtest::run_local, &t, &from, &to, &options, &never, &|p| {
                    say_err!("{p}...")
                })
                .map_err(anyhow::Error::msg)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&r)?);
                } else {
                    for line in r.lines() {
                        println!("{}", trl(&line));
                    }
                }
                Ok(())
            }
            Command::Script { file, teardown, sudo } => {
                // Skriptet körs utan hjälpprocessens kontroller, så ett labb med fel skrivs inte.
                let t = load_checked(&file)?;
                if natlabb::machines::used(&t) {
                    bail!("labbet ligger på flera datorer och går inte att skriva som ett skript");
                }
                let p = if teardown {
                    plan::teardown_plan(&t)
                } else {
                    plan::build_plan(&t, &options().with_data_lab(&natlabb::journal::lab_key(&file)))
                };
                print!("{}", plan::to_shell_script(&p, sudo));
                Ok(())
            }
            Command::Check { file } => {
                let t = Topology::load(&file)?;
                let problems = validate::validate(&t);
                if problems.is_empty() {
                    say!("Inga problem.");
                    return Ok(());
                }
                print_problems(&t, &problems);
                if validate::has_errors(&problems) {
                    std::process::exit(1);
                }
                Ok(())
            }
            Command::Plan {
                file,
                from,
                live,
                no_commands,
            } => plan_cmd(&file, from.as_deref(), live, !no_commands),
            Command::Apply {
                file,
                dry_run,
                keep_on_error,
                resume,
                from,
                yes,
            } => {
                let old = from.as_deref().map(Topology::load).transpose()?;
                apply(&file, dry_run, keep_on_error, resume, old, yes)
            }
            Command::Teardown { file, force, dry_run } => teardown(&file, force, dry_run),
            Command::Machines { cmd } => machines_cmd(cmd),
            Command::SamtidBro => natlabb::samtid::bridge(),
            Command::Samtid {
                cmd: SamtidCmd::Lista,
            } => {
                for p in natlabb::samtid::list()? {
                    println!("{}\t{}", p.name, natlabb::i18n::tr(p.role.label()));
                }
                Ok(())
            }
            Command::Journal { file, last, details } => journal_cmd(&file, last, details),
            Command::Report {
                file,
                out,
                recording,
                nets,
                weak,
            } => report(
                &file,
                out,
                recording,
                natlabb::report::Extra {
                    nets,
                    weak_points: weak,
                },
            ),
            Command::Snapshot { cmd } => snapshot_cmd(cmd),
            Command::Inspelning { cmd } => recording_cmd(cmd),
            Command::Record { file, seconds } => record(&file, seconds),
            Command::Uppdrag { cmd } => uppdrag_cmd(cmd),
            Command::Klassrum { cmd } => klassrum_cmd(cmd),
            Command::Ovning {
                level,
                seed,
                template,
                out,
            } => ovning(&level, seed, template.as_deref(), &out),
            Command::Export { cmd } => export_cmd(cmd),
            Command::Import {
                cmd: Some(cmd),
                files: _,
                from: _,
                out: _,
            } => import_cmd(cmd),
            Command::Import {
                cmd: None,
                files,
                from,
                out,
            } => import_config(&files, &from, out),
            Command::ImportCisco { files, out } => import_config(&files, "cisco", out),
            Command::Netbox { cmd } => natlabb::netbox::cli::run(cmd),
            Command::WhatIf(a) => what_if(&a.file, &a.without, a.weak, a.json),
            Command::Adressplan(a) => {
                let a = *a;
                if let Some(AdressplanCmd::Rakna { net, parts }) = a.cmd {
                    return calc_net(&net, parts);
                }
                let file = a.file.context("Ange labbfilen.")?;
                let opts = natlabb::adressplan::Options {
                    gateway_last: a.gateway_last,
                    link31: a.link31,
                    group: a.group,
                    gap: a.gap,
                    ..Default::default()
                };
                address_plan(
                    &file,
                    &a.nets.join(","),
                    opts,
                    &a.locked,
                    &a.unlocked,
                    a.json,
                    a.csv,
                    a.report,
                    a.apply.then_some(a.out).flatten(),
                )
            }
            Command::Faulttest {
                file,
                fel,
                mellan,
                tjanst,
                sekunder,
                json,
                spara,
                rapport,
            } => faulttest(
                &file,
                &fel,
                (&mellan, &tjanst),
                sekunder,
                json,
                spara.as_deref(),
                rapport,
            ),
            Command::Template { id, out } => {
                let all = natlabb::templates::all();
                let Some(id) = id else {
                    for t in &all {
                        println!("{}  {}", t.id, trl(t.title));
                    }
                    return Ok(());
                };
                let Some(t) = all.iter().find(|t| t.id == id) else {
                    bail!("okänd mall: {id} (kör `natlabb template` för listan)");
                };
                let json = (t.build)().to_json()?;
                match out {
                    Some(path) => (t.build)().save(&path)?,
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
                    say_err!("Obs: {n}");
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
            Command::Kommandorad {
                file,
                device,
                read_only,
                build,
                yes,
            } => {
                only_here(&Topology::load(&file)?, "Kommandoraden i en enhet")?;
                let mut apply_from =
                    |old: &Topology| apply(&file, false, false, false, Some(old.clone()), yes);
                natlabb::ios_shell::run(
                    &file,
                    &device,
                    natlabb::ios_shell::Options { read_only },
                    build.then_some(&mut apply_from),
                )
            }
            Command::Mcp => natlabb::mcp::run(),
            Command::Ai {
                args,
                provider,
                model,
                handledare,
                lektion,
                ..
            } if handledare => tutor_cmd(&args, provider.as_deref(), model.as_deref(), lektion.as_deref()),
            Command::Ai {
                args,
                check,
                yes,
                provider,
                model,
                remove,
                ..
            } => ai_cmd(&args, check, yes, provider.as_deref(), model.as_deref(), remove),
            Command::Helper => natlabb::helper::run_helper(),
            Command::Rstpd { args } => natlabb::rstpd::main(&args),
            Command::NacVakt { args } => natlabb::nac::daemon::main(&args),
            Command::EigrpVakt { args } => natlabb::eigrp::daemon::main(&args),
            Command::HsrpVakt { args } => natlabb::hsrp::daemon::main(&args),
            Command::Snoopd { args } => natlabb::snoop::main(&args),
            Command::Lldp { args } => natlabb::lldp::main(&args),
            Command::UdpProv { args } => natlabb::labbtest::udp::main(&args),
            Command::SiemSamlare { args } => natlabb::siem::collector::main(&args),
            Command::SiemKalla { args } => natlabb::siem::source::main(&args),
            Command::SiemSwitch { args } => natlabb::siem::source::switch_main(&args),
            Command::FlodeInsamlare { args } => natlabb::flode::collector::main(&args),
            Command::FlodeExport { args } => natlabb::flode::export::main(&args),
            Command::FlodeRela { args } => natlabb::flode::collector::relay_main(&args),
            Command::Mcast { args } => natlabb::stream::main(&args),
            Command::VmsysKor { args } => natlabb::vmsys::agent::main(&args),
            Command::Matt {
                file,
                query,
                minutes,
                json,
            } => matt(&file, query.as_deref(), minutes, json),
            Command::Matvarden { args } => natlabb::matvarden::exporter::main(&args),
            Command::MatvardenApi { args } => natlabb::matvarden::api::main(&args),
            Command::GrafanaForbered { args } => natlabb::matvarden::grafana::prepare_main(&args),
            Command::GrafanaVidare { args } => natlabb::matvarden::grafana::forward_main(&args),
            Command::SshAaa { args } => natlabb::ssh::relay::aaa_main(&args),
            Command::TacacsServer { args } => natlabb::aaa::server::main(&args),
            Command::SshRela { args } => natlabb::ssh::relay::main(&args),
            Command::SshServer { file } => natlabb::ssh::headless::run(&file),
            Command::Terraform { file, dir } => terraform_cmd(&file, &dir),
            Command::Flode {
                file,
                minutes,
                node,
                json,
            } => flode(&file, minutes, node.as_deref(), json),
            Command::Test {
                file,
                drawing_only,
                json,
                junit,
                only,
            } => {
                // Fel ger också 2: ett skript ska kunna lita på att 1 betyder underkänt.
                let code = lab_test(&file, drawing_only, json, junit.as_deref(), only.as_deref())
                    .unwrap_or_else(|e| {
                        eprintln!("Error: {}", trl(&format!("{e:#}")));
                        2
                    });
                if code != 0 {
                    std::process::exit(code.into());
                }
                Ok(())
            }
            Command::Siem {
                file,
                alarms,
                search,
                minutes,
                json,
            } => siem(&file, alarms, search, minutes, json),
            Command::Pd { file, json } => pd(&file, json),
            Command::Srv6 { file, json } => srv6(&file, json),
            Command::Sdwan { file, json } => sdwan(&file, json),
            Command::SdwanAgent { dir } => natlabb::sdwan::agent::main(&dir),
            Command::TelefonAgent => natlabb::voip::agent::main(),
            Command::TelefonLjud { dir, number } => natlabb::voip::phone::write_sound(&dir, &number),
            Command::Waf {
                file,
                probe,
                from,
                json,
            } => waf(&file, probe, from.as_deref(), json),
            Command::Kryptdns { file, attempts, json } => kryptdns(&file, attempts, json),
            Command::WafLogg { args } => natlabb::waf::main(&args),
            Command::Zerotrust {
                file,
                probe,
                device,
                json,
            } => zerotrust(&file, &probe, device.as_deref(), json),
            Command::IotAgent { args } => natlabb::iot::agent::main(&args),
            Command::ModbusAgent { args } => natlabb::modbus::agent::main(&args),
            Command::Modbus { cmd } => modbus(cmd),
            Command::Gastportal { cmd } => gastportal(cmd),
            Command::Iot {
                file,
                to,
                command,
                json,
            } => iot(&file, to.as_deref(), command.as_deref(), json),
            Command::TrafikSvar => natlabb::trafik::agent::server_main(),
            Command::TrafikKlient => natlabb::trafik::agent::client_main(),
            Command::Trafik {
                file,
                profile,
                intensity,
                seconds,
                json,
            } => trafik(&file, profile.as_deref(), intensity.as_deref(), seconds, json),
            Command::Ring {
                file,
                from,
                to,
                seconds,
                json,
            } => ring(&file, &from, &to, seconds, json),
            Command::Multicast {
                file,
                from,
                to,
                group,
                pps,
                seconds,
                json,
            } => {
                use natlabb::stream;
                // SAFETY: geteuid rör inget minne.
                if unsafe { libc::geteuid() } != 0 {
                    bail!("Kör med sudo: sudo natlabb multicast FIL --fran A --till B");
                }
                let t = Topology::load(&file)?;
                only_here(&t, "Multicastprovet")?;
                let options = stream::Options { group, pps, seconds };
                let never = std::sync::atomic::AtomicBool::new(false);
                let r = stream::test(
                    &natlabb::speedtest::run_local,
                    &t,
                    &from,
                    &to,
                    &options,
                    &never,
                    &|p| say_err!("{p}"),
                )
                .map_err(anyhow::Error::msg)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&r)?);
                } else {
                    for line in r.lines() {
                        println!("{}", trl(&line));
                    }
                }
                Ok(())
            }
            Command::WifiRadio { args } => natlabb::wifi::main(&args),
        }
    }

    /// Sätts av Ctrl+C och SIGTERM, så att feltestet hinner återställa innan programmet slutar.
    static INTERRUPTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    extern "C" fn interrupted(_: libc::c_int) {
        INTERRUPTED.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn flode(file: &std::path::Path, minutes: u32, node: Option<&str>, json: bool) -> anyhow::Result<()> {
        use natlabb::flode::{self, view};
        let t = load_checked(file)?;
        only_here(&t, "Flödesinsamlaren")?;
        if !(1..=30).contains(&minutes) {
            bail!("--minuter ska vara 1-30");
        }
        let node = node
            .map(|name| {
                t.nodes
                    .iter()
                    .find(|n| n.name == name)
                    .map(|n| n.id)
                    .with_context(|| trf(format!("Det finns ingen enhet som heter {name}.")))
            })
            .transpose()?;
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb flode FIL");
        }
        let (snapshot, name) = flode::read(&t, &natlabb::speedtest::run_local).map_err(anyhow::Error::msg)?;
        let filter = view::Filter {
            minutes,
            node,
            exporter: None,
        };
        let summary = view::summarize(&t, &snapshot, filter);
        if json {
            say!("{}", serde_json::to_string_pretty(&summary)?);
        } else {
            say!("{}", trf(format!("Insamlare: {name}")));
            for line in view::lines(&summary) {
                say!("{}", trl(&line));
            }
        }
        Ok(())
    }

    fn siem(
        file: &std::path::Path,
        only_alarms: bool,
        search: Option<String>,
        minutes: u32,
        json: bool,
    ) -> anyhow::Result<()> {
        use natlabb::siem::{self, view};
        let t = load_checked(file)?;
        only_here(&t, "SIEM")?;
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb siem FIL");
        }
        let (state, name) = siem::read(&t, &natlabb::speedtest::run_local).map_err(anyhow::Error::msg)?;
        let filter = view::Filter {
            minutes,
            text: search.unwrap_or_default(),
            ..Default::default()
        };
        let report = view::report(
            &t,
            &state,
            &name,
            &filter,
            if json { siem::collector::EVENTS_MAX } else { 100 },
        );
        if json {
            say!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            say!("{}", trf(format!("SIEM: {name}")));
            for line in view::lines(&report, only_alarms) {
                say!("{}", trl(&line));
            }
        }
        Ok(())
    }

    fn matt(
        file: &std::path::Path,
        query: Option<&str>,
        minutes: Option<u32>,
        json: bool,
    ) -> anyhow::Result<()> {
        use natlabb::matvarden::view;
        let t = load_checked(file)?;
        only_here(&t, "Mätvärdena")?;
        if minutes.is_some_and(|m| !(1..=1440).contains(&m)) {
            bail!("--minuter ska vara 1-1440");
        }
        if natlabb::matvarden::servers(&t).is_empty() {
            bail!("Det finns ingen Prometheus i ritningen.");
        }
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb matt FIL");
        }
        let never = std::sync::atomic::AtomicBool::new(false);
        let run = |argv: Vec<String>| {
            let o = natlabb::speedtest::run_local(&argv, std::time::Duration::from_secs(20), &never);
            if o.code == Some(0) {
                Ok(o.stdout)
            } else {
                Err(o.stderr.trim().to_string())
            }
        };
        let answer = view::read(&t, query, minutes, &run).map_err(anyhow::Error::msg)?;
        if json {
            say!("{}", serde_json::to_string_pretty(&answer)?);
        } else {
            for line in view::lines(&answer) {
                say!("{}", trl(&line));
            }
        }
        Ok(())
    }
    fn modbus(cmd: crate::ModbusCmd) -> anyhow::Result<()> {
        use crate::ModbusCmd as C;
        use natlabb::modbus::{self, state, zones};
        let load = |file: &std::path::Path| -> anyhow::Result<Topology> {
            let t = load_checked(file)?;
            only_here(&t, "Industrinätet")?;
            if !modbus::used(&t) {
                bail!("Ritningen har inga styrenheter.");
            }
            Ok(t)
        };
        let root = || -> anyhow::Result<()> {
            if !is_root() {
                bail!("Kör med sudo: sudo natlabb modbus ...");
            }
            Ok(())
        };
        let run = natlabb::speedtest::run_local;
        let access = |t: &Topology,
                      node: &str,
                      target: &str,
                      register: &str,
                      values: &[u16],
                      count: u16,
                      port: Option<u16>|
         -> anyhow::Result<()> {
            let (call, _) =
                state::resolve(t, node, target, register, values, count, port).map_err(anyhow::Error::msg)?;
            let from = modbus::by_name(t, node).context("enheten")?;
            let answer = state::call(&run, from, &call).map_err(anyhow::Error::msg)?;
            if !answer.ok {
                bail!("{}", trl(&format!("{node} till {target}: {}", answer.error)));
            }
            if call.is_write() {
                say!("{node} skrev {register} i {target}.");
            } else {
                for (i, v) in answer.values.iter().enumerate() {
                    println!("{}:{} = {v}", call.table.word(), usize::from(call.addr) + i);
                }
            }
            Ok(())
        };
        match cmd {
            C::Status { file, json } => {
                let t = load(&file)?;
                root()?;
                let r = state::read(&run, &t);
                if json {
                    println!("{}", serde_json::to_string_pretty(&r)?);
                } else {
                    for line in r.lines() {
                        println!("{}", trl(&line));
                    }
                    let mut all: Vec<_> = r.log.iter().chain(&r.denied).collect();
                    all.sort_by_key(|e| e.access.t);
                    for e in all.iter().skip(all.len().saturating_sub(20)) {
                        let kind = r.plcs.iter().find(|p| p.name == e.plc).map(|p| p.process);
                        println!("{}", trl(&e.text(kind.unwrap_or_default())));
                    }
                }
                Ok(())
            }
            C::Zoner { file } => {
                let t = load_checked(&file)?;
                for line in zones::lines(&t) {
                    println!("{}", trl(&line));
                }
                Ok(())
            }
            C::Las {
                file,
                node,
                target,
                register,
                count,
                port,
            } => {
                let t = load(&file)?;
                root()?;
                access(&t, &node, &target, &register, &[], count, port)
            }
            C::Skriv {
                file,
                node,
                target,
                register,
                values,
                port,
            } => {
                let t = load(&file)?;
                root()?;
                access(&t, &node, &target, &register, &values, 1, port)
            }
        }
    }

    fn iot(
        file: &std::path::Path,
        to: Option<&str>,
        command: Option<&str>,
        json: bool,
    ) -> anyhow::Result<()> {
        use natlabb::iot::{self, state};
        let t = load_checked(file)?;
        only_here(&t, "IoT")?;
        if !iot::used(&t) {
            bail!("Ritningen har inga IoT-enheter.");
        }
        if let (Some(to), Some(command)) = (to, command) {
            if !is_root() {
                bail!("Kör med sudo: sudo natlabb iot FIL --till ENHET --kommando on");
            }
            state::send(&natlabb::speedtest::run_local, &t, to, command).map_err(anyhow::Error::msg)?;
            say!("{}", trf(format!("Skickade {command} till {to}.")));
            return Ok(());
        }
        let r = state::read(&natlabb::speedtest::run_local, &t);
        if json {
            println!("{}", serde_json::to_string_pretty(&r)?);
        } else {
            for line in r.lines() {
                println!("{}", trl(&line));
            }
        }
        Ok(())
    }

    fn pd(file: &std::path::Path, json: bool) -> anyhow::Result<()> {
        use natlabb::pd;
        let t = load_checked(file)?;
        only_here(&t, "Prefixdelegeringen")?;
        let nodes: Vec<_> = t
            .nodes
            .iter()
            .filter(|n| pd::server_of(n).is_some() || pd::client_of(n).is_some())
            .collect();
        if nodes.is_empty() {
            bail!("Ritningen har ingen prefixdelegering.");
        }
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb pd FIL");
        }
        let never = std::sync::atomic::AtomicBool::new(false);
        let mut all = std::collections::BTreeMap::new();
        for n in nodes {
            let out = natlabb::speedtest::run_local(
                &pd::show_argv(&n.name),
                std::time::Duration::from_secs(20),
                &never,
            );
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            all.insert(n.name.clone(), pd::parse_show(&out.stdout, now));
        }
        if json {
            say!("{}", serde_json::to_string_pretty(&all)?);
            return Ok(());
        }
        for (node, l) in &all {
            say!("{node}");
            for x in &l.leases {
                say!("  {}  {}  {} s", x.prefix, x.mac, x.left);
            }
            if let Some(p) = &l.prefix {
                say!("  {p}");
            }
            for (port, addr) in &l.lans {
                say!("  {port}  {addr}");
            }
        }
        Ok(())
    }

    fn srv6(file: &std::path::Path, json: bool) -> anyhow::Result<()> {
        let t = load_checked(file)?;
        let rows = natlabb::srv6::table(&t);
        if rows.is_empty() {
            bail!("Ritningen har ingen SRv6-router.");
        }
        if json {
            say!("{}", serde_json::to_string_pretty(&rows)?);
            return Ok(());
        }
        for r in &rows {
            say!("{}  {}", r.node, r.locator);
            for s in &r.sids {
                say!("  {}  {}", s.sid, s.action);
            }
            for x in &r.routes {
                let vrf = if x.vrf.is_empty() { "-" } else { &x.vrf };
                say!("  {vrf}  {}  {}  {}", x.prefix, x.path, x.segments.join(", "));
            }
        }
        Ok(())
    }

    fn sdwan(file: &std::path::Path, json: bool) -> anyhow::Result<()> {
        use natlabb::sdwan::{self, show};
        let t = load_checked(file)?;
        only_here(&t, "SD-WAN")?;
        let Some(net) = sdwan::build(&t) else {
            bail!("Ritningen har inget SD-WAN som går att bygga.");
        };
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb sdwan FIL");
        }
        let never = std::sync::atomic::AtomicBool::new(false);
        let mut all = Vec::new();
        for o in &net.offices {
            let mut argv = ["ip", "netns", "exec", &o.name].map(String::from).to_vec();
            argv.extend(sdwan::show_argv(&o.name));
            let out = natlabb::speedtest::run_local(&argv, std::time::Duration::from_secs(20), &never);
            match show::parse(&out.stdout) {
                Some(l) => all.push(l),
                None => say_err!("{}", trf(format!("{}: ingen mätning. Är nätet byggt?", o.name))),
            }
        }
        if all.is_empty() {
            bail!("Ingen SD-WAN-agent svarade. Är nätet byggt?");
        }
        if json {
            println!("{}", serde_json::to_string_pretty(&all)?);
        } else {
            for l in &all {
                println!("{}", show::text(l));
            }
        }
        Ok(())
    }
    fn kryptdns(file: &std::path::Path, attempts: bool, json: bool) -> anyhow::Result<()> {
        use natlabb::kryptdns;
        let t = load_checked(file)?;
        only_here(&t, "Krypterad DNS")?;
        if !attempts {
            let rows: Vec<(&str, String)> = t
                .nodes
                .iter()
                .flat_map(|n| kryptdns::describe(n).into_iter().map(|d| (n.name.as_str(), d)))
                .collect();
            if json {
                say!("{}", serde_json::to_string_pretty(&rows)?);
                return Ok(());
            }
            for (node, d) in &rows {
                say!("{node}: {}", trl(d));
            }
            return Ok(());
        }
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb kryptdns FIL --forsok");
        }
        let found =
            kryptdns::read_attempts(&t, &natlabb::speedtest::run_local).map_err(anyhow::Error::msg)?;
        if json {
            let rows: Vec<_> = found.iter().map(|(r, a)| (r, a)).collect();
            say!("{}", serde_json::to_string_pretty(&rows)?);
            return Ok(());
        }
        if found.is_empty() {
            say!("{}", trl("Ingen har försökt än."));
        }
        for (router, a) in &found {
            say!("{router}: {}", trl(&a.line()));
        }
        Ok(())
    }

    fn waf(file: &std::path::Path, probe: bool, from: Option<&str>, json: bool) -> anyhow::Result<()> {
        use natlabb::waf;
        let t = load_checked(file)?;
        only_here(&t, "Webbrandväggen")?;
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb waf FIL");
        }
        let run = &natlabb::speedtest::run_local;
        if probe {
            let all = waf::probe(&t, None, from, run).map_err(anyhow::Error::msg)?;
            if json {
                say!("{}", serde_json::to_string_pretty(&all)?);
            } else {
                for p in &all {
                    say!("{}", trl(&p.line()));
                }
            }
            if all.iter().any(|p| !p.ok()) {
                bail!("Resultatet stämmer inte med inställningarna.");
            }
            return Ok(());
        }
        let events = waf::read_events(&t, 200, run).map_err(anyhow::Error::msg)?;
        if json {
            say!("{}", serde_json::to_string_pretty(&events)?);
            return Ok(());
        }
        if events.is_empty() {
            say!("{}", trl("Inga händelser än."));
        }
        for e in &events {
            say!("{}", trl(&e.line()));
        }
        for (id, what, hits, stopped) in waf::stats(&events) {
            say!(
                "{}",
                trf(format!(
                    "Regel {id}: {hits} träffar, {stopped} stoppade. {}",
                    trl(&what)
                ))
            );
        }
        Ok(())
    }

    fn zerotrust(
        file: &std::path::Path,
        probe: &[String],
        device: Option<&str>,
        json: bool,
    ) -> anyhow::Result<()> {
        use natlabb::zerotrust;
        let t = load_checked(file)?;
        only_here(&t, "Åtkomstgatewayen")?;
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb zerotrust FIL");
        }
        let hour = Some(zerotrust::hour_now());
        if let [user, app] = probe {
            let p = zerotrust::probe(&t, user, device, app, hour, &natlabb::speedtest::run_local)
                .map_err(anyhow::Error::msg)?;
            if json {
                say!("{}", serde_json::to_string_pretty(&p)?);
            } else {
                say!("{}", trl(&p.line()));
            }
            if p.allowed != p.expected {
                bail!("Resultatet stämmer inte med ritningen.");
            }
            return Ok(());
        }
        let log = zerotrust::read_log(&t, 500, &natlabb::speedtest::run_local);
        let o = zerotrust::overview(&t, Some(log), hour).map_err(anyhow::Error::msg)?;
        if json {
            say!("{}", serde_json::to_string_pretty(&o)?);
        } else {
            for line in o.lines() {
                say!("{}", trl(&line));
            }
        }
        Ok(())
    }

    fn gastportal(cmd: crate::GastportalCmd) -> anyhow::Result<()> {
        use crate::GastportalCmd as C;
        use natlabb::gastportal::{self, server};
        let inner = |a: &[&str]| server::main(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        let built = |t: &Topology| -> anyhow::Result<()> {
            only_here(t, "Gästportalen")?;
            if !is_root() {
                bail!("Kör med sudo: sudo natlabb gastportal lista FIL");
            }
            Ok(())
        };
        match cmd {
            C::Server { dir } => inner(&["server", &dir]),
            C::Visa { dir } => inner(&["visa", &dir]),
            C::Koppla { dir, iface, ip } => inner(&["koppla", &dir, &iface, &ip]),
            C::Lista { file, json } => {
                let t = load_checked(&file)?;
                built(&t)?;
                let guests = gastportal::live(&t, &run_in(&t))?;
                if json {
                    say!("{}", serde_json::to_string_pretty(&guests)?);
                } else {
                    for line in gastportal::guest_lines(&guests) {
                        say!("{}", trl(&line));
                    }
                }
                Ok(())
            }
            C::KopplaFran { file, router, adress } => {
                let t = load_checked(&file)?;
                built(&t)?;
                let guests = gastportal::live(&t, &run_in(&t))?;
                let argv =
                    gastportal::disconnect(&t, &guests, &router, adress).map_err(anyhow::Error::msg)?;
                run_in(&t)(&argv)?;
                say!("{adress} är frånkopplad.");
                Ok(())
            }
            C::Koder {
                file,
                router,
                iface,
                count,
                single,
                until,
            } => {
                let mut t = Topology::load(&file)?;
                let codes = gastportal::add_codes(&mut t, &router, iface.as_deref(), count, single, &until)
                    .map_err(anyhow::Error::msg)?;
                t.save(&file)?;
                for c in codes {
                    say!("{}", c);
                }
                say_err!("Sparade i filen. Bygg om nätet för att koderna ska gälla.");
                Ok(())
            }
        }
    }

    fn trafik(
        file: &std::path::Path,
        profile: Option<&str>,
        intensity: Option<&str>,
        seconds: u32,
        json: bool,
    ) -> anyhow::Result<()> {
        use natlabb::trafik::{self, Intensity, Profile, profile::generate, run};
        let t = load_checked(file)?;
        only_here(&t, "Trafikgeneratorn")?;
        let mut traffic = t.traffic.clone();
        if let Some(i) = intensity {
            traffic.intensity = match i {
                "lag" => Intensity::Lag,
                "hog" => Intensity::Hog,
                _ => Intensity::Normal,
            };
        }
        // Utan strömmar i filen och utan val: kontor.
        let chosen = profile.and_then(|p| Profile::ALL.into_iter().find(|x| x.id() == p));
        let chosen = chosen.or_else(|| traffic.streams.is_empty().then_some(Profile::Kontor));
        match chosen {
            Some(Profile::Eget) => traffic.profile = Profile::Eget,
            Some(p) => {
                traffic.profile = p;
                traffic.streams = generate(&t, p, traffic.intensity).map_err(anyhow::Error::msg)?;
            }
            None => {}
        }
        for p in trafik::problems(&{
            let mut c = t.clone();
            c.traffic = traffic.clone();
            c
        }) {
            say_err!("{}", trl(&p));
        }
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb trafik FIL --profil kontor");
        }
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: hanteraren sätter bara en atomär flagga.
            unsafe {
                libc::signal(signal, interrupted as *const () as libc::sighandler_t);
            }
        }
        let r = run::run(
            &natlabb::speedtest::run_local,
            &run::run_lines_local,
            &t,
            &traffic,
            seconds,
            &INTERRUPTED,
            &mut |r| {
                if !json && r.seconds % 5 == 0 {
                    say_err!(
                        "{}",
                        trf(format!(
                            "{} s: {} mäts",
                            r.seconds,
                            run::rate(r.streams.iter().map(|s| s.now_kbit).sum())
                        ))
                    );
                }
            },
        )
        .map_err(anyhow::Error::msg)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&r)?);
        } else {
            for line in r.lines() {
                println!("{}", trl(&line));
            }
        }
        Ok(())
    }

    fn ring(file: &std::path::Path, from: &str, to: &str, seconds: u32, json: bool) -> anyhow::Result<()> {
        use natlabb::voip;
        let t = load_checked(file)?;
        only_here(&t, "Telefonin")?;
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb ring FIL --fran A --till B");
        }
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: hanteraren sätter bara en atomär flagga.
            unsafe {
                libc::signal(signal, interrupted as *const () as libc::sighandler_t);
            }
        }
        let r = voip::calls::ring(
            &natlabb::trafik::run::run_lines_local,
            &voip::effective(&t),
            from,
            to,
            seconds,
            &INTERRUPTED,
            &mut |p| {
                if !json {
                    say_err!("{}", trl(p));
                }
            },
        )
        .map_err(anyhow::Error::msg)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&r)?);
        } else {
            for line in r.lines() {
                println!("{}", trl(&line));
            }
        }
        if !r.answered {
            bail!("Samtalet besvarades inte.");
        }
        Ok(())
    }

    fn faulttest(
        file: &std::path::Path,
        fel: &[String],
        (mellan, tjanst): (&[String], &[String]),
        seconds: u32,
        json: bool,
        save: Option<&str>,
        in_report: bool,
    ) -> anyhow::Result<()> {
        use natlabb::faulttest;
        let t = load_checked(file)?;
        only_here(&t, "Feltestet")?;
        if fel.is_empty() {
            say!("Fel som går att prova (--fel):");
            for f in faulttest::choices(&t) {
                say!(
                    "  {:<30} {}",
                    faulttest::spec(&t, &f),
                    trl(&faulttest::label(&t, &f))
                );
            }
            return Ok(());
        }
        let req = faulttest::Request {
            faults: fel
                .iter()
                .map(|s| faulttest::parse_fault(&t, s))
                .collect::<anyhow::Result<_>>()?,
            pairs: mellan
                .iter()
                .map(|s| faulttest::parse_pair(s))
                .collect::<anyhow::Result<_>>()?,
            seconds,
            services: tjanst
                .iter()
                .map(|s| faulttest::parse_service(&t, s))
                .collect::<anyhow::Result<_>>()?,
        };
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb faulttest FIL --fel ... --mellan ...");
        }
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            // SAFETY: hanteraren sätter bara en atomär flagga.
            unsafe {
                libc::signal(signal, interrupted as *const () as libc::sighandler_t);
            }
        }
        let run = faulttest::run(
            &t,
            &options_for(file),
            &req,
            faulttest::local_exec(),
            &INTERRUPTED,
            &mut |line| say_err!("{line}"),
        )?;
        if json {
            println!("{}", serde_json::to_string_pretty(&run)?);
        } else {
            print!("{}", trl(&run.text()));
        }
        if let Some(name) = save {
            let before = faulttest::load_saved(file)?
                .into_iter()
                .rfind(|s| s.name != name && s.run.specs == run.specs);
            faulttest::save(file, name, &run, in_report)?;
            say_err!("Sparade i {}.", faulttest::saved_path(file).display());
            if let Some(b) = before {
                say_err!("Jämfört med {}:", b.name);
                for line in faulttest::compare(&b.run, &run) {
                    say_err!("  {line}");
                }
            }
        }
        Ok(())
    }

    fn lab_test(
        file: &std::path::Path,
        drawing_only: bool,
        json: bool,
        junit: Option<&std::path::Path>,
        only: Option<&str>,
    ) -> anyhow::Result<u8> {
        use natlabb::labbtest::{self, Net, output, state};
        let t = Topology::load(file)?;
        let ids = only.map(|w| labbtest::matching(&t, w));
        if let (Some(w), Some(ids)) = (only, &ids)
            && ids.is_empty()
        {
            bail!("Inget test heter \"{w}\".");
        }
        if labbtest::selected(&t, ids.as_deref()).is_empty() {
            bail!("Labbet har inga påslagna tester.");
        }
        if let Some(out) = junit
            && std::fs::canonicalize(out).ok() == std::fs::canonicalize(file).ok()
            && out.exists()
        {
            bail!("JUnit-filen får inte skriva över labbfilen.");
        }
        let never = std::sync::atomic::AtomicBool::new(false);
        let run = |argv: &[String], timeout| match natlabb::allow::check(argv) {
            Ok(()) => natlabb::speedtest::run_local(argv, timeout, &never),
            Err(e) => natlabb::exec::Output {
                code: None,
                stdout: String::new(),
                stderr: e,
            },
        };
        let net = if drawing_only {
            Net::Off
        } else if natlabb::machines::used(&t) {
            Net::Unavailable(
                "Ett labb på flera datorer provas i programmets fönster, eller med --ritning.".into(),
            )
        } else if !labbtest::is_built(&t, &run) {
            Net::Unavailable("Nätet är inte byggt.".into())
        } else if !is_root() {
            Net::Unavailable("Kör med sudo för att prova det byggda nätet.".into())
        } else {
            Net::Built {
                applied: &t,
                run: &run,
            }
        };
        let tried_net = !matches!(net, Net::Off);
        let results = labbtest::run(&t, ids.as_deref(), &net, Default::default());
        let changes = state::record_file(file, &t, &results, tried_net);
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(&output::json(&results, &changes))?
            );
        } else {
            for line in output::lines(&results, &changes) {
                println!("{line}");
            }
        }
        if let Some(out) = junit {
            let suite = file
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            std::fs::write(out, output::junit(&suite, &results))
                .with_context(|| format!("kunde inte skriva {}", out.display()))?;
        }
        Ok(output::exit_code(&results))
    }

    fn report(
        file: &std::path::Path,
        out: Option<std::path::PathBuf>,
        recording: Option<String>,
        extra: natlabb::report::Extra,
    ) -> anyhow::Result<()> {
        let t = Topology::load(file)?;
        let out = out.unwrap_or_else(|| file.with_extension("html"));
        natlabb::report::write_with(&t, &out, Some(file), recording.as_deref(), extra)?;
        say!("Skrev {}.", out.display());
        Ok(())
    }

    fn options() -> PlanOptions {
        PlanOptions::detect(std::env::var("SUDO_UID").ok().and_then(|s| s.parse().ok()))
    }

    fn print_problems(t: &Topology, problems: &[Problem]) {
        for p in problems {
            let level = tr(if p.severity == Severity::Error {
                "FEL"
            } else {
                "VARNING"
            });
            let mut what = String::new();
            if let Some(n) = p.node.and_then(|id| t.node(id)) {
                what = format!(" [{}]", n.name);
            }
            if let Some(l) = p.link.and_then(|id| t.link(id)) {
                let name = |id| t.node(id).map(|n| n.name.as_str()).unwrap_or("?");
                what.push_str(&format!(" [länk {} - {}]", name(l.a.node), name(l.b.node)));
            }
            say!("{level}{what}: {}", p.message);
        }
    }

    fn options_for(file: &std::path::Path) -> PlanOptions {
        let lab = file
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        options()
            .with_lab(&lab)
            .with_data_lab(&natlabb::journal::lab_key(file))
    }

    /// Journalen för topologifilen `file` (i användarens tillståndskatalog, se `natlabb::journal`).
    fn journal_of(file: &std::path::Path) -> natlabb::journal::Journal {
        natlabb::journal::Journal::open(&natlabb::journal::lab_key(file))
    }

    fn load_checked(file: &std::path::Path) -> anyhow::Result<Topology> {
        let t = Topology::load(file)?;
        let problems = validate::validate(&t);
        if validate::has_errors(&problems) {
            print_problems(&t, &problems);
            bail!("topologin har fel; inget byggdes");
        }
        Ok(t)
    }

    fn plan_cmd(
        file: &std::path::Path,
        from: Option<&std::path::Path>,
        live: bool,
        commands: bool,
    ) -> anyhow::Result<()> {
        use natlabb::backend::NetworkBackend;
        let t = Topology::load(file)?;
        let old = from.map(Topology::load).transpose()?;
        let problems = validate::validate(&t);
        if !problems.is_empty() {
            print_problems(&t, &problems);
            say!();
        }
        let opts = options_for(file);
        let (state, owners) = if live {
            if !is_root() {
                bail!("Kör med sudo för att läsa av datorn: sudo natlabb plan FIL --live");
            }
            let mut topos = vec![&t];
            topos.extend(old.as_ref());
            let b = LinuxBackend::new(runner_for(&topos), Some(journal_of(file)));
            (Some(b.inspect(&t)), Some(b.owners(&t)))
        } else {
            (None, None)
        };
        let p = preview::preview(old.as_ref(), &t, &opts, state.as_ref(), owners.as_ref());
        print!("{}", trl(&p.to_text(commands)));
        say!("{}", p.summary());
        Ok(())
    }

    /// Fråga användaren; utan terminal nekas det så att inget riskfyllt körs av misstag i ett skript.
    fn confirm(question: &str) -> bool {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            return false;
        }
        eprint!("{} {} ", trl(question), if english() { "[y/N]" } else { "[j/N]" });
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).is_ok()
            && matches!(s.trim().to_lowercase().as_str(), "j" | "ja" | "y" | "yes")
    }

    fn print_progress() -> natlabb::backend::ProgressFn {
        use natlabb::backend::Progress;
        Box::new(|p| match p {
            Progress::Start { line, .. } => println!("$ {line}"),
            Progress::Done { output, .. } if !output.is_empty() => println!("{output}"),
            Progress::UndoStart { line, .. } => say!("ångra: $ {line}"),
            Progress::UndoDone {
                ok: false, output, ..
            } => println!("{output}"),
            Progress::Note(n) => say!("{n}"),
            _ => {}
        })
    }

    fn apply(
        file: &std::path::Path,
        dry_run: bool,
        keep: bool,
        resume: bool,
        old: Option<Topology>,
        yes: bool,
    ) -> anyhow::Result<()> {
        use natlabb::backend::{ApplyMode, DryRunBackend, NetworkBackend, Pos};
        let t = load_checked(file)?;
        if !dry_run && !is_root() {
            bail!("Kör med sudo: sudo natlabb apply FIL");
        }
        let opts = options_for(file);
        let topos: Vec<&Topology> = std::iter::once(&t).chain(old.as_ref()).collect();
        let owners =
            (!dry_run).then(|| LinuxBackend::new(runner_for(&topos), Some(journal_of(file))).owners(&t));
        let p = preview::preview(old.as_ref(), &t, &opts, None, owners.as_ref());
        let mode = if keep {
            ApplyMode::StopAndKeep
        } else {
            ApplyMode::StopAndRollback
        };
        if dry_run {
            print!("{}", trl(&p.to_text(true)));
            let denied: Vec<String> = p
                .plan
                .cmds()
                .filter_map(|c| {
                    natlabb::allow::check(&c.argv)
                        .err()
                        .map(|e| format!("{}: {e}", plan::cmd_line(&c.argv)))
                })
                .collect();
            for d in &denied {
                say!("Skulle nekas av säkerhetsregel: {d}");
            }
            let mut b = DryRunBackend::new();
            let r = b.apply(&p.plan, mode);
            say!("Torrkörning: {} kommandon, inget kördes.", r.done.len());
            return Ok(());
        }
        let mut backend = LinuxBackend::new(runner_for(&topos), Some(journal_of(file)));
        let mut from_pos = Pos::default();
        if resume {
            let run = backend
                .journal()
                .and_then(|j| j.last_run())
                .context("ingen tidigare körning i journalen; kör apply utan --resume")?;
            let Some((step, cmd)) = run.failed_at() else {
                bail!("förra körningen misslyckades inte; kör apply utan --resume");
            };
            if run.undone() > 0 {
                bail!("förra körningen ångrades (det som byggts är borta); kör apply utan --resume");
            }
            if run.header.plan_hash != natlabb::journal::plan_hash(&p.plan) {
                bail!("topologin har ändrats sedan körningen som misslyckades; kör apply utan --resume");
            }
            from_pos = Pos { step, cmd };
            say!(
                "Fortsätter från steg {}, kommando {} i förra körningen.",
                step + 1,
                cmd + 1
            );
        } else if p.needs_confirmation && !yes {
            print!("{}", trl(&p.to_text(false)));
            if !confirm("Det här är en riskfylld eller borttagande ändring. Fortsätta?") {
                bail!("avbrutet; inget byggdes (kör om med --yes för att godkänna)");
            }
        }
        backend.set_progress(Some(print_progress()));
        let r = if resume {
            backend.resume(&p.plan, from_pos, mode)
        } else {
            backend.apply(&p.plan, mode)
        };
        say!();
        print!("{}", trl(&r.report()));
        if let Some(path) = &r.journal_path {
            say!("Journal: {}", path.display());
        }
        if !r.ok {
            bail!("bygget misslyckades");
        }
        Ok(())
    }

    fn uppdrag_task(e: &natlabb::uppdrag::Exercise, n: usize) -> anyhow::Result<&natlabb::uppdrag::Task> {
        n.checked_sub(1)
            .and_then(|i| e.tasks.get(i))
            .with_context(|| format!("uppgift {n} finns inte; filen har {}", e.tasks.len()))
    }

    fn uppdrag_cmd(cmd: UppdragCmd) -> anyhow::Result<()> {
        use natlabb::uppdrag::{self, Exercise};
        match cmd {
            UppdragCmd::Visa { file } => {
                let e = Exercise::load(&file)?;
                let kind = tr(if e.exam { "Prov" } else { "Uppdrag" });
                println!("{kind}: {}", e.title);
                if !e.description.is_empty() {
                    println!("{}", e.description);
                }
                if let Some(m) = e.minutes {
                    say!("Tidsgräns: {m} minuter");
                }
                say!("Poäng: {}", e.max_points());
                for (i, t) in e.tasks.iter().enumerate() {
                    say!("\nUppgift {}: {} ({} p)", i + 1, t.title, t.points);
                    if !t.instructions.is_empty() {
                        println!("{}", t.instructions);
                    }
                    if e.closed {
                        say!("Målen finns hos läraren, som rättar.");
                    } else {
                        say!("Mål:");
                        for g in &t.goals {
                            println!("  - {}", trl(&g.text()));
                        }
                    }
                    for q in &t.questions {
                        say!("Fråga ({} p): {}", q.points, q.text);
                        for o in &q.options {
                            println!("  * {o}");
                        }
                    }
                }
                say!("\nDet här körs om nätet byggs:");
                for c in uppdrag::contents(&e) {
                    say!("  {c}");
                }
                Ok(())
            }
            UppdragCmd::Start { file, out, task } => {
                let e = Exercise::load(&file)?;
                let t = uppdrag_task(&e, task)?.start_topology();
                natlabb::skydd::create(&out, &t)?;
                say!("Skrev {}", out.display());
                Ok(())
            }
            UppdragCmd::LamnaIn {
                file,
                labs,
                out,
                name,
                answers,
                live,
            } => {
                use natlabb::klassrum;
                let e = Exercise::load(&file)?;
                if labs.len() != e.tasks.len() {
                    bail!("ange en labbfil per uppgift ({} stycken)", e.tasks.len());
                }
                if live && !is_root() {
                    bail!("Kör med sudo för att pröva i det byggda nätet.");
                }
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let mut answers = answers.into_iter();
                let mut tasks = Vec::new();
                for (task, lab) in e.tasks.iter().zip(&labs) {
                    let topo = Topology::load(lab)?;
                    let evidence = if live {
                        klassrum::collect(&klassrum::probe_set(&topo), &|argv| local_run(argv).ok())
                    } else {
                        Default::default()
                    };
                    let given: Vec<String> = answers.by_ref().take(task.questions.len()).collect();
                    let results = if e.closed {
                        Vec::new()
                    } else {
                        let (l, _) = klassrum::live_results(task, &topo, &evidence);
                        uppdrag::grade_all(task, &topo, &l, &given)
                            .iter()
                            .map(|g| g.ok)
                            .collect()
                    };
                    tasks.push(klassrum::TaskAnswer {
                        hints: 0,
                        answers: given,
                        drawing: topo,
                        evidence,
                        results,
                    });
                }
                klassrum::Submission {
                    version: klassrum::VERSION,
                    assignment: klassrum::Assignment {
                        id: e.id.clone(),
                        sha256: klassrum::assignment_hash(&e),
                        title: e.title.clone(),
                    },
                    student: name,
                    started: now,
                    finished: now,
                    attempt: 1,
                    tasks,
                    sha256: String::new(),
                }
                .save(&out)?;
                say!("Skrev {}", out.display());
                Ok(())
            }
            UppdragCmd::Check {
                file,
                lab,
                task,
                live,
            } => {
                let e = Exercise::load(&file)?;
                if e.closed {
                    bail!("Det här är ett prov: läraren rättar. Lämna in med uppdrag lamna-in.");
                }
                let t = uppdrag_task(&e, task)?;
                let topo = Topology::load(&lab)?;
                let mut results = std::collections::BTreeMap::new();
                if live {
                    if !is_root() {
                        bail!("Kör med sudo för att pröva i det byggda nätet.");
                    }
                    for (i, p) in uppdrag::probes(&topo, t) {
                        let out = local_run(&p.argv).ok();
                        results.insert(i, p.passed(out.as_deref()));
                    }
                }
                let graded = uppdrag::grade(t, &topo, &results);
                for g in &graded {
                    println!(
                        "{} {}",
                        tr(if g.ok { "godkänd  " } else { "underkänd" }),
                        trl(&g.text)
                    );
                    if !g.why.is_empty() {
                        println!("          {}", trl(&g.why));
                    }
                }
                if !uppdrag::passed(&graded) {
                    bail!("uppgiften är inte löst");
                }
                say!("Uppgiften är löst ({} p).", t.points);
                Ok(())
            }
        }
    }

    fn klassrum_cmd(cmd: KlassrumCmd) -> anyhow::Result<()> {
        use natlabb::klassrum;
        use natlabb::uppdrag::Exercise;
        match cmd {
            KlassrumCmd::Elevfil { uppdrag, ut } => {
                let e = Exercise::load(&uppdrag)?.student_version();
                natlabb::skydd::create_new(&ut, e.to_json()?.as_bytes(), e.has_secrets())
                    .with_context(|| format!("kunde inte skriva {}", ut.display()))?;
                say!("Skrev {}", ut.display());
                Ok(())
            }
            KlassrumCmd::Ratta {
                uppdrag,
                mapp,
                json,
                csv,
                html,
            } => {
                let o = klassrum::overview(&Exercise::load(&uppdrag)?, &mapp)?;
                if let Some(path) = html {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    klassrum::write_new(&path, &klassrum::html(&o, &natlabb::exam::local_time(now)))?;
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&o)?);
                } else if csv {
                    print!("{}", klassrum::csv(&o));
                } else {
                    say!("{}: {} inlämningar", o.title, o.students.len());
                    for s in &o.students {
                        say!("{}: {} av {} p", s.student, s.total, s.max);
                        for w in &s.warnings {
                            println!("  {}", trl(w));
                        }
                    }
                    if !o.mistakes.is_empty() {
                        say!("Vanligaste felen:");
                        for m in &o.mistakes {
                            println!("  {}x {}", m.failed, trl(&m.goal));
                        }
                    }
                }
                for (file, why) in &o.errors {
                    say_err!("{file}: {}", trl(why));
                }
                Ok(())
            }
        }
    }

    fn ovning(
        level: &str,
        seed: Option<u64>,
        template: Option<&str>,
        out: &std::path::Path,
    ) -> anyhow::Result<()> {
        use natlabb::slump::{self, Level};
        let level = Level::parse(level).context("svårigheten ska vara latt, medel eller svar")?;
        let seed = seed.unwrap_or_else(slump::random_seed);
        let g = match template {
            Some(id) => slump::generate_on(level, seed, id, None)?,
            None => slump::generate(level, seed)?,
        };
        natlabb::skydd::create_new(out, g.exercise.to_json()?.as_bytes(), g.exercise.has_secrets())
            .with_context(|| format!("kunde inte skriva {}", out.display()))?;
        say!("{}", g.exercise.title);
        say!("Skrev {}. Börja med:", out.display());
        say!("  natlabb uppdrag start {} labb.json", out.display());
        Ok(())
    }

    /// Läget i det byggda nätet, om det går att läsa och något av det finns.
    fn snapshot_live(t: &Topology) -> Option<natlabb::snapshot::NetState> {
        if !is_root() {
            say_err!("Obs: utan sudo tas bara ritningen med, inte nätets läge.");
            return None;
        }
        let live = natlabb::snapshot::collect_live(t, &run_in(t));
        if live.is_none() {
            say_err!("Obs: nätet är inte byggt; bara ritningen tas med.");
        }
        live
    }

    fn snapshot_cmd(cmd: SnapshotCmd) -> anyhow::Result<()> {
        use natlabb::snapshot;
        match cmd {
            SnapshotCmd::Save { file, name } => {
                let t = Topology::load(&file)?;
                let s = snapshot::new(&name, &t, snapshot_live(&t))?;
                let path = snapshot::save(&file, &s)?;
                say!("Sparade \"{}\" i {}.", s.name, path.display());
            }
            SnapshotCmd::List { file } => {
                let (all, bad) = snapshot::list(&file)?;
                for b in bad {
                    say_err!("Gick inte att läsa {b}");
                }
                if all.is_empty() {
                    say!("Inga ögonblicksbilder.");
                } else {
                    let rows: Vec<Vec<String>> = all
                        .iter()
                        .map(|s| {
                            vec![
                                s.name.clone(),
                                natlabb::journal::fmt_time(s.time),
                                tr(if s.live.is_some() { "ja" } else { "nej" }).into(),
                            ]
                        })
                        .collect();
                    print!(
                        "{}",
                        text_table(&[tr("NAMN"), tr("TID (UTC)"), tr("LÄGE")], &rows)
                    );
                }
            }
            SnapshotCmd::Diff { file, a, b } => {
                let first = snapshot::load(&file, &a)?;
                let second = match b {
                    Some(b) => snapshot::load(&file, &b)?,
                    None => {
                        let t = Topology::load(&file)?;
                        let live = first.live.is_some().then(|| snapshot_live(&t)).flatten();
                        snapshot::new("nu", &t, live)?
                    }
                };
                print!("{}", trl(&snapshot::compare(&first, &second).text()));
            }
            SnapshotCmd::Restore {
                file,
                name,
                apply: build,
                yes,
            } => {
                if build && !is_root() {
                    bail!("Kör med sudo för att bygga: sudo natlabb snapshot restore FIL NAMN --apply");
                }
                let s = snapshot::load(&file, &name)?;
                let old = Topology::load(&file)?;
                if old == s.topology {
                    say!("Ritningen är redan som i \"{}\".", s.name);
                } else {
                    let backup = format!("före återställning {}", natlabb::journal::now());
                    snapshot::save(&file, &snapshot::new(&backup, &old, None)?)?;
                    s.topology.save(&file)?;
                    say!(
                        "{} är återställd till \"{}\". Den tidigare ritningen sparades som \"{backup}\".",
                        file.display(),
                        s.name
                    );
                }
                if build {
                    apply(&file, false, false, false, Some(old), yes)?;
                }
            }
            SnapshotCmd::Delete { file, name } => {
                snapshot::delete(&file, &name)?;
                say!("Tog bort \"{}\".", name.trim());
            }
        }
        Ok(())
    }

    fn recording_cmd(cmd: RecordingCmd) -> anyhow::Result<()> {
        use natlabb::inspelning::{self, Recording, uppspelare};
        match cmd {
            RecordingCmd::List { file } => {
                let (all, bad) = inspelning::list(&file)?;
                for b in bad {
                    say_err!("Gick inte att läsa {b}");
                }
                if all.is_empty() {
                    say!("Inga inspelningar.");
                } else {
                    let rows: Vec<Vec<String>> = all
                        .iter()
                        .map(|e| {
                            vec![
                                natlabb::journal::fmt_time(e.start),
                                inspelning::clock(e.seconds * 1000),
                                e.path.display().to_string(),
                            ]
                        })
                        .collect();
                    print!(
                        "{}",
                        text_table(&[tr("TID (UTC)"), tr("LÄNGD"), tr("FIL")], &rows)
                    );
                }
            }
            RecordingCmd::Show { file, time, json } => {
                let rec = Recording::load(&file)?;
                let time = time.map(|s| (s.max(0.0) * 1000.0) as u64);
                let view = uppspelare::view(&rec, time);
                if json {
                    println!("{}", serde_json::to_string_pretty(&view)?);
                } else {
                    print!("{}", trl(&view.text()));
                }
            }
        }
        Ok(())
    }

    /// Spelar in det byggda nätet i `seconds` sekunder.
    fn record(file: &std::path::Path, seconds: u64) -> anyhow::Result<()> {
        use natlabb::inspelning::{self, MAX_MS, Recorder};
        if !is_root() {
            bail!("Kör med sudo för att spela in: sudo natlabb spela-in FIL --sekunder N");
        }
        let t = Topology::load(file)?;
        let seconds = seconds.min(MAX_MS / 1000);
        let names: Vec<String> = t
            .nodes
            .iter()
            .filter(|n| n.kind.is_switch() || n.netns().is_some() || n.kind == NodeKind::Host)
            .map(|n| n.name.clone())
            .collect();
        let read = {
            let (t, names) = (t.clone(), names.clone());
            move || {
                let (live, net) = natlabb::snapshot::collect_both(&t, &run_in(&t));
                (net.is_some(), inspelning::state_from(net.as_ref(), &live, &names))
            }
        };
        let (built, first) = read();
        if !built {
            bail!("Nätet är inte byggt. Bygg det först.");
        }
        let mut rec = Recorder::create(file, &t, natlabb::journal::now())?;
        say!("Spelar in i {}. Avbryt med Ctrl+C.", rec.path().display());
        let run = run_in(&t);
        let mut spaces: Vec<Option<&str>> = vec![None];
        spaces.extend(t.nodes.iter().filter_map(|n| n.netns()).map(Some));
        let start = std::time::Instant::now();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            // Slutar när mottagaren är borta.
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3));
                if tx.send(read().1).is_err() {
                    break;
                }
            }
        });
        let mut first = Some(first);
        let mut last: Option<std::time::Instant> = None;
        for tick in 1..=seconds + 1 {
            let mut status = natlabb::status::StatusMap::new();
            for ns in &spaces {
                if let Ok(out) = run(&natlabb::status::query_argv(*ns)) {
                    natlabb::status::parse_into(&mut status, *ns, &out);
                }
            }
            let secs = last.map_or(0.0, |l| l.elapsed().as_secs_f32());
            last = Some(std::time::Instant::now());
            rec.status(&t, &status, secs);
            if let Some(state) = first.take().into_iter().chain(rx.try_iter()).last() {
                rec.full_reading(state);
            }
            let now = start.elapsed().as_millis() as u64;
            rec.commit(now)?;
            if rec.stopped().is_some() || tick > seconds {
                break;
            }
            let next = std::time::Duration::from_secs(tick);
            std::thread::sleep(next.saturating_sub(start.elapsed()));
        }
        rec.stop(start.elapsed().as_millis() as u64, "Stoppad")?;
        if let Some(reason) = rec.stopped().filter(|r| *r != "Stoppad") {
            say!("{reason}");
        }
        say!("Sparade inspelningen {}.", rec.name());
        Ok(())
    }

    fn left_out(skipped: &[String]) {
        if !skipped.is_empty() {
            say_err!("Följde inte med:");
            for s in skipped {
                say_err!("  {s}");
            }
        }
    }

    fn export_cmd(cmd: ExportCmd) -> anyhow::Result<()> {
        match cmd {
            ExportCmd::Clab { file, out } => {
                let e = natlabb::clab::export(&Topology::load(&file)?);
                match out {
                    Some(out) => {
                        if std::fs::canonicalize(&out).ok() == std::fs::canonicalize(&file).ok() {
                            bail!("Exporten får inte skriva över labbfilen.");
                        }
                        std::fs::write(&out, &e.text)
                            .with_context(|| format!("kunde inte skriva {}", out.display()))?;
                        say!("Sparade {}.", out.display());
                    }
                    None => print!("{}", e.text),
                }
                left_out(&e.skipped);
            }
            ExportCmd::Ansible { file, out } => {
                let b = natlabb::ansible::export(&Topology::load(&file)?);
                let dir = out.unwrap_or_else(|| {
                    let mut name = file.file_stem().unwrap_or_default().to_os_string();
                    name.push("-ansible");
                    file.with_file_name(name)
                });
                natlabb::ansible::write(&b, &dir)?;
                say!("Sparade playbook och inventory i {}.", dir.display());
                left_out(&b.skipped);
            }
        }
        Ok(())
    }

    fn terraform_cmd(file: &std::path::Path, dir: &std::path::Path) -> anyhow::Result<()> {
        let topo = Topology::load(file)?;
        let e = natlabb::prognat::terraform::export(&topo);
        let state = natlabb::ssh::keys::state_dir().context("hittar ingen tillståndskatalog")?;
        let lab = natlabb::journal::lab_key(file);
        natlabb::prognat::terraform::write(&e, dir, &state, &lab).map_err(anyhow::Error::msg)?;
        say!("Sparade main.tf i {}.", dir.display());
        left_out(&e.skipped);
        Ok(())
    }

    fn import_cmd(cmd: ImportCmd) -> anyhow::Result<()> {
        let ImportCmd::Clab { file, out } = cmd;
        let i = natlabb::clab::load(&file)?;
        write_drawing(&i.topo, out)?;
        left_out(&i.skipped);
        Ok(())
    }

    fn what_if(file: &std::path::Path, without: &[String], weak: bool, json: bool) -> anyhow::Result<()> {
        use natlabb::vadhanderom as wi;
        let t = Topology::load(file)?;
        let items: Vec<wi::Item> = without
            .iter()
            .map(|s| wi::parse(&t, s))
            .collect::<Result<_, _>>()
            .map_err(anyhow::Error::msg)?;
        let impact = match items.is_empty() {
            true => None,
            false => Some(wi::analyze(&t, &items).map_err(anyhow::Error::msg)?),
        };
        let weak = weak
            .then(|| wi::weak_points(&t, &|_, _| {}, &std::sync::atomic::AtomicBool::new(false)))
            .flatten();
        if json {
            let out = serde_json::json!({"impact": impact, "weak_points": weak});
            println!("{}", serde_json::to_string_pretty(&out)?);
            return Ok(());
        }
        if let Some(i) = &impact {
            print!("{}", wi::text(i));
        }
        if let Some(w) = &weak {
            print!("{}", wi::weak_text(w));
        }
        Ok(())
    }

    fn calc_net(net: &str, parts: Option<u32>) -> anyhow::Result<()> {
        use natlabb::adressplan as ap;
        let net = ap::Net::parse(net).context("Ange nätet som t.ex. 10.0.0.0/22.")?;
        let c = ap::calc(net);
        say!("Nätadress: {}", c.network);
        say!("Broadcast: {}", c.broadcast);
        say!("Mask: {}", c.mask);
        say!("Wildcardmask: {}", c.wildcard);
        say!(
            "Användbara: {} av {} ({} - {})",
            c.usable,
            c.addresses,
            c.first,
            c.last
        );
        if let Some(parts) = parts {
            let all = ap::split(net, parts).map_err(anyhow::Error::msg)?;
            for n in all {
                let c = ap::calc(n);
                say!("{}: {} - {}, {} adresser", c.network, c.first, c.last, c.usable);
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn address_plan(
        file: &std::path::Path,
        blocks: &str,
        mut opts: natlabb::adressplan::Options,
        locked: &[String],
        unlocked: &[String],
        json: bool,
        csv: Option<std::path::PathBuf>,
        report: Option<std::path::PathBuf>,
        out: Option<std::path::PathBuf>,
    ) -> anyhow::Result<()> {
        use natlabb::adressplan as ap;
        let t = Topology::load(file)?;
        (opts.nets, opts.v6) = ap::parse_blocks(blocks).map_err(anyhow::Error::msg)?;
        let segments = ap::segments(&t);
        for (names, set) in [(locked, &mut opts.locked), (unlocked, &mut opts.unlocked)] {
            for name in names {
                let hits: Vec<_> = segments.iter().filter(|s| &s.name == name).collect();
                if hits.is_empty() {
                    bail!("Det finns inget nät som heter {name}.");
                }
                set.extend(hits.iter().map(|s| s.key.clone()));
            }
        }
        let plan = ap::plan(&t, &opts).map_err(anyhow::Error::msg)?;
        let create = |path: &std::path::Path, text: &str| {
            use std::io::Write;
            std::fs::File::create_new(path)
                .and_then(|mut f| f.write_all(text.as_bytes()))
                .with_context(|| format!("kunde inte skapa {}", path.display()))
        };
        if let Some(path) = &csv {
            create(path, &ap::csv(&plan))?;
        }
        if let Some(path) = &report {
            create(path, "")?;
            let extra = natlabb::report::Extra {
                nets: true,
                weak_points: false,
            };
            natlabb::report::write_with(&plan.result, path, Some(file), None, extra)?;
        }
        if json {
            println!("{}", serde_json::to_string_pretty(&ap::json(&plan))?);
        } else {
            print!("{}", ap::text(&plan));
        }
        if let Some(out) = out {
            natlabb::skydd::create_like(file, &out, &plan.result)?;
            say!(
                "Sparade {} ({} enheter, {} kablar).",
                out.display(),
                plan.result.nodes.len(),
                plan.result.links.len()
            );
        }
        Ok(())
    }

    fn import_config(
        files: &[std::path::PathBuf],
        from: &str,
        out: Option<std::path::PathBuf>,
    ) -> anyhow::Result<()> {
        use natlabb::import::{self, Vendor};
        if files.is_empty() {
            bail!("Ingen fil att läsa.");
        }
        let i = if files.iter().any(|f| import::is_project(f)) {
            import::load_project(files)?
        } else {
            import::import_as(&import::read_files(files)?, Vendor::from_name(from))?
        };
        write_drawing(&i.topo, out)?;
        for line in i.report.lines() {
            say_err!("{line}");
        }
        Ok(())
    }

    fn write_drawing(topo: &Topology, out: Option<std::path::PathBuf>) -> anyhow::Result<()> {
        let json = topo.to_json()?;
        match out {
            Some(out) => {
                natlabb::skydd::create_new(&out, json.as_bytes(), natlabb::skydd::has_secrets(topo))
                    .with_context(|| format!("kunde inte skapa {}", out.display()))?;
                say!(
                    "Sparade {} ({} enheter, {} kablar).",
                    out.display(),
                    topo.nodes.len(),
                    topo.links.len()
                );
            }
            None => println!("{json}"),
        }
        Ok(())
    }

    fn teardown(file: &std::path::Path, force: bool, dry_run: bool) -> anyhow::Result<()> {
        use natlabb::backend::NetworkBackend;
        let t = Topology::load(file)?;
        if !is_root() {
            bail!("Kör med sudo: sudo natlabb teardown FIL");
        }
        let _ = dry_run;
        let mut backend = LinuxBackend::new(runner_for(&[&t]), Some(journal_of(file)));
        if dry_run {
            let (p, skipped) = if natlabb::machines::used(&t) {
                let owned = journal_of(file).owned();
                let full = plan::teardown_plan(&t);
                let (p, skipped, _) = natlabb::machines::filter(&runner_for(&[&t]), &full, &t, &owned, force);
                (p, skipped)
            } else {
                backend_filter(&t, &backend.owners(&t), force)
            };
            for c in p.cmds() {
                println!("$ {}", plan::cmd_line(&c.argv));
            }
            for k in &skipped {
                say!("Lämnas kvar: {}", k.reason);
            }
            say!("Torrkörning: inget kördes.");
            return Ok(());
        }
        backend.set_progress(Some(print_progress()));
        let r = backend.teardown(&t, force);
        say!();
        print!("{}", trl(&r.report()));
        if !r.skipped.is_empty() {
            say!(
                "Allt som saknar märke lämnades kvar. Byggdes nätet av Nätlabb 0.4.0 (utan märken)? Kör då om med --force."
            );
        }
        if t.nodes
            .iter()
            .any(|n| n.ns.services.iter().any(|s| natlabb::svcdata::kind(s).is_some()))
        {
            say!(
                "Filer och brev ligger kvar i {} (se `natlabb data list`).",
                natlabb::svcdata::ROOT
            );
        }
        if !r.ok {
            bail!("nedrivningen misslyckades");
        }
        Ok(())
    }

    fn backend_filter(
        t: &Topology,
        owners: &natlabb::backend::Owners,
        force: bool,
    ) -> (Plan, Vec<natlabb::backend::Skipped>) {
        natlabb::backend::filter_teardown(&plan::teardown_plan(t), owners, force)
    }

    fn journal_cmd(file: &std::path::Path, last: usize, details: bool) -> anyhow::Result<()> {
        let j = journal_of(file);
        let runs = j.last_runs(last.max(1));
        if runs.is_empty() {
            say!(
                "Ingen journal än för {} (förväntad plats: {}).",
                file.display(),
                j.path().map(|p| p.display().to_string()).unwrap_or_default()
            );
            return Ok(());
        }
        for r in &runs {
            println!("#{}  {}", r.header.id, trl(&r.summary()));
        }
        if details {
            let r = &runs[0];
            say!();
            for e in &r.entries {
                let st = match &e.status {
                    natlabb::journal::Status::Ok => "ok".to_string(),
                    natlabb::journal::Status::Failed(m) => trf(format!("FEL: {m}")),
                    natlabb::journal::Status::Skipped(m) => trf(format!("hoppade över: {m}")),
                    natlabb::journal::Status::Undone => tr("ångrad").to_string(),
                    natlabb::journal::Status::UndoFailed(m) => trf(format!("kunde inte ångras: {m}")),
                };
                println!(
                    "{:?} {}.{}  {}  [{}]",
                    e.phase,
                    e.step + 1,
                    e.cmd + 1,
                    plan::cmd_line(&e.argv),
                    st
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use natlabb::azure::AzVm;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        let args: Vec<String> = std::iter::once("natlabb")
            .chain(args.iter().copied())
            .map(String::from)
            .collect();
        like_main(|| Cli::try_parse_from(args))
    }

    /// Kör `f` med samma stack som programmets huvudtråd (8 MB). Testens trådar
    /// har bara 2 MB, och det räcker inte för alla kommandon.
    fn like_main<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let t = std::thread::Builder::new().stack_size(8 << 20).spawn(f);
        t.unwrap().join().unwrap()
    }

    /// Hjälptexterna i trädet: (kommandot, texten).
    fn help_texts(c: &clap::Command, path: &str, out: &mut Vec<(String, String)>) {
        let own = [c.get_about(), c.get_long_about()].into_iter();
        let args = c.get_arguments().flat_map(|a| [a.get_help(), a.get_long_help()]);
        for text in own.chain(args).flatten() {
            out.push((path.to_string(), text.to_string()));
        }
        // De interna kommandona (`helper`, `snoopd` …) startas inte av någon för hand.
        for sub in c.get_subcommands().filter(|s| !s.is_hide_set()) {
            help_texts(sub, &format!("{path} {}", sub.get_name()), out);
        }
    }

    /// All hjälp har en översättning (lang/en/hjalp.json). Listan som skrivs ut
    /// har texterna precis så som nycklarna ska se ut.
    #[test]
    fn hjalpen_ar_oversatt() {
        let all = like_main(|| {
            let mut all = Vec::new();
            help_texts(&Cli::command(), "natlabb", &mut all);
            all
        });
        assert!(all.len() > 100, "{}", all.len());
        let swedish = |s: &str| s.replace("Nätlabb", "").contains(['å', 'ä', 'ö', 'Å', 'Ä', 'Ö']);
        let missing: Vec<String> = all
            .iter()
            .filter(|(_, text)| {
                let en = natlabb::i18n::to_english(text);
                en == *text || swedish(&en)
            })
            .map(|(path, text)| format!("{path}\t{text:?}"))
            .collect();
        assert!(
            missing.is_empty(),
            "{} hjälptexter saknar översättning:\n{}",
            missing.len(),
            missing.join("\n")
        );
    }

    #[test]
    fn oversatt_hjalp_ger_samma_argument() {
        like_main(|| {
            let mut cmd = translate_help(Cli::command());
            cmd.build();
            let names: Vec<&str> = cmd.get_subcommands().map(clap::Command::get_name).collect();
            let mut before = Cli::command();
            before.build();
            assert_eq!(
                names,
                before
                    .get_subcommands()
                    .map(clap::Command::get_name)
                    .collect::<Vec<_>>()
            );
            let m = cmd
                .try_get_matches_from(["natlabb", "trace", "lab.json", "pc1", "pc2"])
                .unwrap();
            assert!(matches!(
                Cli::from_arg_matches(&m).unwrap().cmd,
                Some(Command::Trace { .. })
            ));
        });
    }

    #[test]
    fn aws_args() {
        assert!(matches!(
            parse(&["aws", "status", "--profile", "skola"]).unwrap().cmd,
            Some(Command::Aws {
                cmd: AwsCmd::Status { .. }
            })
        ));
        assert!(parse(&["aws", "login"]).is_ok());
        match parse(&["aws", "list", "--region", "eu-north-1"]).unwrap().cmd {
            Some(Command::Aws {
                cmd: AwsCmd::List { place },
            }) => assert_eq!(place.region.as_deref(), Some("eu-north-1")),
            _ => panic!(),
        }
        assert!(matches!(
            parse(&["aws", "connect", "lab.json", "aws1", "--yes"])
                .unwrap()
                .cmd,
            Some(Command::Aws {
                cmd: AwsCmd::Connect { yes: true, .. }
            })
        ));
        assert!(parse(&["aws", "connect", "lab.json"]).is_err());
        assert!(parse(&["aws", "disconnect", "lab.json", "aws1"]).is_ok());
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
        for args in [
            ["report", "lab.json", "--ut", "r.html"],
            ["report", "lab.json", "-o", "r.html"],
        ] {
            match parse(&args).unwrap().cmd {
                Some(Command::Report { file, out, .. }) => {
                    assert_eq!(file, PathBuf::from("lab.json"));
                    assert_eq!(out, Some(PathBuf::from("r.html")));
                }
                _ => panic!(),
            }
        }
        assert!(parse(&["report"]).is_err());
    }

    #[test]
    fn adressplan_and_vad_hander_om_args() {
        assert!(matches!(
            parse(&["adressplan", "lab.json", "--nat", "10.0.0.0/16"])
                .unwrap()
                .cmd,
            Some(Command::Adressplan(a)) if a.cmd.is_none()
        ));
        assert!(matches!(
            parse(&["adressplan", "rakna", "10.0.0.0/22", "--dela", "5"])
                .unwrap()
                .cmd,
            Some(Command::Adressplan(a)) if a.cmd.is_some()
        ));
        assert!(parse(&["adressplan", "lab.json", "--anvand"]).is_err());
        assert!(parse(&["vad-hander-om", "lab.json"]).is_err());
        assert!(parse(&["vad-hander-om", "lab.json", "--utan", "r1", "--utan", "r2 eth0"]).is_ok());
        assert!(parse(&["vad-hander-om", "lab.json", "--svaga-punkter", "--json"]).is_ok());
    }

    #[test]
    fn container_args_and_table() {
        match parse(&["container", "list", "--engine", "podman"]).unwrap().cmd {
            Some(Command::Container {
                cmd: ContainerCmd::List { engine },
            }) => assert_eq!(engine.as_deref(), Some("podman")),
            _ => panic!(),
        }
        assert!(parse(&["container", "list"]).is_ok());
        assert!(parse(&["container", "images"]).is_ok());
        assert!(parse(&["container", "list", "--engine", "lxc"]).is_err());
        let list = natlabb::container::parse_ps(
            natlabb::model::Engine::Docker,
            r#"{"ID":"4ccd5ac80de7","Image":"alpine","Labels":"natlabb=lab1","Names":"ct1","State":"running"}
{"ID":"99","Image":"nginx","Labels":"","Names":"webb","State":"exited"}"#,
        );
        let out = natlabb_cli::container_table(&list);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("NAMN") && lines[0].contains("NATLABB"));
        assert!(lines[1].contains("ct1") && lines[1].contains("docker") && lines[1].ends_with("lab1"));
        assert!(lines[2].ends_with('-'));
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

    #[test]
    fn inspect_args() {
        assert!(matches!(
            parse(&["routes", "lab.json", "r1"]).unwrap().cmd,
            Some(Command::Routes { .. })
        ));
        assert!(matches!(
            parse(&["mac", "lab.json", "sw"]).unwrap().cmd,
            Some(Command::Mac { .. })
        ));
        match parse(&["trace", "lab.json", "pc1", "10.0.0.2", "--live"])
            .unwrap()
            .cmd
        {
            Some(Command::Trace { from, to, live, .. }) => {
                assert_eq!((from.as_str(), to.as_str(), live), ("pc1", "10.0.0.2", true))
            }
            _ => panic!(),
        }
        match parse(&["troubleshoot", "lab.json"]).unwrap().cmd {
            Some(Command::Troubleshoot { live, .. }) => assert!(!live),
            _ => panic!(),
        }
        assert!(parse(&["trace", "lab.json", "pc1"]).is_err());
        match parse(&["port-reset", "lab.json", "sw", "v-pc1"]).unwrap().cmd {
            Some(Command::PortReset { switch, iface, .. }) => {
                assert_eq!((switch.as_str(), iface.as_str()), ("sw", "v-pc1"))
            }
            _ => panic!(),
        }
        assert!(parse(&["port-reset", "lab.json", "sw"]).is_err());
    }

    #[test]
    fn tables_and_model_routes() {
        use natlabb::inspect::{FdbEntry, FdbKind, RouteEntry, RouteKind};
        let mut t = natlabb::model::Topology::default();
        let a = t.add_node(natlabb::model::NodeKind::Pc, [0.0, 0.0]);
        let r = t.add_node(natlabb::model::NodeKind::Router, [0.0, 0.0]);
        let l = t.add_link(a, r);
        {
            let l = t.link_mut(l).unwrap();
            l.a.iface.addrs = vec!["10.0.1.10/24".into()];
            l.b.iface.addrs = vec!["10.0.1.1/24".into()];
        }
        t.node_mut(a).unwrap().ns.gateway = "10.0.1.1".into();
        t.node_mut(a).unwrap().ns.routes = vec![natlabb::model::Route {
            dest: "10.9.0.0/16".into(),
            via: "10.0.1.1".into(),
            dev: String::new(),
            vrf: String::new(),
        }];
        let routes = natlabb::pathtrace::model_routes(&t, a);
        assert_eq!(routes.len(), 3);
        assert_eq!(
            (routes[0].dst.as_str(), routes[0].kind),
            ("10.0.1.0/24", RouteKind::Connected)
        );
        assert_eq!(
            (
                routes[1].dst.as_str(),
                routes[1].via.as_str(),
                routes[1].dev.as_str()
            ),
            ("default", "10.0.1.1", "eth0")
        );
        assert_eq!(routes[2].dev, "eth0");
        let text = natlabb_cli::routes_table(&routes);
        assert!(text.starts_with("MÅL") && text.contains("statisk") && text.contains("ansluten"));
        let one = RouteEntry {
            dst: "d".into(),
            via: String::new(),
            dev: "e".into(),
            proto: "kernel".into(),
            kind: RouteKind::Connected,
            src: String::new(),
            metric: None,
            table: "main".into(),
        };
        assert!(natlabb_cli::routes_table(&[one]).contains("-"));
        let f = natlabb_cli::fdb_table(&[FdbEntry {
            mac: "aa:bb".into(),
            vlan: Some(10),
            port: "v-a".into(),
            kind: FdbKind::Dynamic,
            age_secs: Some(4),
        }]);
        let lines: Vec<&str> = f.lines().collect();
        assert_eq!(lines[0].find("VLAN"), lines[1].find("10"));
        assert!(lines[1].contains("dynamisk") && lines[1].contains("4 s"));
    }
}

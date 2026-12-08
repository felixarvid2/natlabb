//! Riktiga virtuella maskiner som programmet skapar och startar självt:
//! färdiga avbilder laddas ner en gång, varje VM får en egen disk (qcow2
//! ovanpå avbilden), cloud-init ger inloggning, värdnamn och adresser, och
//! QEMU startas med VM:ens TAP-gränssnitt. Konsolen (serieporten) kan visas
//! direkt i programmet.

use std::path::PathBuf;

use crate::model::{NodeId, Topology};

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
}

/// Avbilderna programmet kan ladda ner, den rekommenderade först.
pub fn catalog() -> &'static [ImageInfo] {
    todo!()
}

pub fn find_image(_id: &str) -> Option<&'static ImageInfo> {
    todo!()
}

/// `~/.local/share/natlabb/images`.
pub fn images_dir() -> PathBuf {
    todo!()
}

/// `~/.local/share/natlabb/vms/<namn>`: VM:ens egen disk och cloud-init-data.
pub fn vm_dir(_vm_name: &str) -> PathBuf {
    todo!()
}

/// Var avbilden hamnar när den laddats ner.
pub fn image_path(_img: &ImageInfo) -> PathBuf {
    todo!()
}

pub fn is_downloaded(_img: &ImageInfo) -> bool {
    todo!()
}

/// Laddar ner avbilden (körs i en egen tråd). `progress(hämtat, totalt)` anropas
/// ungefär varje halvsekund; `totalt` är 0 om storleken inte är känd. Laddar
/// först till en `.part`-fil och byter namn när den är klar.
pub fn download_image(_img: &ImageInfo, _progress: &dyn Fn(u64, u64)) -> anyhow::Result<PathBuf> {
    todo!()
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
}

/// Förbereder VM-noden `vm` (som användaren, utan root): skapar VM:ens disk
/// ovanpå avbilden om den saknas (`qemu-img create -f qcow2 -b BAS -F qcow2`),
/// skriver cloud-init-data (användare, lösenord, värdnamn = nodens namn,
/// statiska adresser och gateway för nätverkskortet med VM:ens MAC) och
/// bygger QEMU-kommandot. Fel med en tydlig svensk förklaring om något
/// saknas (avbilden inte nedladdad, qemu-img saknas, VM:en inte ansluten ...).
pub fn prepare(_t: &Topology, _vm: NodeId) -> anyhow::Result<Prepared> {
    todo!()
}

/// Tar bort VM:ens egen disk, så att den startar som ny nästa gång.
pub fn reset_disk(_vm_name: &str) -> anyhow::Result<()> {
    todo!()
}

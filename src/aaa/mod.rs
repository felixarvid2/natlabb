//! AAA: inloggning, behörighet och bokföring för administratörer mot TACACS+
//! eller RADIUS.
//!
//! - På routern och switchen ([`Aaa`], i enhetens SSH-inställningar):
//!   servrar, servergrupper och metodlistor, som i `aaa new-model`.
//! - På servern ([`TacacsConfig`], tjänsten TACACS+): användare och grupper
//!   med nivå och kommandoregler. Servern är Nätlabbs egen ([`server`]).
//! - Frågorna ställs från Nätlabbs vanliga process ([`client`]) men går ut i
//!   labbets nät från enhetens namnrymd, genom reläet `natlabb ssh-aaa`.
//!
//! TACACS+ döljer bara innehållet med MD5 (RFC 8907 kallar det obfuskering)
//! och har inget skydd mot ändringar: det hör hemma på ett skyddat ledningsnät.

pub mod client;
pub mod radius;
pub mod server;
pub mod service;
pub mod tacacs;

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// Flest servrar av varje slag, grupper och metoder i en lista.
pub const SERVERS_MAX: usize = 4;
pub const GROUPS_MAX: usize = 4;
pub const METHODS_MAX: usize = 4;
/// Metoden för de lokala användarna.
pub const LOCAL: &str = "local";
/// De inbyggda grupperna: alla servrar av slaget.
pub const ALL_TACACS: &str = "tacacs+";
pub const ALL_RADIUS: &str = "radius";

/// En TACACS+- eller RADIUS-server som enheten frågar.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub name: String,
    /// IPv4-adressen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub address: String,
    /// Den delade nyckeln (en hemlighet).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    /// Porten för inloggning. 0 = 49 (TACACS+) eller 1812 (RADIUS).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub port: u16,
}

fn is_zero(v: &u16) -> bool {
    *v == 0
}

impl Server {
    pub fn ip(&self) -> Option<Ipv4Addr> {
        self.address.parse().ok().filter(|a| address_ok(*a))
    }

    pub fn port_or(&self, default: u16) -> u16 {
        if self.port == 0 { default } else { self.port }
    }
}

/// En adress en server får ha.
pub fn address_ok(a: Ipv4Addr) -> bool {
    !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast() || a.is_link_local())
}

/// `aaa group server`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    /// RADIUS (annars TACACS+).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub radius: bool,
    /// Servrarnas namn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<String>,
}

/// Enhetens `aaa`-inställningar. Metodlistorna har `local`, `tacacs+`,
/// `radius` eller en grupps namn.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct Aaa {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub new_model: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tacacs: Vec<Server>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub radius: Vec<Server>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<Group>,
    /// `aaa authentication login default`. Tom = lokala användare.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub login: Vec<String>,
    /// `aaa authorization exec default`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exec_authorization: Vec<String>,
    /// `aaa authorization commands 15 default`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command_authorization: Vec<String>,
    /// Gruppen för `aaa accounting exec`. Tom = ingen.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exec_accounting: String,
    /// Gruppen för `aaa accounting commands`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command_accounting: String,
}

/// Vad en metod i en lista är.
#[derive(Debug, PartialEq)]
pub enum Method<'a> {
    Local,
    /// Servrarna att fråga, i ordning. RADIUS när flaggan är satt.
    Servers(Vec<&'a Server>, bool),
}

impl Aaa {
    pub fn is_empty(&self) -> bool {
        *self == Aaa::default()
    }

    /// Metoden `name`, eller `None` för ett okänt namn.
    pub fn method(&self, name: &str) -> Option<Method<'_>> {
        match name {
            LOCAL => Some(Method::Local),
            ALL_TACACS => Some(Method::Servers(self.tacacs.iter().collect(), false)),
            ALL_RADIUS => Some(Method::Servers(self.radius.iter().collect(), true)),
            _ => {
                let g = self.groups.iter().find(|g| g.name == name)?;
                let all = if g.radius { &self.radius } else { &self.tacacs };
                let list = g
                    .servers
                    .iter()
                    .filter_map(|n| all.iter().find(|s| s.name == *n))
                    .collect();
                Some(Method::Servers(list, g.radius))
            }
        }
    }

    /// Metoderna för inloggning: utan `new-model` eller lista bara lokala.
    pub fn login_methods(&self) -> Vec<Method<'_>> {
        if !self.new_model || self.login.is_empty() {
            return vec![Method::Local];
        }
        self.login.iter().filter_map(|m| self.method(m)).collect()
    }

    /// Kan någon annan än de lokala användarna logga in?
    pub fn remote_login(&self) -> bool {
        self.login_methods()
            .iter()
            .any(|m| matches!(m, Method::Servers(s, _) if !s.is_empty()))
    }

    /// Alla listor, med namnen de heter i kommandoraden.
    fn lists(&self) -> [(&'static str, &[String]); 3] {
        [
            ("authentication login", &self.login),
            ("authorization exec", &self.exec_authorization),
            ("authorization commands", &self.command_authorization),
        ]
    }

    /// Servrarna som listorna använder: adress, port och om det är RADIUS.
    pub fn destinations(&self) -> Vec<(Ipv4Addr, u16, bool)> {
        let mut out = Vec::new();
        if !self.new_model {
            return out;
        }
        let names = self
            .lists()
            .into_iter()
            .flat_map(|l| l.1.iter())
            .chain([&self.exec_accounting, &self.command_accounting]);
        for name in names {
            let Some(Method::Servers(list, radius)) = self.method(name) else {
                continue;
            };
            for s in list {
                if let Some(a) = s.ip() {
                    out.push((a, s.port_or(if radius { 1812 } else { 49 }), radius));
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// Finns servern kvar och används den för inloggning?
    pub fn uses(&self, server: &Server, radius: bool) -> bool {
        self.login_methods()
            .iter()
            .any(|m| matches!(m, Method::Servers(l, r) if *r == radius && l.contains(&server)))
    }

    /// Fel i inställningarna.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (list, port) in [(&self.tacacs, 49), (&self.radius, 1812)] {
            let _ = port;
            if list.len() > SERVERS_MAX {
                out.push(format!("högst {SERVERS_MAX} servrar av varje slag."));
            }
            let mut seen = std::collections::BTreeSet::new();
            for s in list {
                if !crate::ssh::user_name_ok(&s.name) || !seen.insert(&s.name) {
                    out.push("ett servernamn är ogiltigt eller finns två gånger.".into());
                }
                if !s.address.is_empty() && s.ip().is_none() {
                    out.push("en servers adress är ogiltig (en vanlig IPv4-adress).".into());
                }
                if !s.key.is_empty() && !key_ok(&s.key) {
                    out.push("en servernyckel är ogiltig (bokstäver, siffror och . _ -).".into());
                }
            }
        }
        if self.groups.len() > GROUPS_MAX {
            out.push(format!("högst {GROUPS_MAX} servergrupper."));
        }
        let mut seen = std::collections::BTreeSet::new();
        for g in &self.groups {
            let builtin = [LOCAL, ALL_TACACS, ALL_RADIUS].contains(&g.name.as_str());
            if !crate::ssh::user_name_ok(&g.name) || builtin || !seen.insert(&g.name) {
                out.push("ett gruppnamn är ogiltigt eller finns två gånger.".into());
            }
            if g.servers.len() > SERVERS_MAX {
                out.push(format!("högst {SERVERS_MAX} servrar i en grupp."));
            }
        }
        for (_, list) in self.lists() {
            if list.len() > METHODS_MAX || list.iter().any(|m| self.method(m).is_none()) {
                out.push("en metodlista har en okänd grupp.".into());
            }
        }
        for name in [&self.exec_accounting, &self.command_accounting] {
            if !name.is_empty() && !matches!(self.method(name), Some(Method::Servers(_, false))) {
                out.push("bokföringen går bara till en TACACS+-grupp.".into());
            }
        }
        out
    }
}

/// En delad nyckel, som RADIUS-serverns: den får stå i konfigurationsfiler.
pub fn key_ok(s: &str) -> bool {
    crate::radius::secret_ok(s)
}

// ---------------------------------------------------------------- servern

/// En användare på TACACS+-servern.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct TacacsUser {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub password: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
}

/// En grupp: nivå och vad medlemmarna får köra.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct TacacsGroup {
    pub name: String,
    /// `priv-lvl`, 0-15.
    #[serde(default)]
    pub privilege: u8,
    /// `permit ORD...` eller `deny ORD...`; `*` är allt. Första träffen
    /// gäller, annars nekas kommandot. Tom lista = allt får köras.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<String>,
}

/// TACACS+-tjänsten.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct TacacsConfig {
    /// Den delade nyckeln (en hemlighet). Samma på enheterna.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<TacacsUser>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<TacacsGroup>,
}

pub const TACACS_USERS_MAX: usize = 64;
pub const TACACS_GROUPS_MAX: usize = 16;
pub const RULES_MAX: usize = 64;

impl TacacsConfig {
    pub fn is_empty(&self) -> bool {
        *self == TacacsConfig::default()
    }

    /// Fel i inställningarna.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !key_ok(&self.key) {
            out.push("TACACS+-servern behöver en delad nyckel (bokstäver, siffror och . _ -).".into());
        }
        if self.users.len() > TACACS_USERS_MAX || self.groups.len() > TACACS_GROUPS_MAX {
            out.push("TACACS+-servern har för många användare eller grupper.".into());
        }
        if self.users.is_empty() {
            out.push("TACACS+-servern har ingen användare, så ingen kan logga in.".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for g in &self.groups {
            if !crate::ssh::user_name_ok(&g.name) || !seen.insert(&g.name) {
                out.push("TACACS+: ett gruppnamn är ogiltigt eller finns två gånger.".into());
            }
            if g.privilege > 15 {
                out.push("TACACS+: nivån är 0-15.".into());
            }
            if g.commands.len() > RULES_MAX || g.commands.iter().any(|r| !rule_ok(r)) {
                out.push("TACACS+: en regel skrivs permit ORD eller deny ORD.".into());
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for u in &self.users {
            if !crate::ssh::user_name_ok(&u.name) || !seen.insert(&u.name) {
                out.push("TACACS+: ett användarnamn är ogiltigt eller finns två gånger.".into());
            }
            if !crate::ssh::password_ok(&u.password) {
                out.push("TACACS+: en användare saknar giltigt lösenord.".into());
            }
            if !self.groups.iter().any(|g| g.name == u.group) {
                out.push("TACACS+: en användare har en grupp som inte finns.".into());
            }
        }
        out
    }

    /// Får medlemmar i `group` köra `command` (orden skilda av blanksteg)?
    pub fn permits(group: &TacacsGroup, command: &str) -> bool {
        if group.commands.is_empty() {
            return true;
        }
        let words: Vec<&str> = command.split_whitespace().collect();
        for rule in &group.commands {
            let mut parts = rule.split_whitespace();
            let verdict = parts.next();
            let want: Vec<&str> = parts.collect();
            let hit =
                want == ["*"] || (words.len() >= want.len() && want.iter().zip(&words).all(|(a, b)| a == b));
            if hit && !want.is_empty() {
                return verdict == Some("permit");
            }
        }
        false
    }
}

/// `permit ORD...` eller `deny ORD...`.
pub fn rule_ok(rule: &str) -> bool {
    let mut parts = rule.split_whitespace();
    matches!(parts.next(), Some("permit" | "deny"))
        && parts.clone().count() >= 1
        && rule.len() <= 128
        && rule.chars().all(|c| c.is_ascii_graphic() || c == ' ')
}

#[cfg(test)]
mod tests;

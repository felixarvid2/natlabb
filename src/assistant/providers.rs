//! Tjänsterna som säljer språkmodeller, eller kör dem på den här datorn.
//! Alla nås med OpenAI:s chattprotokoll (`/chat/completions`); Anthropic,
//! OpenAI och Google via sina OpenAI-kompatibla adresser.

use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    pub id: String,
    pub name: String,
    pub base: String,
    /// Miljövariabler som kan bära nyckeln.
    pub env: Vec<String>,
    /// Var man skapar en nyckel.
    pub key_page: Option<String>,
    /// Fungerar utan nyckel (den egna datorn).
    pub local: bool,
}

type Known = (
    &'static str,
    &'static str,
    &'static str,
    &'static [&'static str],
    &'static str,
);

/// Samma adresser som programmet Loriner, kontrollerade 2026-12.
const KNOWN: &[Known] = &[
    (
        "deepseek",
        "DeepSeek",
        "https://api.deepseek.com",
        &["DEEPSEEK_API_KEY"],
        "https://platform.deepseek.com/api_keys",
    ),
    (
        "opencode",
        "OpenCode Zen",
        "https://opencode.ai/inference/openai/v1",
        &["OPENCODE_API_KEY"],
        "https://opencode.ai/auth",
    ),
    (
        "opencode-go",
        "OpenCode Go",
        "https://opencode.ai/inference/go/openai/v1",
        &["OPENCODE_API_KEY"],
        "https://opencode.ai/auth",
    ),
    (
        "openscale",
        "OpenScale",
        "https://api.openscale.so/v1",
        &["OPENSCALE_API_KEY"],
        "https://openscale.so",
    ),
    (
        "openrouter",
        "OpenRouter",
        "https://openrouter.ai/api/v1",
        &["OPENROUTER_API_KEY"],
        "https://openrouter.ai/keys",
    ),
    (
        "anthropic",
        "Anthropic",
        "https://api.anthropic.com/v1",
        &["ANTHROPIC_API_KEY"],
        "https://platform.claude.com/settings/keys",
    ),
    (
        "openai",
        "OpenAI",
        "https://api.openai.com/v1",
        &["OPENAI_API_KEY"],
        "https://platform.openai.com/api-keys",
    ),
    (
        "google",
        "Google Gemini",
        "https://generativelanguage.googleapis.com/v1beta/openai",
        &["GEMINI_API_KEY", "GOOGLE_API_KEY"],
        "https://aistudio.google.com/apikey",
    ),
    (
        "xai",
        "xAI Grok",
        "https://api.x.ai/v1",
        &["XAI_API_KEY"],
        "https://console.x.ai",
    ),
    (
        "mistral",
        "Mistral",
        "https://api.mistral.ai/v1",
        &["MISTRAL_API_KEY"],
        "https://console.mistral.ai/api-keys",
    ),
    (
        "moonshot",
        "Moonshot Kimi",
        "https://api.moonshot.ai/v1",
        &["MOONSHOT_API_KEY"],
        "https://platform.kimi.ai/console/api-keys",
    ),
    (
        "zai",
        "Z.ai GLM",
        "https://api.z.ai/api/paas/v4",
        &["ZAI_API_KEY", "ZHIPU_API_KEY"],
        "https://z.ai/manage-apikey/apikey-list",
    ),
    (
        "zai-coding",
        "Z.ai Coding Plan",
        "https://api.z.ai/api/coding/paas/v4",
        &["ZAI_CODING_API_KEY"],
        "https://z.ai/manage-apikey/apikey-list",
    ),
    (
        "qwen",
        "Alibaba Qwen",
        "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        &["DASHSCOPE_API_KEY"],
        "https://modelstudio.console.alibabacloud.com",
    ),
    (
        "groq",
        "Groq",
        "https://api.groq.com/openai/v1",
        &["GROQ_API_KEY"],
        "https://console.groq.com/keys",
    ),
    (
        "cerebras",
        "Cerebras",
        "https://api.cerebras.ai/v1",
        &["CEREBRAS_API_KEY"],
        "https://cloud.cerebras.ai",
    ),
    (
        "together",
        "Together AI",
        "https://api.together.xyz/v1",
        &["TOGETHER_API_KEY"],
        "https://api.together.ai/settings/api-keys",
    ),
    (
        "fireworks",
        "Fireworks",
        "https://api.fireworks.ai/inference/v1",
        &["FIREWORKS_API_KEY"],
        "https://app.fireworks.ai/settings/users/api-keys",
    ),
    (
        "deepinfra",
        "DeepInfra",
        "https://api.deepinfra.com/v1/openai",
        &["DEEPINFRA_API_KEY"],
        "https://deepinfra.com/dash/api_keys",
    ),
    (
        "huggingface",
        "Hugging Face",
        "https://router.huggingface.co/v1",
        &["HF_TOKEN"],
        "https://huggingface.co/settings/tokens",
    ),
    (
        "nvidia",
        "NVIDIA NIM",
        "https://integrate.api.nvidia.com/v1",
        &["NVIDIA_API_KEY"],
        "https://build.nvidia.com/settings/api-keys",
    ),
    (
        "vercel",
        "Vercel AI Gateway",
        "https://ai-gateway.vercel.sh/v1",
        &["AI_GATEWAY_API_KEY"],
        "https://vercel.com/ai-gateway",
    ),
    (
        "siliconflow",
        "SiliconFlow",
        "https://api.siliconflow.com/v1",
        &["SILICONFLOW_API_KEY"],
        "https://cloud.siliconflow.com/account/ak",
    ),
    (
        "novita",
        "Novita AI",
        "https://api.novita.ai/openai",
        &["NOVITA_API_KEY"],
        "https://novita.ai/settings/key-management",
    ),
    (
        "nebius",
        "Nebius",
        "https://api.tokenfactory.nebius.com/v1",
        &["NEBIUS_API_KEY"],
        "https://tokenfactory.nebius.com",
    ),
    (
        "chutes",
        "Chutes",
        "https://llm.chutes.ai/v1",
        &["CHUTES_API_KEY"],
        "https://chutes.ai",
    ),
    (
        "requesty",
        "Requesty",
        "https://router.requesty.ai/v1",
        &["REQUESTY_API_KEY"],
        "https://app.requesty.ai/api-keys",
    ),
    (
        "cohere",
        "Cohere",
        "https://api.cohere.ai/compatibility/v1",
        &["COHERE_API_KEY"],
        "https://dashboard.cohere.com/api-keys",
    ),
    (
        "ollama-cloud",
        "Ollama Cloud",
        "https://ollama.com/v1",
        &["OLLAMA_API_KEY"],
        "https://ollama.com/settings/keys",
    ),
    ("ollama", "Ollama", "http://127.0.0.1:11434/v1", &[], ""),
    ("lmstudio", "LM Studio", "http://127.0.0.1:1234/v1", &[], ""),
];

/// Den lokala modellen i LFS-bygget (ai-llm.service).
pub const LOCAL: &str = "lfs-local";
/// En adress användaren skriver själv.
pub const CUSTOM: &str = "egen";

fn make(k: &Known) -> Provider {
    Provider {
        id: k.0.into(),
        name: k.1.into(),
        base: k.2.into(),
        env: k.3.iter().map(|s| s.to_string()).collect(),
        key_page: (!k.4.is_empty()).then(|| k.4.into()),
        local: k.3.is_empty(),
    }
}

pub fn known() -> Vec<Provider> {
    KNOWN.iter().map(make).collect()
}

/// llama-server på porten i `[local]` i /etc/ai/agent.toml.
pub fn local_model(port: u16) -> Provider {
    Provider {
        id: LOCAL.into(),
        name: "Lokal modell (ai-local)".into(),
        base: format!("http://127.0.0.1:{port}/v1"),
        env: Vec::new(),
        key_page: None,
        local: true,
    }
}

pub fn custom(base: &str) -> Provider {
    Provider {
        id: CUSTOM.into(),
        name: "Egen adress".into(),
        base: base.trim().trim_end_matches('/').into(),
        env: Vec::new(),
        key_page: None,
        local: false,
    }
}

/// Slår upp en tjänst. `custom_base` används för den egna adressen.
pub fn find(id: &str, custom_base: &str, local_port: Option<u16>) -> Option<Provider> {
    match id {
        CUSTOM => (!custom_base.trim().is_empty()).then(|| custom(custom_base)),
        LOCAL => Some(local_model(local_port.unwrap_or(8080))),
        _ => KNOWN.iter().find(|k| k.0 == id).map(make),
    }
}

impl Provider {
    /// Nyckeln och nätet får bara skickas krypterat, utom till den egna
    /// datorn eller ett hem- eller kontorsnät.
    pub fn check(&self) -> Result<(), String> {
        let bad = || format!("{}: ingen webbadress", self.base);
        let (scheme, rest) = self.base.split_once("://").ok_or_else(bad)?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        // Användarnamn i adressen kunde dölja den riktiga värden.
        if authority.is_empty() || authority.contains('@') || self.base.contains(char::is_whitespace) {
            return Err(bad());
        }
        let host = host_of(authority).ok_or_else(bad)?;
        match scheme {
            "https" => Ok(()),
            "http" if is_near(host) => Ok(()),
            "http" => Err(format!("{}: bara https, utom i det egna nätet", self.base)),
            _ => Err(bad()),
        }
    }

    /// Går förfrågan till den egna datorn eller det egna nätet?
    pub fn near(&self) -> bool {
        self.base
            .split_once("://")
            .and_then(|(_, r)| host_of(r.split(['/', '?', '#']).next().unwrap_or("")))
            .is_some_and(is_near)
    }

    /// Var frågorna hamnar, för att visa det i gränssnittet.
    pub fn address(&self) -> &str {
        &self.base
    }
}

/// Värden ur `värd[:port]`, med hakparenteser för IPv6.
fn host_of(authority: &str) -> Option<&str> {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split_once(']').map(|(h, _)| h);
    }
    let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
    (!host.is_empty()).then_some(host)
}

/// Den egna datorn, eller en adress som bara finns i ett hem- eller kontorsnät.
pub fn is_near(host: &str) -> bool {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => a.is_loopback() || a.is_private() || a.is_link_local(),
        Ok(IpAddr::V6(a)) => a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => host == "localhost" || host.ends_with(".local") || host.ends_with(".localhost"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn de_kanda_ar_sunda() {
        let all = known();
        let mut ids: Vec<_> = all.iter().map(|p| p.id.clone()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), all.len());
        for p in &all {
            p.check().unwrap();
            assert!(!p.base.ends_with('/'), "{}", p.id);
            assert_eq!(p.local, p.key_page.is_none(), "{}", p.id);
        }
        for id in [
            "anthropic",
            "openai",
            "google",
            "deepseek",
            "openrouter",
            "ollama",
            "lmstudio",
        ] {
            assert!(all.iter().any(|p| p.id == id), "{id}");
        }
    }

    #[test]
    fn nycklar_gar_aldrig_i_klartext() {
        assert!(local_model(8080).check().is_ok());
        for good in [
            "http://192.168.1.4:8000/v1",
            "http://[::1]:80/v1",
            "http://dator.local/v1",
            "https://api.example.com/v1",
        ] {
            assert!(custom(good).check().is_ok(), "{good}");
        }
        for bad in [
            "http://api.example.com/v1",
            "file:///etc/passwd",
            "http://127.0.0.1@evil.example/v1",
            "http://8.8.8.8/v1",
            "api.example.com",
            "https://",
            "http://10.0.0.1.evil.example/v1",
        ] {
            assert!(custom(bad).check().is_err(), "{bad}");
        }
    }
}

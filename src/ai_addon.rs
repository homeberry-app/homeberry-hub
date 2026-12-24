//! Optional household AI Add-on for Homeberry Hub.
//!
//! Strictly opt-in (`enabled: false` by default). The Hub NEVER holds vault decryption keys
//! and never decrypts stored backups or spaces; instead, paired devices that opt in forward
//! only the active chat conversation over authenticated TLS to `/v1/ai/chat`, which streams
//! tokens back from the household's chosen provider (Google Gemini, Anthropic Claude, OpenAI,
//! or a local Ollama / OpenAI-compatible server on LAN).

use axum::{
    body::{Body, Bytes},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::stream;
use homeberry_hub::{Result, private_directory};
use serde::{Deserialize, Serialize};
use std::{
    convert::Infallible,
    env, fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use tokio::sync::mpsc;

const CONFIG_FILENAME: &str = "ai-addon.json";
const USAGE_FILENAME: &str = "ai-usage.json";
pub const MAX_AI_CHAT_BYTES: usize = 256 * 1024;
const MAX_CHAT_MESSAGES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AiProvider {
    #[default]
    Gemini,
    Claude,
    Openai,
    Ollama,
}

impl AiProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gemini => "gemini",
            Self::Claude => "claude",
            Self::Openai => "openai",
            Self::Ollama => "ollama",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Gemini => "Google Gemini",
            Self::Claude => "Anthropic Claude",
            Self::Openai => "OpenAI",
            Self::Ollama => "Local Ollama",
        }
    }

    pub fn default_model(self) -> &'static str {
        match self {
            Self::Gemini => "gemini-3.5-flash-lite",
            Self::Claude => "claude-sonnet-4-20250514",
            Self::Openai => "gpt-4.1-mini",
            Self::Ollama => "llama3.2",
        }
    }

    pub fn default_base_url(self) -> &'static str {
        match self {
            Self::Gemini => "https://generativelanguage.googleapis.com",
            Self::Claude => "https://api.anthropic.com",
            Self::Openai => "https://api.openai.com/v1",
            Self::Ollama => "http://127.0.0.1:11434/v1",
        }
    }

    pub fn requires_api_key(self) -> bool {
        !matches!(self, Self::Ollama)
    }

    fn from_env_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gemini" | "google" => Some(Self::Gemini),
            "claude" | "anthropic" => Some(Self::Claude),
            "openai" | "gpt" => Some(Self::Openai),
            "ollama" | "local" | "custom" => Some(Self::Ollama),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AiAddonConfig {
    pub enabled: bool,
    pub provider: AiProvider,
    pub model: String,
    pub api_key: Option<String>,
    pub base_url: Option<String>,
}

impl Default for AiAddonConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: AiProvider::Gemini,
            model: AiProvider::Gemini.default_model().to_owned(),
            api_key: None,
            base_url: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AiUsageSummary {
    pub day_key: String,
    pub requests_today: u64,
    pub prompt_tokens_today: u64,
    pub completion_tokens_today: u64,
    pub requests_total: u64,
    pub total_tokens_all_time: u64,
    pub last_used_unix: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiAddonPublicStatus {
    pub enabled: bool,
    pub configured: bool,
    pub provider: AiProvider,
    pub provider_label: String,
    pub model: String,
    pub context_window_tokens: u64,
    pub base_url: Option<String>,
    pub has_api_key: bool,
    pub api_key_hint: Option<String>,
    pub is_local_only: bool,
    pub source: String,
    pub usage: AiUsageSummary,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct AiAddonUpdate {
    pub enabled: Option<bool>,
    pub provider: Option<AiProvider>,
    pub model: Option<String>,
    pub api_key: Option<String>,
    pub clear_api_key: Option<bool>,
    pub base_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiChatRequest {
    pub system: Option<String>,
    pub messages: Vec<AiChatMessage>,
    pub max_tokens: Option<u32>,
    pub temperature: Option<f32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AiTestResult {
    pub ok: bool,
    pub provider: AiProvider,
    pub model: String,
    pub latency_ms: u64,
    pub message: String,
}

fn config_path(directory: &Path) -> PathBuf {
    directory.join(CONFIG_FILENAME)
}

fn reject_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err("AI add-on config cannot be a symbolic link".into())
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn mask_api_key(key: &str) -> String {
    let trimmed = key.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 8 {
        return "••••••••".to_owned();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{prefix}…{suffix}")
}

pub fn validate_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err("Invalid AI server URL.".into());
    }
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err("AI server URL must start with http:// or https://.".into());
    }
    if trimmed.contains('@') {
        return Err("AI server URL must not contain embedded credentials.".into());
    }
    Ok(trimmed.to_owned())
}

fn is_local_url(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let host_part = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");
    host_part == "localhost"
        || host_part == "127.0.0.1"
        || host_part == "[::1]"
        || host_part.ends_with(".local")
        || host_part.starts_with("192.168.")
        || host_part.starts_with("10.")
        || host_part.starts_with("172.16.")
        || host_part.starts_with("172.17.")
        || host_part.starts_with("172.18.")
        || host_part.starts_with("172.19.")
        || host_part.starts_with("172.2")
        || host_part.starts_with("172.30.")
        || host_part.starts_with("172.31.")
}

fn load_env_fallback() -> Option<AiAddonConfig> {
    let provider_raw = env::var("HOMEBERRY_AI_PROVIDER").ok()?;
    let provider = AiProvider::from_env_str(&provider_raw)?;
    let api_key = env::var("HOMEBERRY_AI_API_KEY")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let model = env::var("HOMEBERRY_AI_MODEL")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| provider.default_model().to_owned());
    let base_url = env::var("HOMEBERRY_AI_BASE_URL")
        .ok()
        .and_then(|s| validate_base_url(&s).ok());
    Some(AiAddonConfig {
        enabled: true,
        provider,
        model,
        api_key,
        base_url,
    })
}

fn migrate_deprecated_model(provider: AiProvider, model: &str) -> String {
    let trimmed = model.trim();
    if trimmed.is_empty() {
        return provider.default_model().to_owned();
    }
    if provider == AiProvider::Gemini {
        let lower = trimmed.to_ascii_lowercase();
        if lower == "gemini-2.5-flash" || lower == "gemini-2.5-flash-lite" {
            return "gemini-3.5-flash-lite".to_owned();
        }
        if lower == "gemini-2.5-pro" {
            return "gemini-3.5-pro".to_owned();
        }
    }
    trimmed.to_owned()
}

pub fn load_config(directory: &Path) -> Result<(AiAddonConfig, &'static str)> {
    let path = config_path(directory);
    reject_symlink(&path)?;
    if path.exists() {
        let bytes = fs::read(&path)?;
        let mut cfg: AiAddonConfig = serde_json::from_slice(&bytes)?;
        cfg.model = migrate_deprecated_model(cfg.provider, &cfg.model);
        return Ok((cfg, "config"));
    }
    if let Some(mut env_cfg) = load_env_fallback() {
        env_cfg.model = migrate_deprecated_model(env_cfg.provider, &env_cfg.model);
        return Ok((env_cfg, "env"));
    }
    Ok((AiAddonConfig::default(), "none"))
}

pub fn context_window_for_model(provider: AiProvider, model: &str) -> u64 {
    let lower = model.trim().to_ascii_lowercase();
    match provider {
        AiProvider::Gemini => {
            if lower.contains("gemini-1.5-pro") {
                2_097_152
            } else {
                1_048_576
            }
        }
        AiProvider::Claude => 200_000,
        AiProvider::Openai => {
            if lower.starts_with("gpt-4.1") {
                1_047_576
            } else if lower.starts_with("o3") || lower.starts_with("o4") || lower.starts_with("o1")
            {
                200_000
            } else {
                128_000
            }
        }
        AiProvider::Ollama => {
            if lower.contains("llama3.1")
                || lower.contains("llama3.2")
                || lower.contains("llama3.3")
                || lower.contains("qwen2.5")
                || lower.contains("qwen3")
                || lower.contains("gemma3")
            {
                128_000
            } else {
                32_768
            }
        }
    }
}

fn current_day_key() -> (String, u64) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    (format!("day-{days}"), secs)
}

pub fn load_usage(directory: &Path) -> AiUsageSummary {
    let path = directory.join(USAGE_FILENAME);
    if reject_symlink(&path).is_err() || !path.exists() {
        return AiUsageSummary::default();
    }
    let mut summary: AiUsageSummary = fs::read(&path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let (today, _) = current_day_key();
    if summary.day_key != today {
        summary.day_key = today;
        summary.requests_today = 0;
        summary.prompt_tokens_today = 0;
        summary.completion_tokens_today = 0;
    }
    summary
}

pub fn record_usage(directory: &Path, prompt_tokens: u64, completion_tokens: u64) {
    let mut summary = load_usage(directory);
    let (today, now_secs) = current_day_key();
    if summary.day_key != today {
        summary.day_key = today;
        summary.requests_today = 0;
        summary.prompt_tokens_today = 0;
        summary.completion_tokens_today = 0;
    }
    summary.requests_today = summary.requests_today.saturating_add(1);
    summary.prompt_tokens_today = summary.prompt_tokens_today.saturating_add(prompt_tokens);
    summary.completion_tokens_today = summary
        .completion_tokens_today
        .saturating_add(completion_tokens);
    summary.requests_total = summary.requests_total.saturating_add(1);
    summary.total_tokens_all_time = summary
        .total_tokens_all_time
        .saturating_add(prompt_tokens.saturating_add(completion_tokens));
    summary.last_used_unix = Some(now_secs);

    let path = directory.join(USAGE_FILENAME);
    let tmp = directory.join(format!(".{USAGE_FILENAME}.tmp"));
    if reject_symlink(&path).is_ok()
        && reject_symlink(&tmp).is_ok()
        && let Ok(encoded) = serde_json::to_vec_pretty(&summary)
        && fs::write(&tmp, encoded).is_ok()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        let _ = fs::rename(&tmp, &path);
    }
}

pub fn reset_usage(directory: &Path) -> Result<()> {
    let path = directory.join(USAGE_FILENAME);
    reject_symlink(&path)?;
    if path.exists() {
        fs::remove_file(&path)?;
    }
    Ok(())
}

pub fn public_status(directory: &Path) -> AiAddonPublicStatus {
    let (cfg, source) =
        load_config(directory).unwrap_or_else(|_| (AiAddonConfig::default(), "none"));
    status_from_config(&cfg, source, load_usage(directory))
}

pub fn status_from_config(
    cfg: &AiAddonConfig,
    source: &str,
    usage: AiUsageSummary,
) -> AiAddonPublicStatus {
    let has_api_key = cfg.api_key.as_deref().is_some_and(|k| !k.trim().is_empty());
    let model = if cfg.model.trim().is_empty() {
        cfg.provider.default_model().to_owned()
    } else {
        cfg.model.trim().to_owned()
    };
    let context_window_tokens = context_window_for_model(cfg.provider, &model);
    let effective_base = cfg
        .base_url
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| cfg.provider.default_base_url());
    let configured = !cfg.provider.requires_api_key() || has_api_key;
    AiAddonPublicStatus {
        enabled: cfg.enabled && configured,
        configured,
        provider: cfg.provider,
        provider_label: cfg.provider.label().to_owned(),
        model,
        context_window_tokens,
        base_url: cfg.base_url.clone(),
        has_api_key,
        api_key_hint: cfg
            .api_key
            .as_deref()
            .filter(|k| !k.trim().is_empty())
            .map(mask_api_key),
        is_local_only: cfg.provider == AiProvider::Ollama && is_local_url(effective_base),
        source: source.to_owned(),
        usage,
    }
}

pub fn save_update(directory: &Path, update: AiAddonUpdate) -> Result<AiAddonPublicStatus> {
    private_directory(directory)?;
    let path = config_path(directory);
    reject_symlink(&path)?;
    let (mut cfg, _) = load_config(directory)?;

    if let Some(provider) = update.provider
        && provider != cfg.provider
    {
        cfg.provider = provider;
        if update
            .model
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .is_empty()
        {
            cfg.model = provider.default_model().to_owned();
        }
        if update.base_url.is_none() {
            cfg.base_url = if provider == AiProvider::Ollama {
                Some(AiProvider::Ollama.default_base_url().to_owned())
            } else {
                None
            };
        }
    }
    if let Some(model) = update.model {
        let trimmed = model.trim();
        if trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
            return Err("Invalid model name.".into());
        }
        cfg.model = migrate_deprecated_model(cfg.provider, trimmed);
    }
    if update.clear_api_key == Some(true) {
        cfg.api_key = None;
    } else if let Some(api_key) = update.api_key {
        let trimmed = api_key.trim();
        if !trimmed.is_empty() {
            if trimmed.len() > 512 || trimmed.chars().any(char::is_control) {
                return Err("Invalid API key format.".into());
            }
            cfg.api_key = Some(trimmed.to_owned());
        }
    }
    if let Some(base_url) = update.base_url {
        let trimmed = base_url.trim();
        if trimmed.is_empty() {
            cfg.base_url = None;
        } else {
            cfg.base_url = Some(validate_base_url(trimmed)?);
        }
    }
    if let Some(enabled) = update.enabled {
        cfg.enabled = enabled;
    }

    let tmp_path = directory.join(format!(".{CONFIG_FILENAME}.tmp"));
    reject_symlink(&tmp_path)?;
    let encoded = serde_json::to_vec_pretty(&cfg)?;
    fs::write(&tmp_path, encoded)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp_path, &path)?;
    Ok(status_from_config(&cfg, "config", load_usage(directory)))
}

fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(timeout_secs))
        .build()?)
}

fn effective_model(cfg: &AiAddonConfig) -> String {
    let trimmed = cfg.model.trim();
    if trimmed.is_empty() {
        cfg.provider.default_model().to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn effective_base_url(cfg: &AiAddonConfig) -> String {
    cfg.base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_end_matches('/').to_owned())
        .unwrap_or_else(|| cfg.provider.default_base_url().to_owned())
}

#[derive(Default)]
struct StreamUsageAccumulator {
    prompt_tokens: Option<u64>,
    completion_tokens: Option<u64>,
}

fn update_usage_from_sse_json(
    provider: AiProvider,
    raw_json: &str,
    acc: &mut StreamUsageAccumulator,
) {
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return;
    };
    match provider {
        AiProvider::Gemini => {
            if let Some(meta) = parsed.get("usageMetadata") {
                if let Some(p) = meta.get("promptTokenCount").and_then(|v| v.as_u64()) {
                    acc.prompt_tokens = Some(p);
                }
                if let Some(c) = meta.get("candidatesTokenCount").and_then(|v| v.as_u64()) {
                    acc.completion_tokens = Some(c);
                }
            }
        }
        AiProvider::Claude => {
            if let Some(p) = parsed
                .get("message")
                .and_then(|m| m.get("usage"))
                .and_then(|u| u.get("input_tokens"))
                .and_then(|v| v.as_u64())
            {
                acc.prompt_tokens = Some(p);
            }
            if let Some(c) = parsed
                .get("usage")
                .and_then(|u| u.get("output_tokens"))
                .and_then(|v| v.as_u64())
            {
                acc.completion_tokens = Some(c);
            }
        }
        AiProvider::Openai | AiProvider::Ollama => {
            if let Some(usage) = parsed.get("usage") {
                if let Some(p) = usage.get("prompt_tokens").and_then(|v| v.as_u64()) {
                    acc.prompt_tokens = Some(p);
                }
                if let Some(c) = usage.get("completion_tokens").and_then(|v| v.as_u64()) {
                    acc.completion_tokens = Some(c);
                }
            }
        }
    }
}

fn extract_delta_from_sse_json(provider: AiProvider, raw_json: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(raw_json).ok()?;
    match provider {
        AiProvider::Gemini => parsed
            .get("candidates")?
            .get(0)?
            .get("content")?
            .get("parts")?
            .get(0)?
            .get("text")?
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        AiProvider::Claude => {
            if parsed.get("type").and_then(|v| v.as_str()) == Some("content_block_delta") {
                parsed
                    .get("delta")?
                    .get("text")?
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            } else {
                None
            }
        }
        AiProvider::Openai | AiProvider::Ollama => parsed
            .get("choices")?
            .get(0)?
            .get("delta")?
            .get("content")?
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
    }
}

fn format_sse_event(value: &serde_json::Value) -> Bytes {
    let mut out = String::from("data: ");
    out.push_str(&value.to_string());
    out.push_str("\n\n");
    Bytes::from(out)
}

async fn send_upstream_request(
    client: &reqwest::Client,
    cfg: &AiAddonConfig,
    req: &AiChatRequest,
    stream_mode: bool,
) -> Result<reqwest::Response> {
    let model = effective_model(cfg);
    let base = effective_base_url(cfg);
    let max_tokens = req.max_tokens.unwrap_or(1536).clamp(16, 4096);
    let temperature = req.temperature.unwrap_or(0.55).clamp(0.0, 1.5);

    match cfg.provider {
        AiProvider::Gemini => {
            let key = cfg
                .api_key
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or("Gemini API key is not configured on this Hub.")?;
            let action = if stream_mode {
                "streamGenerateContent?alt=sse"
            } else {
                "generateContent"
            };
            let url = format!("{base}/v1beta/models/{model}:{action}");
            let contents: Vec<serde_json::Value> = req
                .messages
                .iter()
                .map(|m| {
                    let role = if m.role == "assistant" || m.role == "model" {
                        "model"
                    } else {
                        "user"
                    };
                    serde_json::json!({
                        "role": role,
                        "parts": [{ "text": m.content }]
                    })
                })
                .collect();
            let mut body = serde_json::json!({
                "contents": contents,
                "generationConfig": {
                    "maxOutputTokens": max_tokens,
                    "temperature": temperature
                }
            });
            if let Some(sys) = req
                .system
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                body["systemInstruction"] = serde_json::json!({
                    "parts": [{ "text": sys }]
                });
            }
            Ok(client
                .post(url)
                .header("x-goog-api-key", key)
                .json(&body)
                .send()
                .await?)
        }
        AiProvider::Claude => {
            let key = cfg
                .api_key
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or("Anthropic API key is not configured on this Hub.")?;
            let url = format!("{base}/v1/messages");
            let messages: Vec<serde_json::Value> = req
                .messages
                .iter()
                .map(|m| {
                    let role = if m.role == "assistant" {
                        "assistant"
                    } else {
                        "user"
                    };
                    serde_json::json!({ "role": role, "content": m.content })
                })
                .collect();
            let mut body = serde_json::json!({
                "model": model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "stream": stream_mode,
                "messages": messages
            });
            if let Some(sys) = req
                .system
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                body["system"] = serde_json::json!(sys);
            }
            Ok(client
                .post(url)
                .header("x-api-key", key)
                .header("anthropic-version", "2023-06-01")
                .json(&body)
                .send()
                .await?)
        }
        AiProvider::Openai | AiProvider::Ollama => {
            let key = cfg
                .api_key
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty());
            if cfg.provider.requires_api_key() && key.is_none() {
                return Err("OpenAI API key is not configured on this Hub.".into());
            }
            let url = format!("{base}/chat/completions");
            let mut messages: Vec<serde_json::Value> = Vec::with_capacity(req.messages.len() + 1);
            if let Some(sys) = req
                .system
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                messages.push(serde_json::json!({ "role": "system", "content": sys }));
            }
            for m in &req.messages {
                let role = if m.role == "assistant" {
                    "assistant"
                } else {
                    "user"
                };
                messages.push(serde_json::json!({ "role": role, "content": m.content }));
            }
            let mut body = serde_json::json!({
                "model": model,
                "max_tokens": max_tokens,
                "temperature": temperature,
                "stream": stream_mode,
                "messages": messages
            });
            if stream_mode && cfg.provider == AiProvider::Openai {
                body["stream_options"] = serde_json::json!({ "include_usage": true });
            }
            let mut builder = client.post(url).json(&body);
            if let Some(k) = key {
                builder = builder.header("Authorization", format!("Bearer {k}"));
            }
            Ok(builder.send().await?)
        }
    }
}

async fn send_with_model_recovery(
    directory: &Path,
    client: &reqwest::Client,
    cfg: &mut AiAddonConfig,
    req: &AiChatRequest,
    stream_mode: bool,
) -> std::result::Result<(reqwest::Response, bool), (Option<u16>, String)> {
    let first = send_upstream_request(client, cfg, req, stream_mode)
        .await
        .map_err(|e| (None, e.to_string()))?;
    if first.status().is_success() {
        return Ok((first, false));
    }
    let code = first.status().as_u16();
    let detail = first.text().await.unwrap_or_default();
    if crate::ai_models::is_model_not_found_error(code, &detail) {
        let catalog = crate::ai_models::fetch_available_models(
            directory,
            crate::ai_models::AiModelsRequest {
                provider: Some(cfg.provider),
                api_key: cfg.api_key.clone(),
                base_url: cfg.base_url.clone(),
            },
        )
        .await;
        if catalog.live
            && !catalog.recommended_model.is_empty()
            && catalog.recommended_model != effective_model(cfg)
        {
            cfg.model = catalog.recommended_model.clone();
            let _ = save_update(
                directory,
                AiAddonUpdate {
                    model: Some(cfg.model.clone()),
                    ..Default::default()
                },
            );
            let retry = send_upstream_request(client, cfg, req, stream_mode)
                .await
                .map_err(|e| (None, e.to_string()))?;
            if retry.status().is_success() {
                return Ok((retry, true));
            }
            let retry_code = retry.status().as_u16();
            let retry_detail = retry.text().await.unwrap_or_default();
            return Err((Some(retry_code), retry_detail));
        }
    }
    Err((Some(code), detail))
}

pub async fn test_connection(directory: &Path) -> AiTestResult {
    let started = Instant::now();
    let (mut cfg, _) = match load_config(directory) {
        Ok(pair) => pair,
        Err(err) => {
            return AiTestResult {
                ok: false,
                provider: AiProvider::Gemini,
                model: String::new(),
                latency_ms: 0,
                message: err.to_string(),
            };
        }
    };
    let client = match build_http_client(20) {
        Ok(c) => c,
        Err(err) => {
            return AiTestResult {
                ok: false,
                provider: cfg.provider,
                model: effective_model(&cfg),
                latency_ms: started.elapsed().as_millis() as u64,
                message: format!("HTTP client error: {err}"),
            };
        }
    };
    let ping = AiChatRequest {
        system: Some("Reply with exactly OK.".to_owned()),
        messages: vec![AiChatMessage {
            role: "user".to_owned(),
            content: "Ping".to_owned(),
        }],
        max_tokens: Some(16),
        temperature: Some(0.0),
    };
    match send_with_model_recovery(directory, &client, &mut cfg, &ping, false).await {
        Ok((_, upgraded)) => {
            let model = effective_model(&cfg);
            let latency_ms = started.elapsed().as_millis() as u64;
            let message = if upgraded {
                format!(
                    "Auto-upgraded to {model} and connected to {} ({latency_ms} ms)",
                    cfg.provider.label()
                )
            } else {
                format!("Connected to {} ({latency_ms} ms)", cfg.provider.label())
            };
            AiTestResult {
                ok: true,
                provider: cfg.provider,
                model,
                latency_ms,
                message,
            }
        }
        Err((Some(code), detail)) => {
            let snippet: String = detail.chars().take(180).collect();
            AiTestResult {
                ok: false,
                provider: cfg.provider,
                model: effective_model(&cfg),
                latency_ms: started.elapsed().as_millis() as u64,
                message: format!("{} returned HTTP {code}: {snippet}", cfg.provider.label()),
            }
        }
        Err((None, err)) => AiTestResult {
            ok: false,
            provider: cfg.provider,
            model: effective_model(&cfg),
            latency_ms: started.elapsed().as_millis() as u64,
            message: format!("Could not reach {}: {err}", cfg.provider.label()),
        },
    }
}

pub async fn handle_stream_chat(directory: PathBuf, body: Bytes) -> Response {
    let req: AiChatRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({"error": "invalid AI chat payload"})),
            )
                .into_response();
        }
    };
    if req.messages.is_empty() || req.messages.len() > MAX_CHAT_MESSAGES {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "chat requires between 1 and 32 messages"})),
        )
            .into_response();
    }
    let (mut cfg, _) = match load_config(&directory) {
        Ok(pair) => pair,
        Err(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({"error": "could not read Hub AI config"})),
            )
                .into_response();
        }
    };
    let status = status_from_config(&cfg, "config", load_usage(&directory));
    if !status.enabled || !status.configured {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({
                "error": "Hub AI Add-on is not enabled on this Hub."
            })),
        )
            .into_response();
    }

    let client = match build_http_client(120) {
        Ok(c) => c,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                axum::Json(serde_json::json!({"error": err.to_string()})),
            )
                .into_response();
        }
    };

    let (mut upstream, _) =
        match send_with_model_recovery(&directory, &client, &mut cfg, &req, true).await {
            Ok(pair) => pair,
            Err((Some(code), detail)) => {
                let snippet: String = detail.chars().take(200).collect();
                return (
                    StatusCode::BAD_GATEWAY,
                    axum::Json(serde_json::json!({
                        "error": format!("{} returned HTTP {code}: {snippet}", cfg.provider.label())
                    })),
                )
                    .into_response();
            }
            Err((None, err)) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    axum::Json(serde_json::json!({
                        "error": format!("Could not reach {}: {err}", cfg.provider.label())
                    })),
                )
                    .into_response();
            }
        };

    let provider = cfg.provider;
    let model = effective_model(&cfg);
    let context_window = context_window_for_model(provider, &model);
    let est_prompt_chars: usize = req.system.as_deref().map_or(0, str::len)
        + req.messages.iter().map(|m| m.content.len()).sum::<usize>();
    let usage_dir = directory.clone();
    let (tx, rx) = mpsc::channel::<std::result::Result<Bytes, Infallible>>(32);

    tokio::spawn(async move {
        let mut line_buf = String::new();
        let mut usage_acc = StreamUsageAccumulator::default();
        let mut output_chars: usize = 0;
        loop {
            match upstream.chunk().await {
                Ok(Some(chunk)) => {
                    line_buf.push_str(&String::from_utf8_lossy(&chunk));
                    while let Some(pos) = line_buf.find('\n') {
                        let line = line_buf[..pos].trim_end_matches('\r').to_owned();
                        line_buf.drain(..=pos);
                        let trimmed = line.trim();
                        let Some(data) = trimmed.strip_prefix("data:") else {
                            continue;
                        };
                        let payload = data.trim();
                        if payload.is_empty() || payload == "[DONE]" {
                            continue;
                        }
                        update_usage_from_sse_json(provider, payload, &mut usage_acc);
                        if let Some(delta) = extract_delta_from_sse_json(provider, payload) {
                            output_chars = output_chars.saturating_add(delta.len());
                            let evt = format_sse_event(&serde_json::json!({ "delta": delta }));
                            if tx.send(Ok(evt)).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                Ok(None) => {
                    let estimated =
                        usage_acc.prompt_tokens.is_none() || usage_acc.completion_tokens.is_none();
                    let prompt_tokens = usage_acc
                        .prompt_tokens
                        .unwrap_or_else(|| ((est_prompt_chars / 4).max(1)) as u64);
                    let completion_tokens = usage_acc
                        .completion_tokens
                        .unwrap_or_else(|| ((output_chars / 4).max(1)) as u64);
                    record_usage(&usage_dir, prompt_tokens, completion_tokens);
                    let done = format_sse_event(&serde_json::json!({
                        "done": true,
                        "provider": provider.as_str(),
                        "model": model,
                        "usage": {
                            "prompt_tokens": prompt_tokens,
                            "completion_tokens": completion_tokens,
                            "total_tokens": prompt_tokens.saturating_add(completion_tokens),
                            "context_window": context_window,
                            "estimated": estimated
                        }
                    }));
                    let _ = tx.send(Ok(done)).await;
                    break;
                }
                Err(err) => {
                    let err_evt = format_sse_event(&serde_json::json!({
                        "error": err.to_string()
                    }));
                    let _ = tx.send(Ok(err_evt)).await;
                    break;
                }
            }
        }
    });

    let body_stream = stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let mut response = Response::new(Body::from_stream(body_stream));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        header::HeaderName::from_static("x-accel-buffering"),
        header::HeaderValue::from_static("no"),
    );
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_saves_masks_secret_and_preserves_existing_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let saved = save_update(
            dir.path(),
            AiAddonUpdate {
                enabled: Some(true),
                provider: Some(AiProvider::Gemini),
                model: Some("gemini-2.5-flash".into()),
                api_key: Some("AIzaSyTestSecretKey1234".into()),
                clear_api_key: None,
                base_url: None,
            },
        )
        .expect("save");
        assert!(saved.enabled);
        assert!(saved.configured);
        assert!(saved.has_api_key);
        assert_eq!(saved.model, "gemini-3.5-flash-lite");
        assert_eq!(saved.api_key_hint.as_deref(), Some("AIza…1234"));
        assert!(!saved.is_local_only);

        // Updating toggle without resending api_key preserves saved key
        let disabled = save_update(
            dir.path(),
            AiAddonUpdate {
                enabled: Some(false),
                provider: None,
                model: None,
                api_key: None,
                clear_api_key: None,
                base_url: None,
            },
        )
        .expect("disable");
        assert!(!disabled.enabled);
        assert!(disabled.has_api_key);
        assert_eq!(disabled.api_key_hint.as_deref(), Some("AIza…1234"));
    }

    #[test]
    fn ollama_marks_local_lan_and_requires_no_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let saved = save_update(
            dir.path(),
            AiAddonUpdate {
                enabled: Some(true),
                provider: Some(AiProvider::Ollama),
                model: Some("llama3.2".into()),
                api_key: None,
                clear_api_key: None,
                base_url: Some("http://192.168.1.50:11434/v1".into()),
            },
        )
        .expect("save ollama");
        assert!(saved.enabled);
        assert!(saved.configured);
        assert!(saved.is_local_only);
        assert!(!saved.has_api_key);
    }

    #[test]
    fn extracts_sse_deltas_for_all_providers() {
        let gemini = r#"{"candidates":[{"content":{"parts":[{"text":"Hello "}]}}]}"#;
        assert_eq!(
            extract_delta_from_sse_json(AiProvider::Gemini, gemini).as_deref(),
            Some("Hello ")
        );
        let claude =
            r#"{"type":"content_block_delta","delta":{"type":"text_delta","text":"world"}}"#;
        assert_eq!(
            extract_delta_from_sse_json(AiProvider::Claude, claude).as_deref(),
            Some("world")
        );
        let openai = r#"{"choices":[{"delta":{"content":"!"}}]}"#;
        assert_eq!(
            extract_delta_from_sse_json(AiProvider::Openai, openai).as_deref(),
            Some("!")
        );
        assert_eq!(
            extract_delta_from_sse_json(AiProvider::Ollama, openai).as_deref(),
            Some("!")
        );
    }
}

//! Live AI model catalog discovery for Google Gemini, Anthropic Claude, OpenAI, and Local Ollama.
//! Queries each provider's native `/models` endpoint so Homeberry never gets stuck on retired model IDs.

use crate::ai_addon::{AiProvider, context_window_for_model, load_config};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;

const MODELS_TIMEOUT_SECS: u64 = 8;
const MAX_RETURNED_MODELS: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AiModelOption {
    pub id: String,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_window_tokens: Option<u64>,
    pub recommended: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiModelsResponse {
    pub provider: AiProvider,
    pub live: bool,
    pub models: Vec<AiModelOption>,
    pub recommended_model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AiModelsRequest {
    #[serde(default)]
    pub provider: Option<AiProvider>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
}

pub fn fallback_models(provider: AiProvider) -> Vec<AiModelOption> {
    let ids: &[&str] = match provider {
        AiProvider::Gemini => &[
            "gemini-3.5-flash-lite",
            "gemini-3.6-flash",
            "gemini-3.5-pro",
        ],
        AiProvider::Claude => &["claude-sonnet-4-20250514", "claude-3-5-haiku-latest"],
        AiProvider::Openai => &["gpt-4.1-mini", "gpt-4.1", "gpt-4o-mini"],
        AiProvider::Ollama => &["llama3.2", "qwen2.5:14b", "gemma3:12b"],
    };
    ids.iter()
        .enumerate()
        .map(|(idx, id)| AiModelOption {
            id: (*id).to_owned(),
            label: (*id).to_owned(),
            context_window_tokens: Some(context_window_for_model(provider, id)),
            recommended: idx == 0,
        })
        .collect()
}

fn fallback_response(provider: AiProvider, note: impl Into<String>) -> AiModelsResponse {
    let models = fallback_models(provider);
    let recommended_model = models
        .first()
        .map(|m| m.id.clone())
        .unwrap_or_else(|| provider.default_model().to_owned());
    AiModelsResponse {
        provider,
        live: false,
        models,
        recommended_model,
        note: Some(note.into()),
    }
}

pub async fn fetch_available_models(directory: &Path, req: AiModelsRequest) -> AiModelsResponse {
    let saved = load_config(directory).ok().map(|(cfg, _)| cfg);
    let provider = req
        .provider
        .or_else(|| saved.as_ref().map(|c| c.provider))
        .unwrap_or(AiProvider::Gemini);

    let api_key = req
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            saved
                .as_ref()
                .filter(|c| c.provider == provider)
                .and_then(|c| c.api_key.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        });

    let base_url = req
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            saved
                .as_ref()
                .filter(|c| c.provider == provider)
                .and_then(|c| c.base_url.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| provider.default_base_url().to_owned());

    if provider.requires_api_key() && api_key.is_none() {
        return fallback_response(
            provider,
            format!(
                "Add a {} API key to load live models automatically.",
                provider.label()
            ),
        );
    }

    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(MODELS_TIMEOUT_SECS))
        .build()
    else {
        return fallback_response(provider, "Could not initialize HTTP client.");
    };

    let result = match provider {
        AiProvider::Gemini => fetch_gemini_models(&client, &base_url, api_key.as_deref().unwrap_or("")).await,
        AiProvider::Claude => fetch_claude_models(&client, &base_url, api_key.as_deref().unwrap_or("")).await,
        AiProvider::Openai => fetch_openai_models(&client, &base_url, api_key.as_deref().unwrap_or("")).await,
        AiProvider::Ollama => fetch_ollama_models(&client, &base_url, api_key.as_deref()).await,
    };

    match result {
        Ok(models) if !models.is_empty() => {
            let recommended_model = models
                .iter()
                .find(|m| m.recommended)
                .or_else(|| models.first())
                .map(|m| m.id.clone())
                .unwrap_or_else(|| provider.default_model().to_owned());
            AiModelsResponse {
                provider,
                live: true,
                models,
                recommended_model,
                note: None,
            }
        }
        Ok(_) => fallback_response(
            provider,
            format!("No chat-capable models returned by {}.", provider.label()),
        ),
        Err(err) => fallback_response(provider, err),
    }
}

async fn fetch_gemini_models(
    client: &reqwest::Client,
    base_url: &str,
    api_key: &str,
) -> Result<Vec<AiModelOption>, String> {
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/v1beta/models?key={api_key}&pageSize=100");
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("Could not reach Google Gemini: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Google Gemini returned HTTP {}.", resp.status().as_u16()));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid Gemini model catalog: {e}"))?;
    Ok(parse_gemini_models(&val))
}

async fn fetch_claude_models(
    client: &reqwest::Client,
    base_url: &str,
    api_key: &str,
) -> Result<Vec<AiModelOption>, String> {
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/v1/models?limit=50");
    let resp = client
        .get(&url)
        .header("x-api-key", api_key)
        .header("anthropic-version", "2023-06-01")
        .send()
        .await
        .map_err(|e| format!("Could not reach Anthropic: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Anthropic returned HTTP {}.", resp.status().as_u16()));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid Anthropic model catalog: {e}"))?;
    Ok(parse_claude_models(&val))
}

async fn fetch_openai_models(
    client: &reqwest::Client,
    base_url: &str,
    api_key: &str,
) -> Result<Vec<AiModelOption>, String> {
    let base = base_url.trim_end_matches('/');
    let url = format!("{base}/models");
    let resp = client
        .get(&url)
        .bearer_auth(api_key)
        .send()
        .await
        .map_err(|e| format!("Could not reach OpenAI: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("OpenAI returned HTTP {}.", resp.status().as_u16()));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid OpenAI model catalog: {e}"))?;
    Ok(parse_openai_models(&val))
}

async fn fetch_ollama_models(
    client: &reqwest::Client,
    base_url: &str,
    api_key: Option<&str>,
) -> Result<Vec<AiModelOption>, String> {
    let base = base_url.trim_end_matches('/');
    let openai_url = format!("{base}/models");
    let mut req = client.get(&openai_url);
    if let Some(key) = api_key.filter(|k| !k.is_empty()) {
        req = req.bearer_auth(key);
    }
    if let Ok(resp) = req.send().await
        && resp.status().is_success()
        && let Ok(val) = resp.json::<serde_json::Value>().await
    {
        let parsed = parse_ollama_models(&val);
        if !parsed.is_empty() {
            return Ok(parsed);
        }
    }
    // Fallback to native Ollama `/api/tags` endpoint
    let root = base.strip_suffix("/v1").unwrap_or(base);
    let tags_url = format!("{root}/api/tags");
    let resp = client
        .get(&tags_url)
        .send()
        .await
        .map_err(|e| format!("Could not reach local model server: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "Local model server returned HTTP {}.",
            resp.status().as_u16()
        ));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid Ollama model list: {e}"))?;
    Ok(parse_ollama_models(&val))
}

fn extract_version_score(id: &str) -> (u32, u32) {
    let bytes = id.as_bytes();
    let mut i = 0;
    let mut best = (0u32, 0u32);
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let major = id[start..i].parse::<u32>().unwrap_or(0);
            let mut minor = 0u32;
            if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                i += 1;
                let mstart = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                minor = id[mstart..i].parse::<u32>().unwrap_or(0);
            }
            if major < 100 && (major, minor) > best {
                best = (major, minor);
            }
        } else {
            i += 1;
        }
    }
    best
}

pub(crate) fn parse_gemini_models(val: &serde_json::Value) -> Vec<AiModelOption> {
    let Some(arr) = val.get("models").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut scored: Vec<(i32, (u32, u32), AiModelOption)> = Vec::new();
    for item in arr {
        let Some(raw_name) = item.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let id = raw_name.strip_prefix("models/").unwrap_or(raw_name).trim();
        let lower = id.to_ascii_lowercase();
        if !lower.starts_with("gemini-") {
            continue;
        }
        let methods_ok = item
            .get("supportedGenerationMethods")
            .and_then(|v| v.as_array())
            .is_none_or(|m| m.iter().any(|x| x.as_str() == Some("generateContent")));
        if !methods_ok {
            continue;
        }
        if lower.contains("embedding")
            || lower.contains("tts")
            || lower.contains("imagen")
            || lower.contains("veo")
            || lower.contains("aqa")
            || lower.contains("image")
            || lower.contains("robotics")
            || lower.contains("computer-use")
            || lower.contains("deep-research")
            || lower.contains("1.0")
            || lower.contains("1.5")
            || lower.contains("2.0")
        {
            continue;
        }
        let is_dated_or_exp = lower.contains("-exp") || lower.contains("-001") || lower.contains("-002");
        let tier_rank = if lower.contains("flash-lite") && !lower.contains("preview") && !is_dated_or_exp {
            40
        } else if lower.contains("flash") && !lower.contains("preview") && !is_dated_or_exp {
            35
        } else if lower.contains("pro") && !lower.contains("preview") && !is_dated_or_exp {
            25
        } else if lower.contains("flash-lite") {
            20
        } else if lower.contains("flash") {
            15
        } else {
            10
        };
        let ver = extract_version_score(&lower);
        let label = item
            .get("displayName")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(id)
            .to_owned();
        let ctx = item
            .get("inputTokenLimit")
            .and_then(|v| v.as_u64())
            .filter(|&n| n > 0)
            .or_else(|| Some(context_window_for_model(AiProvider::Gemini, id)));
        scored.push((
            tier_rank,
            ver,
            AiModelOption {
                id: id.to_owned(),
                label,
                context_window_tokens: ctx,
                recommended: false,
            },
        ));
    }
    scored.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.0.cmp(&a.0))
            .then_with(|| a.2.id.len().cmp(&b.2.id.len()))
    });
    let mut out: Vec<AiModelOption> = scored
        .into_iter()
        .map(|(_, _, m)| m)
        .take(MAX_RETURNED_MODELS)
        .collect();
    if let Some(first) = out.first_mut() {
        first.recommended = true;
    }
    out
}

pub(crate) fn parse_claude_models(val: &serde_json::Value) -> Vec<AiModelOption> {
    let Some(arr) = val.get("data").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out: Vec<AiModelOption> = arr
        .iter()
        .filter_map(|item| {
            let id = item.get("id").and_then(|v| v.as_str())?.trim();
            if !id.to_ascii_lowercase().starts_with("claude-") {
                return None;
            }
            let label = item
                .get("display_name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(id)
                .to_owned();
            Some(AiModelOption {
                id: id.to_owned(),
                label,
                context_window_tokens: Some(context_window_for_model(AiProvider::Claude, id)),
                recommended: false,
            })
        })
        .take(MAX_RETURNED_MODELS)
        .collect();
    // Prefer latest Sonnet for recommended if present, else newest model
    if let Some(sonnet) = out
        .iter_mut()
        .find(|m| m.id.to_ascii_lowercase().contains("sonnet"))
    {
        sonnet.recommended = true;
    } else if let Some(first) = out.first_mut() {
        first.recommended = true;
    }
    out
}

pub(crate) fn parse_openai_models(val: &serde_json::Value) -> Vec<AiModelOption> {
    let Some(arr) = val.get("data").and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut items: Vec<(u64, i32, AiModelOption)> = arr
        .iter()
        .filter_map(|item| {
            let id = item.get("id").and_then(|v| v.as_str())?.trim();
            let lower = id.to_ascii_lowercase();
            let is_chat = lower.starts_with("gpt-")
                || lower.starts_with("o1")
                || lower.starts_with("o3")
                || lower.starts_with("o4")
                || lower.starts_with("chatgpt-");
            let excluded = lower.contains("realtime")
                || lower.contains("audio")
                || lower.contains("tts")
                || lower.contains("transcribe")
                || lower.contains("image")
                || lower.contains("search")
                || lower.contains("embedding")
                || lower.contains("moderation")
                || lower.contains("instruct")
                || lower.contains("codex");
            if !is_chat || excluded {
                return None;
            }
            let created = item.get("created").and_then(|v| v.as_u64()).unwrap_or(0);
            let is_alias = !lower.contains("-202");
            let rank = if is_alias && (lower.contains("mini") || lower.contains("nano")) {
                30
            } else if is_alias {
                20
            } else {
                10
            };
            Some((
                created,
                rank,
                AiModelOption {
                    id: id.to_owned(),
                    label: id.to_owned(),
                    context_window_tokens: Some(context_window_for_model(AiProvider::Openai, id)),
                    recommended: false,
                },
            ))
        })
        .collect();
    items.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.0.cmp(&a.0))
            .then_with(|| a.2.id.len().cmp(&b.2.id.len()))
    });
    let mut out: Vec<AiModelOption> = items
        .into_iter()
        .map(|(_, _, m)| m)
        .take(MAX_RETURNED_MODELS)
        .collect();
    if let Some(first) = out.first_mut() {
        first.recommended = true;
    }
    out
}

pub(crate) fn parse_ollama_models(val: &serde_json::Value) -> Vec<AiModelOption> {
    let mut ids: Vec<String> = Vec::new();
    if let Some(arr) = val.get("data").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                ids.push(id.trim().to_owned());
            }
        }
    } else if let Some(arr) = val.get("models").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(name) = item
                .get("name")
                .or_else(|| item.get("model"))
                .and_then(|v| v.as_str())
            {
                ids.push(name.trim().to_owned());
            }
        }
    }
    ids.retain(|id| !id.is_empty() && !id.to_ascii_lowercase().contains("embed"));
    ids.into_iter()
        .take(MAX_RETURNED_MODELS)
        .enumerate()
        .map(|(idx, id)| AiModelOption {
            context_window_tokens: Some(context_window_for_model(AiProvider::Ollama, &id)),
            label: id.clone(),
            id,
            recommended: idx == 0,
        })
        .collect()
}

/// Detects provider HTTP errors indicating a retired or unknown model ID so the Hub can auto-recover.
pub fn is_model_not_found_error(status: u16, detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    if status == 404 {
        return true;
    }
    status == 400
        && (lower.contains("no longer available")
            || lower.contains("model_not_found")
            || lower.contains("is not found for api version")
            || lower.contains("deprecated"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_ranks_gemini_models_with_real_context_window() {
        let payload = serde_json::json!({
            "models": [
                {
                    "name": "models/text-embedding-004",
                    "displayName": "Text Embedding",
                    "supportedGenerationMethods": ["embedContent"],
                    "inputTokenLimit": 2048
                },
                {
                    "name": "models/gemini-3.5-pro",
                    "displayName": "Gemini 3.5 Pro",
                    "supportedGenerationMethods": ["generateContent"],
                    "inputTokenLimit": 2097152
                },
                {
                    "name": "models/gemini-3.5-flash-lite",
                    "displayName": "Gemini 3.5 Flash-Lite",
                    "supportedGenerationMethods": ["generateContent"],
                    "inputTokenLimit": 1048576
                },
                {
                    "name": "models/gemini-3.6-flash",
                    "displayName": "Gemini 3.6 Flash",
                    "supportedGenerationMethods": ["generateContent"],
                    "inputTokenLimit": 1048576
                }
            ]
        });
        let models = parse_gemini_models(&payload);
        assert_eq!(models.len(), 3);
        assert_eq!(models[0].id, "gemini-3.6-flash");
        assert!(models[0].recommended);
        assert_eq!(models[1].id, "gemini-3.5-flash-lite");
        assert_eq!(models[2].context_window_tokens, Some(2_097_152));
    }

    #[test]
    fn parses_ollama_native_tags_and_filters_embeddings() {
        let payload = serde_json::json!({
            "models": [
                { "name": "nomic-embed-text:latest" },
                { "name": "qwen3:14b" },
                { "name": "llama3.2:latest" }
            ]
        });
        let models = parse_ollama_models(&payload);
        assert_eq!(models.len(), 2);
        assert_eq!(models[0].id, "qwen3:14b");
        assert!(models[0].recommended);
    }

    #[test]
    fn detects_retired_model_errors() {
        assert!(is_model_not_found_error(
            404,
            "This model gemini-2.5-flash is no longer available"
        ));
        assert!(!is_model_not_found_error(401, "API key not valid"));
    }
}

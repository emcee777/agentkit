//! Built-in USD per-1M-token model pricing table with optional `pricing.toml` overrides.

use agentkit_core::fs::{config_dir_for, read_regular_bounded};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const MAX_PRICING_TOML_BYTES: usize = 512 * 1024;

/// Token usage counts for a single event or aggregate bucket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenCounts {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_write_tokens: u64,
}

impl TokenCounts {
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.output_tokens)
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_write_tokens)
    }

    /// Total input token pool used as denominator for cache hit ratio.
    pub fn input_pool(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.cache_write_tokens)
    }

    /// Safe cache hit ratio in `[0.0, 1.0]`. Returns `0.0` (never `NaN`) when input pool is zero.
    pub fn cache_hit_ratio(&self) -> f64 {
        let denom = self.input_pool();
        if denom == 0 {
            0.0
        } else {
            (self.cache_read_tokens as f64) / (denom as f64)
        }
    }

    pub fn add_assign(&mut self, other: TokenCounts) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        self.cache_write_tokens = self
            .cache_write_tokens
            .saturating_add(other.cache_write_tokens);
    }
}

/// USD per 1,000,000 tokens rate for a model or family.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelRate {
    pub id: String,
    pub provider: String,
    pub input_per_m: f64,
    pub output_per_m: f64,
    pub cache_read_per_m: f64,
    pub cache_write_per_m: f64,
}

impl ModelRate {
    fn validate(&self) -> Result<(), String> {
        let fields = [
            ("input_per_m", self.input_per_m),
            ("output_per_m", self.output_per_m),
            ("cache_read_per_m", self.cache_read_per_m),
            ("cache_write_per_m", self.cache_write_per_m),
        ];
        for (name, val) in fields {
            if !val.is_finite() || val < 0.0 {
                return Err(format!(
                    "invalid pricing rate '{name}' ({val}) for model '{}': must be finite and >= 0",
                    self.id
                ));
            }
        }
        Ok(())
    }
}

/// Result of resolving a model string against the active pricing table.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResolvedPricing {
    pub requested_model: String,
    pub matched_id: String,
    pub provider: String,
    pub rate: ModelRate,
    /// True when the model was not recognized and fell back to the safe default rate.
    pub pricing_estimated: bool,
    /// True when matched from user `pricing.toml` override.
    pub from_override: bool,
}

/// Exact USD cost breakdown for a usage event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct CostBreakdown {
    pub input_usd: f64,
    pub output_usd: f64,
    pub cache_read_usd: f64,
    pub cache_write_usd: f64,
    pub total_usd: f64,
    pub pricing_estimated: bool,
}

impl CostBreakdown {
    pub fn add_assign(&mut self, other: CostBreakdown) {
        self.input_usd += other.input_usd;
        self.output_usd += other.output_usd;
        self.cache_read_usd += other.cache_read_usd;
        self.cache_write_usd += other.cache_write_usd;
        self.total_usd += other.total_usd;
        self.pricing_estimated |= other.pricing_estimated;
    }
}

#[derive(Debug, Clone)]
struct BuiltinRule {
    rate: ModelRate,
    patterns: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct PricingOverrideFile {
    default_fallback: Option<OverrideRateFields>,
    #[serde(default)]
    models: BTreeMap<String, OverrideRateFields>,
}

#[derive(Debug, Deserialize)]
struct OverrideRateFields {
    provider: Option<String>,
    input_per_m: f64,
    output_per_m: f64,
    #[serde(default)]
    cache_read_per_m: Option<f64>,
    #[serde(default)]
    cache_write_per_m: Option<f64>,
}

/// Active model pricing engine combining built-in rates and optional user overrides.
#[derive(Debug, Clone)]
pub struct PricingTable {
    builtins: Vec<BuiltinRule>,
    overrides: Vec<(String, ModelRate)>,
    fallback: ModelRate,
    override_path: Option<PathBuf>,
}

impl Default for PricingTable {
    fn default() -> Self {
        Self::builtin()
    }
}

impl PricingTable {
    /// Construct the built-in up-to-date multi-provider pricing table without external overrides.
    pub fn builtin() -> Self {
        let builtins = vec![
            // --- Anthropic / Claude ---
            rule(
                "claude-opus-4-6",
                "claude",
                5.00,
                25.00,
                0.50,
                6.25,
                &["claude-opus-4-6", "opus-4-6"],
            ),
            rule(
                "claude-opus-4-5",
                "claude",
                5.00,
                25.00,
                0.50,
                6.25,
                &["claude-opus-4-5", "opus-4-5"],
            ),
            rule(
                "claude-opus-4-1",
                "claude",
                15.00,
                75.00,
                1.50,
                18.75,
                &[
                    "claude-opus-4-1",
                    "claude-opus-4-0",
                    "claude-opus-4",
                    "claude-3-opus",
                ],
            ),
            rule(
                "claude-sonnet-4-6",
                "claude",
                3.00,
                15.00,
                0.30,
                3.75,
                &["claude-sonnet-4-6", "sonnet-4-6"],
            ),
            rule(
                "claude-sonnet-4-5",
                "claude",
                3.00,
                15.00,
                0.30,
                3.75,
                &["claude-sonnet-4-5", "sonnet-4-5"],
            ),
            rule(
                "claude-sonnet-4",
                "claude",
                3.00,
                15.00,
                0.30,
                3.75,
                &[
                    "claude-sonnet-4",
                    "claude-3-7-sonnet",
                    "claude-3-5-sonnet",
                    "claude-3-sonnet",
                ],
            ),
            rule(
                "claude-3-haiku",
                "claude",
                0.25,
                1.25,
                0.03,
                0.30,
                &["claude-3-haiku"],
            ),
            rule(
                "claude-haiku-4-5",
                "claude",
                1.00,
                5.00,
                0.10,
                1.25,
                &[
                    "claude-haiku-4-5",
                    "claude-haiku-4",
                    "claude-3-5-haiku",
                    "haiku-4-5",
                ],
            ),
            // --- OpenAI / Codex ---
            rule(
                "gpt-5-pro",
                "codex",
                15.00,
                120.00,
                1.50,
                15.00,
                &["gpt-5-pro", "gpt-5-2-pro", "gpt-5-4-pro"],
            ),
            rule(
                "gpt-5-mini",
                "codex",
                0.25,
                2.00,
                0.025,
                0.25,
                &["gpt-5-mini", "gpt-5-4-mini"],
            ),
            rule(
                "gpt-5-nano",
                "codex",
                0.05,
                0.40,
                0.005,
                0.05,
                &["gpt-5-nano", "gpt-5-4-nano"],
            ),
            rule(
                "codex-mini",
                "codex",
                1.50,
                6.00,
                0.375,
                1.50,
                &["codex-mini", "codex-mini-latest"],
            ),
            rule(
                "gpt-5-codex",
                "codex",
                1.25,
                10.00,
                0.125,
                1.25,
                &[
                    "gpt-5-codex",
                    "gpt-5-1-codex",
                    "gpt-5-2-codex",
                    "gpt-5-3-codex",
                    "gpt-5-4-codex",
                ],
            ),
            rule(
                "gpt-5",
                "codex",
                1.25,
                10.00,
                0.125,
                1.25,
                &["gpt-5", "gpt-5-1", "gpt-5-2", "gpt-5-3", "gpt-5-4"],
            ),
            rule("o4-mini", "codex", 1.10, 4.40, 0.275, 1.10, &["o4-mini"]),
            rule("o3-pro", "codex", 20.00, 80.00, 5.00, 20.00, &["o3-pro"]),
            rule("o3-mini", "codex", 1.10, 4.40, 0.55, 1.10, &["o3-mini"]),
            rule("o3", "codex", 2.00, 8.00, 0.50, 2.00, &["o3"]),
            rule(
                "gpt-4.1-nano",
                "codex",
                0.10,
                0.40,
                0.025,
                0.10,
                &["gpt-4-1-nano"],
            ),
            rule(
                "gpt-4.1-mini",
                "codex",
                0.40,
                1.60,
                0.10,
                0.40,
                &["gpt-4-1-mini"],
            ),
            rule("gpt-4.1", "codex", 2.00, 8.00, 0.50, 2.00, &["gpt-4-1"]),
            rule(
                "gpt-4o-mini",
                "codex",
                0.15,
                0.60,
                0.075,
                0.15,
                &["gpt-4o-mini"],
            ),
            rule("gpt-4o", "codex", 2.50, 10.00, 1.25, 2.50, &["gpt-4o"]),
            // --- Google Gemini ---
            rule(
                "gemini-4-neon",
                "gemini",
                2.00,
                12.00,
                0.20,
                2.00,
                &["gemini-4-neon"],
            ),
            rule(
                "gemini-4-carbon",
                "gemini",
                1.25,
                10.00,
                0.125,
                1.25,
                &["gemini-4-carbon"],
            ),
            rule(
                "gemini-4-hydrogen",
                "gemini",
                0.30,
                2.50,
                0.03,
                0.30,
                &["gemini-4-hydrogen"],
            ),
            rule(
                "gemini-pro-orchestrator",
                "gemini",
                2.00,
                12.00,
                0.20,
                2.00,
                &["gemini-pro-orchestrator"],
            ),
            rule(
                "gemini-4-flash",
                "gemini",
                0.30,
                2.50,
                0.03,
                0.30,
                &["gemini-4-flash", "gemini-4-0-flash"],
            ),
            rule(
                "gemini-4-pro",
                "gemini",
                2.00,
                12.00,
                0.20,
                2.00,
                &["gemini-4-pro", "gemini-4-0-pro", "gemini-4"],
            ),
            rule(
                "gemini-3-flash",
                "gemini",
                0.50,
                3.00,
                0.05,
                0.50,
                &["gemini-3-flash", "gemini-3-0-flash", "gemini-3-1-flash"],
            ),
            rule(
                "gemini-3-pro",
                "gemini",
                2.00,
                12.00,
                0.20,
                2.00,
                &[
                    "gemini-3-pro",
                    "gemini-3-1-pro",
                    "gemini-3-0-pro",
                    "gemini-3",
                ],
            ),
            rule(
                "gemini-2.5-flash-lite",
                "gemini",
                0.10,
                0.40,
                0.01,
                0.10,
                &["gemini-2-5-flash-lite"],
            ),
            rule(
                "gemini-2.5-flash",
                "gemini",
                0.30,
                2.50,
                0.03,
                0.30,
                &["gemini-2-5-flash"],
            ),
            rule(
                "gemini-2.5-pro",
                "gemini",
                1.25,
                10.00,
                0.125,
                1.25,
                &["gemini-2-5-pro"],
            ),
            rule(
                "gemini-2.0-flash",
                "gemini",
                0.10,
                0.40,
                0.025,
                0.10,
                &["gemini-2-0-flash"],
            ),
            // --- xAI Grok ---
            rule(
                "grok-4-fast",
                "grok",
                0.20,
                0.50,
                0.05,
                0.20,
                &["grok-4-fast", "grok-code-fast"],
            ),
            rule("grok-4", "grok", 3.00, 15.00, 0.75, 3.00, &["grok-4"]),
            rule(
                "grok-3-mini",
                "grok",
                0.30,
                0.50,
                0.075,
                0.30,
                &["grok-3-mini"],
            ),
            rule("grok-3", "grok", 3.00, 15.00, 0.75, 3.00, &["grok-3"]),
            // --- Broad family fallbacks (still known families, non-estimated) ---
            rule(
                "claude-opus",
                "claude",
                5.00,
                25.00,
                0.50,
                6.25,
                &["claude-opus", "opus"],
            ),
            rule(
                "claude-sonnet",
                "claude",
                3.00,
                15.00,
                0.30,
                3.75,
                &["claude-sonnet", "sonnet"],
            ),
            rule(
                "claude-haiku",
                "claude",
                1.00,
                5.00,
                0.10,
                1.25,
                &["claude-haiku", "haiku"],
            ),
            rule("codex", "codex", 1.25, 10.00, 0.125, 1.25, &["codex"]),
        ];

        Self {
            builtins,
            overrides: Vec::new(),
            fallback: ModelRate {
                id: "default-fallback".to_string(),
                provider: "unknown".to_string(),
                input_per_m: 3.00,
                output_per_m: 15.00,
                cache_read_per_m: 0.30,
                cache_write_per_m: 3.75,
            },
            override_path: None,
        }
    }

    /// Default config path for user pricing overrides: `~/.config/agentmeter/pricing.toml`.
    pub fn default_override_path(home: &Path) -> PathBuf {
        config_dir_for("agentmeter", home).join("pricing.toml")
    }

    /// Load built-in pricing plus optional `~/.config/agentmeter/pricing.toml` if it exists.
    pub fn load_for_home(home: &Path) -> Result<Self, String> {
        let path = Self::default_override_path(home);
        if path.exists() {
            Self::load_with_override_file(&path)
        } else {
            Ok(Self::builtin())
        }
    }

    /// Load built-in pricing merged with a specific `pricing.toml` override file.
    pub fn load_with_override_file(path: &Path) -> Result<Self, String> {
        let raw = read_regular_bounded(path, MAX_PRICING_TOML_BYTES)?;
        let mut table = Self::builtin();
        table.apply_toml_overrides(&raw)?;
        table.override_path = Some(path.to_path_buf());
        Ok(table)
    }

    /// Parse and apply TOML pricing overrides on top of this table.
    pub fn apply_toml_overrides(&mut self, toml_text: &str) -> Result<(), String> {
        let parsed: PricingOverrideFile =
            toml::from_str(toml_text).map_err(|e| format!("invalid pricing.toml: {e}"))?;

        if let Some(fb) = parsed.default_fallback {
            let rate = ModelRate {
                id: "default-fallback".to_string(),
                provider: fb.provider.unwrap_or_else(|| "unknown".to_string()),
                input_per_m: fb.input_per_m,
                output_per_m: fb.output_per_m,
                cache_read_per_m: fb.cache_read_per_m.unwrap_or(fb.input_per_m * 0.10),
                cache_write_per_m: fb.cache_write_per_m.unwrap_or(fb.input_per_m),
            };
            rate.validate()?;
            self.fallback = rate;
        }

        let mut loaded = Vec::with_capacity(parsed.models.len());
        for (model_key, fields) in parsed.models {
            let norm = normalize_model_key(&model_key);
            if norm.is_empty() {
                return Err("pricing.toml contains an empty model key".to_string());
            }
            let provider = fields
                .provider
                .or_else(|| infer_provider_from_model(&model_key).map(str::to_string))
                .unwrap_or_else(|| "custom".to_string());
            let rate = ModelRate {
                id: model_key,
                provider,
                input_per_m: fields.input_per_m,
                output_per_m: fields.output_per_m,
                cache_read_per_m: fields.cache_read_per_m.unwrap_or(fields.input_per_m * 0.10),
                cache_write_per_m: fields.cache_write_per_m.unwrap_or(fields.input_per_m),
            };
            rate.validate()?;
            loaded.push((norm, rate));
        }

        // Longest normalized pattern first so specific overrides win over shorter prefixes.
        loaded.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        self.overrides = loaded;
        Ok(())
    }

    pub fn override_path(&self) -> Option<&Path> {
        self.override_path.as_deref()
    }

    pub fn fallback_rate(&self) -> &ModelRate {
        &self.fallback
    }

    /// Return all active rates (overrides first, then built-ins).
    pub fn all_rates(&self) -> Vec<ModelRate> {
        let mut out = Vec::with_capacity(self.overrides.len() + self.builtins.len());
        for (_, rate) in &self.overrides {
            out.push(rate.clone());
        }
        for rule in &self.builtins {
            out.push(rule.rate.clone());
        }
        out
    }

    pub fn override_count(&self) -> usize {
        self.overrides.len()
    }

    pub fn builtin_count(&self) -> usize {
        self.builtins.len()
    }

    /// Resolve a raw model name using exact, prefix, and bounded-substring normalization.
    pub fn resolve(&self, raw_model: &str) -> ResolvedPricing {
        let norm = normalize_model_key(raw_model);

        if !norm.is_empty() {
            // 1. Exact user override match
            for (pat, rate) in &self.overrides {
                if &norm == pat {
                    return ResolvedPricing {
                        requested_model: raw_model.to_string(),
                        matched_id: rate.id.clone(),
                        provider: rate.provider.clone(),
                        rate: rate.clone(),
                        pricing_estimated: false,
                        from_override: true,
                    };
                }
            }

            // 2. Prefix / bounded-substring user override match (already sorted longest-first)
            for (pat, rate) in &self.overrides {
                if matches_bounded_pattern(&norm, pat) {
                    return ResolvedPricing {
                        requested_model: raw_model.to_string(),
                        matched_id: rate.id.clone(),
                        provider: rate.provider.clone(),
                        rate: rate.clone(),
                        pricing_estimated: false,
                        from_override: true,
                    };
                }
            }

            // 3. Built-in exact match on any pattern
            for rule in &self.builtins {
                if rule.patterns.iter().any(|p| p == &norm) {
                    return ResolvedPricing {
                        requested_model: raw_model.to_string(),
                        matched_id: rule.rate.id.clone(),
                        provider: rule.rate.provider.clone(),
                        rate: rule.rate.clone(),
                        pricing_estimated: false,
                        from_override: false,
                    };
                }
            }

            // 4. Built-in ordered prefix / bounded-substring match
            for rule in &self.builtins {
                if rule
                    .patterns
                    .iter()
                    .any(|p| matches_bounded_pattern(&norm, p))
                {
                    return ResolvedPricing {
                        requested_model: raw_model.to_string(),
                        matched_id: rule.rate.id.clone(),
                        provider: rule.rate.provider.clone(),
                        rate: rule.rate.clone(),
                        pricing_estimated: false,
                        from_override: false,
                    };
                }
            }
        }

        // 5. Safe fallback default rate with `pricing_estimated: true`
        ResolvedPricing {
            requested_model: raw_model.to_string(),
            matched_id: self.fallback.id.clone(),
            provider: infer_provider_from_model(raw_model)
                .unwrap_or(&self.fallback.provider)
                .to_string(),
            rate: self.fallback.clone(),
            pricing_estimated: true,
            from_override: false,
        }
    }

    /// Resolve a model name and calculate exact USD cost breakdown for `tokens`.
    pub fn calculate_cost(
        &self,
        raw_model: &str,
        tokens: TokenCounts,
    ) -> (ResolvedPricing, CostBreakdown) {
        let resolved = self.resolve(raw_model);
        let r = &resolved.rate;
        let input_usd = (tokens.input_tokens as f64) * r.input_per_m / 1_000_000.0;
        let output_usd = (tokens.output_tokens as f64) * r.output_per_m / 1_000_000.0;
        let cache_read_usd = (tokens.cache_read_tokens as f64) * r.cache_read_per_m / 1_000_000.0;
        let cache_write_usd =
            (tokens.cache_write_tokens as f64) * r.cache_write_per_m / 1_000_000.0;
        let total_usd = input_usd + output_usd + cache_read_usd + cache_write_usd;

        let breakdown = CostBreakdown {
            input_usd,
            output_usd,
            cache_read_usd,
            cache_write_usd,
            total_usd,
            pricing_estimated: resolved.pricing_estimated,
        };
        (resolved, breakdown)
    }
}

fn rule(
    id: &str,
    provider: &str,
    input_per_m: f64,
    output_per_m: f64,
    cache_read_per_m: f64,
    cache_write_per_m: f64,
    patterns: &[&str],
) -> BuiltinRule {
    BuiltinRule {
        rate: ModelRate {
            id: id.to_string(),
            provider: provider.to_string(),
            input_per_m,
            output_per_m,
            cache_read_per_m,
            cache_write_per_m,
        },
        patterns: patterns.iter().map(|p| normalize_model_key(p)).collect(),
    }
}

/// Normalize a model identifier for consistent matching across vendor prefixes,
/// separators (`.`, `_`, `-`), and version tags (`@date`, `:tag`).
pub fn normalize_model_key(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return String::new();
    }

    // Strip routing/provider prefixes like `anthropic/`, `openai/`, `models/`, `openrouter/anthropic/`.
    if let Some((_, tail)) = s.rsplit_once('/') {
        s = tail.to_string();
    }

    // Strip `@version` or `:tag` suffixes (e.g., Vertex `claude-sonnet-4-5@20250929`, Bedrock `:0`).
    if let Some((head, _)) = s.split_once('@') {
        s = head.to_string();
    }
    if let Some((head, _)) = s.split_once(':') {
        s = head.to_string();
    }

    // Convert separators (`.`, `_`, whitespace) to `-` and collapse repeated dashes.
    let mut out = String::with_capacity(s.len());
    let mut prev_dash = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Match `pattern` within dash-delimited normalized `haystack` on token boundaries.
fn matches_bounded_pattern(haystack: &str, pattern: &str) -> bool {
    if pattern.is_empty() || haystack.len() < pattern.len() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let plen = pattern.len();
    let mut start = 0usize;
    while let Some(rel) = haystack[start..].find(pattern) {
        let pos = start + rel;
        let end = pos + plen;
        let left_ok = pos == 0 || bytes[pos - 1] == b'-';
        let right_ok = end == bytes.len() || bytes[end] == b'-';
        if left_ok && right_ok {
            return true;
        }
        start = pos + 1;
        if start >= haystack.len() {
            break;
        }
    }
    false
}

/// Best-effort provider inference from a model identifier.
pub fn infer_provider_from_model(model: &str) -> Option<&'static str> {
    let norm = normalize_model_key(model);
    if norm.is_empty() {
        return None;
    }
    if matches_bounded_pattern(&norm, "claude")
        || matches_bounded_pattern(&norm, "opus")
        || matches_bounded_pattern(&norm, "sonnet")
        || matches_bounded_pattern(&norm, "haiku")
    {
        return Some("claude");
    }
    if matches_bounded_pattern(&norm, "gemini") {
        return Some("gemini");
    }
    if matches_bounded_pattern(&norm, "grok") {
        return Some("grok");
    }
    if matches_bounded_pattern(&norm, "gpt")
        || matches_bounded_pattern(&norm, "codex")
        || matches_bounded_pattern(&norm, "o3")
        || matches_bounded_pattern(&norm, "o4")
    {
        return Some("codex");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_major_claude_codex_gemini_grok_models() {
        let table = PricingTable::builtin();

        let opus = table.resolve("claude-opus-4-6");
        assert_eq!(opus.matched_id, "claude-opus-4-6");
        assert!(!opus.pricing_estimated);
        assert!((opus.rate.input_per_m - 5.0).abs() < 1e-9);
        assert!((opus.rate.output_per_m - 25.0).abs() < 1e-9);

        let opus_dot = table.resolve("anthropic/claude-opus-4.6-20260115");
        assert_eq!(opus_dot.matched_id, "claude-opus-4-6");
        assert!(!opus_dot.pricing_estimated);

        let sonnet = table.resolve("claude-sonnet-4-5-20250929");
        assert_eq!(sonnet.matched_id, "claude-sonnet-4-5");
        assert!((sonnet.rate.input_per_m - 3.0).abs() < 1e-9);

        let haiku3 = table.resolve("claude-3-haiku-20240307");
        assert_eq!(haiku3.matched_id, "claude-3-haiku");
        assert!((haiku3.rate.input_per_m - 0.25).abs() < 1e-9);

        let codex = table.resolve("openai/gpt-5.3-codex");
        assert_eq!(codex.matched_id, "gpt-5-codex");
        assert!(!codex.pricing_estimated);

        let o4m = table.resolve("o4-mini-2025-04-16");
        assert_eq!(o4m.matched_id, "o4-mini");
        assert!((o4m.rate.output_per_m - 4.40).abs() < 1e-9);

        let gem25 = table.resolve("models/gemini-2.5-pro-preview-06-05");
        assert_eq!(gem25.matched_id, "gemini-2.5-pro");
        assert!((gem25.rate.input_per_m - 1.25).abs() < 1e-9);

        let gem4 = table.resolve("gemini-4-pro-exp");
        assert_eq!(gem4.matched_id, "gemini-4-pro");
        assert!(!gem4.pricing_estimated);

        let neon = table.resolve("gemini-4-neon-xhigh");
        assert_eq!(neon.matched_id, "gemini-4-neon");
        assert!(!neon.pricing_estimated);

        let carbon = table.resolve("gemini-4-carbon-high");
        assert_eq!(carbon.matched_id, "gemini-4-carbon");
        assert!(!carbon.pricing_estimated);

        let hydrogen = table.resolve("gemini-4-hydrogen-low");
        assert_eq!(hydrogen.matched_id, "gemini-4-hydrogen");
        assert!(!hydrogen.pricing_estimated);

        let orch = table.resolve("gemini-pro-orchestrator-v2");
        assert_eq!(orch.matched_id, "gemini-pro-orchestrator");
        assert!(!orch.pricing_estimated);

        let grok = table.resolve("xai/grok-4-fast");
        assert_eq!(grok.matched_id, "grok-4-fast");
        assert!((grok.rate.input_per_m - 0.20).abs() < 1e-9);
    }

    #[test]
    fn unknown_model_uses_safe_fallback_and_marks_estimated() {
        let table = PricingTable::builtin();
        let res = table.resolve("mystery-foo3bar-9b");
        assert!(res.pricing_estimated);
        assert_eq!(res.matched_id, "default-fallback");
        assert!((res.rate.input_per_m - 3.0).abs() < 1e-9);
    }

    #[test]
    fn exact_usd_calculation_and_zero_token_cache_ratio() {
        let table = PricingTable::builtin();
        let tokens = TokenCounts {
            input_tokens: 1_000_000,
            output_tokens: 500_000,
            cache_read_tokens: 2_000_000,
            cache_write_tokens: 1_000_000,
        };
        let (resolved, cost) = table.calculate_cost("claude-sonnet-4-5", tokens);
        assert!(!resolved.pricing_estimated);
        // 1M * $3 + 0.5M * $15 + 2M * $0.30 + 1M * $3.75 = 3 + 7.5 + 0.6 + 3.75 = $14.85
        assert!((cost.input_usd - 3.0).abs() < 1e-9);
        assert!((cost.output_usd - 7.5).abs() < 1e-9);
        assert!((cost.cache_read_usd - 0.6).abs() < 1e-9);
        assert!((cost.cache_write_usd - 3.75).abs() < 1e-9);
        assert!((cost.total_usd - 14.85).abs() < 1e-9);
        // cache hit ratio = 2M / (1M + 2M + 1M) = 0.5
        assert!((tokens.cache_hit_ratio() - 0.5).abs() < 1e-9);

        // Zero-denominator safety: must be 0.0 and never NaN.
        let zero = TokenCounts::default();
        assert_eq!(zero.cache_hit_ratio(), 0.0);
        assert!(!zero.cache_hit_ratio().is_nan());
    }

    #[test]
    fn toml_overrides_take_precedence_and_reject_invalid_rates() {
        let mut table = PricingTable::builtin();
        table
            .apply_toml_overrides(
                r#"
                [default_fallback]
                input_per_m = 4.0
                output_per_m = 20.0

                [models."claude-sonnet-4-5"]
                provider = "claude"
                input_per_m = 2.5
                output_per_m = 12.0
                cache_read_per_m = 0.25
                cache_write_per_m = 3.0

                [models."local-coder"]
                provider = "local"
                input_per_m = 0.0
                output_per_m = 0.0
                "#,
            )
            .unwrap();

        let sonnet = table.resolve("claude-sonnet-4-5-20250929");
        assert!(sonnet.from_override);
        assert!(!sonnet.pricing_estimated);
        assert!((sonnet.rate.input_per_m - 2.5).abs() < 1e-9);

        let local = table.resolve("local-coder-32b");
        assert!(local.from_override);
        assert!((local.rate.total_zero_check() - 0.0).abs() < 1e-9);

        let unknown = table.resolve("never-seen-model");
        assert!(unknown.pricing_estimated);
        assert!((unknown.rate.input_per_m - 4.0).abs() < 1e-9);

        let mut bad = PricingTable::builtin();
        assert!(
            bad.apply_toml_overrides(
                r#"
                [models."broken"]
                input_per_m = -1.0
                output_per_m = 5.0
                "#
            )
            .is_err()
        );
    }

    impl ModelRate {
        fn total_zero_check(&self) -> f64 {
            self.input_per_m + self.output_per_m + self.cache_read_per_m + self.cache_write_per_m
        }
    }
}

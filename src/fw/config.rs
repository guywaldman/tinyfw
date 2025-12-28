use serde::Deserialize;

use crate::fw::Rule;

#[derive(Debug, Clone, Deserialize)]
pub struct FwConfig {
    /// Whether to cache configuration (including rules) in memory (do not reload on each packet). Defaults to true
    #[serde(default = "default_cache_config")]
    pub cache_config: bool,
    /// List of firewall rules
    pub rules: Vec<Rule>,
}

fn default_cache_config() -> bool {
    true
}

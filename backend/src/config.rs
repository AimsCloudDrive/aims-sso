use anyhow::{Context, Result};
use std::env;

#[derive(Clone, Debug)]
pub struct Config {
    pub bind_addr: String,
    pub public_base_url: String,
    pub mongodb_uri: String,
    pub mongodb_db: String,
    pub jwt_secret: String,
    pub session_ttl_hours: i64,
    pub cookie_secure: bool,
    pub static_dir: String,
    pub seed_client_id: String,
    pub seed_client_secret: String,
    pub seed_redirect_uris: Vec<String>,
    pub seed_client_home_url: Option<String>,
}

fn required(name: &str) -> Result<String> {
    env::var(name)
        .with_context(|| format!("缺少环境变量 {name}"))
        .map(|value| value.trim().to_string())
}

fn optional(name: &str, default: &str) -> String {
    env::var(name)
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default.to_string())
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let session_ttl_hours = optional("SESSION_TTL_HOURS", "168")
            .parse::<i64>()
            .context("SESSION_TTL_HOURS 必须是数字")?
            .max(1);

        let redirect_uris = optional("SEED_CLIENT_REDIRECT_URIS", "")
            .split(',')
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();

        Ok(Self {
            bind_addr: optional("BIND_ADDR", "0.0.0.0:8081"),
            public_base_url: optional("PUBLIC_BASE_URL", "http://localhost:8081")
                .trim_end_matches('/')
                .to_string(),
            mongodb_uri: optional("MONGODB_URI", "mongodb://localhost:27017"),
            mongodb_db: optional("MONGODB_DB", "aims_sso"),
            jwt_secret: required("JWT_SECRET")?,
            session_ttl_hours,
            cookie_secure: optional("COOKIE_SECURE", "false") == "true",
            static_dir: optional("STATIC_DIR", "frontend/dist"),
            seed_client_id: optional("SEED_CLIENT_ID", ""),
            seed_client_secret: optional("SEED_CLIENT_SECRET", ""),
            seed_redirect_uris: redirect_uris,
            seed_client_home_url: env::var("SEED_CLIENT_HOME_URL")
                .ok()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty()),
        })
    }
}

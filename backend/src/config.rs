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
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_username: String,
    pub smtp_password: String,
    pub smtp_from: String,
    pub smtp_tls: bool,
    pub reset_code_ttl_minutes: i64,
    pub patrol_base_url: String,
    pub patrol_origin: String,
    pub llm_console_base_url: String,
    pub llm_console_client_secret: String,
    pub access_token_ttl_minutes: i64,
    pub refresh_token_ttl_days: i64,
    pub audit_retention_days: i64,
    pub trust_proxy: bool,
    pub rate_limit_login_per_minute: i64,
    pub rate_limit_token_per_minute: i64,
    pub rate_limit_audit_per_minute: i64,
    pub rate_limit_patrol_per_minute: i64,
    pub step_up_ttl_seconds: i64,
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

fn parse_i64(name: &str, default: &str) -> Result<i64> {
    optional(name, default)
        .parse::<i64>()
        .with_context(|| format!("{name} 必须是数字"))
}

pub fn origin_of(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(url) => {
            let mut origin = format!("{}://{}", url.scheme(), url.host_str().unwrap_or(""));
            if let Some(port) = url.port() {
                origin.push(':');
                origin.push_str(&port.to_string());
            }
            origin
        }
        Err(_) => raw.trim_end_matches('/').to_string(),
    }
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let session_ttl_hours = parse_i64("SESSION_TTL_HOURS", "168")?.max(1);

        let redirect_uris = optional("SEED_CLIENT_REDIRECT_URIS", "")
            .split(',')
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();

        let smtp_port = optional("SMTP_PORT", "587")
            .parse::<u16>()
            .context("SMTP_PORT 必须是数字")?;
        let reset_code_ttl_minutes = parse_i64("RESET_CODE_TTL_MINUTES", "10")?.clamp(1, 60);

        let patrol_base_url = optional("PATROL_BASE_URL", "http://localhost:5174")
            .trim_end_matches('/')
            .to_string();
        let patrol_origin = env::var("PATROL_ORIGIN")
            .ok()
            .map(|value| value.trim().trim_end_matches('/').to_string())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| origin_of(&patrol_base_url));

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
            smtp_host: optional("SMTP_HOST", ""),
            smtp_port,
            smtp_username: optional("SMTP_USERNAME", ""),
            smtp_password: optional("SMTP_PASSWORD", ""),
            smtp_from: optional("SMTP_FROM", "AIMS 统一门户 <no-reply@example.com>"),
            smtp_tls: optional("SMTP_TLS", "true") != "false",
            reset_code_ttl_minutes,
            patrol_base_url,
            patrol_origin,
            llm_console_base_url: optional("LLM_CONSOLE_BASE_URL", "")
                .trim_end_matches('/')
                .to_string(),
            llm_console_client_secret: optional("LLM_CONSOLE_CLIENT_SECRET", ""),
            access_token_ttl_minutes: parse_i64("ACCESS_TOKEN_TTL_MINUTES", "15")?.clamp(1, 240),
            refresh_token_ttl_days: parse_i64("REFRESH_TOKEN_TTL_DAYS", "7")?.clamp(1, 90),
            audit_retention_days: parse_i64("AUDIT_RETENTION_DAYS", "180")?.clamp(1, 3650),
            trust_proxy: optional("TRUST_PROXY", "false") == "true",
            rate_limit_login_per_minute: parse_i64("RATE_LIMIT_LOGIN_PER_MINUTE", "10")?.max(1),
            rate_limit_token_per_minute: parse_i64("RATE_LIMIT_TOKEN_PER_MINUTE", "60")?.max(1),
            rate_limit_audit_per_minute: parse_i64("RATE_LIMIT_AUDIT_PER_MINUTE", "600")?.max(1),
            rate_limit_patrol_per_minute: parse_i64("RATE_LIMIT_PATROL_PER_MINUTE", "300")?.max(1),
            step_up_ttl_seconds: parse_i64("STEP_UP_TTL_SECONDS", "300")?.clamp(30, 3600),
        })
    }
}

/// CLI 子命令只依赖数据库与门户管理应用地址，不要求 JWT_SECRET 等运行期配置。
#[derive(Clone, Debug)]
pub struct CliConfig {
    pub mongodb_uri: String,
    pub mongodb_db: String,
    pub patrol_base_url: String,
    pub llm_console_base_url: String,
    pub llm_console_client_secret: String,
}

impl CliConfig {
    pub fn from_env() -> Self {
        Self {
            mongodb_uri: optional("MONGODB_URI", "mongodb://localhost:27017"),
            mongodb_db: optional("MONGODB_DB", "aims_sso"),
            patrol_base_url: optional("PATROL_BASE_URL", "http://localhost:5174")
                .trim_end_matches('/')
                .to_string(),
            llm_console_base_url: optional("LLM_CONSOLE_BASE_URL", "")
                .trim_end_matches('/')
                .to_string(),
            llm_console_client_secret: optional("LLM_CONSOLE_CLIENT_SECRET", ""),
        }
    }
}

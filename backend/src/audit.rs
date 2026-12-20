use crate::models::{now_ms, AuditLog};
use axum::http::HeaderMap;
use mongodb::Collection;
use serde_json::{json, Map, Value};
use uuid::Uuid;

pub const SOURCE_SSO: &str = "sso";
pub const SOURCE_PATROL: &str = "aims-patrol";

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub app_id: String,
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub actor_username: Option<String>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<String>,
    pub outcome: String,
    pub detail: Option<Value>,
    pub request_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

impl AuditEntry {
    pub fn new(app_id: &str, actor_type: &str, action: &str, outcome: &str) -> Self {
        Self {
            app_id: app_id.to_string(),
            actor_type: actor_type.to_string(),
            actor_id: None,
            actor_username: None,
            action: action.to_string(),
            target_type: None,
            target_id: None,
            outcome: outcome.to_string(),
            detail: None,
            request_id: None,
            ip: None,
            user_agent: None,
        }
    }

    pub fn actor(mut self, id: Option<String>, username: Option<String>) -> Self {
        self.actor_id = id;
        self.actor_username = username;
        self
    }

    pub fn target(mut self, target_type: &str, target_id: impl Into<String>) -> Self {
        self.target_type = Some(target_type.to_string());
        self.target_id = Some(target_id.into());
        self
    }

    pub fn detail(mut self, detail: Value) -> Self {
        self.detail = Some(detail);
        self
    }

    pub fn request(mut self, headers: &HeaderMap, trust_proxy: bool) -> Self {
        self.ip = request_ip(headers, trust_proxy);
        self.user_agent = user_agent(headers);
        self.request_id = headers
            .get("x-request-id")
            .and_then(|value| value.to_str().ok())
            .map(|value| value.chars().take(128).collect());
        self
    }
}

pub async fn record(
    db: &mongodb::Database,
    entry: AuditEntry,
) -> Result<(), mongodb::error::Error> {
    let now = now_ms();
    let log = AuditLog {
        id: Uuid::new_v4().to_string(),
        event_id: Uuid::new_v4().to_string(),
        app_id: entry.app_id,
        actor_type: entry.actor_type,
        actor_id: entry.actor_id,
        actor_username: entry.actor_username,
        action: entry.action,
        target_type: entry.target_type,
        target_id: entry.target_id,
        outcome: entry.outcome,
        detail: sanitize_detail(entry.detail),
        request_id: entry.request_id,
        ip: entry.ip,
        user_agent: entry.user_agent,
        occurred_at: now,
        received_at: now,
    };
    let logs: Collection<AuditLog> = db.collection("audit_logs");
    logs.insert_one(&log).await?;
    Ok(())
}

/// 记录审计失败不应影响主流程，仅写服务日志。
pub async fn record_best_effort(db: &mongodb::Database, entry: AuditEntry) {
    if let Err(error) = record(db, entry).await {
        tracing::error!(error = %error, "写入审计日志失败");
    }
}

pub fn request_ip(headers: &HeaderMap, trust_proxy: bool) -> Option<String> {
    if !trust_proxy {
        return None;
    }
    if let Some(forwarded) = headers.get("x-forwarded-for").and_then(|value| value.to_str().ok()) {
        if let Some(first) = forwarded.split(',').next() {
            let ip = first.trim();
            if !ip.is_empty() {
                return Some(ip.to_string());
            }
        }
    }
    headers
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

pub fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get("user-agent")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.chars().take(512).collect())
}

pub fn sanitize_detail(detail: Option<Value>) -> Option<Value> {
    let value = detail?;
    let mut sanitized = sanitize_value(&value, 0);
    let encoded = serde_json::to_string(&sanitized).unwrap_or_default();
    if encoded.len() > 8192 {
        sanitized = json!({
            "truncated": true,
            "preview": encoded.chars().take(2000).collect::<String>(),
        });
    }
    Some(sanitized)
}

fn sanitize_value(value: &Value, depth: usize) -> Value {
    if depth > 6 {
        return Value::String("[TRUNCATED]".to_string());
    }
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, item) in map {
                if is_sensitive_key(key) {
                    out.insert(key.clone(), Value::String("[REDACTED]".to_string()));
                } else {
                    out.insert(key.clone(), sanitize_value(item, depth + 1));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .take(200)
                .map(|item| sanitize_value(item, depth + 1))
                .collect(),
        ),
        Value::String(text) => {
            if text.chars().count() > 1000 {
                Value::String(format!("{}…", text.chars().take(1000).collect::<String>()))
            } else {
                Value::String(text.clone())
            }
        }
        other => other.clone(),
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("cookie")
        || lower.contains("authorization")
        || lower.contains("credential")
        || lower.contains("code_hash")
        || lower.contains("device_id")
}

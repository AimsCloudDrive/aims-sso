use crate::audit;
use crate::error::ApiError;
use crate::models::{now_ms, AuditBatchInput, AuditLog, OAuthClient, User};
use crate::security;
use crate::state::AppState;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use mongodb::bson::doc;
use mongodb::Collection;
use serde_json::json;
use uuid::Uuid;

/// POST /api/audit/events：接入应用批量上报审计事件（仅 confidential 客户端）。
pub async fn ingest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<AuditBatchInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ip = audit::request_ip(&headers, state.cfg.trust_proxy).unwrap_or_else(|| "unknown".to_string());
    if !state.limiter.check(
        &format!("audit:{}:{ip}", input.client_id),
        state.cfg.rate_limit_audit_per_minute,
        60,
    ) {
        return Err(ApiError::TooManyRequests(
            "审计上报过于频繁，请稍后再试".to_string(),
        ));
    }

    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let client = clients
        .find_one(doc! { "_id": &input.client_id })
        .await?
        .ok_or(ApiError::Unauthorized)?;
    if client.client_type == "public" {
        return Err(ApiError::Unauthorized);
    }
    let Some(secret) = input.client_secret.as_deref().filter(|value| !value.is_empty()) else {
        return Err(ApiError::Unauthorized);
    };
    let Some(hash) = client.secret_hash.as_deref() else {
        return Err(ApiError::Unauthorized);
    };
    if !security::constant_time_eq(&security::sha256_hex(secret), hash) {
        return Err(ApiError::Unauthorized);
    }
    if !client.enabled {
        return Err(ApiError::Forbidden("应用已停用".to_string()));
    }
    if input.events.is_empty() {
        return Ok(Json(json!({ "accepted": 0, "duplicates": 0 })));
    }
    if input.events.len() > 100 {
        return Err(ApiError::BadRequest(
            "单次最多上报 100 条审计事件".to_string(),
        ));
    }

    let logs: Collection<AuditLog> = state.db.collection("audit_logs");
    let users: Collection<User> = state.db.collection("users");
    let mut accepted = 0usize;
    let mut duplicates = 0usize;

    for event in input.events {
        let event_id = event.event_id.trim();
        let action = event.action.trim();
        if event_id.is_empty() || event_id.len() > 128 {
            return Err(ApiError::BadRequest("event_id 不合法".to_string()));
        }
        if action.is_empty() || action.len() > 128 {
            return Err(ApiError::BadRequest("action 不合法".to_string()));
        }
        if event.occurred_at <= 0 {
            return Err(ApiError::BadRequest("occurred_at 不合法".to_string()));
        }
        if !matches!(event.outcome.as_str(), "success" | "failure" | "denied") {
            return Err(ApiError::BadRequest("outcome 不合法".to_string()));
        }
        let actor_type = event.actor_type.unwrap_or_else(|| "user".to_string());
        if !matches!(actor_type.as_str(), "user" | "system" | "client" | "cli") {
            return Err(ApiError::BadRequest("actor_type 不合法".to_string()));
        }
        let mut actor_username = None;
        if let Some(sub) = event.actor_sub.as_deref().filter(|value| !value.is_empty()) {
            let Some(user) = users.find_one(doc! { "_id": sub }).await? else {
                return Err(ApiError::BadRequest("actor_sub 对应的用户不存在".to_string()));
            };
            actor_username = Some(user.username);
        }

        if logs
            .find_one(doc! { "app_id": &client.id, "event_id": event_id })
            .await?
            .is_some()
        {
            duplicates += 1;
            continue;
        }
        let now = now_ms();
        let log = AuditLog {
            id: Uuid::new_v4().to_string(),
            event_id: event_id.to_string(),
            app_id: client.id.clone(),
            actor_type,
            actor_id: event.actor_sub.clone(),
            actor_username,
            action: action.to_string(),
            target_type: event.target_type.clone(),
            target_id: event.target_id.clone(),
            outcome: event.outcome.clone(),
            detail: audit::sanitize_detail(event.detail),
            request_id: event.request_id.clone(),
            ip: event.ip.clone(),
            user_agent: event.user_agent.clone(),
            occurred_at: event.occurred_at,
            received_at: now,
        };
        match logs.insert_one(&log).await {
            Ok(_) => accepted += 1,
            Err(error) => {
                if logs
                    .find_one(doc! { "app_id": &client.id, "event_id": event_id })
                    .await?
                    .is_some()
                {
                    duplicates += 1;
                } else {
                    return Err(error.into());
                }
            }
        }
    }

    Ok(Json(json!({ "accepted": accepted, "duplicates": duplicates })))
}

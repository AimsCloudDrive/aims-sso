use crate::access::{self, regex_contains, ADMIN_USERNAME, PATROL_CLIENT_ID};
use crate::audit::{self, request_ip, AuditEntry, SOURCE_PATROL};
use crate::error::ApiError;
use crate::models::{
    now_ms, AccessRequest, AppGrant, AuditLog, BulkGrantInput, CreateAppInput, OAuthClient,
    RefreshToken, ReviewInput, Session, Settings, StepUpInput, StepUpResponse, UpdateAppInput,
    UpdateSettingsInput, UpdateUserAppsInput, UpdateUserInput, User,
};
use crate::routes::auth;
use crate::security;
use crate::session;
use crate::state::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures::TryStreamExt;
use mongodb::bson::{doc, Bson, Document};
use mongodb::Collection;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use url::Url;
use uuid::Uuid;

pub struct PatrolUser {
    pub user: User,
    pub session_id: String,
}

#[derive(Debug, Deserialize)]
pub struct UserListQuery {
    pub query: Option<String>,
    pub status: Option<String>,
    pub app_id: Option<String>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub app_id: Option<String>,
    pub actor_id: Option<String>,
    pub action: Option<String>,
    pub outcome: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
    pub query: Option<String>,
    pub page: Option<i64>,
    pub page_size: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct RequestListQuery {
    pub status: Option<String>,
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

async fn require_patrol(state: &AppState, headers: &HeaderMap) -> Result<PatrolUser, ApiError> {
    let token = bearer_token(headers).ok_or(ApiError::Unauthorized)?;
    let claims = security::verify_access_token(&state.cfg.jwt_secret, token)
        .ok_or(ApiError::Unauthorized)?;
    if claims.aud != PATROL_CLIENT_ID {
        return Err(ApiError::AccessDenied);
    }
    if session::active_session(&state.db, &claims.sid).await?.is_none() {
        return Err(ApiError::Unauthorized);
    }
    let users: Collection<User> = state.db.collection("users");
    let user = users
        .find_one(doc! { "_id": &claims.sub })
        .await?
        .ok_or(ApiError::Unauthorized)?;
    if user.disabled {
        return Err(ApiError::Forbidden("账号已被禁用".to_string()));
    }
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let client = clients
        .find_one(doc! { "_id": PATROL_CLIENT_ID })
        .await?
        .ok_or_else(|| ApiError::Forbidden("门户管理应用不存在".to_string()))?;
    if !client.enabled {
        return Err(ApiError::Forbidden("门户管理应用已停用".to_string()));
    }
    if !access::has_grant(&state.db, &user.id, PATROL_CLIENT_ID).await? {
        return Err(ApiError::AccessDenied);
    }
    if !state.limiter.check(
        &format!("patrol:{}", user.id),
        state.cfg.rate_limit_patrol_per_minute,
        60,
    ) {
        return Err(ApiError::TooManyRequests(
            "操作过于频繁，请稍后再试".to_string(),
        ));
    }
    Ok(PatrolUser {
        user,
        session_id: claims.sid,
    })
}

fn require_step_up(
    state: &AppState,
    patrol: &PatrolUser,
    headers: &HeaderMap,
) -> Result<(), ApiError> {
    let token = headers
        .get("x-step-up-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if token.is_empty()
        || !security::verify_step_up_token(
            &state.cfg.jwt_secret,
            token,
            &patrol.user.id,
            &patrol.session_id,
        )
    {
        return Err(ApiError::StepUpRequired);
    }
    Ok(())
}

async fn patrol_audit(
    state: &AppState,
    headers: &HeaderMap,
    patrol: &PatrolUser,
    action: &str,
    target_type: &str,
    target_id: impl Into<String>,
    detail: Option<Value>,
) {
    let mut entry = AuditEntry::new(SOURCE_PATROL, "user", action, "success")
        .actor(Some(patrol.user.id.clone()), Some(patrol.user.username.clone()))
        .target(target_type, target_id)
        .request(headers, state.cfg.trust_proxy);
    if let Some(detail) = detail {
        entry = entry.detail(detail);
    }
    audit::record_best_effort(&state.db, entry).await;
}

fn pagination(page: Option<i64>, page_size: Option<i64>) -> (i64, i64, i64) {
    let page = page.unwrap_or(1).max(1);
    let page_size = page_size.unwrap_or(20).clamp(1, 100);
    (page, page_size, (page - 1) * page_size)
}

fn user_json(user: &User, app_count: i64) -> Value {
    json!({
        "id": user.id,
        "username": user.username,
        "email": user.email.clone().unwrap_or_default(),
        "name": user.name,
        "disabled": user.disabled,
        "email_verified": user.email_verified,
        "created_at": user.created_at,
        "updated_at": user.updated_at,
        "last_login_at": user.last_login_at,
        "app_count": app_count,
        "system": user.username == ADMIN_USERNAME,
    })
}

fn app_json(client: &OAuthClient, grant_count: i64, last_audit_at: Option<i64>) -> Value {
    json!({
        "id": client.id,
        "name": client.name,
        "client_type": if client.client_type.is_empty() { "confidential" } else { client.client_type.as_str() },
        "redirect_uris": client.redirect_uris,
        "home_url": client.home_url,
        "enabled": client.enabled,
        "default_accessible": client.default_accessible,
        "is_system": client.is_system,
        "created_at": client.created_at,
        "updated_at": client.updated_at,
        "grant_count": grant_count,
        "last_audit_at": last_audit_at,
    })
}

fn validate_app_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim().to_string();
    let length = name.chars().count();
    if !(1..=64).contains(&length) {
        return Err(ApiError::BadRequest("应用名称长度需为 1-64 位".to_string()));
    }
    Ok(name)
}

fn validate_home_url(raw: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let url = Url::parse(raw).map_err(|_| ApiError::BadRequest("入口地址格式不正确".to_string()))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(ApiError::BadRequest(
            "入口地址必须为 http/https 绝对地址".to_string(),
        ));
    }
    Ok(Some(raw.to_string()))
}

fn validate_redirect_uris(uris: &[String]) -> Result<Vec<String>, ApiError> {
    if uris.is_empty() || uris.len() > 10 {
        return Err(ApiError::BadRequest(
            "回调地址数量需为 1-10 个".to_string(),
        ));
    }
    let mut out = Vec::new();
    for raw in uris {
        let raw = raw.trim();
        let url = Url::parse(raw)
            .map_err(|_| ApiError::BadRequest(format!("回调地址格式不正确：{raw}")))?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err(ApiError::BadRequest(format!(
                "回调地址必须为 http/https 绝对地址：{raw}"
            )));
        }
        if url.fragment().is_some() {
            return Err(ApiError::BadRequest("回调地址不能包含 fragment".to_string()));
        }
        if !out.iter().any(|item| item == raw) {
            out.push(raw.to_string());
        }
    }
    Ok(out)
}

async fn count_grants(state: &AppState, user_id: &str) -> Result<i64, ApiError> {
    let grants: Collection<AppGrant> = state.db.collection("app_grants");
    Ok(grants.count_documents(doc! { "user_id": user_id }).await? as i64)
}

async fn app_grant_count(state: &AppState, app_id: &str) -> Result<i64, ApiError> {
    let grants: Collection<AppGrant> = state.db.collection("app_grants");
    Ok(grants.count_documents(doc! { "app_id": app_id }).await? as i64)
}

async fn app_last_audit(state: &AppState, app_id: &str) -> Result<Option<i64>, ApiError> {
    let logs: Collection<AuditLog> = state.db.collection("audit_logs");
    let found = logs
        .find_one(doc! { "app_id": app_id })
        .sort(doc! { "occurred_at": -1 })
        .await?;
    Ok(found.map(|log| log.occurred_at))
}

async fn read_settings(state: &AppState) -> Result<Settings, ApiError> {
    let settings: Collection<Settings> = state.db.collection("settings");
    Ok(settings
        .find_one(doc! { "_id": "portal" })
        .await?
        .unwrap_or(Settings {
            id: "portal".to_string(),
            registration_enabled: true,
            updated_at: now_ms(),
            updated_by: None,
        }))
}

/// GET /api/patrol/overview
pub async fn overview(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _patrol = require_patrol(&state, &headers).await?;
    let now = now_ms();
    let users: Collection<User> = state.db.collection("users");
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let grants: Collection<AppGrant> = state.db.collection("app_grants");
    let sessions: Collection<Session> = state.db.collection("sessions");
    let requests: Collection<AccessRequest> = state.db.collection("access_requests");
    let logs: Collection<AuditLog> = state.db.collection("audit_logs");

    let users_total = users.count_documents(doc! {}).await? as i64;
    let users_disabled = users.count_documents(doc! { "disabled": true }).await? as i64;
    let apps_total = clients.count_documents(doc! {}).await? as i64;
    let apps_enabled = clients.count_documents(doc! { "enabled": true }).await? as i64;
    let grants_total = grants.count_documents(doc! {}).await? as i64;
    let active_sessions = sessions
        .count_documents(doc! { "expires_at": { "$gt": now } })
        .await? as i64;
    let pending_requests = requests
        .count_documents(doc! { "status": "pending" })
        .await? as i64;
    let login_failures = logs
        .count_documents(doc! {
            "action": "auth.login.failure",
            "occurred_at": { "$gt": now - 86_400_000 },
        })
        .await? as i64;

    let mut recent_cursor = logs
        .find(doc! {})
        .sort(doc! { "occurred_at": -1 })
        .limit(10)
        .await?;
    let mut recent_audit = Vec::new();
    while let Some(log) = recent_cursor.try_next().await? {
        recent_audit.push(serde_json::to_value(log).unwrap_or(Value::Null));
    }

    let mut app_cursor = clients.find(doc! {}).sort(doc! { "created_at": 1 }).await?;
    let mut app_activity = Vec::new();
    while let Some(client) = app_cursor.try_next().await? {
        let count = app_grant_count(&state, &client.id).await?;
        let last_audit_at = app_last_audit(&state, &client.id).await?;
        app_activity.push(json!({
            "id": client.id,
            "name": client.name,
            "enabled": client.enabled,
            "is_system": client.is_system,
            "grant_count": count,
            "last_audit_at": last_audit_at,
        }));
    }

    Ok(Json(json!({
        "users": { "total": users_total, "disabled": users_disabled },
        "apps": { "total": apps_total, "enabled": apps_enabled },
        "grants": grants_total,
        "active_sessions": active_sessions,
        "pending_requests": pending_requests,
        "login_failures_24h": login_failures,
        "recent_audit": recent_audit,
        "app_activity": app_activity,
    })))
}

/// GET /api/patrol/settings
pub async fn get_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let _patrol = require_patrol(&state, &headers).await?;
    let settings = read_settings(&state).await?;
    Ok(Json(json!({
        "registration_enabled": settings.registration_enabled,
        "audit_retention_days": state.cfg.audit_retention_days,
    })))
}

/// PATCH /api/patrol/settings
pub async fn update_settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<UpdateSettingsInput>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    require_step_up(&state, &patrol, &headers)?;
    let settings: Collection<Settings> = state.db.collection("settings");
    settings
        .update_one(
            doc! { "_id": "portal" },
            doc! {
                "$set": {
                    "registration_enabled": input.registration_enabled,
                    "updated_at": now_ms(),
                    "updated_by": &patrol.user.id,
                }
            },
        )
        .upsert(true)
        .await?;
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.settings.update",
        "settings",
        "portal",
        Some(json!({ "registration_enabled": input.registration_enabled })),
    )
    .await;
    Ok(Json(json!({
        "registration_enabled": input.registration_enabled,
        "audit_retention_days": state.cfg.audit_retention_days,
    })))
}

/// POST /api/patrol/step-up
pub async fn step_up(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<StepUpInput>,
) -> Result<Json<StepUpResponse>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    let ip = request_ip(&headers, state.cfg.trust_proxy).unwrap_or_else(|| "unknown".to_string());
    if !state.limiter.check(
        &format!("step_up:{}:{ip}", patrol.user.id),
        state.cfg.rate_limit_login_per_minute,
        300,
    ) {
        return Err(ApiError::TooManyRequests(
            "尝试过于频繁，请稍后再试".to_string(),
        ));
    }
    let hash = patrol.user.password_hash.clone();
    let password = input.password;
    let matched = tokio::task::spawn_blocking(move || security::verify_password(&password, &hash))
        .await
        .map_err(ApiError::internal)?;
    if !matched {
        let entry = AuditEntry::new(SOURCE_PATROL, "user", "patrol.step_up.failure", "failure")
            .actor(Some(patrol.user.id.clone()), Some(patrol.user.username.clone()))
            .target("user", patrol.user.id.clone())
            .request(&headers, state.cfg.trust_proxy);
        audit::record_best_effort(&state.db, entry).await;
        return Err(ApiError::BadRequest("当前密码不正确".to_string()));
    }
    let token = security::issue_step_up_token(
        &state.cfg.jwt_secret,
        &patrol.user.id,
        &patrol.session_id,
        state.cfg.step_up_ttl_seconds,
    )
    .map_err(ApiError::internal)?;
    let entry = AuditEntry::new(SOURCE_PATROL, "user", "patrol.step_up.success", "success")
        .actor(Some(patrol.user.id.clone()), Some(patrol.user.username.clone()))
        .target("user", patrol.user.id.clone())
        .request(&headers, state.cfg.trust_proxy);
    audit::record_best_effort(&state.db, entry).await;
    Ok(Json(StepUpResponse {
        step_up_token: token,
        expires_in: state.cfg.step_up_ttl_seconds,
    }))
}

/// GET /api/patrol/users
pub async fn list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<UserListQuery>,
) -> Result<Json<Value>, ApiError> {
    let _patrol = require_patrol(&state, &headers).await?;
    let (page, page_size, skip) = pagination(query.page, query.page_size);
    let mut filter = Document::new();
    if let Some(keyword) = query.query.as_deref().map(str::trim).filter(|value| !value.is_empty()) {
        let regex = regex_contains(keyword);
        filter.insert(
            "$or",
            vec![
                doc! { "username": regex.clone() },
                doc! { "email": regex.clone() },
                doc! { "name": regex },
            ],
        );
    }
    match query.status.as_deref() {
        Some("disabled") => {
            filter.insert("disabled", true);
        }
        Some("active") => {
            filter.insert("disabled", false);
        }
        _ => {}
    }
    if let Some(app_id) = query.app_id.as_deref().filter(|value| !value.is_empty()) {
        let grants: Collection<AppGrant> = state.db.collection("app_grants");
        let mut cursor = grants.find(doc! { "app_id": app_id }).await?;
        let mut ids = Vec::new();
        while let Some(grant) = cursor.try_next().await? {
            ids.push(grant.user_id);
        }
        if ids.is_empty() {
            return Ok(Json(json!({ "items": [], "total": 0, "page": page, "page_size": page_size })));
        }
        filter.insert("_id", doc! { "$in": ids });
    }

    let users: Collection<User> = state.db.collection("users");
    let total = users.count_documents(filter.clone()).await? as i64;
    let mut cursor = users
        .find(filter)
        .sort(doc! { "created_at": -1 })
        .skip(skip as u64)
        .limit(page_size)
        .await?;
    let mut items = Vec::new();
    while let Some(user) = cursor.try_next().await? {
        let app_count = count_grants(&state, &user.id).await?;
        items.push(user_json(&user, app_count));
    }
    Ok(Json(json!({
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    })))
}

/// GET /api/patrol/users/:id
pub async fn get_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let _patrol = require_patrol(&state, &headers).await?;
    let users: Collection<User> = state.db.collection("users");
    let user = users
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("用户不存在".to_string()))?;
    let count = count_grants(&state, &user.id).await?;
    Ok(Json(user_json(&user, count)))
}

/// PATCH /api/patrol/users/:id
pub async fn update_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<UpdateUserInput>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    let users: Collection<User> = state.db.collection("users");
    let target = users
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("用户不存在".to_string()))?;
    if target.username == ADMIN_USERNAME {
        return Err(ApiError::Forbidden("admin 用户为系统保留账号".to_string()));
    }
    let Some(disabled) = input.disabled else {
        return Ok(Json(user_json(&target, count_grants(&state, &target.id).await?)));
    };
    users
        .update_one(
            doc! { "_id": &id },
            doc! { "$set": { "disabled": disabled, "updated_at": now_ms() } },
        )
        .await?;
    if disabled {
        session::destroy_user_sessions(&state.db, &id).await;
    }
    patrol_audit(
        &state,
        &headers,
        &patrol,
        if disabled { "patrol.user.disable" } else { "patrol.user.enable" },
        "user",
        id.clone(),
        Some(json!({ "username": target.username })),
    )
    .await;
    let updated = users
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("用户不存在".to_string()))?;
    Ok(Json(user_json(&updated, count_grants(&state, &updated.id).await?)))
}

/// POST /api/patrol/users/:id/logout
pub async fn force_logout_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    let users: Collection<User> = state.db.collection("users");
    let target = users
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("用户不存在".to_string()))?;
    if target.username == ADMIN_USERNAME {
        return Err(ApiError::Forbidden("admin 用户只能通过命令行重置".to_string()));
    }
    session::destroy_user_sessions(&state.db, &id).await;
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.user.logout",
        "user",
        id,
        Some(json!({ "username": target.username })),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// POST /api/patrol/users/:id/password-reset
pub async fn password_reset_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    let users: Collection<User> = state.db.collection("users");
    let target = users
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("用户不存在".to_string()))?;
    if target.username == ADMIN_USERNAME {
        return Err(ApiError::Forbidden("admin 用户只能通过命令行重置".to_string()));
    }
    if target.email.is_none() {
        return Err(ApiError::BadRequest("该账号没有邮箱".to_string()));
    }
    auth::send_reset_code(&state, &target).await?;
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.user.password_reset",
        "user",
        id,
        Some(json!({ "username": target.username })),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// DELETE /api/patrol/users/:id
pub async fn delete_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    require_step_up(&state, &patrol, &headers)?;
    let users: Collection<User> = state.db.collection("users");
    let target = users
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("用户不存在".to_string()))?;
    if target.username == ADMIN_USERNAME {
        return Err(ApiError::Forbidden("admin 用户为系统保留账号".to_string()));
    }
    session::destroy_user_sessions(&state.db, &id).await;
    let grants: Collection<AppGrant> = state.db.collection("app_grants");
    grants.delete_many(doc! { "user_id": &id }).await?;
    let resets: Collection<crate::models::PasswordReset> = state.db.collection("password_resets");
    resets.delete_many(doc! { "user_id": &id }).await?;
    let reset_tokens: Collection<crate::models::PasswordResetToken> =
        state.db.collection("password_reset_tokens");
    reset_tokens.delete_many(doc! { "user_id": &id }).await?;
    let verifications: Collection<crate::models::EmailVerification> =
        state.db.collection("email_verifications");
    verifications.delete_many(doc! { "user_id": &id }).await?;
    let requests: Collection<AccessRequest> = state.db.collection("access_requests");
    requests.delete_many(doc! { "user_id": &id }).await?;
    users.delete_one(doc! { "_id": &id }).await?;
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.user.delete",
        "user",
        id,
        Some(json!({ "username": target.username })),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// GET /api/patrol/users/:id/apps
pub async fn get_user_apps(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let _patrol = require_patrol(&state, &headers).await?;
    let users: Collection<User> = state.db.collection("users");
    let user = users
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("用户不存在".to_string()))?;
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let mut cursor = clients.find(doc! {}).sort(doc! { "created_at": 1 }).await?;
    let mut apps = Vec::new();
    while let Some(client) = cursor.try_next().await? {
        let granted = access::has_grant(&state.db, &user.id, &client.id).await?;
        apps.push(json!({
            "id": client.id,
            "name": client.name,
            "enabled": client.enabled,
            "default_accessible": client.default_accessible,
            "is_system": client.is_system,
            "granted": granted,
        }));
    }
    Ok(Json(json!({
        "user_id": user.id,
        "system": user.username == ADMIN_USERNAME,
        "apps": apps,
    })))
}

/// PUT /api/patrol/users/:id/apps
pub async fn update_user_apps(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<UpdateUserAppsInput>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    require_step_up(&state, &patrol, &headers)?;
    let users: Collection<User> = state.db.collection("users");
    let target = users
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("用户不存在".to_string()))?;
    if target.username == ADMIN_USERNAME {
        return Err(ApiError::Forbidden(
            "admin 用户的应用授权由命令行维护".to_string(),
        ));
    }

    let mut wanted: HashSet<String> = input.app_ids.into_iter().collect();
    wanted.remove("");
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    for app_id in &wanted {
        let Some(client) = clients.find_one(doc! { "_id": app_id }).await? else {
            return Err(ApiError::BadRequest(format!("应用不存在：{app_id}")));
        };
        if client.is_system {
            return Err(ApiError::Forbidden(
                "系统应用不允许授予普通用户".to_string(),
            ));
        }
    }

    let grants: Collection<AppGrant> = state.db.collection("app_grants");
    let mut cursor = grants.find(doc! { "user_id": &id }).await?;
    let mut current = HashSet::new();
    while let Some(grant) = cursor.try_next().await? {
        if grant.app_id != PATROL_CLIENT_ID {
            current.insert(grant.app_id);
        }
    }
    let added: Vec<String> = wanted.difference(&current).cloned().collect();
    let removed: Vec<String> = current.difference(&wanted).cloned().collect();

    if !removed.is_empty() {
        grants
            .delete_many(doc! { "user_id": &id, "app_id": { "$in": &removed } })
            .await?;
        let codes: Collection<crate::models::OAuthCode> = state.db.collection("oauth_codes");
        codes
            .delete_many(doc! { "user_id": &id, "client_id": { "$in": &removed } })
            .await?;
    }
    for app_id in &added {
        access::grant_app(&state.db, &id, app_id, "admin", Some(&patrol.user.id)).await?;
    }
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.user.apps.update",
        "user",
        id,
        Some(json!({
            "username": target.username,
            "added": added,
            "removed": removed,
        })),
    )
    .await;
    Ok(Json(json!({
        "ok": true,
        "added": added,
        "removed": removed,
    })))
}

/// GET /api/patrol/users/:id/sessions
pub async fn list_user_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    let users: Collection<User> = state.db.collection("users");
    if users.find_one(doc! { "_id": &id }).await?.is_none() {
        return Err(ApiError::NotFound("用户不存在".to_string()));
    }
    let sessions: Collection<Session> = state.db.collection("sessions");
    let mut cursor = sessions
        .find(doc! { "user_id": &id })
        .sort(doc! { "created_at": -1 })
        .await?;
    let mut items = Vec::new();
    while let Some(session) = cursor.try_next().await? {
        items.push(json!({
            "id": session.id,
            "created_at": session.created_at,
            "expires_at": session.expires_at,
            "last_seen_at": session.last_seen_at,
            "ip": session.ip,
            "user_agent": session.user_agent,
            "current": session.id == patrol.session_id,
        }));
    }
    Ok(Json(items))
}

/// DELETE /api/patrol/sessions/:session_id
pub async fn revoke_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    let sessions: Collection<Session> = state.db.collection("sessions");
    let session = sessions
        .find_one(doc! { "_id": &session_id })
        .await?
        .ok_or_else(|| ApiError::NotFound("会话不存在".to_string()))?;
    session::destroy_session_by_id(&state.db, &session_id).await;
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "session.revoked",
        "session",
        session_id,
        Some(json!({ "user_id": session.user_id })),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// GET /api/patrol/apps
pub async fn list_apps(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Value>>, ApiError> {
    let _patrol = require_patrol(&state, &headers).await?;
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let mut cursor = clients.find(doc! {}).sort(doc! { "created_at": 1 }).await?;
    let mut items = Vec::new();
    while let Some(client) = cursor.try_next().await? {
        let count = app_grant_count(&state, &client.id).await?;
        let last = app_last_audit(&state, &client.id).await?;
        items.push(app_json(&client, count, last));
    }
    Ok(Json(items))
}

/// POST /api/patrol/apps
pub async fn create_app(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<CreateAppInput>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    let name = validate_app_name(&input.name)?;
    let redirect_uris = validate_redirect_uris(&input.redirect_uris)?;
    let home_url = validate_home_url(input.home_url.as_deref())?;
    let client_type = input
        .client_type
        .unwrap_or_else(|| "confidential".to_string());
    if !matches!(client_type.as_str(), "confidential" | "public") {
        return Err(ApiError::BadRequest("客户端类型不合法".to_string()));
    }
    let now = now_ms();
    let client_id = Uuid::new_v4().to_string();
    let (secret_hash, client_secret) = if client_type == "confidential" {
        let secret = security::random_token(32);
        (Some(security::sha256_hex(&secret)), Some(secret))
    } else {
        (None, None)
    };
    let client = OAuthClient {
        id: client_id.clone(),
        name,
        secret_hash,
        redirect_uris,
        home_url,
        created_at: now,
        enabled: input.enabled.unwrap_or(true),
        default_accessible: input.default_accessible.unwrap_or(false),
        is_system: false,
        client_type,
        updated_at: now,
    };
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    clients.insert_one(&client).await?;

    let users: Collection<User> = state.db.collection("users");
    if let Some(admin) = users
        .find_one(doc! { "username": ADMIN_USERNAME })
        .await?
    {
        let _ = access::grant_app(&state.db, &admin.id, &client_id, "system", None).await?;
    }

    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.app.create",
        "app",
        client_id.clone(),
        Some(json!({
            "name": client.name,
            "client_type": client.client_type,
            "default_accessible": client.default_accessible,
            "enabled": client.enabled,
        })),
    )
    .await;
    let count = app_grant_count(&state, &client_id).await?;
    Ok(Json(json!({
        "app": app_json(&client, count, None),
        "client_secret": client_secret,
    })))
}

/// PATCH /api/patrol/apps/:id
pub async fn update_app(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<UpdateAppInput>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let client = clients
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("应用不存在".to_string()))?;
    if client.is_system {
        return Err(ApiError::Forbidden("系统应用不允许在界面修改".to_string()));
    }
    let mut set = Document::new();
    if let Some(name) = input.name.as_deref() {
        set.insert("name", validate_app_name(name)?);
    }
    if let Some(home_url) = input.home_url.as_deref() {
        set.insert(
            "home_url",
            match validate_home_url(Some(home_url))? {
                Some(value) => Bson::String(value),
                None => Bson::Null,
            },
        );
    }
    if let Some(uris) = input.redirect_uris.as_deref() {
        set.insert("redirect_uris", validate_redirect_uris(uris)?);
    }
    if let Some(default_accessible) = input.default_accessible {
        set.insert("default_accessible", default_accessible);
    }
    if let Some(enabled) = input.enabled {
        set.insert("enabled", enabled);
    }
    if set.is_empty() {
        let count = app_grant_count(&state, &id).await?;
        return Ok(Json(app_json(&client, count, app_last_audit(&state, &id).await?)));
    }
    set.insert("updated_at", now_ms());
    clients
        .update_one(doc! { "_id": &id }, doc! { "$set": set })
        .await?;
    let updated = clients
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("应用不存在".to_string()))?;
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.app.update",
        "app",
        id.clone(),
        Some(json!({
            "name": updated.name,
            "enabled": updated.enabled,
            "default_accessible": updated.default_accessible,
        })),
    )
    .await;
    let count = app_grant_count(&state, &id).await?;
    Ok(Json(app_json(
        &updated,
        count,
        app_last_audit(&state, &id).await?,
    )))
}

/// POST /api/patrol/apps/:id/rotate-secret
pub async fn rotate_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    require_step_up(&state, &patrol, &headers)?;
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let client = clients
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("应用不存在".to_string()))?;
    if client.is_system {
        return Err(ApiError::Forbidden("系统应用不允许在界面修改".to_string()));
    }
    if client.client_type != "confidential" {
        return Err(ApiError::BadRequest("public 客户端没有密钥".to_string()));
    }
    let secret = security::random_token(32);
    clients
        .update_one(
            doc! { "_id": &id },
            doc! { "$set": {
                "secret_hash": security::sha256_hex(&secret),
                "updated_at": now_ms(),
            }},
        )
        .await?;
    session::destroy_refresh_tokens_for_client(&state.db, &id).await;
    let codes: Collection<crate::models::OAuthCode> = state.db.collection("oauth_codes");
    codes.delete_many(doc! { "client_id": &id }).await?;
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.app.rotate_secret",
        "app",
        id,
        Some(json!({ "name": client.name })),
    )
    .await;
    Ok(Json(json!({ "client_secret": secret })))
}

/// DELETE /api/patrol/apps/:id
pub async fn delete_app(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    require_step_up(&state, &patrol, &headers)?;
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let client = clients
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("应用不存在".to_string()))?;
    if client.is_system {
        return Err(ApiError::Forbidden("系统应用不允许删除".to_string()));
    }
    let grants: Collection<AppGrant> = state.db.collection("app_grants");
    grants.delete_many(doc! { "app_id": &id }).await?;
    let codes: Collection<crate::models::OAuthCode> = state.db.collection("oauth_codes");
    codes.delete_many(doc! { "client_id": &id }).await?;
    let tokens: Collection<RefreshToken> = state.db.collection("refresh_tokens");
    tokens.delete_many(doc! { "client_id": &id }).await?;
    clients.delete_one(doc! { "_id": &id }).await?;
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.app.delete",
        "app",
        id,
        Some(json!({ "name": client.name })),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// POST /api/patrol/apps/:id/grants/bulk
pub async fn bulk_grants(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<BulkGrantInput>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    require_step_up(&state, &patrol, &headers)?;
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let client = clients
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("应用不存在".to_string()))?;
    if client.is_system {
        return Err(ApiError::Forbidden("系统应用不允许批量授权".to_string()));
    }
    let users: Collection<User> = state.db.collection("users");
    let admin_id = users
        .find_one(doc! { "username": ADMIN_USERNAME })
        .await?
        .map(|user| user.id);
    let grants: Collection<AppGrant> = state.db.collection("app_grants");
    let affected: i64;
    match input.action.as_str() {
        "grant_all" => {
            let mut cursor = users
                .find(doc! { "username": { "$ne": ADMIN_USERNAME } })
                .await?;
            let mut count = 0i64;
            while let Some(user) = cursor.try_next().await? {
                if access::grant_app(&state.db, &user.id, &id, "admin", Some(&patrol.user.id)).await? {
                    count += 1;
                }
            }
            affected = count;
        }
        "revoke_all" => {
            let mut filter = doc! { "app_id": &id };
            if let Some(admin_id) = admin_id {
                filter.insert("user_id", doc! { "$ne": admin_id });
            }
            let result = grants.delete_many(filter).await?;
            affected = result.deleted_count as i64;
        }
        _ => return Err(ApiError::BadRequest("action 仅支持 grant_all 或 revoke_all".to_string())),
    }
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.app.grants.bulk",
        "app",
        id,
        Some(json!({ "action": input.action, "affected": affected })),
    )
    .await;
    Ok(Json(json!({ "ok": true, "affected": affected })))
}

/// GET /api/patrol/access-requests
pub async fn list_access_requests(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RequestListQuery>,
) -> Result<Json<Vec<Value>>, ApiError> {
    let _patrol = require_patrol(&state, &headers).await?;
    let requests: Collection<AccessRequest> = state.db.collection("access_requests");
    let filter = match query.status.as_deref() {
        Some(status) if !status.is_empty() && status != "all" => doc! { "status": status },
        _ => doc! {},
    };
    let mut cursor = requests
        .find(filter)
        .sort(doc! { "created_at": -1 })
        .limit(200)
        .await?;
    let users: Collection<User> = state.db.collection("users");
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let mut items = Vec::new();
    while let Some(request) = cursor.try_next().await? {
        let username = users
            .find_one(doc! { "_id": &request.user_id })
            .await?
            .map(|user| user.username);
        let app_name = clients
            .find_one(doc! { "_id": &request.app_id })
            .await?
            .map(|client| client.name);
        items.push(json!({
            "id": request.id,
            "user_id": request.user_id,
            "username": username,
            "app_id": request.app_id,
            "app_name": app_name,
            "status": request.status,
            "reason": request.reason,
            "review_note": request.review_note,
            "created_at": request.created_at,
            "reviewed_at": request.reviewed_at,
        }));
    }
    Ok(Json(items))
}

/// POST /api/patrol/access-requests/:id/approve
pub async fn approve_access_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    let requests: Collection<AccessRequest> = state.db.collection("access_requests");
    let request = requests
        .find_one(doc! { "_id": &id, "status": "pending" })
        .await?
        .ok_or_else(|| ApiError::NotFound("申请不存在或已处理".to_string()))?;
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let client = clients
        .find_one(doc! { "_id": &request.app_id })
        .await?
        .ok_or_else(|| ApiError::NotFound("应用不存在".to_string()))?;
    if client.is_system || !client.enabled {
        return Err(ApiError::BadRequest("应用不可用".to_string()));
    }
    access::grant_app(
        &state.db,
        &request.user_id,
        &request.app_id,
        "request",
        Some(&patrol.user.id),
    )
    .await?;
    requests
        .update_one(
            doc! { "_id": &id, "status": "pending" },
            doc! { "$set": {
                "status": "approved",
                "reviewed_at": now_ms(),
                "reviewed_by": &patrol.user.id,
            }},
        )
        .await?;
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.access_request.approve",
        "app",
        request.app_id.clone(),
        Some(json!({ "request_id": id, "user_id": request.user_id })),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// POST /api/patrol/access-requests/:id/reject
pub async fn reject_access_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<ReviewInput>,
) -> Result<Json<Value>, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    let requests: Collection<AccessRequest> = state.db.collection("access_requests");
    let request = requests
        .find_one(doc! { "_id": &id, "status": "pending" })
        .await?
        .ok_or_else(|| ApiError::NotFound("申请不存在或已处理".to_string()))?;
    let note = input
        .note
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(300).collect::<String>());
    requests
        .update_one(
            doc! { "_id": &id, "status": "pending" },
            doc! { "$set": {
                "status": "rejected",
                "review_note": note.clone(),
                "reviewed_at": now_ms(),
                "reviewed_by": &patrol.user.id,
            }},
        )
        .await?;
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.access_request.reject",
        "app",
        request.app_id.clone(),
        Some(json!({ "request_id": id, "user_id": request.user_id, "note": note })),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

fn build_audit_filter(query: &AuditQuery) -> Result<Document, ApiError> {
    let mut filter = Document::new();
    if let Some(app_id) = query.app_id.as_deref().filter(|value| !value.is_empty()) {
        filter.insert("app_id", app_id);
    }
    if let Some(actor_id) = query.actor_id.as_deref().filter(|value| !value.is_empty()) {
        filter.insert("actor_id", actor_id);
    }
    if let Some(action) = query.action.as_deref().filter(|value| !value.is_empty()) {
        filter.insert("action", action);
    }
    if let Some(outcome) = query.outcome.as_deref().filter(|value| !value.is_empty()) {
        filter.insert("outcome", outcome);
    }
    if query.from.is_some() || query.to.is_some() {
        let mut range = Document::new();
        if let Some(from) = query.from {
            range.insert("$gte", from);
        }
        if let Some(to) = query.to {
            range.insert("$lte", to);
        }
        filter.insert("occurred_at", range);
    }
    if let Some(keyword) = query.query.as_deref().map(str::trim).filter(|value| !value.is_empty()) {
        let regex = regex_contains(keyword);
        filter.insert(
            "$or",
            vec![
                doc! { "action": regex.clone() },
                doc! { "target_id": regex.clone() },
                doc! { "actor_username": regex.clone() },
                doc! { "target_type": regex },
            ],
        );
    }
    Ok(filter)
}

/// GET /api/patrol/audit-logs
pub async fn list_audit_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Json<Value>, ApiError> {
    let _patrol = require_patrol(&state, &headers).await?;
    let filter = build_audit_filter(&query)?;
    let (page, page_size, skip) = pagination(query.page, query.page_size);
    let logs: Collection<AuditLog> = state.db.collection("audit_logs");
    let total = logs.count_documents(filter.clone()).await? as i64;
    let mut cursor = logs
        .find(filter)
        .sort(doc! { "occurred_at": -1 })
        .skip(skip as u64)
        .limit(page_size)
        .await?;
    let mut items = Vec::new();
    while let Some(log) = cursor.try_next().await? {
        items.push(serde_json::to_value(log).unwrap_or(Value::Null));
    }
    Ok(Json(json!({
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    })))
}

/// GET /api/patrol/audit-logs/:id
pub async fn get_audit_log(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let _patrol = require_patrol(&state, &headers).await?;
    let logs: Collection<AuditLog> = state.db.collection("audit_logs");
    let log = logs
        .find_one(doc! { "_id": &id })
        .await?
        .ok_or_else(|| ApiError::NotFound("审计事件不存在".to_string()))?;
    Ok(Json(serde_json::to_value(log).unwrap_or(Value::Null)))
}

fn csv_escape(raw: &str) -> String {
    format!("\"{}\"", raw.replace('"', "\"\""))
}

/// GET /api/patrol/audit-logs/export：CSV 导出，并写入审计。
pub async fn export_audit_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Response, ApiError> {
    let patrol = require_patrol(&state, &headers).await?;
    let filter = build_audit_filter(&query)?;
    let logs: Collection<AuditLog> = state.db.collection("audit_logs");
    let mut cursor = logs
        .find(filter)
        .sort(doc! { "occurred_at": -1 })
        .limit(10_000)
        .await?;
    let mut rows = Vec::new();
    let mut count = 0usize;
    while let Some(log) = cursor.try_next().await? {
        count += 1;
        let detail = log
            .detail
            .as_ref()
            .map(|value| value.to_string())
            .unwrap_or_default();
        let time = chrono::DateTime::from_timestamp_millis(log.occurred_at)
            .map(|value| value.to_rfc3339())
            .unwrap_or_else(|| log.occurred_at.to_string());
        let cols = [
            time,
            log.app_id,
            log.actor_type,
            log.actor_username.unwrap_or_default(),
            log.actor_id.unwrap_or_default(),
            log.action,
            log.target_type.unwrap_or_default(),
            log.target_id.unwrap_or_default(),
            log.outcome,
            log.ip.unwrap_or_default(),
            log.request_id.unwrap_or_default(),
            detail,
        ];
        rows.push(
            cols.iter()
                .map(|value| csv_escape(value))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    patrol_audit(
        &state,
        &headers,
        &patrol,
        "patrol.audit.export",
        "audit",
        "export",
        Some(json!({ "count": count, "filters": {
            "app_id": query.app_id,
            "actor_id": query.actor_id,
            "action": query.action,
            "outcome": query.outcome,
            "from": query.from,
            "to": query.to,
            "query": query.query,
        }})),
    )
    .await;

    let header = [
        "occurred_at",
        "app_id",
        "actor_type",
        "actor_username",
        "actor_id",
        "action",
        "target_type",
        "target_id",
        "outcome",
        "ip",
        "request_id",
        "detail",
    ]
    .iter()
    .map(|value| csv_escape(value))
    .collect::<Vec<_>>()
    .join(",");
    let mut body = String::from("\u{feff}");
    body.push_str(&header);
    body.push('\n');
    for row in rows {
        body.push_str(&row);
        body.push('\n');
    }
    Ok((
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"audit-logs.csv\"",
            ),
        ],
        body,
    )
        .into_response())
}

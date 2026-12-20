use crate::access::{self, derive_home};
use crate::audit::{self, AuditEntry, SOURCE_SSO};
use crate::error::ApiError;
use crate::models::{
    now_ms, AccessRequest, AccessRequestInput, AppGrant, AppItem, AvailableAppItem, OAuthClient,
};
use crate::session::{self, read_cookie, SESSION_COOKIE};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::Json;
use futures::TryStreamExt;
use mongodb::bson::doc;
use mongodb::Collection;
use serde_json::json;
use uuid::Uuid;

async fn current_user(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<crate::models::User, ApiError> {
    let token = read_cookie(headers, SESSION_COOKIE).ok_or(ApiError::Unauthorized)?;
    session::session_user(&state.db, &token)
        .await?
        .ok_or(ApiError::Unauthorized)
}

/// GET /api/apps：返回当前用户已授权且已启用的接入应用。
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<AppItem>>, ApiError> {
    let user = current_user(&state, &headers).await?;
    let grants: Collection<AppGrant> = state.db.collection("app_grants");
    let mut grant_cursor = grants.find(doc! { "user_id": &user.id }).await?;
    let mut app_ids = Vec::new();
    while let Some(grant) = grant_cursor.try_next().await? {
        app_ids.push(grant.app_id);
    }
    if app_ids.is_empty() {
        return Ok(Json(Vec::new()));
    }

    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let mut cursor = clients
        .find(doc! { "_id": { "$in": app_ids }, "enabled": true })
        .sort(doc! { "created_at": 1 })
        .await?;

    let mut items = Vec::new();
    while let Some(client) = cursor.try_next().await? {
        let home_url = client
            .home_url
            .clone()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| derive_home(&client.redirect_uris));
        let Some(home_url) = home_url else {
            continue;
        };
        items.push(AppItem {
            id: client.id,
            name: client.name,
            home_url,
        });
    }
    Ok(Json(items))
}

/// GET /api/apps/available：返回当前用户尚未授权、可申请访问的应用。
pub async fn available(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<AvailableAppItem>>, ApiError> {
    let user = current_user(&state, &headers).await?;
    let grants: Collection<AppGrant> = state.db.collection("app_grants");
    let mut grant_cursor = grants.find(doc! { "user_id": &user.id }).await?;
    let mut granted_ids = Vec::new();
    while let Some(grant) = grant_cursor.try_next().await? {
        granted_ids.push(grant.app_id);
    }

    let requests: Collection<AccessRequest> = state.db.collection("access_requests");
    let mut request_cursor = requests
        .find(doc! { "user_id": &user.id, "status": "pending" })
        .await?;
    let mut pending = std::collections::HashMap::new();
    while let Some(request) = request_cursor.try_next().await? {
        pending.insert(request.app_id.clone(), request.id);
    }

    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let mut cursor = clients
        .find(doc! {
            "enabled": true,
            "is_system": { "$ne": true },
            "_id": { "$nin": granted_ids },
        })
        .sort(doc! { "created_at": 1 })
        .await?;

    let mut items = Vec::new();
    while let Some(client) = cursor.try_next().await? {
        let home_url = client
            .home_url
            .clone()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| derive_home(&client.redirect_uris));
        let Some(home_url) = home_url else {
            continue;
        };
        let request_id = pending.remove(&client.id);
        items.push(AvailableAppItem {
            id: client.id,
            name: client.name,
            home_url,
            request_status: request_id.as_ref().map(|_| "pending".to_string()),
            request_id,
        });
    }
    Ok(Json(items))
}

/// GET /api/apps/access-requests：当前用户提交的访问申请。
pub async fn my_access_requests(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    let user = current_user(&state, &headers).await?;
    let requests: Collection<AccessRequest> = state.db.collection("access_requests");
    let mut cursor = requests
        .find(doc! { "user_id": &user.id })
        .sort(doc! { "created_at": -1 })
        .await?;
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let mut items = Vec::new();
    while let Some(request) = cursor.try_next().await? {
        let app_name = clients
            .find_one(doc! { "_id": &request.app_id })
            .await?
            .map(|client| client.name)
            .unwrap_or_else(|| request.app_id.clone());
        items.push(json!({
            "id": request.id,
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

/// POST /api/apps/:id/access-requests：提交访问申请。
pub async fn create_access_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(app_id): Path<String>,
    Json(input): Json<AccessRequestInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user = current_user(&state, &headers).await?;
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let client = clients
        .find_one(doc! { "_id": &app_id })
        .await?
        .ok_or_else(|| ApiError::NotFound("应用不存在".to_string()))?;
    if client.is_system {
        return Err(ApiError::Forbidden("该应用不支持申请访问".to_string()));
    }
    if !client.enabled {
        return Err(ApiError::BadRequest("应用已停用".to_string()));
    }
    if access::has_grant(&state.db, &user.id, &app_id).await? {
        return Err(ApiError::Conflict("已拥有该应用访问权限".to_string()));
    }
    let requests: Collection<AccessRequest> = state.db.collection("access_requests");
    if requests
        .find_one(doc! { "user_id": &user.id, "app_id": &app_id, "status": "pending" })
        .await?
        .is_some()
    {
        return Err(ApiError::Conflict("已提交申请，请等待处理".to_string()));
    }
    let reason = input
        .reason
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(300).collect::<String>());
    let now = now_ms();
    let request = AccessRequest {
        id: Uuid::new_v4().to_string(),
        user_id: user.id.clone(),
        app_id: app_id.clone(),
        status: "pending".to_string(),
        reason: reason.clone(),
        review_note: None,
        created_at: now,
        reviewed_at: None,
        reviewed_by: None,
    };
    requests.insert_one(&request).await?;

    let entry = AuditEntry::new(SOURCE_SSO, "user", "access_request.create", "success")
        .actor(Some(user.id.clone()), Some(user.username.clone()))
        .target("app", app_id)
        .detail(json!({ "request_id": request.id, "reason": reason }))
        .request(&headers, state.cfg.trust_proxy);
    audit::record_best_effort(&state.db, entry).await;
    Ok(Json(json!({ "ok": true, "id": request.id })))
}

/// DELETE /api/apps/access-requests/:id：取消自己的待处理申请。
pub async fn cancel_access_request(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user = current_user(&state, &headers).await?;
    let requests: Collection<AccessRequest> = state.db.collection("access_requests");
    let request = requests
        .find_one(doc! { "_id": &id, "user_id": &user.id, "status": "pending" })
        .await?
        .ok_or_else(|| ApiError::NotFound("申请不存在或已处理".to_string()))?;
    requests
        .update_one(
            doc! { "_id": &id, "status": "pending" },
            doc! { "$set": { "status": "cancelled", "reviewed_at": now_ms() } },
        )
        .await?;
    let entry = AuditEntry::new(SOURCE_SSO, "user", "access_request.cancel", "success")
        .actor(Some(user.id.clone()), Some(user.username.clone()))
        .target("app", request.app_id)
        .detail(json!({ "request_id": id }))
        .request(&headers, state.cfg.trust_proxy);
    audit::record_best_effort(&state.db, entry).await;
    Ok(Json(json!({ "ok": true })))
}

use crate::error::ApiError;
use crate::models::{now_ms, AuthResponse, LoginInput, RegisterInput, User};
use crate::security;
use crate::session::{self, read_cookie, session_cookie, SESSION_COOKIE};
use crate::state::AppState;
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::Json;
use mongodb::bson::doc;
use mongodb::Collection;

fn normalize_email(raw: &str) -> String {
    raw.trim().to_lowercase()
}

fn valid_email(email: &str) -> bool {
    email.len() >= 5 && email.contains('@') && !email.starts_with('@') && !email.ends_with('@')
}

fn username_issue(username: &str) -> Option<&'static str> {
    let length = username.chars().count();
    if !(3..=32).contains(&length) {
        return Some("账号长度需为 3-32 位");
    }
    if !username
        .chars()
        .all(|c| c.is_alphanumeric() || c == '_')
    {
        return Some("账号仅支持字母、数字、下划线或中文");
    }
    None
}

fn password_issue(password: &str) -> Option<&'static str> {
    let length = password.chars().count();
    if !(8..=64).contains(&length) {
        return Some("密码长度需为 8-64 位");
    }
    if !password.chars().any(|c| c.is_ascii_alphabetic()) {
        return Some("密码需包含字母");
    }
    if !password.chars().any(|c| c.is_ascii_digit()) {
        return Some("密码需包含数字");
    }
    None
}

pub async fn register(
    State(state): State<AppState>,
    Json(input): Json<RegisterInput>,
) -> Result<Response, ApiError> {
    let email = normalize_email(&input.email);
    if !valid_email(&email) {
        return Err(ApiError::BadRequest("邮箱格式不正确".to_string()));
    }
    let username = input
        .username
        .as_deref()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::BadRequest("请填写账号".to_string()))?;
    if let Some(issue) = username_issue(&username) {
        return Err(ApiError::BadRequest(issue.to_string()));
    }
    if let Some(issue) = password_issue(&input.password) {
        return Err(ApiError::BadRequest(issue.to_string()));
    }

    let users: Collection<User> = state.db.collection("users");
    if users.find_one(doc! { "email": &email }).await?.is_some() {
        return Err(ApiError::Conflict("该邮箱已注册".to_string()));
    }
    if users
        .find_one(doc! { "username": &username })
        .await?
        .is_some()
    {
        return Err(ApiError::Conflict("该账号已被占用".to_string()));
    }

    let name = input
        .name
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| username.clone());

    let password = input.password;
    let password_hash = tokio::task::spawn_blocking(move || security::hash_password(&password))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;

    let user = User {
        id: uuid::Uuid::new_v4().to_string(),
        username,
        email: email.clone(),
        name,
        password_hash,
        created_at: now_ms(),
    };
    users.insert_one(&user).await?;

    let token = session::create_session(&state.db, &state.cfg, &user.id).await?;
    let cookie = session_cookie(&state.cfg, &token);
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(AuthResponse { user: (&user).into() }),
    )
        .into_response())
}

pub async fn login(
    State(state): State<AppState>,
    Json(input): Json<LoginInput>,
) -> Result<Response, ApiError> {
    let account = input.account.trim().to_string();
    let users: Collection<User> = state.db.collection("users");
    let filter = if account.contains('@') {
        doc! { "email": normalize_email(&account) }
    } else {
        doc! { "username": &account }
    };
    let user = users
        .find_one(filter)
        .await?
        .ok_or(ApiError::Unauthorized)?;

    let hash = user.password_hash.clone();
    let password = input.password;
    let matched = tokio::task::spawn_blocking(move || security::verify_password(&password, &hash))
        .await
        .map_err(ApiError::internal)?;
    if !matched {
        return Err(ApiError::Unauthorized);
    }

    let token = session::create_session(&state.db, &state.cfg, &user.id).await?;
    let cookie = session_cookie(&state.cfg, &token);
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(AuthResponse { user: (&user).into() }),
    )
        .into_response())
}

pub async fn logout(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Response {
    if let Some(token) = read_cookie(&headers, SESSION_COOKIE) {
        session::destroy_session(&state.db, &token).await;
    }
    (
        [(header::SET_COOKIE, session::clear_cookie())],
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response()
}

pub async fn me(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Json<AuthResponse>, ApiError> {
    let token = read_cookie(&headers, SESSION_COOKIE).ok_or(ApiError::Unauthorized)?;
    let user = session::session_user(&state.db, &token)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    Ok(Json(AuthResponse { user: (&user).into() }))
}

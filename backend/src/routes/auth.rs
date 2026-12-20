use crate::error::ApiError;
use crate::models::{
    now_ms, AuthResponse, ChangePasswordInput, ForgotPasswordInput, LoginInput, PasswordReset,
    PasswordResetToken, RegisterInput, ResetPasswordInput, User, VerifyResetCodeInput,
};
use crate::security;
use crate::session::{self, read_cookie, session_cookie, SESSION_COOKIE};
use crate::state::AppState;
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::Json;
use mongodb::bson::doc;
use mongodb::Collection;
use rand::Rng;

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

const RESET_TOKEN_TTL_MS: i64 = 15 * 60 * 1000;
const RESET_RESEND_INTERVAL_MS: i64 = 60 * 1000;
const RESET_MAX_ATTEMPTS: i32 = 5;

fn reset_code_ttl_ms(state: &AppState) -> i64 {
    state.cfg.reset_code_ttl_minutes * 60 * 1000
}

/// POST /api/auth/password/forgot：向注册邮箱发送 6 位验证码。
pub async fn forgot_password(
    State(state): State<AppState>,
    Json(input): Json<ForgotPasswordInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let email = normalize_email(&input.email);
    if !valid_email(&email) {
        return Err(ApiError::BadRequest("邮箱格式不正确".to_string()));
    }

    let users: Collection<User> = state.db.collection("users");
    let Some(user) = users.find_one(doc! { "email": &email }).await? else {
        // 不暴露邮箱是否已注册
        return Ok(Json(serde_json::json!({ "ok": true })));
    };

    let now = now_ms();
    let resets: Collection<PasswordReset> = state.db.collection("password_resets");
    if let Some(existing) = resets.find_one(doc! { "_id": &email }).await? {
        if now - existing.last_sent_at < RESET_RESEND_INTERVAL_MS {
            return Err(ApiError::TooManyRequests(
                "发送过于频繁，请稍后再试".to_string(),
            ));
        }
    }

    let code = format!("{:06}", rand::thread_rng().gen_range(0..1_000_000u32));
    let record = PasswordReset {
        id: email.clone(),
        user_id: user.id.clone(),
        code_hash: security::sha256_hex(&code),
        expires_at: now + reset_code_ttl_ms(&state),
        attempts: 0,
        last_sent_at: now,
    };
    resets
        .replace_one(doc! { "_id": &email }, &record)
        .upsert(true)
        .await?;

    let minutes = state.cfg.reset_code_ttl_minutes;
    let body = format!(
        "你好，{}：\n\n你正在重置 AIMS 统一门户的登录密码，本次邮箱验证码为：\n\n    {code}\n\n验证码 {minutes} 分钟内有效，请勿泄露给他人。如非本人操作，请忽略本邮件。\n",
        user.name
    );
    if let Err(error) = state
        .mailer
        .send(&email, "AIMS 统一门户 · 密码重置验证码", &body)
        .await
    {
        tracing::error!(error = %error, "发送重置密码验证码邮件失败");
        return Err(ApiError::internal("验证码邮件发送失败，请稍后重试"));
    }

    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /api/auth/password/verify：校验邮箱验证码，通过后签发一次性重置凭证。
pub async fn verify_reset_code(
    State(state): State<AppState>,
    Json(input): Json<VerifyResetCodeInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let email = normalize_email(&input.email);
    let code = input.code.trim().to_string();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err(ApiError::BadRequest("请输入 6 位数字验证码".to_string()));
    }

    let resets: Collection<PasswordReset> = state.db.collection("password_resets");
    let Some(record) = resets.find_one(doc! { "_id": &email }).await? else {
        return Err(ApiError::BadRequest("验证码已失效，请重新获取".to_string()));
    };

    let now = now_ms();
    if record.expires_at <= now {
        resets.delete_one(doc! { "_id": &email }).await?;
        return Err(ApiError::BadRequest("验证码已过期，请重新获取".to_string()));
    }
    if record.attempts >= RESET_MAX_ATTEMPTS {
        resets.delete_one(doc! { "_id": &email }).await?;
        return Err(ApiError::BadRequest(
            "验证码错误次数过多，请重新获取".to_string(),
        ));
    }
    if !security::constant_time_eq(&security::sha256_hex(&code), &record.code_hash) {
        resets
            .update_one(doc! { "_id": &email }, doc! { "$inc": { "attempts": 1 } })
            .await?;
        return Err(ApiError::BadRequest("验证码不正确".to_string()));
    }

    let consumed = resets.delete_one(doc! { "_id": &email }).await?;
    if consumed.deleted_count == 0 {
        return Err(ApiError::BadRequest("验证码已失效，请重新获取".to_string()));
    }

    let token = security::random_token(32);
    let tokens: Collection<PasswordResetToken> = state.db.collection("password_reset_tokens");
    let token_record = PasswordResetToken {
        id: security::sha256_hex(&token),
        user_id: record.user_id,
        email,
        expires_at: now + RESET_TOKEN_TTL_MS,
        used: false,
    };
    tokens.insert_one(&token_record).await?;

    Ok(Json(serde_json::json!({ "token": token })))
}

/// POST /api/auth/password/reset：凭重置凭证设置新密码，并注销该用户全部会话。
pub async fn reset_password(
    State(state): State<AppState>,
    Json(input): Json<ResetPasswordInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let email = normalize_email(&input.email);
    if let Some(issue) = password_issue(&input.password) {
        return Err(ApiError::BadRequest(issue.to_string()));
    }

    let token_id = security::sha256_hex(input.token.trim());
    let tokens: Collection<PasswordResetToken> = state.db.collection("password_reset_tokens");
    let Some(record) = tokens.find_one(doc! { "_id": &token_id }).await? else {
        return Err(ApiError::BadRequest(
            "验证已失效，请重新验证邮箱".to_string(),
        ));
    };
    if record.used || record.expires_at <= now_ms() || record.email != email {
        return Err(ApiError::BadRequest(
            "验证已失效，请重新验证邮箱".to_string(),
        ));
    }
    let consumed = tokens.delete_one(doc! { "_id": &token_id }).await?;
    if consumed.deleted_count == 0 {
        return Err(ApiError::BadRequest(
            "验证已失效，请重新验证邮箱".to_string(),
        ));
    }

    let password = input.password;
    let password_hash = tokio::task::spawn_blocking(move || security::hash_password(&password))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;

    let users: Collection<User> = state.db.collection("users");
    let updated = users
        .update_one(
            doc! { "_id": &record.user_id },
            doc! { "$set": { "password_hash": &password_hash } },
        )
        .await?;
    if updated.matched_count == 0 {
        return Err(ApiError::BadRequest("账号不存在".to_string()));
    }

    session::destroy_user_sessions(&state.db, &record.user_id).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// POST /api/auth/password/change：登录态下校验当前密码并更新密码。
pub async fn change_password(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(input): Json<ChangePasswordInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let token = read_cookie(&headers, SESSION_COOKIE).ok_or(ApiError::Unauthorized)?;
    let user = session::session_user(&state.db, &token)
        .await?
        .ok_or(ApiError::Unauthorized)?;

    if let Some(issue) = password_issue(&input.new_password) {
        return Err(ApiError::BadRequest(issue.to_string()));
    }
    if input.new_password == input.current_password {
        return Err(ApiError::BadRequest(
            "新密码不能与当前密码相同".to_string(),
        ));
    }

    let current_hash = user.password_hash.clone();
    let current = input.current_password;
    let matched =
        tokio::task::spawn_blocking(move || security::verify_password(&current, &current_hash))
            .await
            .map_err(ApiError::internal)?;
    if !matched {
        return Err(ApiError::BadRequest("当前密码不正确".to_string()));
    }

    let new_password = input.new_password;
    let password_hash = tokio::task::spawn_blocking(move || security::hash_password(&new_password))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;

    let users: Collection<User> = state.db.collection("users");
    users
        .update_one(
            doc! { "_id": &user.id },
            doc! { "$set": { "password_hash": &password_hash } },
        )
        .await?;

    session::destroy_other_sessions(&state.db, &user.id, &token).await;
    Ok(Json(serde_json::json!({ "ok": true })))
}

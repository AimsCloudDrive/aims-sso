use crate::access::{self, ADMIN_USERNAME};
use crate::audit::{self, request_ip, user_agent, AuditEntry, SOURCE_SSO};
use crate::error::ApiError;
use crate::models::{
    now_ms, AuthResponse, ChangePasswordInput, EmailVerification, ForgotPasswordInput, LoginInput,
    PasswordReset, RegisterInput, ResetPasswordInput, User, VerifyEmailInput,
};
use crate::security;
use crate::session::{self, read_cookie, session_cookie, SESSION_COOKIE};
use crate::setup;
use crate::state::AppState;
use axum::extract::State;
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::Json;
use mongodb::bson::doc;
use mongodb::Collection;
use rand::Rng;
use serde_json::json;

const RESET_RESEND_INTERVAL_MS: i64 = 60 * 1000;
const RESET_MAX_ATTEMPTS: i32 = 5;

pub fn normalize_email(raw: &str) -> String {
    raw.trim().to_lowercase()
}

pub fn valid_email(email: &str) -> bool {
    email.len() >= 5 && email.contains('@') && !email.starts_with('@') && !email.ends_with('@')
}

pub fn username_issue(username: &str) -> Option<&'static str> {
    let length = username.chars().count();
    if !(3..=32).contains(&length) {
        return Some("账号长度需为 3-32 位");
    }
    if !username.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return Some("账号仅支持字母、数字、下划线或中文");
    }
    if username.eq_ignore_ascii_case(ADMIN_USERNAME) {
        return Some("该账号为系统保留账号");
    }
    None
}

pub fn password_issue(password: &str) -> Option<&'static str> {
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

fn generate_code() -> String {
    format!("{:06}", rand::thread_rng().gen_range(0..1_000_000u32))
}

pub fn reset_code_ttl_ms(state: &AppState) -> i64 {
    state.cfg.reset_code_ttl_minutes * 60 * 1000
}

/// 生成并发送密码重置验证码（供忘记密码与门户管理应用重置密码复用）。
pub async fn send_reset_code(state: &AppState, user: &User) -> Result<(), ApiError> {
    let Some(email) = user.email.clone() else {
        return Err(ApiError::BadRequest("该账号没有邮箱".to_string()));
    };
    let now = now_ms();
    let code = generate_code();
    let record = PasswordReset {
        id: email.clone(),
        user_id: user.id.clone(),
        code_hash: security::sha256_hex(&code),
        expires_at: now + reset_code_ttl_ms(state),
        attempts: 0,
        last_sent_at: now,
    };
    let resets: Collection<PasswordReset> = state.db.collection("password_resets");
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
    Ok(())
}

pub async fn send_email_verification(state: &AppState, user: &User) -> Result<(), ApiError> {
    let Some(email) = user.email.clone() else {
        return Err(ApiError::BadRequest("该账号没有邮箱".to_string()));
    };
    let now = now_ms();
    let code = generate_code();
    let record = EmailVerification {
        id: email.clone(),
        user_id: user.id.clone(),
        code_hash: security::sha256_hex(&code),
        expires_at: now + reset_code_ttl_ms(state),
        attempts: 0,
        last_sent_at: now,
    };
    let verifications: Collection<EmailVerification> = state.db.collection("email_verifications");
    verifications
        .replace_one(doc! { "_id": &email }, &record)
        .upsert(true)
        .await?;

    let minutes = state.cfg.reset_code_ttl_minutes;
    let body = format!(
        "你好，{}：\n\n欢迎注册 AIMS 统一门户，本次邮箱验证码为：\n\n    {code}\n\n验证码 {minutes} 分钟内有效，请勿泄露给他人。\n",
        user.name
    );
    if let Err(error) = state
        .mailer
        .send(&email, "AIMS 统一门户 · 邮箱验证码", &body)
        .await
    {
        tracing::error!(error = %error, "发送邮箱验证码失败");
        return Err(ApiError::internal("验证码邮件发送失败，请稍后重试"));
    }
    Ok(())
}

async fn audit_auth(
    state: &AppState,
    headers: &HeaderMap,
    action: &str,
    outcome: &str,
    user: Option<&User>,
    actor_username: Option<String>,
    detail: Option<serde_json::Value>,
) {
    let mut entry = AuditEntry::new(SOURCE_SSO, "user", action, outcome)
        .actor(
            user.map(|item| item.id.clone()),
            user.map(|item| item.username.clone()).or(actor_username),
        )
        .request(headers, state.cfg.trust_proxy);
    if let Some(detail) = detail {
        entry = entry.detail(detail);
    }
    audit::record_best_effort(&state.db, entry).await;
}

pub async fn register(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<RegisterInput>,
) -> Result<Response, ApiError> {
    if !setup::registration_enabled(&state.db).await {
        return Err(ApiError::Forbidden("当前未开放公开注册".to_string()));
    }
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
    if users.find_one(doc! { "username": &username }).await?.is_some() {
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

    let now = now_ms();
    let user = User {
        id: uuid::Uuid::new_v4().to_string(),
        username,
        email: Some(email.clone()),
        name,
        password_hash,
        created_at: now,
        disabled: false,
        email_verified: false,
        updated_at: now,
        last_login_at: Some(now),
    };
    users.insert_one(&user).await?;
    let _ = access::grant_default_apps(&state.db, &user.id).await?;

    if let Err(error) = send_email_verification(&state, &user).await {
        tracing::warn!(error = ?error, "注册后发送邮箱验证码失败");
    }

    let ip = request_ip(&headers, state.cfg.trust_proxy);
    let ua = user_agent(&headers);
    let token = session::create_session(&state.db, &state.cfg, &user.id, ip, ua).await?;
    let cookie = session_cookie(&state.cfg, &token);
    audit_auth(
        &state,
        &headers,
        "auth.register",
        "success",
        Some(&user),
        None,
        Some(json!({ "email": email })),
    )
    .await;
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(AuthResponse { user: (&user).into() }),
    )
        .into_response())
}

pub async fn login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<LoginInput>,
) -> Result<Response, ApiError> {
    let account = input.account.trim().to_string();
    let ip = request_ip(&headers, state.cfg.trust_proxy).unwrap_or_else(|| "unknown".to_string());
    let key = format!("login:{ip}:{}", account.to_lowercase());
    if !state
        .limiter
        .check(&key, state.cfg.rate_limit_login_per_minute, 60)
    {
        audit_auth(
            &state,
            &headers,
            "auth.login.rate_limited",
            "denied",
            None,
            Some(account.clone()),
            None,
        )
        .await;
        return Err(ApiError::TooManyRequests(
            "登录尝试过于频繁，请稍后再试".to_string(),
        ));
    }

    let users: Collection<User> = state.db.collection("users");
    let filter = if account.contains('@') {
        doc! { "email": normalize_email(&account) }
    } else {
        doc! { "username": &account }
    };
    let Some(user) = users.find_one(filter).await? else {
        audit_auth(
            &state,
            &headers,
            "auth.login.failure",
            "failure",
            None,
            Some(account.clone()),
            Some(json!({ "reason": "unknown_account" })),
        )
        .await;
        return Err(ApiError::InvalidCredentials);
    };
    if user.disabled {
        audit_auth(
            &state,
            &headers,
            "auth.login.failure",
            "failure",
            Some(&user),
            None,
            Some(json!({ "reason": "disabled" })),
        )
        .await;
        return Err(ApiError::Forbidden("账号已被禁用".to_string()));
    }

    let hash = user.password_hash.clone();
    let password = input.password;
    let matched = tokio::task::spawn_blocking(move || security::verify_password(&password, &hash))
        .await
        .map_err(ApiError::internal)?;
    if !matched {
        audit_auth(
            &state,
            &headers,
            "auth.login.failure",
            "failure",
            Some(&user),
            None,
            Some(json!({ "reason": "bad_password" })),
        )
        .await;
        return Err(ApiError::InvalidCredentials);
    }

    let now = now_ms();
    users
        .update_one(
            doc! { "_id": &user.id },
            doc! { "$set": { "last_login_at": now, "updated_at": now } },
        )
        .await?;
    let ip = request_ip(&headers, state.cfg.trust_proxy);
    let ua = user_agent(&headers);
    let token = session::create_session(&state.db, &state.cfg, &user.id, ip, ua).await?;
    let cookie = session_cookie(&state.cfg, &token);
    audit_auth(&state, &headers, "auth.login.success", "success", Some(&user), None, None).await;
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(AuthResponse { user: (&user).into() }),
    )
        .into_response())
}

pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = read_cookie(&headers, SESSION_COOKIE) {
        if let Ok(Some(user)) = session::session_user(&state.db, &token).await {
            session::destroy_session(&state.db, &token).await;
            session::destroy_refresh_tokens_for_user(&state.db, &user.id).await;
            audit_auth(&state, &headers, "auth.logout", "success", Some(&user), None, None).await;
        } else {
            session::destroy_session(&state.db, &token).await;
        }
    }
    (
        [(header::SET_COOKIE, session::clear_cookie())],
        Json(json!({ "ok": true })),
    )
        .into_response()
}

pub async fn me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AuthResponse>, ApiError> {
    let token = read_cookie(&headers, SESSION_COOKIE).ok_or(ApiError::Unauthorized)?;
    let user = session::session_user(&state.db, &token)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    Ok(Json(AuthResponse { user: (&user).into() }))
}

async fn lookup_reset_user(
    state: &AppState,
    account: &str,
    email: &str,
) -> Result<Option<User>, ApiError> {
    let users: Collection<User> = state.db.collection("users");
    Ok(users
        .find_one(doc! { "username": account, "email": email })
        .await?)
}

async fn validate_reset_user(
    state: &AppState,
    headers: &HeaderMap,
    action: &str,
    account: &str,
    email: &str,
) -> Result<User, ApiError> {
    let Some(user) = lookup_reset_user(state, account, email).await? else {
        audit_auth(
            state,
            headers,
            action,
            "failure",
            None,
            Some(account.to_string()),
            Some(json!({ "reason": "not_found", "email": email })),
        )
        .await;
        return Err(ApiError::BadRequest("该账号和邮箱没有注册".to_string()));
    };
    if user.disabled {
        audit_auth(
            state,
            headers,
            action,
            "failure",
            Some(&user),
            None,
            Some(json!({ "reason": "disabled" })),
        )
        .await;
        return Err(ApiError::Forbidden("账号已被禁用".to_string()));
    }
    if !user.email_verified {
        audit_auth(
            state,
            headers,
            action,
            "failure",
            Some(&user),
            None,
            Some(json!({ "reason": "email_unverified" })),
        )
        .await;
        return Err(ApiError::BadRequest(
            "请先登录门户完成邮箱验证后再找回密码".to_string(),
        ));
    }
    Ok(user)
}

/// GET /api/auth/password/public-key：返回用于加密新密码的 RSA-OAEP 公钥（SPKI Base64）。
pub async fn password_public_key(
    State(state): State<AppState>,
) -> Json<serde_json::Value> {
    Json(json!({
        "algorithm": "RSA-OAEP-256",
        "public_key": state.password_cipher.public_key_spki_base64(),
    }))
}

/// POST /api/auth/password/forgot：校验账号 + 邮箱匹配后向注册邮箱发送 6 位验证码。
pub async fn forgot_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ForgotPasswordInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let account = input.account.trim().to_string();
    let email = normalize_email(&input.email);
    if account.is_empty() {
        return Err(ApiError::BadRequest("请输入账号".to_string()));
    }
    if !valid_email(&email) {
        return Err(ApiError::BadRequest("邮箱格式不正确".to_string()));
    }
    let ip = request_ip(&headers, state.cfg.trust_proxy).unwrap_or_else(|| "unknown".to_string());
    if !state.limiter.check(
        &format!("forgot:{ip}:{}:{email}", account.to_lowercase()),
        state.cfg.rate_limit_login_per_minute,
        60,
    ) {
        return Err(ApiError::TooManyRequests(
            "发送过于频繁，请稍后再试".to_string(),
        ));
    }

    let user = validate_reset_user(
        &state,
        &headers,
        "auth.password.forgot",
        &account,
        &email,
    )
    .await?;

    let now = now_ms();
    let resets: Collection<PasswordReset> = state.db.collection("password_resets");
    if let Some(existing) = resets.find_one(doc! { "_id": &email }).await? {
        if now - existing.last_sent_at < RESET_RESEND_INTERVAL_MS {
            return Err(ApiError::TooManyRequests(
                "发送过于频繁，请稍后再试".to_string(),
            ));
        }
    }
    send_reset_code(&state, &user).await?;
    audit_auth(
        &state,
        &headers,
        "auth.password.forgot",
        "success",
        Some(&user),
        None,
        Some(json!({ "account": account, "email": email })),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// POST /api/auth/password/reset：校验账号、邮箱、验证码及有效期后解密并更新新密码。
pub async fn reset_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ResetPasswordInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let account = input.account.trim().to_string();
    let email = normalize_email(&input.email);
    let code = input.code.trim().to_string();
    if account.is_empty() {
        return Err(ApiError::BadRequest("请输入账号".to_string()));
    }
    if !valid_email(&email) {
        return Err(ApiError::BadRequest("邮箱格式不正确".to_string()));
    }
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err(ApiError::BadRequest("请输入 6 位数字验证码".to_string()));
    }

    let user = validate_reset_user(
        &state,
        &headers,
        "auth.password.reset",
        &account,
        &email,
    )
    .await?;

    let resets: Collection<PasswordReset> = state.db.collection("password_resets");
    let Some(record) = resets.find_one(doc! { "_id": &email }).await? else {
        return Err(ApiError::BadRequest("验证码已失效，请重新获取".to_string()));
    };
    let now = now_ms();
    if record.user_id != user.id {
        return Err(ApiError::BadRequest("验证码已失效，请重新获取".to_string()));
    }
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
        audit_auth(
            &state,
            &headers,
            "auth.password.reset",
            "failure",
            Some(&user),
            None,
            Some(json!({ "reason": "bad_code" })),
        )
        .await;
        return Err(ApiError::BadRequest("验证码不正确".to_string()));
    }

    let password = state
        .password_cipher
        .decrypt(&input.password)
        .map_err(|_| ApiError::BadRequest("新密码解密失败，请刷新页面后重试".to_string()))?;
    if let Some(issue) = password_issue(&password) {
        return Err(ApiError::BadRequest(issue.to_string()));
    }

    let consumed = resets
        .delete_one(doc! {
            "_id": &email,
            "user_id": &user.id,
            "code_hash": &record.code_hash,
        })
        .await?;
    if consumed.deleted_count == 0 {
        return Err(ApiError::BadRequest("验证码已失效，请重新获取".to_string()));
    }

    let password_hash = tokio::task::spawn_blocking(move || security::hash_password(&password))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;

    let users: Collection<User> = state.db.collection("users");
    let updated = users
        .update_one(
            doc! { "_id": &user.id },
            doc! { "$set": { "password_hash": &password_hash, "updated_at": now_ms() } },
        )
        .await?;
    if updated.matched_count == 0 {
        return Err(ApiError::BadRequest("账号不存在".to_string()));
    }

    session::destroy_user_sessions(&state.db, &user.id).await;
    audit_auth(
        &state,
        &headers,
        "auth.password.reset",
        "success",
        Some(&user),
        None,
        Some(json!({ "account": account, "email": email })),
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// POST /api/auth/password/change：登录态下校验当前密码并更新密码。
pub async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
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
            doc! { "$set": { "password_hash": &password_hash, "updated_at": now_ms() } },
        )
        .await?;

    session::destroy_other_sessions(&state.db, &user.id, &token).await;
    audit_auth(
        &state,
        &headers,
        "auth.password.change",
        "success",
        Some(&user),
        None,
        None,
    )
    .await;
    Ok(Json(json!({ "ok": true })))
}

/// POST /api/auth/email/verify：登录态下验证当前邮箱验证码。
pub async fn verify_email(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<VerifyEmailInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let token = read_cookie(&headers, SESSION_COOKIE).ok_or(ApiError::Unauthorized)?;
    let user = session::session_user(&state.db, &token)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let Some(email) = user.email.clone() else {
        return Err(ApiError::BadRequest("该账号没有邮箱".to_string()));
    };
    let code = input.code.trim().to_string();
    if code.len() != 6 || !code.chars().all(|c| c.is_ascii_digit()) {
        return Err(ApiError::BadRequest("请输入 6 位数字验证码".to_string()));
    }
    let verifications: Collection<EmailVerification> = state.db.collection("email_verifications");
    let Some(record) = verifications.find_one(doc! { "_id": &email }).await? else {
        return Err(ApiError::BadRequest("验证码已失效，请重新获取".to_string()));
    };
    let now = now_ms();
    if record.expires_at <= now {
        verifications.delete_one(doc! { "_id": &email }).await?;
        return Err(ApiError::BadRequest("验证码已过期，请重新获取".to_string()));
    }
    if record.attempts >= RESET_MAX_ATTEMPTS {
        verifications.delete_one(doc! { "_id": &email }).await?;
        return Err(ApiError::BadRequest(
            "验证码错误次数过多，请重新获取".to_string(),
        ));
    }
    if !security::constant_time_eq(&security::sha256_hex(&code), &record.code_hash) {
        verifications
            .update_one(doc! { "_id": &email }, doc! { "$inc": { "attempts": 1 } })
            .await?;
        return Err(ApiError::BadRequest("验证码不正确".to_string()));
    }
    let consumed = verifications.delete_one(doc! { "_id": &email }).await?;
    if consumed.deleted_count == 0 {
        return Err(ApiError::BadRequest("验证码已失效，请重新获取".to_string()));
    }
    let users: Collection<User> = state.db.collection("users");
    users
        .update_one(
            doc! { "_id": &user.id },
            doc! { "$set": { "email_verified": true, "updated_at": now } },
        )
        .await?;
    audit_auth(&state, &headers, "auth.email.verify", "success", Some(&user), None, None).await;
    Ok(Json(json!({ "ok": true })))
}

/// POST /api/auth/email/resend：重新发送邮箱验证码。
pub async fn resend_email(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let token = read_cookie(&headers, SESSION_COOKIE).ok_or(ApiError::Unauthorized)?;
    let user = session::session_user(&state.db, &token)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    let Some(email) = user.email.clone() else {
        return Err(ApiError::BadRequest("该账号没有邮箱".to_string()));
    };
    if user.email_verified {
        return Ok(Json(json!({ "ok": true })));
    }
    let verifications: Collection<EmailVerification> = state.db.collection("email_verifications");
    if let Some(existing) = verifications.find_one(doc! { "_id": &email }).await? {
        if now_ms() - existing.last_sent_at < RESET_RESEND_INTERVAL_MS {
            return Err(ApiError::TooManyRequests(
                "发送过于频繁，请稍后再试".to_string(),
            ));
        }
    }
    send_email_verification(&state, &user).await?;
    audit_auth(&state, &headers, "auth.email.resend", "success", Some(&user), None, None).await;
    Ok(Json(json!({ "ok": true })))
}

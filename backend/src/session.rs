use crate::config::Config;
use crate::models::{now_ms, Session, User};
use crate::security::{random_token, sha256_hex};
use axum::http::{header, HeaderMap};
use mongodb::bson::doc;
use mongodb::Collection;

pub const SESSION_COOKIE: &str = "sso_session";

#[derive(Clone, Debug)]
pub struct SessionView {
    pub id: String,
    pub expires_at: i64,
}

pub fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_string())
        .filter(|value| !value.is_empty())
}

pub fn session_cookie(cfg: &Config, token: &str) -> String {
    let secure = if cfg.cookie_secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure}",
        cfg.session_ttl_hours * 3600
    )
}

pub fn clear_cookie() -> String {
    format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0")
}

pub async fn create_session(
    db: &mongodb::Database,
    cfg: &Config,
    user_id: &str,
    ip: Option<String>,
    user_agent: Option<String>,
) -> Result<String, mongodb::error::Error> {
    let token = random_token(32);
    let now = now_ms();
    let session = Session {
        id: sha256_hex(&token),
        user_id: user_id.to_string(),
        created_at: now,
        expires_at: now + cfg.session_ttl_hours * 3600 * 1000,
        last_seen_at: now,
        ip,
        user_agent,
    };
    let sessions: Collection<Session> = db.collection("sessions");
    sessions.insert_one(&session).await?;
    Ok(token)
}

pub async fn session_user(
    db: &mongodb::Database,
    token: &str,
) -> Result<Option<User>, mongodb::error::Error> {
    let sessions: Collection<Session> = db.collection("sessions");
    let session = sessions
        .find_one(doc! { "_id": sha256_hex(token) })
        .await?;

    let Some(session) = session else {
        return Ok(None);
    };

    if session.expires_at <= now_ms() {
        sessions.delete_one(doc! { "_id": &session.id }).await?;
        return Ok(None);
    }

    let users: Collection<User> = db.collection("users");
    let user = users.find_one(doc! { "_id": &session.user_id }).await?;
    match user {
        Some(user) if !user.disabled => Ok(Some(user)),
        _ => Ok(None),
    }
}

/// 校验会话（access token 的 sid）是否仍然存在且未过期，并返回会话记录。
pub async fn active_session(
    db: &mongodb::Database,
    session_id: &str,
) -> Result<Option<Session>, mongodb::error::Error> {
    if session_id.is_empty() {
        return Ok(None);
    }
    let sessions: Collection<Session> = db.collection("sessions");
    let session = sessions.find_one(doc! { "_id": session_id }).await?;
    match session {
        Some(session) if session.expires_at > now_ms() => Ok(Some(session)),
        Some(session) => {
            sessions.delete_one(doc! { "_id": &session.id }).await?;
            Ok(None)
        }
        None => Ok(None),
    }
}

pub async fn destroy_session(db: &mongodb::Database, token: &str) {
    let session_id = sha256_hex(token);
    destroy_session_by_id(db, &session_id).await;
}

pub async fn destroy_session_by_id(db: &mongodb::Database, session_id: &str) {
    let sessions: Collection<Session> = db.collection("sessions");
    let _ = sessions.delete_one(doc! { "_id": session_id }).await;
    destroy_refresh_tokens_for_session(db, session_id).await;
    let codes: Collection<crate::models::OAuthCode> = db.collection("oauth_codes");
    let _ = codes.delete_many(doc! { "session_id": session_id }).await;
}

/// 销毁某个用户的全部会话（例如重置密码后强制重新登录）。
pub async fn destroy_user_sessions(db: &mongodb::Database, user_id: &str) {
    let sessions: Collection<Session> = db.collection("sessions");
    let _ = sessions.delete_many(doc! { "user_id": user_id }).await;
    destroy_refresh_tokens_for_user(db, user_id).await;
    let codes: Collection<crate::models::OAuthCode> = db.collection("oauth_codes");
    let _ = codes.delete_many(doc! { "user_id": user_id }).await;
}

/// 销毁某个用户除当前会话外的其他会话及其刷新令牌。
pub async fn destroy_other_sessions(db: &mongodb::Database, user_id: &str, keep_token: &str) {
    let keep_id = sha256_hex(keep_token);
    let sessions: Collection<Session> = db.collection("sessions");
    let _ = sessions
        .delete_many(doc! { "user_id": user_id, "_id": { "$ne": &keep_id } })
        .await;
    let tokens: Collection<crate::models::RefreshToken> = db.collection("refresh_tokens");
    let _ = tokens
        .delete_many(doc! { "user_id": user_id, "session_id": { "$ne": &keep_id } })
        .await;
}

pub async fn destroy_refresh_tokens_for_session(db: &mongodb::Database, session_id: &str) {
    let tokens: Collection<crate::models::RefreshToken> = db.collection("refresh_tokens");
    let _ = tokens.delete_many(doc! { "session_id": session_id }).await;
}

pub async fn destroy_refresh_tokens_for_user(db: &mongodb::Database, user_id: &str) {
    let tokens: Collection<crate::models::RefreshToken> = db.collection("refresh_tokens");
    let _ = tokens.delete_many(doc! { "user_id": user_id }).await;
}

pub async fn destroy_refresh_tokens_for_client(db: &mongodb::Database, client_id: &str) {
    let tokens: Collection<crate::models::RefreshToken> = db.collection("refresh_tokens");
    let _ = tokens.delete_many(doc! { "client_id": client_id }).await;
}

pub fn session_id_from_token(token: &str) -> String {
    sha256_hex(token)
}





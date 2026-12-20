use crate::config::Config;
use crate::models::{now_ms, Session, User};
use crate::security::{random_token, sha256_hex};
use axum::http::{header, HeaderMap};
use mongodb::bson::doc;
use mongodb::Collection;

pub const SESSION_COOKIE: &str = "sso_session";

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
) -> Result<String, mongodb::error::Error> {
    let token = random_token(32);
    let now = now_ms();
    let session = Session {
        id: sha256_hex(&token),
        user_id: user_id.to_string(),
        created_at: now,
        expires_at: now + cfg.session_ttl_hours * 3600 * 1000,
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
    users.find_one(doc! { "_id": &session.user_id }).await
}

pub async fn destroy_session(db: &mongodb::Database, token: &str) {
    let sessions: Collection<Session> = db.collection("sessions");
    let _ = sessions
        .delete_one(doc! { "_id": sha256_hex(token) })
        .await;
}

/// 销毁某个用户的全部会话（例如重置密码后强制重新登录）。
pub async fn destroy_user_sessions(db: &mongodb::Database, user_id: &str) {
    let sessions: Collection<Session> = db.collection("sessions");
    let _ = sessions.delete_many(doc! { "user_id": user_id }).await;
}

/// 销毁某个用户除当前会话外的其他会话。
pub async fn destroy_other_sessions(db: &mongodb::Database, user_id: &str, keep_token: &str) {
    let sessions: Collection<Session> = db.collection("sessions");
    let _ = sessions
        .delete_many(doc! {
            "user_id": user_id,
            "_id": { "$ne": sha256_hex(keep_token) },
        })
        .await;
}

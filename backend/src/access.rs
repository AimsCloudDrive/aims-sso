use crate::models::{now_ms, AppGrant, OAuthClient, User};
use mongodb::bson::{doc, Regex};
use mongodb::Collection;
use uuid::Uuid;

pub const PATROL_CLIENT_ID: &str = "aims-patrol";
pub const LLM_CONSOLE_CLIENT_ID: &str = "llm-console";
pub const ADMIN_USERNAME: &str = "admin";

pub fn derive_home(redirect_uris: &[String]) -> Option<String> {
    redirect_uris.iter().find_map(|uri| {
        let (scheme, rest) = uri.split_once("://")?;
        let host = rest.split('/').next()?;
        if host.is_empty() {
            return None;
        }
        Some(format!("{scheme}://{host}"))
    })
}

pub fn regex_contains(keyword: &str) -> Regex {
    let escaped = regex_escape(keyword.trim());
    Regex {
        pattern: escaped,
        options: "i".to_string(),
    }
}

pub fn regex_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 2);
    for ch in raw.chars() {
        if matches!(
            ch,
            '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

pub async fn has_grant(
    db: &mongodb::Database,
    user_id: &str,
    app_id: &str,
) -> Result<bool, mongodb::error::Error> {
    let grants: Collection<AppGrant> = db.collection("app_grants");
    Ok(grants
        .find_one(doc! { "user_id": user_id, "app_id": app_id })
        .await?
        .is_some())
}

/// 有效访问判定：用户未禁用、应用已启用、且存在授权记录。
pub async fn can_access(
    db: &mongodb::Database,
    user: &User,
    client: &OAuthClient,
) -> Result<bool, mongodb::error::Error> {
    if user.disabled || !client.enabled {
        return Ok(false);
    }
    has_grant(db, &user.id, &client.id).await
}

pub async fn grant_app(
    db: &mongodb::Database,
    user_id: &str,
    app_id: &str,
    source: &str,
    created_by: Option<&str>,
) -> Result<bool, mongodb::error::Error> {
    let grants: Collection<AppGrant> = db.collection("app_grants");
    let now = now_ms();
    let result = grants
        .update_one(
            doc! { "user_id": user_id, "app_id": app_id },
            doc! {
                "$setOnInsert": {
                    "_id": Uuid::new_v4().to_string(),
                    "user_id": user_id,
                    "app_id": app_id,
                    "source": source,
                    "created_by": created_by.map(|value| value.to_string()),
                    "created_at": now,
                }
            },
        )
        .upsert(true)
        .await?;
    Ok(result.upserted_id.is_some())
}

pub async fn grant_default_apps(
    db: &mongodb::Database,
    user_id: &str,
) -> Result<usize, mongodb::error::Error> {
    let clients: Collection<OAuthClient> = db.collection("clients");
    let mut cursor = clients
        .find(doc! { "enabled": true, "default_accessible": true, "is_system": false })
        .await?;
    use futures::TryStreamExt;
    let mut count = 0;
    while let Some(client) = cursor.try_next().await? {
        if grant_app(db, user_id, &client.id, "default", None).await? {
            count += 1;
        }
    }
    Ok(count)
}

/// 新建应用或重置 admin 时，保证 admin 拥有全部应用授权。
pub async fn grant_all_apps_to_admin(
    db: &mongodb::Database,
    source: &str,
    created_by: Option<&str>,
) -> Result<usize, mongodb::error::Error> {
    let users: Collection<User> = db.collection("users");
    let Some(admin) = users
        .find_one(doc! { "username": ADMIN_USERNAME })
        .await?
    else {
        return Ok(0);
    };
    let clients: Collection<OAuthClient> = db.collection("clients");
    let mut cursor = clients.find(doc! {}).await?;
    use futures::TryStreamExt;
    let mut count = 0;
    while let Some(client) = cursor.try_next().await? {
        if grant_app(db, &admin.id, &client.id, source, created_by).await? {
            count += 1;
        }
    }
    Ok(count)
}

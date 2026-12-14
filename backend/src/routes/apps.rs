use crate::error::ApiError;
use crate::models::{AppItem, OAuthClient};
use crate::session::{self, read_cookie, SESSION_COOKIE};
use crate::state::AppState;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use mongodb::bson::doc;
use mongodb::Collection;
use std::collections::HashSet;

/// 从回调地址推断应用入口：取第一个回调的协议+主机。
fn derive_home(redirect_uris: &[String]) -> Option<String> {
    redirect_uris.iter().find_map(|uri| {
        let (scheme, rest) = uri.split_once("://")?;
        let host = rest.split('/').next()?;
        if host.is_empty() {
            return None;
        }
        Some(format!("{scheme}://{host}"))
    })
}

/// GET /api/apps：返回当前用户可访问的接入应用。
pub async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<AppItem>>, ApiError> {
    let token = read_cookie(&headers, SESSION_COOKIE).ok_or(ApiError::Unauthorized)?;
    session::session_user(&state.db, &token)
        .await?
        .ok_or(ApiError::Unauthorized)?;

    let clients: Collection<OAuthClient> = state.db.collection("clients");
    let mut cursor = clients.find(doc! {}).await?;

    let mut items = Vec::new();
    let mut seen = HashSet::new();
    while cursor.advance().await? {
        let client: OAuthClient = cursor.deserialize_current()?;
        let home_url = client
            .home_url
            .clone()
            .filter(|value| !value.trim().is_empty())
            .or_else(|| derive_home(&client.redirect_uris));
        let Some(home_url) = home_url else {
            continue;
        };
        if !seen.insert(client.id.clone()) {
            continue;
        }
        items.push(AppItem {
            id: client.id,
            name: client.name,
            home_url,
        });
    }
    Ok(Json(items))
}

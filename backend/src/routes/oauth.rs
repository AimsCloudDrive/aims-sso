use crate::access;
use crate::audit::{self, request_ip, AuditEntry, SOURCE_SSO};
use crate::error::ApiError;
use crate::models::{
    now_ms, AuthorizeQuery, ClientCheckInput, LogoutQuery, OAuthClient, OAuthCode, RefreshToken,
    TokenInput, TokenResponse, User, UserView,
};
use crate::security;
use crate::session::{self, read_cookie, SESSION_COOKIE};
use crate::state::AppState;
use axum::extract::{OriginalUri, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use mongodb::bson::{doc, Bson};
use mongodb::Collection;
use serde_json::json;
use url::Url;
use uuid::Uuid;

const CODE_TTL_MS: i64 = 5 * 60 * 1000;

async fn load_client(
    state: &AppState,
    client_id: &str,
) -> Result<Option<OAuthClient>, ApiError> {
    let clients: Collection<OAuthClient> = state.db.collection("clients");
    Ok(clients.find_one(doc! { "_id": client_id }).await?)
}

fn registered_redirect(client: &OAuthClient, redirect_uri: &str) -> bool {
    client
        .redirect_uris
        .iter()
        .any(|item| item == redirect_uri)
}

fn same_origin(left: &str, right: &str) -> bool {
    let (Ok(left), Ok(right)) = (Url::parse(left), Url::parse(right)) else {
        return false;
    };
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

fn is_public(client: &OAuthClient) -> bool {
    client.client_type == "public"
}

fn verify_client_credentials(client: &OAuthClient, secret: Option<&str>) -> Result<(), ApiError> {
    if is_public(client) {
        return Ok(());
    }
    let Some(secret) = secret.filter(|value| !value.is_empty()) else {
        return Err(ApiError::Unauthorized);
    };
    let Some(hash) = client.secret_hash.as_deref() else {
        return Err(ApiError::Unauthorized);
    };
    if !security::constant_time_eq(&security::sha256_hex(secret), hash) {
        return Err(ApiError::Unauthorized);
    }
    Ok(())
}

/// 实时校验令牌对应会话、用户、客户端与授权状态。
async fn live_reason(
    state: &AppState,
    user_id: &str,
    client_id: &str,
    session_id: &str,
) -> Result<&'static str, ApiError> {
    if session::active_session(&state.db, session_id).await?.is_none() {
        return Ok("session_invalid");
    }
    let users: Collection<User> = state.db.collection("users");
    let Some(user) = users.find_one(doc! { "_id": user_id }).await? else {
        return Ok("user_not_found");
    };
    if user.disabled {
        return Ok("user_disabled");
    }
    let Some(client) = load_client(state, client_id).await? else {
        return Ok("app_not_found");
    };
    if !client.enabled {
        return Ok("app_disabled");
    }
    if !access::has_grant(&state.db, user_id, client_id).await? {
        return Ok("no_grant");
    }
    Ok("ok")
}

async fn access_reason_without_session(
    state: &AppState,
    user_id: &str,
    client_id: &str,
) -> Result<&'static str, ApiError> {
    let users: Collection<User> = state.db.collection("users");
    let Some(user) = users.find_one(doc! { "_id": user_id }).await? else {
        return Ok("user_not_found");
    };
    if user.disabled {
        return Ok("user_disabled");
    }
    let Some(client) = load_client(state, client_id).await? else {
        return Ok("app_not_found");
    };
    if !client.enabled {
        return Ok("app_disabled");
    }
    if !access::has_grant(&state.db, user_id, client_id).await? {
        return Ok("no_grant");
    }
    Ok("ok")
}

async fn oauth_audit(
    state: &AppState,
    headers: &HeaderMap,
    action: &str,
    outcome: &str,
    user: Option<&User>,
    actor_id: Option<String>,
    app_id: Option<String>,
    detail: Option<serde_json::Value>,
) {
    let mut entry = AuditEntry::new(SOURCE_SSO, "user", action, outcome)
        .actor(
            user.map(|item| item.id.clone()).or(actor_id),
            user.map(|item| item.username.clone()),
        )
        .request(headers, state.cfg.trust_proxy);
    if let Some(app_id) = app_id {
        entry = entry.target("app", app_id);
    }
    if let Some(detail) = detail {
        entry = entry.detail(detail);
    }
    audit::record_best_effort(&state.db, entry).await;
}

fn access_seconds(state: &AppState) -> i64 {
    state.cfg.access_token_ttl_minutes * 60
}

async fn issue_refresh_token(
    state: &AppState,
    client_id: &str,
    user_id: &str,
    session: &session::SessionView,
    family_id: &str,
) -> Result<String, ApiError> {
    let token = security::random_token(32);
    let now = now_ms();
    let expires_at = (now + state.cfg.refresh_token_ttl_days * 86_400_000).min(session.expires_at);
    let record = RefreshToken {
        id: security::sha256_hex(&token),
        family_id: family_id.to_string(),
        session_id: session.id.clone(),
        user_id: user_id.to_string(),
        client_id: client_id.to_string(),
        created_at: now,
        expires_at,
        used_at: None,
        revoked: false,
        revoked_reason: None,
    };
    let tokens: Collection<RefreshToken> = state.db.collection("refresh_tokens");
    tokens.insert_one(&record).await?;
    Ok(token)
}

async fn build_token_response(
    state: &AppState,
    client: &OAuthClient,
    user: &User,
    session: &session::SessionView,
    family_id: &str,
) -> Result<TokenResponse, ApiError> {
    let access_token = security::issue_access_token(
        &state.cfg.jwt_secret,
        &client.id,
        user,
        &session.id,
        access_seconds(state),
    )
    .map_err(ApiError::internal)?;
    let refresh_token =
        issue_refresh_token(state, &client.id, &user.id, session, family_id).await?;
    Ok(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: access_seconds(state),
        refresh_token,
        user: UserView::from(user),
    })
}

/// GET /oauth/authorize：校验接入方、登录态与应用授权后下发授权码。
pub async fn authorize(
    State(state): State<AppState>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    Query(params): Query<AuthorizeQuery>,
) -> Result<Response, ApiError> {
    if params.response_type.as_deref() != Some("code") {
        return Err(ApiError::BadRequest(
            "仅支持 response_type=code".to_string(),
        ));
    }
    let client_id = params
        .client_id
        .ok_or_else(|| ApiError::BadRequest("缺少 client_id".to_string()))?;
    let redirect_uri = params
        .redirect_uri
        .ok_or_else(|| ApiError::BadRequest("缺少 redirect_uri".to_string()))?;

    let client = load_client(&state, &client_id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("未知的 client_id".to_string()))?;
    if !client.enabled {
        return Err(ApiError::Forbidden("应用已停用".to_string()));
    }
    if !registered_redirect(&client, &redirect_uri) {
        return Err(ApiError::BadRequest(
            "redirect_uri 未在接入方注册".to_string(),
        ));
    }

    let code_challenge = params.code_challenge.unwrap_or_default();
    if !code_challenge.is_empty() && params.code_challenge_method.as_deref() != Some("S256") {
        return Err(ApiError::BadRequest(
            "code_challenge_method 仅支持 S256".to_string(),
        ));
    }
    if is_public(&client)
        && (code_challenge.is_empty() || params.code_challenge_method.as_deref() != Some("S256"))
    {
        return Err(ApiError::BadRequest(
            "public 客户端必须使用 PKCE S256".to_string(),
        ));
    }

    let session_token = read_cookie(&headers, SESSION_COOKIE);
    let user = match session_token.as_deref() {
        Some(token) => session::session_user(&state.db, token).await?,
        None => None,
    };

    let Some(user) = user else {
        let return_to = format!("{}{}", state.cfg.public_base_url, uri);
        let login_url = Url::parse(&format!("{}/login", state.cfg.public_base_url))
            .map_err(ApiError::internal)?;
        let login_url = {
            let mut url = login_url;
            url.query_pairs_mut().append_pair("return_to", &return_to);
            url.to_string()
        };
        return Ok(Redirect::to(&login_url).into_response());
    };

    if !access::can_access(&state.db, &user, &client).await? {
        oauth_audit(
            &state,
            &headers,
            "oauth.authorize.denied",
            "denied",
            Some(&user),
            None,
            Some(client.id.clone()),
            Some(json!({ "reason": "no_grant" })),
        )
        .await;
        let mut target = Url::parse(&redirect_uri).map_err(ApiError::internal)?;
        {
            let mut pairs = target.query_pairs_mut();
            pairs.append_pair("error", "access_denied");
            if let Some(state_value) = params.state.as_deref() {
                if !state_value.is_empty() {
                    pairs.append_pair("state", state_value);
                }
            }
        }
        return Ok(Redirect::to(target.as_str()).into_response());
    }

    let session_id = session_token
        .as_deref()
        .map(session::session_id_from_token)
        .unwrap_or_default();
    let code = security::random_token(32);
    let record = OAuthCode {
        id: security::sha256_hex(&code),
        client_id: client.id.clone(),
        user_id: user.id.clone(),
        redirect_uri: redirect_uri.clone(),
        code_challenge,
        expires_at: now_ms() + CODE_TTL_MS,
        used: false,
        session_id,
    };
    let codes: Collection<OAuthCode> = state.db.collection("oauth_codes");
    codes.insert_one(&record).await?;
    oauth_audit(
        &state,
        &headers,
        "oauth.authorize.allowed",
        "success",
        Some(&user),
        None,
        Some(client.id.clone()),
        None,
    )
    .await;

    let mut target = Url::parse(&redirect_uri).map_err(ApiError::internal)?;
    {
        let mut pairs = target.query_pairs_mut();
        pairs.append_pair("code", &code);
        if let Some(state_value) = params.state.as_deref() {
            if !state_value.is_empty() {
                pairs.append_pair("state", state_value);
            }
        }
    }
    Ok(Redirect::to(target.as_str()).into_response())
}

/// POST /oauth/token：支持 authorization_code 与 refresh_token。
pub async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<TokenInput>,
) -> Result<Json<TokenResponse>, ApiError> {
    let ip = request_ip(&headers, state.cfg.trust_proxy).unwrap_or_else(|| "unknown".to_string());
    let key = format!("token:{}:{ip}", input.client_id);
    if !state
        .limiter
        .check(&key, state.cfg.rate_limit_token_per_minute, 60)
    {
        return Err(ApiError::TooManyRequests(
            "请求过于频繁，请稍后再试".to_string(),
        ));
    }

    let client = load_client(&state, &input.client_id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("未知的 client_id".to_string()))?;
    verify_client_credentials(&client, input.client_secret.as_deref())?;
    if !client.enabled {
        return Err(ApiError::Forbidden("应用已停用".to_string()));
    }

    match input.grant_type.as_str() {
        "authorization_code" => {
            let code = input
                .code
                .as_deref()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| ApiError::BadRequest("缺少授权码".to_string()))?;
            let redirect_uri = input
                .redirect_uri
                .as_deref()
                .ok_or_else(|| ApiError::BadRequest("缺少 redirect_uri".to_string()))?;

            let code_id = security::sha256_hex(code);
            let codes: Collection<OAuthCode> = state.db.collection("oauth_codes");
            let record = codes
                .find_one(doc! { "_id": &code_id })
                .await?
                .ok_or_else(|| ApiError::BadRequest("授权码无效".to_string()))?;
            if record.used || record.expires_at <= now_ms() {
                return Err(ApiError::BadRequest("授权码已过期或已使用".to_string()));
            }
            if record.client_id != input.client_id || record.redirect_uri != redirect_uri {
                return Err(ApiError::BadRequest(
                    "授权码与客户端或回调地址不匹配".to_string(),
                ));
            }
            if is_public(&client) && record.code_challenge.is_empty() {
                return Err(ApiError::BadRequest("缺少 PKCE 参数".to_string()));
            }
            if !record.code_challenge.is_empty() {
                let verifier = input
                    .code_verifier
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| ApiError::BadRequest("缺少 code_verifier".to_string()))?;
                if !security::constant_time_eq(
                    &security::pkce_challenge(verifier),
                    &record.code_challenge,
                ) {
                    return Err(ApiError::BadRequest("code_verifier 校验失败".to_string()));
                }
            }

            let consumed = codes
                .delete_one(doc! { "_id": &code_id, "used": false })
                .await?;
            if consumed.deleted_count == 0 {
                return Err(ApiError::BadRequest("授权码已使用".to_string()));
            }

            let session = match session::active_session(&state.db, &record.session_id).await? {
                Some(session) => session::SessionView {
                    id: session.id,
                    expires_at: session.expires_at,
                },
                None => {
                    oauth_audit(
                        &state,
                        &headers,
                        "oauth.token.denied",
                        "denied",
                        None,
                        Some(record.user_id.clone()),
                        Some(client.id.clone()),
                        Some(json!({ "reason": "session_invalid" })),
                    )
                    .await;
                    return Err(ApiError::Unauthorized);
                }
            };

            let users: Collection<User> = state.db.collection("users");
            let Some(user) = users.find_one(doc! { "_id": &record.user_id }).await? else {
                return Err(ApiError::BadRequest("账号不存在".to_string()));
            };
            if user.disabled {
                oauth_audit(
                    &state,
                    &headers,
                    "oauth.token.denied",
                    "denied",
                    Some(&user),
                    None,
                    Some(client.id.clone()),
                    Some(json!({ "reason": "user_disabled" })),
                )
                .await;
                return Err(ApiError::AccessDenied);
            }
            if !access::has_grant(&state.db, &user.id, &client.id).await? {
                oauth_audit(
                    &state,
                    &headers,
                    "oauth.token.denied",
                    "denied",
                    Some(&user),
                    None,
                    Some(client.id.clone()),
                    Some(json!({ "reason": "no_grant" })),
                )
                .await;
                return Err(ApiError::AccessDenied);
            }

            let response = build_token_response(
                &state,
                &client,
                &user,
                &session,
                &Uuid::new_v4().to_string(),
            )
            .await?;
            oauth_audit(
                &state,
                &headers,
                "oauth.token.issued",
                "success",
                Some(&user),
                None,
                Some(client.id.clone()),
                None,
            )
            .await;
            Ok(Json(response))
        }
        "refresh_token" => {
            let raw = input
                .refresh_token
                .as_deref()
                .filter(|value| !value.is_empty())
                .ok_or_else(|| ApiError::BadRequest("缺少 refresh_token".to_string()))?;
            let token_id = security::sha256_hex(raw);
            let tokens: Collection<RefreshToken> = state.db.collection("refresh_tokens");
            let Some(record) = tokens.find_one(doc! { "_id": &token_id }).await? else {
                return Err(ApiError::BadRequest("refresh_token 无效".to_string()));
            };
            if record.used_at.is_some() {
                let _ = tokens
                    .update_many(
                        doc! { "family_id": &record.family_id },
                        doc! { "$set": { "revoked": true, "revoked_reason": "reuse" } },
                    )
                    .await;
                oauth_audit(
                    &state,
                    &headers,
                    "oauth.token.refresh_reuse",
                    "denied",
                    None,
                    Some(record.user_id.clone()),
                    Some(client.id.clone()),
                    Some(json!({ "family_id": record.family_id })),
                )
                .await;
                return Err(ApiError::BadRequest("refresh_token 已失效".to_string()));
            }
            if record.revoked || record.expires_at <= now_ms() || record.client_id != client.id {
                return Err(ApiError::BadRequest("refresh_token 已失效".to_string()));
            }

            let Some(session) = session::active_session(&state.db, &record.session_id).await? else {
                let _ = tokens
                    .update_one(
                        doc! { "_id": &record.id },
                        doc! { "$set": { "revoked": true, "revoked_reason": "session_invalid" } },
                    )
                    .await;
                oauth_audit(
                    &state,
                    &headers,
                    "oauth.token.denied",
                    "denied",
                    None,
                    Some(record.user_id.clone()),
                    Some(client.id.clone()),
                    Some(json!({ "reason": "session_invalid" })),
                )
                .await;
                return Err(ApiError::Unauthorized);
            };
            let users: Collection<User> = state.db.collection("users");
            let Some(user) = users.find_one(doc! { "_id": &record.user_id }).await? else {
                return Err(ApiError::BadRequest("账号不存在".to_string()));
            };
            if user.disabled {
                let _ = tokens
                    .update_many(
                        doc! { "family_id": &record.family_id },
                        doc! { "$set": { "revoked": true, "revoked_reason": "user_disabled" } },
                    )
                    .await;
                return Err(ApiError::AccessDenied);
            }
            if !access::has_grant(&state.db, &user.id, &client.id).await? {
                let _ = tokens
                    .update_many(
                        doc! { "family_id": &record.family_id },
                        doc! { "$set": { "revoked": true, "revoked_reason": "no_grant" } },
                    )
                    .await;
                oauth_audit(
                    &state,
                    &headers,
                    "oauth.token.denied",
                    "denied",
                    Some(&user),
                    None,
                    Some(client.id.clone()),
                    Some(json!({ "reason": "no_grant" })),
                )
                .await;
                return Err(ApiError::AccessDenied);
            }

            let consumed = tokens
                .update_one(
                    doc! {
                        "_id": &record.id,
                        "revoked": false,
                        "used_at": Bson::Null,
                    },
                    doc! { "$set": { "used_at": now_ms() } },
                )
                .await?;
            if consumed.matched_count == 0 {
                let _ = tokens
                    .update_many(
                        doc! { "family_id": &record.family_id },
                        doc! { "$set": { "revoked": true, "revoked_reason": "reuse" } },
                    )
                    .await;
                oauth_audit(
                    &state,
                    &headers,
                    "oauth.token.refresh_reuse",
                    "denied",
                    Some(&user),
                    None,
                    Some(client.id.clone()),
                    Some(json!({ "family_id": record.family_id })),
                )
                .await;
                return Err(ApiError::BadRequest("refresh_token 已失效".to_string()));
            }

            let view = session::SessionView {
                id: session.id,
                expires_at: session.expires_at,
            };
            let response =
                build_token_response(&state, &client, &user, &view, &record.family_id).await?;
            oauth_audit(
                &state,
                &headers,
                "oauth.token.refreshed",
                "success",
                Some(&user),
                None,
                Some(client.id.clone()),
                None,
            )
            .await;
            Ok(Json(response))
        }
        _ => Err(ApiError::BadRequest(
            "仅支持 grant_type=authorization_code 或 refresh_token".to_string(),
        )),
    }
}

/// GET /oauth/userinfo：Bearer access token 换取用户信息，实时校验会话、用户、应用与授权。
pub async fn userinfo(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<UserView>, ApiError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(ApiError::Unauthorized)?;
    let claims = security::verify_access_token(&state.cfg.jwt_secret, token)
        .ok_or(ApiError::Unauthorized)?;
    let reason = live_reason(&state, &claims.sub, &claims.aud, &claims.sid).await?;
    if reason != "ok" {
        oauth_audit(
            &state,
            &headers,
            "oauth.userinfo.denied",
            "denied",
            None,
            Some(claims.sub.clone()),
            Some(claims.aud.clone()),
            Some(json!({ "reason": reason })),
        )
        .await;
        return Err(match reason {
            "session_invalid" | "user_not_found" | "app_not_found" => ApiError::Unauthorized,
            _ => ApiError::AccessDenied,
        });
    }
    let users: Collection<User> = state.db.collection("users");
    let user = users
        .find_one(doc! { "_id": &claims.sub })
        .await?
        .ok_or(ApiError::Unauthorized)?;
    Ok(Json(UserView::from(&user)))
}

/// GET /oauth/logout：清除门户会话与刷新令牌，并按注册信息回跳接入方。
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<LogoutQuery>,
) -> Response {
    let _ = &headers;
    if let Some(token) = read_cookie(&headers, SESSION_COOKIE) {
        if let Ok(Some(user)) = session::session_user(&state.db, &token).await {
            session::destroy_session(&state.db, &token).await;
            session::destroy_refresh_tokens_for_user(&state.db, &user.id).await;
            oauth_audit(
                &state,
                &headers,
                "oauth.logout",
                "success",
                Some(&user),
                None,
                params.client_id.clone(),
                None,
            )
            .await;
        } else {
            session::destroy_session(&state.db, &token).await;
        }
    }

    let mut target = state.cfg.public_base_url.clone();
    if let (Some(client_id), Some(post_logout)) = (params.client_id, params.post_logout_redirect_uri) {
        if let Ok(Some(client)) = load_client(&state, &client_id).await {
            let allowed = client
                .redirect_uris
                .iter()
                .any(|uri| same_origin(uri, &post_logout));
            if allowed {
                target = post_logout;
            }
        }
    }

    (
        [(header::SET_COOKIE, session::clear_cookie())],
        Redirect::to(&target),
    )
        .into_response()
}

/// POST /oauth/access/check：客户端凭证 + user_id，判断用户当前能否访问该客户端。
pub async fn access_check(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ClientCheckInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let ip = request_ip(&headers, state.cfg.trust_proxy).unwrap_or_else(|| "unknown".to_string());
    if !state.limiter.check(
        &format!("access_check:{}:{ip}", input.client_id),
        state.cfg.rate_limit_token_per_minute,
        60,
    ) {
        return Err(ApiError::TooManyRequests(
            "请求过于频繁，请稍后再试".to_string(),
        ));
    }
    let client = load_client(&state, &input.client_id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    if is_public(&client) {
        return Err(ApiError::Unauthorized);
    }
    verify_client_credentials(&client, input.client_secret.as_deref())?;
    let user_id = input
        .user_id
        .as_deref()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ApiError::BadRequest("缺少 user_id".to_string()))?;
    let reason = access_reason_without_session(&state, user_id, &client.id).await?;
    let allowed = reason == "ok";
    if !allowed {
        oauth_audit(
            &state,
            &headers,
            "oauth.access_check.denied",
            "denied",
            None,
            Some(user_id.to_string()),
            Some(client.id.clone()),
            Some(json!({ "reason": reason })),
        )
        .await;
    }
    Ok(Json(json!({
        "allowed": allowed,
        "reason": reason,
    })))
}

/// POST /oauth/introspect：客户端凭证 + token，返回令牌有效性与当前应用授权状态。
pub async fn introspect(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ClientCheckInput>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let client = load_client(&state, &input.client_id)
        .await?
        .ok_or(ApiError::Unauthorized)?;
    if is_public(&client) {
        return Err(ApiError::Unauthorized);
    }
    verify_client_credentials(&client, input.client_secret.as_deref())?;
    let Some(token) = input.token.as_deref().filter(|value| !value.is_empty()) else {
        return Ok(Json(json!({ "active": false, "can_access": false })));
    };
    let Some(claims) = security::verify_access_token(&state.cfg.jwt_secret, token) else {
        return Ok(Json(json!({ "active": false, "can_access": false })));
    };
    if claims.aud != client.id {
        return Ok(Json(json!({ "active": false, "can_access": false })));
    }
    let reason = live_reason(&state, &claims.sub, &claims.aud, &claims.sid).await?;
    if reason != "ok" {
        return Ok(Json(json!({
            "active": false,
            "can_access": false,
            "reason": reason,
        })));
    }
    let users: Collection<User> = state.db.collection("users");
    let Some(user) = users.find_one(doc! { "_id": &claims.sub }).await? else {
        return Ok(Json(json!({ "active": false, "can_access": false })));
    };
    Ok(Json(json!({
        "active": true,
        "can_access": true,
        "sub": user.id,
        "username": user.username,
        "email": user.email.clone().unwrap_or_default(),
        "name": user.name,
        "client_id": client.id,
        "sid": claims.sid,
        "exp": claims.exp,
    })))
}

use crate::error::ApiError;
use crate::models::{
    now_ms, AuthorizeQuery, LogoutQuery, OAuthClient, OAuthCode, TokenInput, TokenResponse, User,
    UserView,
};
use crate::security;
use crate::session::{self, read_cookie, SESSION_COOKIE};
use crate::state::AppState;
use axum::extract::{OriginalUri, Query, State};
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;
use mongodb::bson::doc;
use mongodb::Collection;
use url::Url;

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

/// GET /oauth/authorize：校验接入方后，未登录跳转门户登录，已登录直接下发授权码。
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

    let session_token = read_cookie(&headers, SESSION_COOKIE);
    let user = match session_token {
        Some(token) => session::session_user(&state.db, &token).await?,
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

    let code = security::random_token(32);
    let record = OAuthCode {
        id: security::sha256_hex(&code),
        client_id,
        user_id: user.id,
        redirect_uri: redirect_uri.clone(),
        code_challenge,
        expires_at: now_ms() + CODE_TTL_MS,
        used: false,
    };
    let codes: Collection<OAuthCode> = state.db.collection("oauth_codes");
    codes.insert_one(&record).await?;

    let mut target = Url::parse(&redirect_uri).map_err(ApiError::internal)?;
    {
        let mut pairs = target.query_pairs_mut();
        pairs.append_pair("code", &code);
        if let Some(state) = params.state.as_deref() {
            if !state.is_empty() {
                pairs.append_pair("state", state);
            }
        }
    }
    Ok(Redirect::to(target.as_str()).into_response())
}

/// POST /oauth/token：授权码 + PKCE 校验，签发接入方可用的 access token。
pub async fn token(
    State(state): State<AppState>,
    Json(input): Json<TokenInput>,
) -> Result<Json<TokenResponse>, ApiError> {
    if input.grant_type != "authorization_code" {
        return Err(ApiError::BadRequest(
            "仅支持 grant_type=authorization_code".to_string(),
        ));
    }

    let client = load_client(&state, &input.client_id)
        .await?
        .ok_or_else(|| ApiError::BadRequest("未知的 client_id".to_string()))?;

    let client_secret = input
        .client_secret
        .ok_or_else(|| ApiError::BadRequest("缺少 client_secret".to_string()))?;
    if !security::constant_time_eq(
        &security::sha256_hex(&client_secret),
        &client.secret_hash,
    ) {
        return Err(ApiError::Unauthorized);
    }

    let code_id = security::sha256_hex(&input.code);
    let codes: Collection<OAuthCode> = state.db.collection("oauth_codes");
    let record = codes
        .find_one(doc! { "_id": &code_id })
        .await?
        .ok_or_else(|| ApiError::BadRequest("授权码无效".to_string()))?;

    if record.used || record.expires_at <= now_ms() {
        return Err(ApiError::BadRequest("授权码已过期或已使用".to_string()));
    }
    if record.client_id != input.client_id || record.redirect_uri != input.redirect_uri {
        return Err(ApiError::BadRequest(
            "授权码与客户端或回调地址不匹配".to_string(),
        ));
    }
    if !record.code_challenge.is_empty() {
        let verifier = input
            .code_verifier
            .ok_or_else(|| ApiError::BadRequest("缺少 code_verifier".to_string()))?;
        if !security::constant_time_eq(&security::pkce_challenge(&verifier), &record.code_challenge)
        {
            return Err(ApiError::BadRequest("code_verifier 校验失败".to_string()));
        }
    }

    let consumed = codes
        .delete_one(doc! { "_id": &code_id, "used": false })
        .await?;
    if consumed.deleted_count == 0 {
        return Err(ApiError::BadRequest("授权码已使用".to_string()));
    }

    let users: Collection<User> = state.db.collection("users");
    let user = users
        .find_one(doc! { "_id": &record.user_id })
        .await?
        .ok_or_else(|| ApiError::BadRequest("账号不存在".to_string()))?;

    let access_token = security::issue_access_token(&state.cfg.jwt_secret, &client.id, &user)
        .map_err(ApiError::internal)?;
    Ok(Json(TokenResponse {
        access_token,
        token_type: "Bearer".to_string(),
        expires_in: security::ACCESS_TOKEN_TTL_SECONDS,
        user: UserView::from(&user),
    }))
}

/// GET /oauth/userinfo：Bearer access token 换取用户信息。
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
    Ok(Json(UserView {
        sub: claims.sub,
        username: claims.username,
        email: claims.email,
        name: claims.name,
    }))
}

/// GET /oauth/logout：清除门户会话，并按注册信息回跳接入方。
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<LogoutQuery>,
) -> Response {
    if let Some(token) = read_cookie(&headers, SESSION_COOKIE) {
        session::destroy_session(&state.db, &token).await;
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

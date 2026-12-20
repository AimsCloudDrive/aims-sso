mod config;
mod error;
mod mailer;
mod models;
mod routes;
mod security;
mod session;
mod state;

use crate::config::Config;
use crate::mailer::Mailer;
use crate::models::{now_ms, OAuthClient, User};
use crate::state::AppState;
use axum::routing::{get, post};
use axum::{Json, Router};
use mongodb::bson::doc;
use mongodb::options::IndexOptions;
use mongodb::{Collection, Database, IndexModel};
use std::sync::Arc;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "aims_sso_server=info,tower_http=info".into()),
        )
        .init();

    let cfg = Config::from_env()?;
    let client = mongodb::Client::with_uri_str(&cfg.mongodb_uri).await?;
    let db = client.database(&cfg.mongodb_db);
    ensure_indexes(&db).await?;
    seed_client(&cfg, &db).await?;

    let mailer = Arc::new(Mailer::new(&cfg)?);
    let state = AppState {
        db,
        cfg: Arc::new(cfg),
        mailer,
    };
    let app = build_router(state.clone());
    let listener = tokio::net::TcpListener::bind(&state.cfg.bind_addr).await?;
    tracing::info!(addr = %state.cfg.bind_addr, "统一登录门户已启动");
    axum::serve(listener, app).await?;
    Ok(())
}

fn build_router(state: AppState) -> Router {
    let api = Router::new()
        .route("/health", get(health))
        .route("/auth/register", post(routes::auth::register))
        .route("/auth/login", post(routes::auth::login))
        .route("/auth/logout", post(routes::auth::logout))
        .route("/auth/me", get(routes::auth::me))
        .route("/auth/password/forgot", post(routes::auth::forgot_password))
        .route("/auth/password/verify", post(routes::auth::verify_reset_code))
        .route("/auth/password/reset", post(routes::auth::reset_password))
        .route("/auth/password/change", post(routes::auth::change_password))
        .route("/apps", get(routes::apps::list));

    let static_dir = state.cfg.static_dir.clone();
    let index_file = format!("{static_dir}/index.html");

    Router::new()
        .nest("/api", api)
        .route("/oauth/authorize", get(routes::oauth::authorize))
        .route("/oauth/token", post(routes::oauth::token))
        .route("/oauth/userinfo", get(routes::oauth::userinfo))
        .route("/oauth/logout", get(routes::oauth::logout))
        .fallback_service(ServeDir::new(static_dir).fallback(ServeFile::new(index_file)))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true }))
}

async fn ensure_indexes(db: &Database) -> anyhow::Result<()> {
    db.collection::<User>("users")
        .create_index(
            IndexModel::builder()
                .keys(doc! { "email": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;

    db.collection::<User>("users")
        .create_index(
            IndexModel::builder()
                .keys(doc! { "username": 1 })
                .options(IndexOptions::builder().unique(true).sparse(true).build())
                .build(),
        )
        .await?;

    db.collection::<crate::models::Session>("sessions")
        .create_index(IndexModel::builder().keys(doc! { "expires_at": 1 }).build())
        .await?;

    db.collection::<crate::models::OAuthCode>("oauth_codes")
        .create_index(IndexModel::builder().keys(doc! { "expires_at": 1 }).build())
        .await?;

    db.collection::<crate::models::PasswordResetToken>("password_reset_tokens")
        .create_index(IndexModel::builder().keys(doc! { "expires_at": 1 }).build())
        .await?;

    Ok(())
}

/// 将配置中的接入方写入数据库，便于单机启动即可完成对接。
async fn seed_client(cfg: &Config, db: &Database) -> anyhow::Result<()> {
    if cfg.seed_client_id.is_empty() || cfg.seed_client_secret.is_empty() {
        return Ok(());
    }
    let clients: Collection<OAuthClient> = db.collection("clients");
    let secret_hash = security::sha256_hex(&cfg.seed_client_secret);
    let existing = clients
        .find_one(doc! { "_id": &cfg.seed_client_id })
        .await?;

    match existing {
        None => {
            let client = OAuthClient {
                id: cfg.seed_client_id.clone(),
                name: cfg.seed_client_id.clone(),
                secret_hash,
                redirect_uris: cfg.seed_redirect_uris.clone(),
                home_url: cfg.seed_client_home_url.clone(),
                created_at: now_ms(),
            };
            clients.insert_one(&client).await?;
            tracing::info!(client_id = %cfg.seed_client_id, "已写入接入方");
        }
        Some(_) => {
            let mut set = doc! {
                "secret_hash": secret_hash,
                "redirect_uris": &cfg.seed_redirect_uris,
            };
            if let Some(home_url) = &cfg.seed_client_home_url {
                set.insert("home_url", home_url.clone());
            }
            clients
                .update_one(doc! { "_id": &cfg.seed_client_id }, doc! { "$set": set })
                .await?;
            tracing::info!(client_id = %cfg.seed_client_id, "已更新接入方配置");
        }
    }
    Ok(())
}

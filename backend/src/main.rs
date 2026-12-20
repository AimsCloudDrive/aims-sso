mod access;
mod admin_cli;
mod audit;
mod config;
mod error;
mod mailer;
mod models;
mod ratelimit;
mod routes;
mod security;
mod session;
mod setup;
mod state;

use crate::config::Config;
use crate::mailer::Mailer;
use crate::ratelimit::RateLimiter;
use crate::state::AppState;
use axum::http::{header, HeaderName, HeaderValue, Method};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use std::sync::Arc;
use std::time::Duration;
use tower_http::cors::CorsLayer;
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

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|value| value.as_str()) == Some("admin") {
        return admin_cli::run(&args[1..]).await;
    }

    let cfg = Config::from_env()?;
    let client = mongodb::Client::with_uri_str(&cfg.mongodb_uri).await?;
    let db = client.database(&cfg.mongodb_db);
    setup::ensure_indexes(&db, cfg.audit_retention_days).await?;
    setup::run_migrations(&db).await?;
    setup::ensure_system_client(&db, &cfg.patrol_base_url).await?;
    setup::ensure_llm_console_client(
        &db,
        &cfg.llm_console_base_url,
        &cfg.llm_console_client_secret,
    )
    .await?;
    setup::seed_client(&cfg, &db).await?;

    let mailer = Arc::new(Mailer::new(&cfg)?);
    let password_cipher = Arc::new(
        tokio::task::spawn_blocking(security::PasswordCipher::generate).await??,
    );
    let state = AppState {
        db,
        cfg: Arc::new(cfg),
        mailer,
        limiter: Arc::new(RateLimiter::new()),
        password_cipher,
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
        .route("/auth/password/public-key", get(routes::auth::password_public_key))
        .route("/auth/password/forgot", post(routes::auth::forgot_password))
        .route("/auth/password/reset", post(routes::auth::reset_password))
        .route("/auth/password/change", post(routes::auth::change_password))
        .route("/auth/email/verify", post(routes::auth::verify_email))
        .route("/auth/email/resend", post(routes::auth::resend_email))
        .route("/apps", get(routes::apps::list))
        .route("/apps/available", get(routes::apps::available))
        .route(
            "/apps/access-requests",
            get(routes::apps::my_access_requests),
        )
        .route(
            "/apps/access-requests/:id",
            delete(routes::apps::cancel_access_request),
        )
        .route(
            "/apps/:id/access-requests",
            post(routes::apps::create_access_request),
        )
        .route("/audit/events", post(routes::audit::ingest));

    let patrol = Router::new()
        .route("/api/patrol/overview", get(routes::patrol::overview))
        .route(
            "/api/patrol/settings",
            get(routes::patrol::get_settings).patch(routes::patrol::update_settings),
        )
        .route("/api/patrol/step-up", post(routes::patrol::step_up))
        .route("/api/patrol/users", get(routes::patrol::list_users))
        .route(
            "/api/patrol/users/:id",
            get(routes::patrol::get_user)
                .patch(routes::patrol::update_user)
                .delete(routes::patrol::delete_user),
        )
        .route(
            "/api/patrol/users/:id/logout",
            post(routes::patrol::force_logout_user),
        )
        .route(
            "/api/patrol/users/:id/password-reset",
            post(routes::patrol::password_reset_user),
        )
        .route(
            "/api/patrol/users/:id/apps",
            get(routes::patrol::get_user_apps).put(routes::patrol::update_user_apps),
        )
        .route(
            "/api/patrol/users/:id/sessions",
            get(routes::patrol::list_user_sessions),
        )
        .route(
            "/api/patrol/sessions/:session_id",
            delete(routes::patrol::revoke_session),
        )
        .route(
            "/api/patrol/apps",
            get(routes::patrol::list_apps).post(routes::patrol::create_app),
        )
        .route(
            "/api/patrol/apps/:id",
            patch(routes::patrol::update_app).delete(routes::patrol::delete_app),
        )
        .route(
            "/api/patrol/apps/:id/rotate-secret",
            post(routes::patrol::rotate_secret),
        )
        .route(
            "/api/patrol/apps/:id/grants/bulk",
            post(routes::patrol::bulk_grants),
        )
        .route(
            "/api/patrol/access-requests",
            get(routes::patrol::list_access_requests),
        )
        .route(
            "/api/patrol/access-requests/:id/approve",
            post(routes::patrol::approve_access_request),
        )
        .route(
            "/api/patrol/access-requests/:id/reject",
            post(routes::patrol::reject_access_request),
        )
        .route(
            "/api/patrol/audit-logs",
            get(routes::patrol::list_audit_logs),
        )
        .route(
            "/api/patrol/audit-logs/export",
            get(routes::patrol::export_audit_logs),
        )
        .route(
            "/api/patrol/audit-logs/:id",
            get(routes::patrol::get_audit_log),
        )
        .layer(cors_layer(&state));

    let oauth_token = Router::new()
        .route("/oauth/token", post(routes::oauth::token))
        .layer(cors_layer(&state));

    let static_dir = state.cfg.static_dir.clone();
    let index_file = format!("{static_dir}/index.html");

    Router::new()
        .nest("/api", api)
        .merge(patrol)
        .merge(oauth_token)
        .route("/oauth/authorize", get(routes::oauth::authorize))
        .route("/oauth/userinfo", get(routes::oauth::userinfo))
        .route("/oauth/logout", get(routes::oauth::logout))
        .route("/oauth/access/check", post(routes::oauth::access_check))
        .route("/oauth/introspect", post(routes::oauth::introspect))
        .fallback_service(ServeDir::new(static_dir).fallback(ServeFile::new(index_file)))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

fn cors_layer(state: &AppState) -> CorsLayer {
    let origin = HeaderValue::from_str(&state.cfg.patrol_origin)
        .unwrap_or_else(|_| HeaderValue::from_static("http://localhost:5174"));
    CorsLayer::new()
        .allow_origin(origin)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            HeaderName::from_static("x-step-up-token"),
        ])
        .max_age(Duration::from_secs(600))
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true }))
}

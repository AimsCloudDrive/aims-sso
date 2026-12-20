use crate::access::{self, ADMIN_USERNAME, LLM_CONSOLE_CLIENT_ID, PATROL_CLIENT_ID};
use crate::config::Config;
use crate::models::{
    now_ms, AppGrant, AuditLog, OAuthClient, RefreshToken, Settings, User,
};
use crate::security;
use futures::TryStreamExt;
use mongodb::bson::doc;
use mongodb::options::IndexOptions;
use mongodb::{Collection, Database, IndexModel};
use std::time::Duration;

pub async fn ensure_indexes(db: &Database, audit_retention_days: i64) -> anyhow::Result<()> {
    let users: Collection<User> = db.collection("users");
    let _ = users.drop_index("email_1").await;
    users
        .create_index(
            IndexModel::builder()
                .keys(doc! { "email": 1 })
                .options(
                    IndexOptions::builder()
                        .name("email_unique_partial".to_string())
                        .unique(true)
                        .partial_filter_expression(doc! { "email": { "$type": "string" } })
                        .build(),
                )
                .build(),
        )
        .await?;
    users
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
    db.collection::<crate::models::Session>("sessions")
        .create_index(IndexModel::builder().keys(doc! { "user_id": 1 }).build())
        .await?;

    let codes: Collection<crate::models::OAuthCode> = db.collection("oauth_codes");
    codes
        .create_index(IndexModel::builder().keys(doc! { "expires_at": 1 }).build())
        .await?;
    codes
        .create_index(IndexModel::builder().keys(doc! { "client_id": 1 }).build())
        .await?;
    codes
        .create_index(IndexModel::builder().keys(doc! { "session_id": 1 }).build())
        .await?;

    db.collection::<crate::models::PasswordResetToken>("password_reset_tokens")
        .create_index(IndexModel::builder().keys(doc! { "expires_at": 1 }).build())
        .await?;
    db.collection::<crate::models::EmailVerification>("email_verifications")
        .create_index(IndexModel::builder().keys(doc! { "expires_at": 1 }).build())
        .await?;

    let grants: Collection<AppGrant> = db.collection("app_grants");
    grants
        .create_index(
            IndexModel::builder()
                .keys(doc! { "user_id": 1, "app_id": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;
    grants
        .create_index(IndexModel::builder().keys(doc! { "app_id": 1 }).build())
        .await?;

    let refresh: Collection<RefreshToken> = db.collection("refresh_tokens");
    refresh
        .create_index(IndexModel::builder().keys(doc! { "session_id": 1 }).build())
        .await?;
    refresh
        .create_index(IndexModel::builder().keys(doc! { "user_id": 1 }).build())
        .await?;
    refresh
        .create_index(IndexModel::builder().keys(doc! { "family_id": 1 }).build())
        .await?;
    refresh
        .create_index(IndexModel::builder().keys(doc! { "expires_at": 1 }).build())
        .await?;

    let access_requests: Collection<crate::models::AccessRequest> =
        db.collection("access_requests");
    access_requests
        .create_index(
            IndexModel::builder()
                .keys(doc! { "user_id": 1, "app_id": 1, "status": 1 })
                .build(),
        )
        .await?;
    access_requests
        .create_index(IndexModel::builder().keys(doc! { "status": 1, "created_at": -1 }).build())
        .await?;

    let audit: Collection<AuditLog> = db.collection("audit_logs");
    audit
        .create_index(
            IndexModel::builder()
                .keys(doc! { "app_id": 1, "event_id": 1 })
                .options(IndexOptions::builder().unique(true).build())
                .build(),
        )
        .await?;
    if let Err(error) = audit
        .create_index(
            IndexModel::builder()
                .keys(doc! { "occurred_at": -1 })
                .options(
                    IndexOptions::builder()
                        .name("audit_occurred_at_ttl".to_string())
                        .expire_after(Duration::from_secs(
                            (audit_retention_days.max(1) as u64) * 86_400,
                        ))
                        .build(),
                )
                .build(),
        )
        .await
    {
        tracing::warn!(error = %error, "创建或更新审计日志 TTL 索引失败，已有索引可能使用了旧的保留天数");
    }
    audit
        .create_index(
            IndexModel::builder()
                .keys(doc! { "app_id": 1, "occurred_at": -1 })
                .build(),
        )
        .await?;
    audit
        .create_index(
            IndexModel::builder()
                .keys(doc! { "actor_id": 1, "occurred_at": -1 })
                .build(),
        )
        .await?;
    audit
        .create_index(
            IndexModel::builder()
                .keys(doc! { "action": 1, "occurred_at": -1 })
                .build(),
        )
        .await?;

    Ok(())
}

pub async fn run_migrations(db: &Database) -> anyhow::Result<()> {
    let migrations: Collection<mongodb::bson::Document> = db.collection("migrations");
    let version = "2026-12-portal-v3";
    if migrations.find_one(doc! { "_id": version }).await?.is_some() {
        return Ok(());
    }
    tracing::info!("开始执行门户迁移 {version}");
    let now = now_ms();

    let users: Collection<User> = db.collection("users");
    users
        .update_many(
            doc! { "disabled": { "$exists": false } },
            doc! { "$set": { "disabled": false } },
        )
        .await?;
    users
        .update_many(
            doc! { "email_verified": { "$exists": false } },
            doc! { "$set": { "email_verified": true } },
        )
        .await?;
    users
        .update_many(
            doc! { "updated_at": { "$exists": false } },
            doc! { "$set": { "updated_at": now } },
        )
        .await?;

    let clients: Collection<OAuthClient> = db.collection("clients");
    clients
        .update_many(
            doc! { "enabled": { "$exists": false } },
            doc! { "$set": { "enabled": true } },
        )
        .await?;
    clients
        .update_many(
            doc! { "default_accessible": { "$exists": false } },
            doc! { "$set": { "default_accessible": true } },
        )
        .await?;
    clients
        .update_many(
            doc! { "is_system": { "$exists": false } },
            doc! { "$set": { "is_system": false } },
        )
        .await?;
    clients
        .update_many(
            doc! { "client_type": { "$exists": false } },
            doc! { "$set": { "client_type": "confidential" } },
        )
        .await?;
    clients
        .update_many(
            doc! { "updated_at": { "$exists": false } },
            doc! { "$set": { "updated_at": now } },
        )
        .await?;

    // 为存量用户补齐存量非系统应用授权，保持升级前“登录后可见全部应用”的行为。
    let mut client_ids = Vec::new();
    let mut client_cursor = clients.find(doc! { "is_system": { "$ne": true } }).await?;
    while let Some(client) = client_cursor.try_next().await? {
        client_ids.push(client.id);
    }
    let mut user_cursor = users.find(doc! {}).await?;
    while let Some(user) = user_cursor.try_next().await? {
        for app_id in &client_ids {
            let _ = access::grant_app(db, &user.id, app_id, "default", None).await?;
        }
    }

    migrations
        .insert_one(doc! { "_id": version, "applied_at": now })
        .await?;
    tracing::info!("门户迁移 {version} 完成");
    Ok(())
}

/// 确保门户管理应用存在并保持系统应用配置；该应用默认不开放，仅由 CLI 授予 admin。
pub async fn ensure_system_client(db: &Database, base_url: &str) -> anyhow::Result<()> {
    let base = base_url.trim_end_matches('/');
    let redirect = format!("{base}/auth/callback");
    let now = now_ms();
    let clients: Collection<OAuthClient> = db.collection("clients");
    clients
        .update_one(
            doc! { "_id": PATROL_CLIENT_ID },
            doc! {
                "$set": {
                    "name": "门户管理",
                    "client_type": "public",
                    "redirect_uris": [redirect],
                    "home_url": base,
                    "enabled": true,
                    "default_accessible": false,
                    "is_system": true,
                    "updated_at": now,
                },
                "$unset": { "secret_hash": "" },
                "$setOnInsert": { "created_at": now },
            },
        )
        .upsert(true)
        .await?;
    Ok(())
}

/// 确保 LLM 推理服务管理平台作为受限系统应用存在：默认不可访问、仅授予 admin。
/// 仅在同时配置了 `LLM_CONSOLE_BASE_URL` 与 `LLM_CONSOLE_CLIENT_SECRET` 时启用。
pub async fn ensure_llm_console_client(
    db: &Database,
    base_url: &str,
    client_secret: &str,
) -> anyhow::Result<()> {
    let base = base_url.trim().trim_end_matches('/');
    let secret = client_secret.trim();
    if base.is_empty() || secret.is_empty() {
        return Ok(());
    }
    let redirect = format!("{base}/auth/callback");
    let now = now_ms();
    let clients: Collection<OAuthClient> = db.collection("clients");
    clients
        .update_one(
            doc! { "_id": LLM_CONSOLE_CLIENT_ID },
            doc! {
                "$set": {
                    "name": "LLM 推理服务管理平台",
                    "client_type": "confidential",
                    "secret_hash": security::sha256_hex(secret),
                    "redirect_uris": [redirect],
                    "home_url": base,
                    "enabled": true,
                    "default_accessible": false,
                    "is_system": true,
                    "updated_at": now,
                },
                "$setOnInsert": { "created_at": now },
            },
        )
        .upsert(true)
        .await?;

    // 系统应用保护：只保留 admin 的授权。
    let users: Collection<User> = db.collection("users");
    if let Some(admin) = users.find_one(doc! { "username": ADMIN_USERNAME }).await? {
        let grants: Collection<AppGrant> = db.collection("app_grants");
        grants
            .delete_many(doc! {
                "app_id": LLM_CONSOLE_CLIENT_ID,
                "user_id": { "$ne": &admin.id },
            })
            .await?;
        let _ = access::grant_app(db, &admin.id, LLM_CONSOLE_CLIENT_ID, "system", None).await?;
    }
    Ok(())
}

/// 将配置中的接入方写入数据库，便于单机启动即可完成对接。
/// 仅在不存在时创建，避免服务重启覆盖门户管理应用中对应用配置和密钥的修改。
pub async fn seed_client(cfg: &Config, db: &Database) -> anyhow::Result<()> {
    if cfg.seed_client_id.is_empty() || cfg.seed_client_secret.is_empty() {
        return Ok(());
    }
    let clients: Collection<OAuthClient> = db.collection("clients");
    if clients
        .find_one(doc! { "_id": &cfg.seed_client_id })
        .await?
        .is_some()
    {
        tracing::info!(client_id = %cfg.seed_client_id, "接入方已存在，跳过初始化覆盖");
        return Ok(());
    }
    let now = now_ms();
    let client = OAuthClient {
        id: cfg.seed_client_id.clone(),
        name: cfg.seed_client_id.clone(),
        secret_hash: Some(security::sha256_hex(&cfg.seed_client_secret)),
        redirect_uris: cfg.seed_redirect_uris.clone(),
        home_url: cfg.seed_client_home_url.clone(),
        created_at: now,
        enabled: true,
        default_accessible: true,
        is_system: false,
        client_type: "confidential".to_string(),
        updated_at: now,
    };
    clients.insert_one(&client).await?;
    tracing::info!(client_id = %cfg.seed_client_id, "已写入接入方");
    Ok(())
}

pub async fn registration_enabled(db: &Database) -> bool {
    let settings: Collection<Settings> = db.collection("settings");
    match settings.find_one(doc! { "_id": "portal" }).await {
        Ok(Some(settings)) => settings.registration_enabled,
        _ => true,
    }
}

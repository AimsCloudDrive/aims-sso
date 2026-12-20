use crate::access::{self, ADMIN_USERNAME, PATROL_CLIENT_ID};
use crate::audit::{self, AuditEntry, SOURCE_SSO};
use crate::config::CliConfig;
use crate::models::{now_ms, AppGrant, OAuthClient, User};
use crate::security;
use crate::setup;
use anyhow::{anyhow, bail, Result};
use futures::TryStreamExt;
use mongodb::bson::doc;
use mongodb::{Collection, Database};
use serde_json::json;

pub async fn run(args: &[String]) -> Result<()> {
    let Some(command) = args.first().map(|value| value.as_str()) else {
        bail!("用法: aims-sso-server admin <init|reset-password|reset-access|reset-all>");
    };
    let cli = CliConfig::from_env();
    let client = mongodb::Client::with_uri_str(&cli.mongodb_uri).await?;
    let db = client.database(&cli.mongodb_db);
    let retention = std::env::var("AUDIT_RETENTION_DAYS")
        .ok()
        .and_then(|value| value.trim().parse::<i64>().ok())
        .unwrap_or(180);
    setup::ensure_indexes(&db, retention).await?;
    setup::run_migrations(&db).await?;

    match command {
        "init" => admin_init(&db, &cli).await?,
        "reset-password" => admin_reset_password(&db).await?,
        "reset-access" => admin_reset_access(&db, &cli).await?,
        "reset-all" => admin_reset_all(&db, &cli).await?,
        other => bail!("未知的 admin 子命令: {other}"),
    }
    Ok(())
}

async fn find_admin(db: &Database) -> Result<Option<User>> {
    let users: Collection<User> = db.collection("users");
    Ok(users.find_one(doc! { "username": ADMIN_USERNAME }).await?)
}

async fn create_admin(db: &Database, password: &str) -> Result<User> {
    let password_hash = security::hash_password(password)?;
    let now = now_ms();
    let admin = User {
        id: uuid::Uuid::new_v4().to_string(),
        username: ADMIN_USERNAME.to_string(),
        email: None,
        name: ADMIN_USERNAME.to_string(),
        password_hash,
        created_at: now,
        disabled: false,
        email_verified: false,
        updated_at: now,
        last_login_at: None,
    };
    let users: Collection<User> = db.collection("users");
    users.insert_one(&admin).await?;
    Ok(admin)
}

async fn set_admin_password(db: &Database, user_id: &str, password: &str) -> Result<()> {
    let password_hash = security::hash_password(password)?;
    let users: Collection<User> = db.collection("users");
    users
        .update_one(
            doc! { "_id": user_id },
            doc! {
                "$set": {
                    "password_hash": password_hash,
                    "disabled": false,
                    "updated_at": now_ms(),
                },
                "$unset": { "email": "" }
            },
        )
        .await?;
    Ok(())
}

async fn revoke_admin_credentials(db: &Database, user_id: &str) -> Result<()> {
    let sessions: Collection<crate::models::Session> = db.collection("sessions");
    sessions.delete_many(doc! { "user_id": user_id }).await?;
    let refresh: Collection<crate::models::RefreshToken> = db.collection("refresh_tokens");
    refresh.delete_many(doc! { "user_id": user_id }).await?;
    let codes: Collection<crate::models::OAuthCode> = db.collection("oauth_codes");
    codes.delete_many(doc! { "user_id": user_id }).await?;
    let resets: Collection<crate::models::PasswordReset> = db.collection("password_resets");
    resets.delete_many(doc! { "user_id": user_id }).await?;
    let reset_tokens: Collection<crate::models::PasswordResetToken> =
        db.collection("password_reset_tokens");
    reset_tokens.delete_many(doc! { "user_id": user_id }).await?;
    Ok(())
}

async fn reset_admin_grants(db: &Database, admin_id: &str) -> Result<usize> {
    let grants: Collection<AppGrant> = db.collection("app_grants");
    grants.delete_many(doc! { "user_id": admin_id }).await?;
    let clients: Collection<OAuthClient> = db.collection("clients");
    let mut cursor = clients.find(doc! {}).await?;
    let mut count = 0;
    while let Some(client) = cursor.try_next().await? {
        if access::grant_app(db, admin_id, &client.id, "cli", None).await? {
            count += 1;
        }
    }
    if !clients
        .find_one(doc! { "_id": PATROL_CLIENT_ID })
        .await?
        .is_some()
    {
        bail!("门户管理应用初始化失败");
    }
    Ok(count)
}

async fn audit_cli(db: &Database, action: &str, admin_id: &str, detail: serde_json::Value) {
    let entry = AuditEntry::new(SOURCE_SSO, "cli", action, "success")
        .actor(None, Some("cli".to_string()))
        .target("user", admin_id.to_string())
        .detail(detail);
    audit::record_best_effort(db, entry).await;
}

fn print_password(command: &str, password: &str) {
    println!("============================================================");
    println!("admin 账户命令: {command}");
    println!("新的随机密码（仅显示一次，请立即保存）:");
    println!("{password}");
    println!("============================================================");
}

async fn admin_init(db: &Database, cli: &CliConfig) -> Result<()> {
    setup::ensure_system_client(db, &cli.patrol_base_url).await?;
    setup::ensure_llm_console_client(
        db,
        &cli.llm_console_base_url,
        &cli.llm_console_client_secret,
    )
    .await?;
    let mut created = false;
    let mut new_password = None;
    let admin = match find_admin(db).await? {
        Some(admin) => {
            let users: Collection<User> = db.collection("users");
            users
                .update_one(
                    doc! { "_id": &admin.id },
                    doc! {
                        "$set": { "disabled": false, "updated_at": now_ms() },
                        "$unset": { "email": "" }
                    },
                )
                .await?;
            admin
        }
        None => {
            let password = security::random_password();
            let admin = create_admin(db, &password).await?;
            created = true;
            new_password = Some(password);
            admin
        }
    };
    let count = reset_admin_grants(db, &admin.id).await?;
    audit_cli(
        db,
        "cli.admin.init",
        &admin.id,
        json!({ "created": created, "granted_apps": count }),
    )
    .await;
    println!("admin 初始化完成，已授予 {count} 个应用（含门户管理应用）。");
    if let Some(password) = new_password {
        print_password("admin init", &password);
    } else {
        println!("admin 用户已存在，密码保持不变；如需重置请执行 admin reset-password 或 admin reset-all。");
    }
    Ok(())
}

async fn admin_reset_password(db: &Database) -> Result<()> {
    let admin = find_admin(db)
        .await?
        .ok_or_else(|| anyhow!("admin 用户不存在，请先执行 admin init 或 admin reset-all"))?;
    let password = security::random_password();
    set_admin_password(db, &admin.id, &password).await?;
    revoke_admin_credentials(db, &admin.id).await?;
    audit_cli(db, "cli.admin.reset_password", &admin.id, json!({})).await;
    print_password("admin reset-password", &password);
    Ok(())
}

async fn admin_reset_access(db: &Database, cli: &CliConfig) -> Result<()> {
    let admin = find_admin(db)
        .await?
        .ok_or_else(|| anyhow!("admin 用户不存在，请先执行 admin init 或 admin reset-all"))?;
    let users: Collection<User> = db.collection("users");
    users
        .update_one(
            doc! { "_id": &admin.id },
            doc! {
                "$set": { "disabled": false, "updated_at": now_ms() },
                "$unset": { "email": "" }
            },
        )
        .await?;
    setup::ensure_system_client(db, &cli.patrol_base_url).await?;
    setup::ensure_llm_console_client(
        db,
        &cli.llm_console_base_url,
        &cli.llm_console_client_secret,
    )
    .await?;
    let count = reset_admin_grants(db, &admin.id).await?;
    audit_cli(
        db,
        "cli.admin.reset_access",
        &admin.id,
        json!({ "granted_apps": count }),
    )
    .await;
    println!("admin 应用授权已重置，共授予 {count} 个应用（含门户管理应用）。");
    Ok(())
}

async fn admin_reset_all(db: &Database, cli: &CliConfig) -> Result<()> {
    setup::ensure_system_client(db, &cli.patrol_base_url).await?;
    setup::ensure_llm_console_client(
        db,
        &cli.llm_console_base_url,
        &cli.llm_console_client_secret,
    )
    .await?;
    let password = security::random_password();
    let admin = match find_admin(db).await? {
        Some(admin) => {
            set_admin_password(db, &admin.id, &password).await?;
            admin
        }
        None => create_admin(db, &password).await?,
    };
    let users: Collection<User> = db.collection("users");
    users
        .update_one(
            doc! { "_id": &admin.id },
            doc! {
                "$set": {
                    "username": ADMIN_USERNAME,
                    "name": ADMIN_USERNAME,
                    "disabled": false,
                    "updated_at": now_ms(),
                },
                "$unset": { "email": "" }
            },
        )
        .await?;
    revoke_admin_credentials(db, &admin.id).await?;
    let count = reset_admin_grants(db, &admin.id).await?;
    audit_cli(
        db,
        "cli.admin.reset_all",
        &admin.id,
        json!({ "granted_apps": count }),
    )
    .await;
    println!("admin 账户已全部重置：密码、会话、令牌、全部应用授权（含门户管理应用）。");
    print_password("admin reset-all", &password);
    Ok(())
}

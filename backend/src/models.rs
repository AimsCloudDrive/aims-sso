use serde::{Deserialize, Serialize};

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn default_true() -> bool {
    true
}

fn default_client_type() -> String {
    "confidential".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    #[serde(rename = "_id")]
    pub id: String,
    #[serde(default)]
    pub username: String,
    /// admin 用户没有邮箱；存量普通用户保留邮箱。
    #[serde(default)]
    pub email: Option<String>,
    pub name: String,
    pub password_hash: String,
    pub created_at: i64,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub email_verified: bool,
    #[serde(default)]
    pub updated_at: i64,
    #[serde(default)]
    pub last_login_at: Option<i64>,
}

/// _id 为 sha256(会话 token) 的十六进制串，数据库不保存明文 token。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    #[serde(rename = "_id")]
    pub id: String,
    pub user_id: String,
    pub created_at: i64,
    pub expires_at: i64,
    #[serde(default)]
    pub last_seen_at: i64,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

/// 忘记密码邮箱验证码，_id 为规范化后的邮箱。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordReset {
    #[serde(rename = "_id")]
    pub id: String,
    pub user_id: String,
    pub code_hash: String,
    pub expires_at: i64,
    pub attempts: i32,
    pub last_sent_at: i64,
}

/// 验证码通过后签发的一次性重置凭证，_id 为 sha256(token)。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordResetToken {
    #[serde(rename = "_id")]
    pub id: String,
    pub user_id: String,
    pub email: String,
    pub expires_at: i64,
    pub used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailVerification {
    #[serde(rename = "_id")]
    pub id: String,
    pub user_id: String,
    pub code_hash: String,
    pub expires_at: i64,
    pub attempts: i32,
    pub last_sent_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthCode {
    #[serde(rename = "_id")]
    pub id: String,
    pub client_id: String,
    pub user_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub code_challenge: String,
    pub expires_at: i64,
    pub used: bool,
    #[serde(default)]
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthClient {
    #[serde(rename = "_id")]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub secret_hash: Option<String>,
    pub redirect_uris: Vec<String>,
    /// 应用入口地址，门户登录后点击应用直接跳转于此。
    #[serde(default)]
    pub home_url: Option<String>,
    pub created_at: i64,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub default_accessible: bool,
    #[serde(default)]
    pub is_system: bool,
    #[serde(default = "default_client_type")]
    pub client_type: String,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppGrant {
    #[serde(rename = "_id")]
    pub id: String,
    pub user_id: String,
    pub app_id: String,
    pub source: String,
    #[serde(default)]
    pub created_by: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefreshToken {
    #[serde(rename = "_id")]
    pub id: String,
    pub family_id: String,
    pub session_id: String,
    pub user_id: String,
    pub client_id: String,
    pub created_at: i64,
    pub expires_at: i64,
    #[serde(default)]
    pub used_at: Option<i64>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub revoked_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRequest {
    #[serde(rename = "_id")]
    pub id: String,
    pub user_id: String,
    pub app_id: String,
    pub status: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub review_note: Option<String>,
    pub created_at: i64,
    #[serde(default)]
    pub reviewed_at: Option<i64>,
    #[serde(default)]
    pub reviewed_by: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLog {
    #[serde(rename = "_id")]
    pub id: String,
    pub event_id: String,
    pub app_id: String,
    pub actor_type: String,
    #[serde(default)]
    pub actor_id: Option<String>,
    #[serde(default)]
    pub actor_username: Option<String>,
    pub action: String,
    #[serde(default)]
    pub target_type: Option<String>,
    #[serde(default)]
    pub target_id: Option<String>,
    pub outcome: String,
    #[serde(default)]
    pub detail: Option<serde_json::Value>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
    pub occurred_at: i64,
    pub received_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    #[serde(rename = "_id")]
    pub id: String,
    pub registration_enabled: bool,
    pub updated_at: i64,
    #[serde(default)]
    pub updated_by: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct UserView {
    pub sub: String,
    pub username: String,
    pub email: String,
    pub name: String,
    pub email_verified: bool,
}

impl From<&User> for UserView {
    fn from(user: &User) -> Self {
        Self {
            sub: user.id.clone(),
            username: user.username.clone(),
            email: user.email.clone().unwrap_or_default(),
            name: user.name.clone(),
            email_verified: user.email_verified,
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct RegisterInput {
    pub username: Option<String>,
    pub email: String,
    pub password: String,
    pub name: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LoginInput {
    /// 支持邮箱或账号，`email` 为兼容旧前端的别名。
    #[serde(alias = "email")]
    pub account: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct ForgotPasswordInput {
    pub account: String,
    pub email: String,
}

#[derive(Debug, Deserialize)]
pub struct ResetPasswordInput {
    pub account: String,
    pub email: String,
    /// RSA-OAEP(SHA-256) 加密后的新密码，Base64 编码。
    #[serde(alias = "encrypted_password")]
    pub password: String,
    pub code: String,
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordInput {
    pub current_password: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
pub struct VerifyEmailInput {
    pub code: String,
}

#[derive(Debug, Serialize)]
pub struct AppItem {
    pub id: String,
    pub name: String,
    pub home_url: String,
}

#[derive(Debug, Serialize)]
pub struct AvailableAppItem {
    pub id: String,
    pub name: String,
    pub home_url: String,
    pub request_status: Option<String>,
    pub request_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AccessRequestInput {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TokenInput {
    pub grant_type: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub code_verifier: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ClientCheckInput {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub user_id: Option<String>,
    pub token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LogoutQuery {
    pub client_id: Option<String>,
    pub post_logout_redirect_uri: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    pub refresh_token: String,
    pub user: UserView,
}

#[derive(Debug, Serialize)]
pub struct AuthResponse {
    pub user: UserView,
}

#[derive(Debug, Deserialize)]
pub struct StepUpInput {
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct StepUpResponse {
    pub step_up_token: String,
    pub expires_in: i64,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserInput {
    pub disabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserAppsInput {
    pub app_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateAppInput {
    pub name: String,
    #[serde(default)]
    pub home_url: Option<String>,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub default_accessible: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub client_type: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateAppInput {
    pub name: Option<String>,
    pub home_url: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub default_accessible: Option<bool>,
    pub enabled: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct BulkGrantInput {
    pub action: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateSettingsInput {
    pub registration_enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct ReviewInput {
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventInput {
    pub event_id: String,
    pub occurred_at: i64,
    #[serde(default)]
    pub actor_type: Option<String>,
    #[serde(default)]
    pub actor_sub: Option<String>,
    pub action: String,
    #[serde(default)]
    pub target_type: Option<String>,
    #[serde(default)]
    pub target_id: Option<String>,
    pub outcome: String,
    #[serde(default)]
    pub detail: Option<serde_json::Value>,
    #[serde(default)]
    pub request_id: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub user_agent: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuditBatchInput {
    pub client_id: String,
    pub client_secret: Option<String>,
    pub events: Vec<AuditEventInput>,
}

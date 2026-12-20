use crate::config::Config;
use crate::mailer::Mailer;
use crate::ratelimit::RateLimiter;
use crate::security::PasswordCipher;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub db: mongodb::Database,
    pub cfg: Arc<Config>,
    pub mailer: Arc<Mailer>,
    pub limiter: Arc<RateLimiter>,
    pub password_cipher: Arc<PasswordCipher>,
}

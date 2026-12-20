use crate::config::Config;
use crate::mailer::Mailer;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub db: mongodb::Database,
    pub cfg: Arc<Config>,
    pub mailer: Arc<Mailer>,
}

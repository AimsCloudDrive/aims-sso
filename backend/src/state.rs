use crate::config::Config;

#[derive(Clone, Debug)]
pub struct AppState {
    pub db: mongodb::Database,
    pub cfg: std::sync::Arc<Config>,
}

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Unauthorized,
    InvalidCredentials,
    Forbidden(String),
    AccessDenied,
    StepUpRequired,
    NotFound(String),
    Conflict(String),
    TooManyRequests(String),
    Internal(String),
}

impl ApiError {
    pub fn internal(error: impl std::fmt::Display) -> Self {
        Self::Internal(error.to_string())
    }
}

impl From<mongodb::error::Error> for ApiError {
    fn from(error: mongodb::error::Error) -> Self {
        tracing::error!(error = %error, "mongodb 操作失败");
        Self::Internal("存储服务异常".to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message, code) = match self {
            ApiError::BadRequest(message) => (StatusCode::BAD_REQUEST, message, None),
            ApiError::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "未登录或会话已过期".to_string(),
                None,
            ),
            ApiError::InvalidCredentials => (
                StatusCode::UNAUTHORIZED,
                "账号或密码错误".to_string(),
                None,
            ),
            ApiError::Forbidden(message) => (StatusCode::FORBIDDEN, message, None),
            ApiError::AccessDenied => (
                StatusCode::FORBIDDEN,
                "当前账号未开通此应用访问权限".to_string(),
                Some("access_denied"),
            ),
            ApiError::StepUpRequired => (
                StatusCode::FORBIDDEN,
                "请先完成当前密码验证".to_string(),
                Some("step_up_required"),
            ),
            ApiError::NotFound(message) => (StatusCode::NOT_FOUND, message, None),
            ApiError::Conflict(message) => (StatusCode::CONFLICT, message, None),
            ApiError::TooManyRequests(message) => (StatusCode::TOO_MANY_REQUESTS, message, None),
            ApiError::Internal(message) => {
                tracing::error!(%message, "内部错误");
                (StatusCode::INTERNAL_SERVER_ERROR, message, None)
            }
        };
        let mut body = serde_json::json!({ "error": message });
        if let Some(code) = code {
            body["code"] = serde_json::Value::String(code.to_string());
        }
        (status, Json(body)).into_response()
    }
}

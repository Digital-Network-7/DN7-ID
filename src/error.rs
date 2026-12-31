use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
#[derive(Debug)]
pub struct Error(pub StatusCode, pub &'static str, pub &'static str);
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        if self.1.is_empty() {
            return (
                self.0,
                [("www-authenticate", "Bearer realm=\"dn7\"")],
                Json(json!({})),
            )
                .into_response();
        }
        let code = if self.1 == "grant_access_denied" {
            "invalid_grant"
        } else {
            self.1
        };
        let mut body = json!({"error":code,"message":self.2});
        // Keep OAuth error names and HTTP statuses stable. The UI can distinguish
        // retryable input from expired proofs without parsing translated prose.
        let reason = match self.2 {
            "此动态验证码已用过，请等待验证器显示新验证码。" => {
                Some("otp_used")
            }
            "请检查当前密码后重试。" => Some("current_password_incorrect"),
            "登录信息或验证信息不正确" => Some("invalid_credentials"),
            "动态验证码不正确，请输入验证器中当前显示的验证码。" => {
                Some("otp_incorrect")
            }
            "恢复码不正确或已使用，请输入其他恢复码。" => {
                Some("recovery_incorrect")
            }
            "本次登录验证已失效，请重新登录。" => Some("login_expired"),
            "登录验证码不正确，请重新输入。" => Some("login_code_incorrect"),
            "验证尝试次数已用完，请稍后重新登录。" => Some("login_limit"),
            "验证尝试次数已用完，请重新设置验证器。" => Some("otp_setup_limit"),
            "这把通行密钥已添加，请使用其他通行密钥。" => {
                Some("passkey_duplicate")
            }
            "通行密钥验证未完成。请重试或使用密码登录。" => {
                Some("passkey_failed")
            }
            "通行密钥添加未完成，请重试。" => Some("passkey_add_failed"),
            "邮箱验证码不正确，请重新输入。" => Some("email_code_incorrect"),
            "原邮箱或新邮箱的验证码不正确，请核对后重试。" => {
                Some("email_change_incorrect")
            }
            "本次邮箱验证已失效，请重新获取验证码。" => Some("email_expired"),
            "验证码尝试次数已用完，请重新获取验证码。" => Some("email_limit"),
            "密码重置链接已失效，请重新申请。" => Some("reset_expired"),
            "本次验证已过期，请重新开始" => Some("verification_expired"),
            _ => None,
        };
        if let Some(reason) = reason {
            body["reason"] = json!(reason);
        }
        let description = match code {
            "invalid_client" => "Client authentication failed",
            "invalid_token" => "The access token is invalid or expired",
            "invalid_grant" => "The authorization grant is invalid or expired",
            "unsupported_grant_type" => "Unsupported grant type",
            "invalid_request" => "Invalid request",
            "access_denied" => "Access denied",
            "insufficient_scope" => "The access token lacks the required scope",
            _ => "",
        };
        if !description.is_empty() {
            body["error_description"] = json!(description);
        }
        if self.1 == "grant_access_denied" {
            body["dn7_reason"] = json!("access_denied");
        }
        let mut response = (self.0, Json(body)).into_response();
        let scheme = match code {
            "insufficient_scope" => Some("Bearer realm=\"dn7\", error=\"insufficient_scope\""),
            "invalid_client" => Some("Basic realm=\"dn7\""),
            "invalid_token" => Some("Bearer realm=\"dn7\", error=\"invalid_token\""),
            _ => None,
        };
        if let Some(challenge) = scheme {
            response.headers_mut().insert(
                "www-authenticate",
                axum::http::HeaderValue::from_static(challenge),
            );
        }
        response
    }
}
pub type Result<T> = std::result::Result<T, Error>;
pub fn bad(reason: &'static str) -> Error {
    Error(StatusCode::BAD_REQUEST, "invalid_request", reason)
}
pub fn denied() -> Error {
    Error(StatusCode::FORBIDDEN, "access_denied", "没有访问权限")
}
pub fn unauth() -> Error {
    Error(StatusCode::UNAUTHORIZED, "login_required", "请重新登录")
}
pub fn incorrect() -> Error {
    Error(
        StatusCode::UNAUTHORIZED,
        "invalid_credentials",
        "登录信息或验证信息不正确",
    )
}
pub fn conflict(reason: &'static str) -> Error {
    Error(StatusCode::CONFLICT, "conflict", reason)
}
pub fn busy() -> Error {
    Error(
        StatusCode::SERVICE_UNAVAILABLE,
        "unavailable",
        "服务暂时不可用，请稍后再试",
    )
}
pub fn slow() -> Error {
    Error(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limited",
        "操作过于频繁，请稍后重试",
    )
}
pub fn invalid_ticket() -> Error {
    bad("本次验证已过期，请重新开始")
}
pub fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or_default()
}
pub fn required<'a>(v: &'a Value, k: &str, max: usize) -> Result<&'a str> {
    let s = field(v, k).trim();
    if s.is_empty() || s.chars().count() > max || s.chars().any(|c| c.is_control()) {
        return Err(bad("请检查必填项或字段长度"));
    }
    Ok(s)
}
pub fn number(v: &Value, k: &str) -> Result<i64> {
    v[k].as_i64()
        .filter(|n| *n > 0)
        .ok_or(bad("用户 ID 不正确"))
}
pub fn flag(v: &Value, k: &str) -> bool {
    v[k].as_bool().unwrap_or(false)
}
pub fn ok() -> Json<Value> {
    Json(json!({"ok":true}))
}
impl From<sqlx::Error> for Error {
    #[track_caller]
    fn from(e: sqlx::Error) -> Self {
        if let Some(db) = e.as_database_error() {
            if db.is_unique_violation() {
                return conflict("该名称、邮箱或关联已存在");
            }
            if db.is_foreign_key_violation() {
                return conflict("请先检查关联记录");
            }
        }
        if matches!(e, sqlx::Error::RowNotFound) {
            return Error(StatusCode::NOT_FOUND, "not_found", "记录不存在");
        }
        tracing::error!(location=%std::panic::Location::caller(),code=?e.as_database_error().and_then(|d|d.code()),"database operation failed");
        busy()
    }
}
impl From<redis::RedisError> for Error {
    fn from(e: redis::RedisError) -> Self {
        tracing::warn!(kind=?e.kind(),"temporary store unavailable");
        busy()
    }
}
impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        bad("数据格式有误")
    }
}

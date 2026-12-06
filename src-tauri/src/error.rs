//! Structured, renderer-safe errors. Messages never contain secrets.
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AppError {
    /// Stable machine-readable code the UI can branch on.
    pub code: String,
    /// Human-readable, secret-free message.
    pub message: String,
    /// Optional structured context (for example a pending host-key trust request).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl AppError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into(), details: None }
    }
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("internal", message)
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("invalid_input", message)
    }
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new("not_found", message)
    }
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for AppError {}

impl From<String> for AppError {
    fn from(value: String) -> Self {
        AppError::internal(value)
    }
}
impl From<&str> for AppError {
    fn from(value: &str) -> Self {
        AppError::internal(value)
    }
}

pub type AppResult<T> = Result<T, AppError>;

pub fn lock_err<T>(_: T) -> AppError {
    AppError::internal("Internal state lock is unavailable.")
}

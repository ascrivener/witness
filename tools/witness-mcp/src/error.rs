//! A tool's error, as the agent sees it.

use crate::chain::ChainError;
use serde_json::{Value, json};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolError {
	/// What went wrong, for a program.
	pub code: &'static str,
	/// What went wrong and what to do about it, for the model. Never holds a key, a salt or a
	/// witness.
	pub message: String,
	/// Whether the same call may succeed later.
	pub retryable: bool,
}

pub type Result<T> = std::result::Result<T, ToolError>;

/// An error the same call would meet again.
pub fn error<T>(code: &'static str, message: impl Into<String>) -> Result<T> {
	Err(ToolError { code, message: message.into(), retryable: false })
}

/// An error that may pass.
pub fn retryable<T>(code: &'static str, message: impl Into<String>) -> Result<T> {
	Err(ToolError { code, message: message.into(), retryable: true })
}

pub fn invalid<T>(message: impl Into<String>) -> Result<T> {
	error("invalid_input", message)
}

impl ToolError {
	pub fn json(&self) -> Value {
		json!({ "error": self.code, "message": self.message, "retryable": self.retryable })
	}
}

impl From<ChainError> for ToolError {
	fn from(e: ChainError) -> Self {
		let (code, retryable) = match e {
			ChainError::Unavailable(_) => ("chain_unavailable", true),
			ChainError::Unusable(_) => ("chain_unusable", false),
		};
		ToolError { code, message: e.to_string(), retryable }
	}
}

/// A file of the server's own that can't be read or written.
impl From<std::io::Error> for ToolError {
	fn from(e: std::io::Error) -> Self {
		ToolError { code: "server_storage", message: format!("the server can't use its own files: {e}"), retryable: true }
	}
}

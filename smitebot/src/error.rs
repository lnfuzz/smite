//! The error type returned by every command handler.

use crate::config::ConfigError;
use crate::state::StateError;

/// A failure from a command handler, logged once by `main`.
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    /// A configuration file failed to load or validate.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Campaign state failed to load or save.
    #[error(transparent)]
    State(#[from] StateError),
    /// An operational failure described by a ready-to-log message.
    #[error("{0}")]
    Msg(String),
    /// The command already surfaced its own failure — `config`/`doctor` printed
    /// a report, `start` logged the error and inspect hint — so `main` sets a
    /// non-zero exit code but logs nothing further.
    #[error("")]
    Reported,
}

impl From<String> for CliError {
    fn from(message: String) -> Self {
        CliError::Msg(message)
    }
}

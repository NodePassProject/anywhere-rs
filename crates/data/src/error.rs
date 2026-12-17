use std::{fmt, io};

use crate::ImportError;

#[derive(Debug)]
pub enum UpdateError {
    Storage(io::Error),
    Network(anywhere_core::Error),
    Import(ImportError),
    InvalidUrl,
    InvalidResponse,
    ResponseTooLarge,
    HttpStatus(u16),
    TimedOut,
    TooManyRules,
    NotFound,
    StaleUpdate,
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(e) => write!(f, "Data store: {e}"),
            Self::Network(e) => write!(f, "Download: {e}"),
            Self::Import(e) => e.fmt(f),
            Self::InvalidUrl => f.write_str("Invalid subscription URL"),
            Self::InvalidResponse => f.write_str("Invalid HTTP response"),
            Self::ResponseTooLarge => f.write_str("Subscription body exceeds the size limit"),
            Self::HttpStatus(code) => write!(f, "HTTP {code}"),
            Self::TimedOut => f.write_str("Download timed out"),
            Self::TooManyRules => f.write_str("Rule set is too large"),
            Self::NotFound => f.write_str("No such subscription or rule set"),
            Self::StaleUpdate => f.write_str("The subscription changed during download"),
        }
    }
}

impl std::error::Error for UpdateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Storage(e) => Some(e),
            Self::Network(e) => Some(e),
            Self::Import(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for UpdateError {
    fn from(error: io::Error) -> Self {
        Self::Storage(error)
    }
}

impl From<anywhere_core::Error> for UpdateError {
    fn from(error: anywhere_core::Error) -> Self {
        Self::Network(error)
    }
}

impl From<ImportError> for UpdateError {
    fn from(error: ImportError) -> Self {
        Self::Import(error)
    }
}

use std::fmt;

use crate::ImportError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataError {
    Import(ImportError),
    InvalidUrl,
    InvalidResponse,
    InvalidText,
    HttpStatus(u16),
    TooManyRedirects,
    TooManyRules,
    EmptyModule,
    ModuleTooLarge,
    NotFound,
    StaleUpdate,
    DuplicateId,
}

impl fmt::Display for DataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Import(e) => e.fmt(f),
            Self::InvalidUrl => f.write_str("Invalid subscription URL"),
            Self::InvalidResponse => f.write_str("Invalid HTTP response"),
            Self::InvalidText => f.write_str("The content is not UTF-8 text"),
            Self::HttpStatus(code) => write!(f, "HTTP {code}"),
            Self::TooManyRedirects => f.write_str("Too many redirects"),
            Self::TooManyRules => f.write_str("Rule set is too large"),
            Self::EmptyModule => f.write_str("The module has no rule sets"),
            Self::ModuleTooLarge => f.write_str("Module is too large"),
            Self::NotFound => f.write_str("No such subscription or rule set"),
            Self::StaleUpdate => f.write_str("The subscription changed during download"),
            Self::DuplicateId => f.write_str("Duplicate catalog ID"),
        }
    }
}

impl std::error::Error for DataError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Import(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ImportError> for DataError {
    fn from(error: ImportError) -> Self {
        Self::Import(error)
    }
}

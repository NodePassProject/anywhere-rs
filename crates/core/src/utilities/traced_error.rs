use std::fmt;

use super::anywhere_error::{AnywhereError, TlsError};
use super::log_scope::LogScope;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Frame {
    pub layer: LogScope,
    pub operation: String,
    pub subject: Option<String>,
}

impl Frame {
    pub fn label(&self) -> String {
        [self.layer.raw_value(), self.operation.as_str()]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn description(&self) -> String {
        let label = self.label();
        match &self.subject {
            Some(subject) if label.is_empty() => subject.clone(),
            Some(subject) => format!("{label} ({subject})"),
            None => label,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    root: AnywhereError,
    frames: Vec<Frame>,
}

impl Error {
    pub fn root(&self) -> &AnywhereError {
        &self.root
    }

    pub fn into_root(self) -> AnywhereError {
        self.root
    }

    pub fn frames(&self) -> &[Frame] {
        &self.frames
    }

    pub fn traced(
        mut self,
        layer: impl Into<LogScope>,
        operation: impl Into<String>,
        subject: Option<String>,
    ) -> Self {
        if self.root.is_signal() {
            return self;
        }
        let frame = Frame {
            layer: layer.into(),
            operation: operation.into(),
            subject,
        };
        if self.frames.last() != Some(&frame) {
            self.frames.push(frame);
        }
        self
    }

    pub fn chain_description(&self) -> String {
        let mut parts: Vec<String> = self.frames.iter().rev().map(Frame::description).collect();
        let reported_in_scope = self
            .frames
            .first()
            .is_some_and(|frame| frame.layer == self.root.scope());
        if reported_in_scope {
            parts.push(self.root.concise_description());
        } else {
            parts.push(self.root.to_string());
        }
        parts.join(" ← ")
    }
}

impl From<TlsError> for Error {
    fn from(failure: TlsError) -> Self {
        AnywhereError::Tls(failure).into()
    }
}

impl From<AnywhereError> for Error {
    fn from(root: AnywhereError) -> Self {
        Self {
            root,
            frames: Vec::new(),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.frames.is_empty() {
            self.root.fmt(formatter)
        } else {
            formatter.write_str(&self.chain_description())
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.root)
    }
}

pub trait Traced<T> {
    fn traced(
        self,
        layer: impl Into<LogScope>,
        operation: impl Into<String>,
        subject: Option<String>,
    ) -> Result<T>;
}

impl<T> Traced<T> for Result<T> {
    fn traced(
        self,
        layer: impl Into<LogScope>,
        operation: impl Into<String>,
        subject: Option<String>,
    ) -> Result<T> {
        self.map_err(|error| error.traced(layer, operation, subject))
    }
}

use serde::{Deserialize, Serialize};

use crate::models::{GenericSecurityLayer, TlsConfiguration};

pub const DEFAULT_IDLE_CHECK_INTERVAL: i32 = 30;
pub const DEFAULT_IDLE_TIMEOUT: i32 = 30;
pub const DEFAULT_MIN_IDLE_SESSION: i32 = 0;

fn idle_check_interval() -> i32 {
    DEFAULT_IDLE_CHECK_INTERVAL
}

fn idle_timeout() -> i32 {
    DEFAULT_IDLE_TIMEOUT
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnyTlsConfiguration {
    pub password: String,
    #[serde(default = "idle_check_interval")]
    pub idle_check_interval: i32,
    #[serde(default = "idle_timeout")]
    pub idle_timeout: i32,
    #[serde(default)]
    pub min_idle_session: i32,
    #[serde(rename = "security")]
    pub security_layer: GenericSecurityLayer,
}

impl AnyTlsConfiguration {
    pub fn new(password: impl Into<String>, security_layer: GenericSecurityLayer) -> Self {
        Self {
            password: password.into(),
            idle_check_interval: DEFAULT_IDLE_CHECK_INTERVAL,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            min_idle_session: DEFAULT_MIN_IDLE_SESSION,
            security_layer,
        }
    }

    pub fn tls_configuration(&self) -> Option<&TlsConfiguration> {
        self.security_layer.tls_configuration()
    }
}

use serde::{Deserialize, Serialize};

use crate::models::{GenericSecurityLayer, TlsConfiguration};
use crate::utilities::base64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RfcConfiguration {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(rename = "security")]
    pub security_layer: GenericSecurityLayer,
}

impl RfcConfiguration {
    pub fn tls_configuration(&self) -> Option<&TlsConfiguration> {
        self.security_layer.tls_configuration()
    }

    pub fn basic_credentials(&self) -> Option<String> {
        basic_credentials(self.username.as_deref(), self.password.as_deref())
    }
}

pub fn basic_credentials(username: Option<&str>, password: Option<&str>) -> Option<String> {
    let username = username.unwrap_or_default();
    let password = password.unwrap_or_default();
    if username.is_empty() && password.is_empty() {
        return None;
    }
    Some(format!(
        "Basic {}",
        base64::encode(format!("{username}:{password}").as_bytes())
    ))
}

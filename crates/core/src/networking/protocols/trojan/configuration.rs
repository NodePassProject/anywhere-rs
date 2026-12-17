use serde::{Deserialize, Serialize};

use crate::models::{GenericSecurityLayer, TlsConfiguration};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrojanConfiguration {
    pub password: String,
    #[serde(rename = "security")]
    pub security_layer: GenericSecurityLayer,
}

impl TrojanConfiguration {
    pub fn tls_configuration(&self) -> Option<&TlsConfiguration> {
        self.security_layer.tls_configuration()
    }
}

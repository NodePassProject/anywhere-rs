use serde::{Deserialize, Serialize};

use super::cipher::ShadowsocksCipher;
use super::invalid_configuration;
use super::key_derivation::decode_psk_list;
use crate::Result;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowsocksConfiguration {
    pub password: String,
    pub method: String,
}

impl ShadowsocksConfiguration {
    pub fn cipher(&self) -> Option<ShadowsocksCipher> {
        ShadowsocksCipher::from_method(&self.method)
    }

    pub(in crate::networking::protocols) fn validate(&self) -> Result<()> {
        let cipher = self
            .cipher()
            .ok_or_else(|| invalid_configuration(format!("unknown method {}", self.method)))?;
        if cipher.is_ss2022() && decode_psk_list(&self.password, cipher.key_len()).is_none() {
            return Err(invalid_configuration("malformed Shadowsocks 2022 PSK"));
        }
        Ok(())
    }
}

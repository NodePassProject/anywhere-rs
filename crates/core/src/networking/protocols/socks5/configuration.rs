use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socks5Configuration {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl Socks5Configuration {
    pub fn has_credentials(&self) -> bool {
        self.username
            .as_deref()
            .is_some_and(|username| !username.is_empty())
    }
}

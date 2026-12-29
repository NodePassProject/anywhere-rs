use serde::{Deserialize, Serialize};

use crate::models::{TlsConfiguration, TlsFingerprint, TlsVersion};

pub const APPLICATION_PROTOCOL: &str = "nw3";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NowhereNetwork {
    #[default]
    Tcp,
    Udp,
}

impl NowhereNetwork {
    pub const fn raw(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    pub fn from_raw(raw: &str) -> Option<Self> {
        match raw {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NowhereMorphGrade {
    Full,
    Core,
}

impl NowhereMorphGrade {
    pub const DEFAULT: Self = Self::Core;

    pub const fn raw(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Core => "core",
        }
    }

    pub fn from_raw(raw: &str) -> Option<Self> {
        match raw {
            "full" => Some(Self::Full),
            "core" => Some(Self::Core),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NowhereMorphCipher {
    Chacha,
    Aes,
}

impl NowhereMorphCipher {
    pub const DEFAULT: Self = Self::Aes;

    pub const fn raw(self) -> &'static str {
        match self {
            Self::Chacha => "chacha",
            Self::Aes => "aes",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Chacha => "ChaCha20-IETF",
            Self::Aes => "AES-128-CTR",
        }
    }

    pub fn from_raw(raw: &str) -> Option<Self> {
        match raw {
            "chacha" => Some(Self::Chacha),
            "aes" => Some(Self::Aes),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NowhereMorphPrelude {
    #[default]
    Fade,
    Full8,
    Low7,
}

impl NowhereMorphPrelude {
    pub const fn raw(self) -> &'static str {
        match self {
            Self::Fade => "fade",
            Self::Full8 => "full8",
            Self::Low7 => "low7",
        }
    }

    pub fn from_raw(raw: &str) -> Option<Self> {
        match raw {
            "fade" => Some(Self::Fade),
            "full8" => Some(Self::Full8),
            "low7" => Some(Self::Low7),
            _ => None,
        }
    }
}

fn enabled() -> bool {
    true
}

fn default_cipher() -> NowhereMorphCipher {
    NowhereMorphCipher::DEFAULT
}

fn default_grade() -> NowhereMorphGrade {
    NowhereMorphGrade::DEFAULT
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "StoredNowhereConfiguration")]
pub struct NowhereConfiguration {
    pub key: String,
    pub network: NowhereNetwork,
    pub morph: bool,
    pub morph_prelude: NowhereMorphPrelude,
    pub cipher: NowhereMorphCipher,
    pub grade: NowhereMorphGrade,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredNowhereConfiguration {
    key: String,
    #[serde(default)]
    network: NowhereNetwork,
    #[serde(default = "enabled")]
    morph: bool,
    #[serde(default)]
    morph_prelude: NowhereMorphPrelude,
    #[serde(default = "default_cipher")]
    cipher: NowhereMorphCipher,
    #[serde(default = "default_grade")]
    grade: NowhereMorphGrade,
}

impl TryFrom<StoredNowhereConfiguration> for NowhereConfiguration {
    type Error = &'static str;

    fn try_from(stored: StoredNowhereConfiguration) -> Result<Self, Self::Error> {
        if stored.key.is_empty() {
            return Err("missing Nowhere key");
        }
        Ok(Self {
            key: stored.key,
            network: stored.network,
            morph: stored.morph,
            morph_prelude: stored.morph_prelude,
            cipher: stored.cipher,
            grade: stored.grade,
        })
    }
}

impl NowhereConfiguration {
    pub fn new(key: impl Into<String>) -> Option<Self> {
        let key = key.into();
        (!key.is_empty()).then_some(Self {
            key,
            network: NowhereNetwork::Tcp,
            morph: true,
            morph_prelude: NowhereMorphPrelude::Fade,
            cipher: NowhereMorphCipher::DEFAULT,
            grade: NowhereMorphGrade::DEFAULT,
        })
    }

    pub fn tls_configuration(host: impl Into<String>) -> TlsConfiguration {
        TlsConfiguration {
            alpn: Some(vec![APPLICATION_PROTOCOL.into()]),
            min_version: Some(TlsVersion::Tls13),
            max_version: Some(TlsVersion::Tls13),
            ..TlsConfiguration::new(host, TlsFingerprint::DEFAULT)
        }
    }
}

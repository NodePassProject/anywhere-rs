use serde::Deserialize;

use super::dialect::{Dialect, Unused, commands, info, named};

#[derive(Clone, Copy, Debug)]
pub struct Tls;

impl Dialect for Tls {
    type Listener = TlsListener;
    type Command = TlsCommand;
    type Info = TlsInfo;

    const UNUSED: Unused = Unused {
        certificates: &["ed25519"],
        commands: &[("close", &[]), ("abort", &[])],
        info: &["remote"],
    };
}

named! {
    pub enum TlsListener {
        Plain => "plain",
        Tls12 => "tls12",
        Tls13 => "tls13",
        Retry => "retry",
        Classic => "classic",
        Fragmented => "fragmented",
        Choppy => "choppy",
    }
}

commands! {
    pub enum TlsCommand {
        "echo" => Echo,
        "source" => Source { length: usize, seed: u64 },
        "sink" => Sink { length: usize },
        "rekey" => Rekey,
        "info" => Info,
    }
}

info! {
    pub struct TlsInfo {
        pub version: String,
        pub cipher_suite: u16,
        pub group: u16,
        pub server_name: String,
        pub protocol: Option<String>,
        pub handshake: TlsHandshake,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsHandshake {
    Full,
    Retried,
    Resumed,
}

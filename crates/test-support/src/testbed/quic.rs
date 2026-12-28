use super::dialect::{Dialect, Unused, commands, info, named};

#[derive(Clone, Copy, Debug)]
pub struct Quic;

impl Dialect for Quic {
    type Listener = QuicListener;
    type Command = QuicCommand;
    type Info = QuicInfo;

    const UNUSED: Unused = Unused {
        certificates: &["ed25519"],
        commands: &[],
        info: &["remote"],
    };
}

named! {
    pub enum QuicListener {
        Plain => "plain",
        Retry => "retry",
        Narrow => "narrow",
        Lossy => "lossy",
    }
}

commands! {
    pub enum QuicCommand {
        "echo" => Echo,
        "source" => Source { length: usize, seed: u64 },
        "sink" => Sink,
        "reset" => Reset { code: u64 },
        "stop" => Stop { code: u64 },
        "close" => Close { code: u64, reason: &'static str },
        "rekey" => Rekey,
        "info" => Info,
    }
}

info! {
    pub struct QuicInfo {
        pub validated: bool,
        pub server_name: String,
        pub protocol: Option<String>,
    }
}

use std::collections::{BTreeMap, BTreeSet};

use serde::de::DeserializeOwned;

pub type Syntax = (&'static str, &'static [&'static str]);

pub trait Dialect {
    type Listener: Named;
    type Command: Command;
    type Info: Info;

    const UNUSED: Unused;

    fn known() -> Vocabulary {
        let listeners = Self::Listener::ALL.iter().map(|listener| listener.name());
        let certificates = super::Identity::ALL.iter().map(|identity| identity.name());
        Vocabulary {
            listeners: names(listeners),
            certificates: names(certificates.chain(Self::UNUSED.certificates.iter().copied())),
            commands: Self::Command::SYNTAX
                .iter()
                .chain(Self::UNUSED.commands)
                .map(|(name, arguments)| ((*name).to_owned(), names(arguments.iter().copied())))
                .collect(),
            info: names(Self::Info::FIELDS.iter().chain(Self::UNUSED.info).copied()),
        }
    }
}

fn names<C: FromIterator<String>>(names: impl Iterator<Item = &'static str>) -> C {
    names.map(str::to_owned).collect()
}

pub trait Named: Copy + 'static {
    const ALL: &'static [Self];

    fn name(self) -> &'static str;
}

pub trait Command {
    const SYNTAX: &'static [Syntax];

    fn line(&self) -> Vec<u8>;
}

pub trait Info: DeserializeOwned {
    const FIELDS: &'static [&'static str];

    fn parse(reply: &[u8]) -> Self {
        serde_json::from_slice(reply)
            .unwrap_or_else(|error| panic!("the info reply cannot be read: {error}"))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Unused {
    pub certificates: &'static [&'static str],
    pub commands: &'static [Syntax],
    pub info: &'static [&'static str],
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vocabulary {
    pub listeners: BTreeSet<String>,
    pub certificates: BTreeSet<String>,
    pub commands: BTreeMap<String, Vec<String>>,
    pub info: BTreeSet<String>,
}

impl Vocabulary {
    pub fn differences(&self, offered: &Self) -> Vec<String> {
        let known = self.entries();
        let offered = offered.entries();
        let unknown = offered
            .difference(&known)
            .map(|entry| format!("{entry} is offered by the testbed and unknown here"));
        let missing = known
            .difference(&offered)
            .map(|entry| format!("{entry} is known here and not offered by the testbed"));
        unknown.chain(missing).collect()
    }

    fn entries(&self) -> BTreeSet<String> {
        let listeners = self.listeners.iter().map(|name| format!("listener {name}"));
        let certificates = self
            .certificates
            .iter()
            .map(|name| format!("certificate {name}"));
        let commands = self.commands.iter().map(|(name, arguments)| {
            let arguments: String = arguments.iter().map(|name| format!(" <{name}>")).collect();
            format!("command {name}{arguments}")
        });
        let info = self.info.iter().map(|name| format!("info field {name}"));
        listeners
            .chain(certificates)
            .chain(commands)
            .chain(info)
            .collect()
    }
}

macro_rules! named {
    ($(#[$attribute:meta])* pub enum $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$attribute])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum $name {
            $($variant),+
        }

        impl $crate::testbed::Named for $name {
            const ALL: &'static [Self] = &[$(Self::$variant),+];

            fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }
        }
    };
}

macro_rules! commands {
    (pub enum $name:ident { $($text:literal => $variant:ident $({ $($field:ident: $kind:ty),+ $(,)? })?),+ $(,)? }) => {
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum $name {
            $($variant $({ $($field: $kind),+ })?),+
        }

        impl $crate::testbed::Command for $name {
            const SYNTAX: &'static [$crate::testbed::Syntax] = &[
                $(($text, &[$($(stringify!($field)),+)?])),+
            ];

            fn line(&self) -> Vec<u8> {
                let words: Vec<String> = match self {
                    $(Self::$variant $({ $($field),+ })? => {
                        vec![$text.to_owned() $($(, $field.to_string())+)?]
                    }),+
                };
                format!("{}\n", words.join(" ")).into_bytes()
            }
        }
    };
}

macro_rules! info {
    (pub struct $name:ident { $(pub $field:ident: $kind:ty),+ $(,)? }) => {
        #[derive(Clone, Debug, serde::Deserialize)]
        pub struct $name {
            $(pub $field: $kind),+
        }

        impl $crate::testbed::Info for $name {
            const FIELDS: &'static [&'static str] = &[$(stringify!($field)),+];
        }
    };
}

pub(super) use {commands, info, named};

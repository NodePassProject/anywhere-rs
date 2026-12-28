mod dialect;
mod quic;
mod tls;

use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, BufReader, Write};
use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::{self, Child, Stdio};
use std::sync::OnceLock;

use serde::Deserialize;

use self::dialect::named;
pub use self::dialect::{Command, Dialect, Info, Named, Syntax, Unused, Vocabulary};
pub use self::quic::{Quic, QuicCommand, QuicInfo, QuicListener};
pub use self::tls::{Tls, TlsCommand, TlsHandshake, TlsInfo, TlsListener};
use crate::SeededRandom;

const ENVIRONMENT_KEY: &str = "ANYWHERE_TESTBED";
const SIBLING: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../anywhere-testbed/target/release/anywhere-testbed"
);
const MANIFEST_VERSION: u32 = 1;
const UNAVAILABLE: &str = "anywhere-testbed is not built, so the tests that need it are skipped: \
    run \"cargo build --release\" in a checkout next to this workspace, \
    or point ANYWHERE_TESTBED at the executable";

named! {
    pub enum Identity {
        P256 => "p256",
        Rsa => "rsa",
    }
}

#[derive(Clone, Debug)]
pub struct Certificate {
    pub server_name: String,
    pub der: Vec<u8>,
    pub sha256: String,
}

#[derive(Debug)]
pub struct Service<D> {
    pub address: IpAddr,
    pub protocol: String,
    ports: HashMap<String, u16>,
    certificates: HashMap<String, Certificate>,
    offered: Vocabulary,
    dialect: PhantomData<fn() -> D>,
}

impl<D: Dialect> Service<D> {
    fn new(address: IpAddr, manifest: ServiceManifest) -> Self {
        let offered = Vocabulary {
            listeners: manifest.ports.keys().cloned().collect(),
            certificates: manifest.certificates.keys().cloned().collect(),
            commands: manifest.commands,
            info: manifest.info.into_iter().collect(),
        };
        let certificates = manifest
            .certificates
            .into_iter()
            .map(|(name, certificate)| {
                let certificate = Certificate {
                    server_name: certificate.server_name,
                    der: unhex(&certificate.der),
                    sha256: certificate.sha256,
                };
                (name, certificate)
            })
            .collect();
        Self {
            address,
            protocol: manifest.protocol,
            ports: manifest.ports,
            certificates,
            offered,
            dialect: PhantomData,
        }
    }

    pub fn port(&self, listener: D::Listener) -> u16 {
        let name = listener.name();
        *self
            .ports
            .get(name)
            .unwrap_or_else(|| panic!("the testbed has no listener {name}"))
    }

    pub fn endpoint(&self, listener: D::Listener) -> SocketAddr {
        SocketAddr::new(self.address, self.port(listener))
    }

    pub fn certificate(&self, identity: Identity) -> &Certificate {
        let name = identity.name();
        self.certificates
            .get(name)
            .unwrap_or_else(|| panic!("the testbed has no certificate {name}"))
    }

    pub fn disagreements(&self) -> Vec<String> {
        D::known().differences(&self.offered)
    }
}

#[derive(Debug)]
pub struct Testbed {
    pub tls: Service<Tls>,
    pub quic: Service<Quic>,
    _process: Child,
}

impl Testbed {
    pub fn shared() -> Option<&'static Self> {
        static SHARED: OnceLock<Option<Testbed>> = OnceLock::new();
        SHARED
            .get_or_init(|| {
                let Some(executable) = Self::executable() else {
                    let _ = writeln!(io::stderr(), "{UNAVAILABLE}");
                    return None;
                };
                Some(Self::launch(executable))
            })
            .as_ref()
    }

    pub fn pattern(length: usize, seed: u64) -> Vec<u8> {
        SeededRandom::new(seed).bytes(length)
    }

    fn executable() -> Option<PathBuf> {
        if let Some(path) = std::env::var_os(ENVIRONMENT_KEY).filter(|path| !path.is_empty()) {
            return Some(path.into());
        }
        Some(PathBuf::from(SIBLING)).filter(|path| path.is_file())
    }

    fn launch(executable: PathBuf) -> Self {
        let path = executable.display();
        let mut child = process::Command::new(&executable)
            .arg("serve")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("{path} cannot be started: {error}"));
        let mut line = String::new();
        let output = child.stdout.take().expect("the testbed has an output");
        let read = BufReader::new(output).read_line(&mut line);
        if !matches!(read, Ok(length) if length > 0) {
            panic!("{path} exited before printing its manifest");
        }
        let manifest: Manifest = serde_json::from_str(&line)
            .unwrap_or_else(|error| panic!("the manifest of {path} cannot be read: {error}"));
        assert_eq!(
            manifest.version, MANIFEST_VERSION,
            "{path} prints a manifest of another version"
        );
        Self {
            tls: Service::new(manifest.address, manifest.tls),
            quic: Service::new(manifest.address, manifest.quic),
            _process: child,
        }
    }
}

#[derive(Deserialize)]
struct Manifest {
    version: u32,
    address: IpAddr,
    tls: ServiceManifest,
    quic: ServiceManifest,
}

#[derive(Deserialize)]
struct ServiceManifest {
    protocol: String,
    certificates: HashMap<String, CertificateManifest>,
    ports: HashMap<String, u16>,
    commands: BTreeMap<String, Vec<String>>,
    info: Vec<String>,
}

#[derive(Deserialize)]
struct CertificateManifest {
    server_name: String,
    der: String,
    sha256: String,
}

fn unhex(text: &str) -> Vec<u8> {
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair).expect("hexadecimal digits");
            u8::from_str_radix(digits, 16).expect("hexadecimal digits")
        })
        .collect()
}

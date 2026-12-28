#![allow(dead_code)]

pub mod quic;

use std::time::Duration;

use anywhere_core::crypto::digest::{HashAlgorithm, digest};
use anywhere_core::networking::transport::Dialer;
use anywhere_core::utilities::hex;
use anywhere_test_support::testbed::{Dialect, Identity, Service};

const LIMIT: Duration = Duration::from_secs(30);

pub const SEED: u64 = 0x414E_5957_4845_5245;

pub async fn within<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, work)
        .await
        .expect("the testbed answers in time")
}

pub fn sink_report(payload: &[u8]) -> String {
    let digest = digest(HashAlgorithm::Sha256, &[payload]);
    format!("{} {}\n", payload.len(), hex::encode(&digest))
}

pub fn trusting<D: Dialect>(testbed: &Service<D>, identity: Identity) -> Dialer {
    let dialer = Dialer::system();
    dialer
        .certificate_policy()
        .set_trusted_fingerprints(vec![testbed.certificate(identity).sha256.clone()]);
    dialer
}

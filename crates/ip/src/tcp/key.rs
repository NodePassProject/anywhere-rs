use std::{
    collections::HashMap,
    hash::{BuildHasherDefault, Hash, Hasher},
    net::{IpAddr, SocketAddr},
};

#[derive(Clone, Copy, Debug)]
pub(crate) struct ConnectionKey {
    pub(crate) remote: SocketAddr,
    pub(crate) local: SocketAddr,
    fingerprint: u64,
}

pub(crate) type ConnectionMap<V> = HashMap<ConnectionKey, V, BuildHasherDefault<FingerprintHasher>>;

impl ConnectionKey {
    pub(crate) fn new(remote: SocketAddr, local: SocketAddr) -> Self {
        let ports = (u64::from(remote.port()) << 16 | u64::from(local.port()))
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let fingerprint = match (remote.ip(), local.ip()) {
            (IpAddr::V4(remote), IpAddr::V4(local)) => {
                mix(ports ^ (u64::from(u32::from(remote)) << 32 | u64::from(u32::from(local))))
            }
            (remote, local) => {
                let remote = address_bits(remote);
                let local = address_bits(local);
                [
                    (remote >> 64) as u64,
                    remote as u64,
                    (local >> 64) as u64,
                    local as u64,
                ]
                .into_iter()
                .fold(ports, |state, part| mix(state ^ part))
            }
        };
        Self {
            remote,
            local,
            fingerprint,
        }
    }

    pub(crate) fn shard(&self, count: usize) -> usize {
        (self.fingerprint >> 40) as usize % count
    }
}

impl PartialEq for ConnectionKey {
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint
            && self.remote == other.remote
            && self.local == other.local
    }
}

impl Eq for ConnectionKey {}

impl Hash for ConnectionKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.fingerprint);
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct FingerprintHasher(u64);

impl Hasher for FingerprintHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(*byte);
        }
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = value;
    }
}

fn address_bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => u128::from(address.to_ipv6_mapped()),
        IpAddr::V6(address) => u128::from(address),
    }
}

fn mix(value: u64) -> u64 {
    let mut z = value;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

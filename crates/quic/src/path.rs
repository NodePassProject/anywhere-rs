use std::{
    hash::{Hash, Hasher},
    net::SocketAddr,
};

#[derive(Clone, Copy, Debug)]
pub struct Path {
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

impl Path {
    pub const fn new(local: SocketAddr, remote: SocketAddr) -> Self {
        Self { local, remote }
    }
}

pub(crate) fn same_endpoint(left: &SocketAddr, right: &SocketAddr) -> bool {
    left.port() == right.port() && left.ip() == right.ip()
}

impl PartialEq for Path {
    fn eq(&self, other: &Self) -> bool {
        same_endpoint(&self.local, &other.local) && same_endpoint(&self.remote, &other.remote)
    }
}

impl Eq for Path {}

impl Hash for Path {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for address in [&self.local, &self.remote] {
            address.ip().hash(state);
            address.port().hash(state);
        }
    }
}

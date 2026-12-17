use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(pub u64);

impl StreamId {
    pub const fn new(index: u64, bidirectional: bool, client_initiated: bool) -> Self {
        Self(index << 2 | (!client_initiated) as u64 | (!bidirectional as u64) << 1)
    }

    pub const fn is_bidirectional(self) -> bool {
        self.0 & 0x2 == 0
    }

    pub const fn is_unidirectional(self) -> bool {
        !self.is_bidirectional()
    }

    pub const fn is_client_initiated(self) -> bool {
        self.0 & 0x1 == 0
    }

    pub const fn is_server_initiated(self) -> bool {
        !self.is_client_initiated()
    }

    pub const fn index(self) -> u64 {
        self.0 >> 2
    }

    pub(crate) const fn ordinal(self) -> u64 {
        self.index() + 1
    }
}

impl From<u64> for StreamId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<StreamId> for u64 {
    fn from(id: StreamId) -> Self {
        id.0
    }
}

impl fmt::Display for StreamId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

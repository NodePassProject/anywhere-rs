use std::net::IpAddr;

pub const A: u16 = 1;
pub const CNAME: u16 = 5;
pub const TXT: u16 = 16;
pub const AAAA: u16 = 28;
pub const OPT: u16 = 41;
pub const HTTPS: u16 = 65;

const IN: u16 = 1;
const HEADER: usize = 12;
const RESPONSE: u16 = 0x8000;
const TRUNCATED: u16 = 0x0200;
const RECURSION_DESIRED: u16 = 0x0100;
const RECURSION_AVAILABLE: u16 = 0x0080;

pub fn query(id: u16, domain: &str, kind: u16) -> Vec<u8> {
    Message {
        id,
        flags: RECURSION_DESIRED,
        domain: domain.into(),
        kind,
        answers: Vec::new(),
    }
    .encode()
}

pub fn query_accepting(id: u16, domain: &str, kind: u16, payload_size: u16) -> Vec<u8> {
    let mut packet = query(id, domain, kind);
    packet[11] = 1;
    packet.push(0);
    packet.extend(OPT.to_be_bytes());
    packet.extend(payload_size.to_be_bytes());
    packet.extend([0; 6]);
    packet
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub owner: String,
    pub kind: u16,
    pub ttl: u32,
    pub data: Vec<u8>,
}

impl Record {
    pub fn address(owner: &str, ttl: u32, address: impl Into<IpAddr>) -> Self {
        let (kind, data) = match address.into() {
            IpAddr::V4(address) => (A, address.octets().to_vec()),
            IpAddr::V6(address) => (AAAA, address.octets().to_vec()),
        };
        Self {
            owner: owner.into(),
            kind,
            ttl,
            data,
        }
    }

    pub fn alias(owner: &str, ttl: u32, target: &str) -> Self {
        Self {
            owner: owner.into(),
            kind: CNAME,
            ttl,
            data: encode_name(target),
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self.kind {
            A => <[u8; 4]>::try_from(&self.data[..]).ok().map(IpAddr::from),
            AAAA => <[u8; 16]>::try_from(&self.data[..]).ok().map(IpAddr::from),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub domain: String,
    pub kind: u16,
    pub answers: Vec<Record>,
}

impl Message {
    #[track_caller]
    pub fn answering(query: &[u8], answers: impl IntoIterator<Item = Record>) -> Self {
        Self {
            flags: RESPONSE | RECURSION_DESIRED | RECURSION_AVAILABLE,
            answers: answers.into_iter().collect(),
            ..Self::parse(query)
        }
    }

    #[track_caller]
    pub fn failing(query: &[u8], response_code: u8) -> Self {
        let mut message = Self::answering(query, []);
        message.flags |= u16::from(response_code);
        message
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut packet = Vec::new();
        for field in [self.id, self.flags, 1, self.answers.len() as u16, 0, 0] {
            packet.extend(field.to_be_bytes());
        }
        packet.extend(encode_name(&self.domain));
        packet.extend(self.kind.to_be_bytes());
        packet.extend(IN.to_be_bytes());
        for record in &self.answers {
            packet.extend(encode_name(&record.owner));
            packet.extend(record.kind.to_be_bytes());
            packet.extend(IN.to_be_bytes());
            packet.extend(record.ttl.to_be_bytes());
            packet.extend((record.data.len() as u16).to_be_bytes());
            packet.extend(&record.data);
        }
        packet
    }

    #[track_caller]
    pub fn parse(packet: &[u8]) -> Self {
        assert!(packet.len() >= HEADER, "truncated DNS header");
        let field = |index: usize| u16::from_be_bytes([packet[index * 2], packet[index * 2 + 1]]);
        assert_eq!(field(2), 1, "DNS question count");
        let mut position = HEADER;
        let domain = decode_name(packet, &mut position);
        let kind = take_word(packet, &mut position);
        assert_eq!(take_word(packet, &mut position), IN, "DNS question class");
        let mut records = Vec::new();
        for _ in 0..field(3) + field(4) + field(5) {
            let owner = decode_name(packet, &mut position);
            let kind = take_word(packet, &mut position);
            position += 2;
            let ttl = u32::from(take_word(packet, &mut position)) << 16
                | u32::from(take_word(packet, &mut position));
            let len = usize::from(take_word(packet, &mut position));
            let data = packet[position..position + len].to_vec();
            position += len;
            records.push(Record {
                owner,
                kind,
                ttl,
                data,
            });
        }
        assert_eq!(position, packet.len(), "bytes after the DNS message");
        records.truncate(usize::from(field(3)));
        Self {
            id: field(0),
            flags: field(1),
            domain,
            kind,
            answers: records,
        }
    }

    pub fn is_response(&self) -> bool {
        self.flags & RESPONSE != 0
    }

    pub fn is_truncated(&self) -> bool {
        self.flags & TRUNCATED != 0
    }

    pub fn response_code(&self) -> u8 {
        (self.flags & 0x000f) as u8
    }

    pub fn addresses(&self) -> Vec<IpAddr> {
        self.answers.iter().filter_map(Record::ip).collect()
    }
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(name.len() + 2);
    for label in name.split('.').filter(|label| !label.is_empty()) {
        encoded.push(label.len() as u8);
        encoded.extend(label.as_bytes());
    }
    encoded.push(0);
    encoded
}

#[track_caller]
fn take_word(packet: &[u8], position: &mut usize) -> u16 {
    let word = u16::from_be_bytes([packet[*position], packet[*position + 1]]);
    *position += 2;
    word
}

#[track_caller]
fn decode_name(packet: &[u8], position: &mut usize) -> String {
    let mut labels = Vec::new();
    let mut cursor = *position;
    let mut resume = None;
    for _ in 0..128 {
        let len = usize::from(packet[cursor]);
        if len & 0xc0 == 0xc0 {
            resume.get_or_insert(cursor + 2);
            cursor = (len & 0x3f) << 8 | usize::from(packet[cursor + 1]);
        } else if len == 0 {
            *position = resume.unwrap_or(cursor + 1);
            return labels.join(".");
        } else {
            let label = &packet[cursor + 1..cursor + 1 + len];
            labels.push(String::from_utf8_lossy(label).into_owned());
            cursor += 1 + len;
        }
    }
    panic!("DNS name does not terminate");
}

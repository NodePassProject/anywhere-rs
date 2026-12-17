use std::net::IpAddr;

#[derive(Debug, Default)]
pub(super) struct CidrTrie {
    nodes: Vec<Node>,
}

#[derive(Debug, Default)]
struct Node {
    bits: u128,
    prefix: u32,
    children: [usize; 2],
    entry: Option<usize>,
}

fn branch(bits: u128, prefix: u32) -> usize {
    ((bits >> (127 - prefix)) & 1) as usize
}

pub(super) fn address_bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(ip) => (ip.to_bits() as u128) << 96,
        IpAddr::V6(ip) => ip.to_bits(),
    }
}

impl CidrTrie {
    pub(super) fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub(super) fn insert(&mut self, cidr: &str, ipv6: bool, entry: usize) {
        let width = if ipv6 { 128 } else { 32 };
        let (address, prefix) = match cidr.split_once('/') {
            Some((address, value)) => {
                let Ok(prefix) = value.parse::<u32>() else {
                    return;
                };
                (address, prefix)
            }
            None => (cidr, width),
        };
        let Ok(ip) = address.parse::<IpAddr>() else {
            return;
        };
        if ip.is_ipv6() != ipv6 || prefix > width {
            return;
        }
        let bits = address_bits(ip);
        if self.nodes.is_empty() {
            self.nodes.push(Node::default());
        }
        let mut current = 0;
        while self.nodes[current].prefix < prefix {
            let side = branch(bits, self.nodes[current].prefix);
            let child = self.nodes[current].children[side];
            let mut node = Node {
                bits,
                prefix,
                ..Node::default()
            };
            if child != 0 {
                let other = &self.nodes[child];
                let common = (bits ^ other.bits).leading_zeros().min(prefix);
                if common >= other.prefix {
                    current = child;
                    continue;
                }
                node.prefix = common;
                node.children[branch(other.bits, common)] = child;
            }
            let next = self.nodes.len();
            self.nodes[current].children[side] = next;
            self.nodes.push(node);
            current = next;
        }
        self.nodes[current].entry = Some(entry);
    }

    pub(super) fn lookup(&self, bits: u128) -> Option<usize> {
        let mut node = self.nodes.first()?;
        let mut best = None;
        while (bits ^ node.bits).leading_zeros() >= node.prefix {
            best = node.entry.or(best);
            if node.prefix == 128 {
                break;
            }
            let next = node.children[branch(bits, node.prefix)];
            if next == 0 {
                break;
            }
            node = &self.nodes[next];
        }
        best
    }
}

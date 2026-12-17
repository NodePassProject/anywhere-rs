use std::borrow::Cow;
use std::collections::VecDeque;
use std::ops::Range;

#[derive(Debug, Default)]
pub(super) struct DomainMatcher {
    suffixes: FlatTrie,
    keywords: FlatTrie,
    failure: Vec<usize>,
}

#[derive(Debug, Default)]
struct FlatTrie {
    labels: Vec<u8>,
    nodes: Vec<Node>,
}

#[derive(Debug, Default)]
struct Node {
    label: Range<usize>,
    children: Range<usize>,
    best: (usize, usize),
}

type Pattern<'a> = (&'a [u8], usize);
type SplitPattern = fn(&[u8]) -> (&[u8], &[u8]);

fn split_label(mut host: &[u8]) -> (&[u8], &[u8]) {
    while let Some(trimmed) = host.strip_suffix(b".") {
        host = trimmed;
    }
    match host.iter().rposition(|&b| b == b'.') {
        Some(i) => (&host[i + 1..], &host[..i]),
        None => (host, &[]),
    }
}

fn reversed_labels(host: &[u8]) -> impl Iterator<Item = &[u8]> {
    host.rsplit(|&b| b == b'.')
        .filter(|label| !label.is_empty())
}

impl FlatTrie {
    fn build(patterns: &mut [Pattern<'_>], split: SplitPattern) -> Self {
        let mut trie = Self::default();
        if patterns.is_empty() {
            return trie;
        }
        trie.nodes.reserve(patterns.len() + 1);
        trie.nodes.push(Node::default());
        let mut pending = VecDeque::from([(0, 0, patterns)]);
        while let Some((parent, depth, items)) = pending.pop_front() {
            let start = trie.nodes.len();
            for group in items.chunk_by_mut(|a, b| split(a.0).0 == split(b.0).0) {
                let label = split(group[0].0).0;
                if label.is_empty() {
                    if depth != 0 {
                        let index = group.iter().map(|p| p.1).max().unwrap();
                        trie.nodes[parent].best = (depth, index);
                    }
                    continue;
                }
                let offset = trie.labels.len();
                trie.labels.extend_from_slice(label);
                let child = trie.nodes.len();
                trie.nodes.push(Node {
                    label: offset..trie.labels.len(),
                    ..Node::default()
                });
                for pattern in group.iter_mut() {
                    pattern.0 = split(pattern.0).1;
                }
                pending.push_back((child, depth + 1, group));
            }
            trie.nodes[parent].children = start..trie.nodes.len();
        }
        trie
    }

    fn child(&self, parent: usize, label: &[u8]) -> Option<usize> {
        let range = self.nodes[parent].children.clone();
        let index = self.nodes[range.clone()]
            .binary_search_by(|child| self.labels[child.label.clone()].cmp(label))
            .ok()?;
        Some(range.start + index)
    }
}

impl DomainMatcher {
    pub(super) fn build(
        suffixes: &[(Cow<'_, str>, usize)],
        keywords: &[(Cow<'_, str>, usize)],
    ) -> Self {
        let suffixes = {
            let mut patterns: Vec<_> = suffixes.iter().map(|(s, i)| (s.as_bytes(), *i)).collect();
            patterns.sort_unstable_by(|a, b| reversed_labels(a.0).cmp(reversed_labels(b.0)));
            FlatTrie::build(&mut patterns, split_label)
        };
        let keywords = {
            let mut patterns: Vec<_> = keywords.iter().map(|(s, i)| (s.as_bytes(), *i)).collect();
            patterns.sort_unstable();
            FlatTrie::build(&mut patterns, |bytes| bytes.split_at(bytes.len().min(1)))
        };
        let mut matcher = Self {
            suffixes,
            failure: vec![0; keywords.nodes.len()],
            keywords,
        };
        for parent in 1..matcher.keywords.nodes.len() {
            for child in matcher.keywords.nodes[parent].children.clone() {
                let label = &matcher.keywords.labels[matcher.keywords.nodes[child].label.clone()];
                let fallback = matcher.transition(matcher.failure[parent], label);
                matcher.failure[child] = fallback;
                matcher.keywords.nodes[child].best = matcher.keywords.nodes[child]
                    .best
                    .max(matcher.keywords.nodes[fallback].best);
            }
        }
        matcher
    }

    pub(super) fn is_empty(&self) -> bool {
        self.suffixes.nodes.len() <= 1 && self.keywords.nodes.len() <= 1
    }

    fn transition(&self, mut state: usize, byte: &[u8]) -> usize {
        loop {
            if let Some(child) = self.keywords.child(state, byte) {
                return child;
            }
            if state == 0 {
                return 0;
            }
            state = self.failure[state];
        }
    }

    pub(super) fn lookup(&self, host: &[u8]) -> Option<usize> {
        let mut best = (0, 0);
        if !self.suffixes.nodes.is_empty() {
            let mut node = 0;
            for label in reversed_labels(host) {
                let Some(child) = self.suffixes.child(node, label) else {
                    break;
                };
                node = child;
                best = best.max(self.suffixes.nodes[node].best);
            }
        }
        if best.0 == 0 && !self.keywords.nodes.is_empty() {
            let mut state = 0;
            for byte in host.chunks(1) {
                state = self.transition(state, byte);
                best = best.max(self.keywords.nodes[state].best);
            }
        }
        (best.0 != 0).then_some(best.1)
    }
}

use std::ops::Range;

use crate::random::Pcg32;

pub(crate) const MAX_FRAME_COUNT: usize = 256;
pub(crate) const MAX_ADDED_FRAMES: usize = 10;
const MAX_REMOVED_LENGTH: usize = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CrumbledFrame {
    Crypto { offset: u64, length: usize },
    Ping,
    Padding(usize),
}

fn head(frames: &[CrumbledFrame]) -> (u64, usize) {
    match frames.first() {
        Some(CrumbledFrame::Crypto { offset, length }) => (*offset, *length),
        _ => unreachable!("crumbling starts from CRYPTO data"),
    }
}

pub(crate) fn split_randomly(
    frames: &mut Vec<CrumbledFrame>,
    max_additions: usize,
    random: &mut Pcg32,
) {
    for _ in 0..max_additions {
        let index = random.below(frames.len() as u32) as usize;
        let CrumbledFrame::Crypto { offset, length } = frames[index] else {
            continue;
        };
        if length <= 1 {
            continue;
        }
        let half = length / 2;
        frames[index] = CrumbledFrame::Crypto {
            offset,
            length: half,
        };
        frames.push(CrumbledFrame::Crypto {
            offset: offset + half as u64,
            length: length - half,
        });
    }
}

pub(crate) fn split_at(frames: &mut Vec<CrumbledFrame>, position: usize) {
    let (offset, length) = head(frames);
    debug_assert!(position < length);
    frames[0] = CrumbledFrame::Crypto {
        offset,
        length: position,
    };
    frames.push(CrumbledFrame::Crypto {
        offset: offset + position as u64,
        length: length - position,
    });
}

pub(crate) fn remove_partially(
    part: Range<u64>,
    frames: &mut Vec<CrumbledFrame>,
    random: &mut Pcg32,
) -> Range<u64> {
    let (offset, length) = head(frames);
    debug_assert!(offset < part.start && part.end <= offset + length as u64);
    let kept = (part.start - offset) as usize + (part.end - part.start) as usize / 2;
    debug_assert!(kept < length);
    let removed_offset = offset + kept as u64;
    let removed_length = length - kept;
    frames[0] = CrumbledFrame::Crypto {
        offset,
        length: kept,
    };
    if removed_length == 1 {
        return removed_offset..removed_offset + 1;
    }
    let cut = 1 + random.below(MAX_REMOVED_LENGTH.min(removed_length - 1) as u32) as usize;
    frames.push(CrumbledFrame::Crypto {
        offset: removed_offset + cut as u64,
        length: removed_length - cut,
    });
    removed_offset..removed_offset + cut as u64
}

pub(crate) fn append_ping_and_padding(
    frames: &mut Vec<CrumbledFrame>,
    mut budget: usize,
    random: &mut Pcg32,
) {
    while budget > 0 && frames.len() < MAX_FRAME_COUNT {
        let bound = u32::try_from(budget + 1).unwrap_or(u32::MAX);
        let count = random.below(bound) as usize;
        if count == 0 {
            frames.push(CrumbledFrame::Ping);
            budget -= 1;
        } else {
            frames.push(CrumbledFrame::Padding(count));
            budget -= count;
        }
    }
}

pub(crate) fn permute(frames: &mut [CrumbledFrame], random: &mut Pcg32) {
    for index in (1..frames.len()).rev() {
        let other = random.below(index as u32) as usize;
        frames.swap(index, other);
    }
}

pub(crate) fn find_server_name(client_hello: &[u8]) -> Option<Range<usize>> {
    let mut cursor = Cursor::new(client_hello);
    if cursor.u8()? != 1 {
        return None;
    }
    let message_length = cursor.u24()?;
    cursor.truncate(message_length);
    if cursor.u16()? != 0x0303 {
        return None;
    }
    cursor.skip(32)?;
    cursor.skip_vector8()?;
    cursor.skip_vector16()?;
    cursor.skip_vector8()?;
    let extensions_length = cursor.u16()?;
    cursor.truncate(extensions_length);
    loop {
        if cursor.remaining() < 4 {
            return None;
        }
        if cursor.u16()? != 0 {
            cursor.skip_vector16()?;
            continue;
        }
        let extension_length = cursor.u16()?;
        if cursor.remaining() < extension_length || extension_length < 2 {
            return None;
        }
        cursor.truncate(extension_length);
        let list_length = cursor.u16()?;
        if cursor.remaining() < list_length || list_length < 3 {
            return None;
        }
        cursor.truncate(list_length);
        if cursor.u8()? != 0 {
            return None;
        }
        let name_length = cursor.u16()?;
        if cursor.remaining() < name_length {
            return None;
        }
        return Some(cursor.position..cursor.position + name_length);
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
    end: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            position: 0,
            end: bytes.len(),
        }
    }

    fn remaining(&self) -> usize {
        self.end - self.position
    }

    fn truncate(&mut self, length: usize) {
        if self.remaining() > length {
            self.end = self.position + length;
        }
    }

    fn skip(&mut self, count: usize) -> Option<()> {
        if self.remaining() < count {
            return None;
        }
        self.position += count;
        Some(())
    }

    fn u8(&mut self) -> Option<usize> {
        self.skip(1)?;
        Some(usize::from(self.bytes[self.position - 1]))
    }

    fn u16(&mut self) -> Option<usize> {
        Some(self.u8()? << 8 | self.u8()?)
    }

    fn u24(&mut self) -> Option<usize> {
        Some(self.u8()? << 16 | self.u16()?)
    }

    fn skip_vector8(&mut self) -> Option<()> {
        let length = self.u8()?;
        self.skip(length)
    }

    fn skip_vector16(&mut self) -> Option<()> {
        let length = self.u16()?;
        self.skip(length)
    }
}

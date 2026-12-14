//! Decoder for XMem-framed LZX streams (as produced by `XMemCompress` / [`crate::compress`]).
//!
//! Framing: every frame starts with a big-endian 16-bit compressed size (frame holds 32 KiB of
//! output), or with `0xFF`, BE16 output size, BE16 compressed size. A compressed size of zero
//! ends the stream. The LZX bitstream state (block, trees, repeat offsets) continues across
//! frames, but each frame's bits start afresh and are padded to 16 bits at the end.

use crate::tables::*;

#[derive(Debug, PartialEq, Eq)]
pub enum DecodeError {
    Truncated,
    BadFrame,
    BadBlockType(u8),
    BadTree,
    BadOffset,
    Overrun,
    UnsupportedE8,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LZX decode error: {self:?}")
    }
}
impl std::error::Error for DecodeError {}

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u32,
    n: u32,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Bits {
            data,
            pos,
            buf: 0,
            n: 0,
        }
    }
    fn fill(&mut self) {
        while self.n <= 16 {
            let lo = *self.data.get(self.pos).unwrap_or(&0) as u32;
            let hi = *self.data.get(self.pos + 1).unwrap_or(&0) as u32;
            self.pos += 2;
            self.buf |= ((hi << 8) | lo) << (16 - self.n);
            self.n += 16;
        }
    }
    fn peek(&mut self, k: u32) -> u32 {
        self.fill();
        self.buf >> (32 - k)
    }
    fn skip(&mut self, k: u32) {
        self.buf <<= k;
        self.n -= k;
    }
    fn read(&mut self, k: u32) -> u32 {
        if k == 0 {
            return 0;
        }
        if k > 16 {
            let hi = self.read(k - 16);
            return (hi << 16) | self.read(16);
        }
        let v = self.peek(k);
        self.skip(k);
        v
    }
    /// Bits consumed so far relative to `start`.
    fn consumed_bits(&self, start: usize) -> usize {
        (self.pos - start) * 8 - self.n as usize
    }
    fn overrun(&self) -> bool {
        self.pos > self.data.len() + 2
    }
}

/// Canonical Huffman decoding table (full 16-bit lookup).
struct Tree {
    lens: Vec<u8>,
    table: Vec<u32>, // (symbol << 5) | len, 0 = invalid
}

impl Tree {
    fn new(n: usize) -> Self {
        Tree {
            lens: vec![0; n],
            table: Vec::new(),
        }
    }
    fn build(&mut self) -> Result<(), DecodeError> {
        let mut count = [0u32; 17];
        for &l in &self.lens {
            count[l as usize] += 1;
        }
        count[0] = 0;
        let mut code = 0u32;
        let mut next = [0u32; 17];
        for l in 1..=16 {
            code = (code + count[l - 1]) << 1;
            next[l] = code;
        }
        if self.table.is_empty() {
            self.table = vec![0; 1 << 16];
        } else {
            self.table.iter_mut().for_each(|x| *x = 0);
        }
        let used: u64 = (1..=16).map(|l| (count[l] as u64) << (16 - l)).sum();
        if used > 1 << 16 {
            return Err(DecodeError::BadTree);
        }
        for (sym, &l) in self.lens.iter().enumerate() {
            if l == 0 {
                continue;
            }
            let c = next[l as usize];
            next[l as usize] += 1;
            let lo = (c << (16 - l)) as usize;
            let hi = lo + (1usize << (16 - l));
            for e in &mut self.table[lo..hi] {
                *e = ((sym as u32) << 5) | l as u32;
            }
        }
        Ok(())
    }
    fn decode(&self, b: &mut Bits) -> Result<usize, DecodeError> {
        let e = self.table[b.peek(16) as usize];
        if e == 0 {
            return Err(DecodeError::BadTree);
        }
        b.skip(e & 31);
        Ok((e >> 5) as usize)
    }
}

fn read_lengths(b: &mut Bits, lens: &mut [u8]) -> Result<(), DecodeError> {
    let mut pre = Tree::new(PRETREE_NUM);
    for l in pre.lens.iter_mut() {
        *l = b.read(4) as u8;
    }
    pre.build()?;
    let mut i = 0;
    while i < lens.len() {
        let sym = pre.decode(b)?;
        match sym {
            17 => {
                let run = 4 + b.read(4) as usize;
                for _ in 0..run.min(lens.len() - i) {
                    lens[i] = 0;
                    i += 1;
                }
            }
            18 => {
                let run = 20 + b.read(5) as usize;
                for _ in 0..run.min(lens.len() - i) {
                    lens[i] = 0;
                    i += 1;
                }
            }
            19 => {
                let run = 4 + b.read(1) as usize;
                let d = pre.decode(b)?;
                if d > 16 {
                    return Err(DecodeError::BadTree);
                }
                let v = ((lens[i] as i32 - d as i32 + 17) % 17) as u8;
                for _ in 0..run.min(lens.len() - i) {
                    lens[i] = v;
                    i += 1;
                }
            }
            d => {
                lens[i] = ((lens[i] as i32 - d as i32 + 17) % 17) as u8;
                i += 1;
            }
        }
    }
    Ok(())
}

/// Streaming-capable LZX decoder state.
pub struct Decoder {
    window_size: u32,
    num_slots: usize,
    main: Tree,
    length: Tree,
    aligned: Tree,
    r: [u32; 3],
    block_type: u8,
    block_left: u32,
    header_read: bool,
}

impl Decoder {
    pub fn new(window_size: u32) -> Self {
        let num_slots = num_position_slots(window_size) as usize;
        Decoder {
            window_size,
            num_slots,
            main: Tree::new(NUM_CHARS + num_slots * 8),
            length: Tree::new(NUM_SECONDARY_LENGTHS),
            aligned: Tree::new(ALIGNED_NUM),
            r: [1; 3],
            block_type: 0,
            block_left: 0,
            header_read: false,
        }
    }

    /// Decodes one frame (`data` = its compressed bytes) producing `raw` bytes into `out`.
    fn frame(&mut self, data: &[u8], raw: u32, out: &mut Vec<u8>) -> Result<(), DecodeError> {
        let target = out.len() + raw as usize;
        let mut b = Bits::new(data, 0);
        let mut bit_origin = 0usize; // byte offset where the current bit run started
        if !self.header_read {
            self.header_read = true;
            if b.read(1) != 0 {
                return Err(DecodeError::UnsupportedE8);
            }
        }
        while out.len() < target {
            if self.block_left == 0 {
                self.block_type = b.read(3) as u8;
                let size = (b.read(8) << 16) | (b.read(8) << 8) | b.read(8);
                self.block_left = size;
                match self.block_type {
                    1 | 2 => {
                        if self.block_type == 2 {
                            for l in self.aligned.lens.iter_mut() {
                                *l = b.read(3) as u8;
                            }
                            self.aligned.build()?;
                        }
                        read_lengths(&mut b, &mut self.main.lens[..NUM_CHARS])?;
                        read_lengths(&mut b, &mut self.main.lens[NUM_CHARS..])?;
                        self.main.build()?;
                        read_lengths(&mut b, &mut self.length.lens)?;
                        self.length.build()?;
                    }
                    3 => {
                        let used = b.consumed_bits(bit_origin);
                        let pad = 16 - used % 16;
                        let byte = bit_origin + (used + pad) / 8;
                        let hdr = data.get(byte..byte + 12).ok_or(DecodeError::Truncated)?;
                        for k in 0..3 {
                            self.r[k] =
                                u32::from_le_bytes(hdr[k * 4..k * 4 + 4].try_into().unwrap());
                        }
                        bit_origin = byte + 12;
                        b = Bits::new(data, bit_origin);
                    }
                    t => return Err(DecodeError::BadBlockType(t)),
                }
                if self.block_left == 0 {
                    continue;
                }
            }
            if self.block_type == 3 {
                let n = (self.block_left as usize).min(target - out.len());
                let src = data
                    .get(bit_origin..bit_origin + n)
                    .ok_or(DecodeError::Truncated)?;
                out.extend_from_slice(src);
                self.block_left -= n as u32;
                bit_origin += n;
                b = Bits::new(data, bit_origin);
                continue;
            }
            // Compressed block: decode symbols until the block or the frame is done.
            while self.block_left > 0 && out.len() < target {
                let sym = self.main.decode(&mut b)?;
                if sym < NUM_CHARS {
                    out.push(sym as u8);
                    self.block_left -= 1;
                    continue;
                }
                let s = sym - NUM_CHARS;
                let slot = s >> 3;
                let mut len = (s & 7) as u32 + MIN_MATCH;
                if s & 7 == 7 {
                    len += self.length.decode(&mut b)? as u32;
                }
                let off = match slot {
                    0 => self.r[0],
                    1 => {
                        self.r.swap(0, 1);
                        self.r[0]
                    }
                    2 => {
                        self.r.swap(0, 2);
                        self.r[0]
                    }
                    _ => {
                        if slot >= self.num_slots {
                            return Err(DecodeError::BadOffset);
                        }
                        let eb = EXTRA_BITS[slot] as u32;
                        let extra = if self.block_type == 2 && eb >= 3 {
                            (b.read(eb - 3) << 3) + self.aligned.decode(&mut b)? as u32
                        } else {
                            b.read(eb)
                        };
                        let o = POSITION_BASE[slot] + extra - 2;
                        self.r = [o, self.r[0], self.r[1]];
                        o
                    }
                };
                let start = out.len();
                if off as usize > start || off == 0 || off > self.window_size {
                    return Err(DecodeError::BadOffset);
                }
                if start + len as usize > target || len > self.block_left {
                    return Err(DecodeError::Overrun);
                }
                for k in 0..len as usize {
                    let c = out[start + k - off as usize];
                    out.push(c);
                }
                self.block_left -= len;
            }
            if b.overrun() {
                return Err(DecodeError::Truncated);
            }
        }
        Ok(())
    }
}

/// Decompresses an XMem LZX stream. Stops at the end marker / end of input, or once
/// `limit` bytes were produced (if given).
pub fn decompress(src: &[u8], limit: Option<usize>) -> Result<Vec<u8>, DecodeError> {
    let mut dec = Decoder::new(0x20000);
    let mut out = Vec::with_capacity(limit.unwrap_or(src.len() * 2));
    let mut i = 0usize;
    while i + 2 <= src.len() {
        if limit.is_some_and(|l| out.len() >= l) {
            break;
        }
        let (raw, comp, hdr) = if src[i] == 0xff {
            if i + 5 > src.len() {
                return Err(DecodeError::Truncated);
            }
            (
                u16::from_be_bytes([src[i + 1], src[i + 2]]) as u32,
                u16::from_be_bytes([src[i + 3], src[i + 4]]) as usize,
                5,
            )
        } else {
            (0x8000, u16::from_be_bytes([src[i], src[i + 1]]) as usize, 2)
        };
        if comp == 0 || raw == 0 {
            break;
        }
        let data = src
            .get(i + hdr..i + hdr + comp)
            .ok_or(DecodeError::Truncated)?;
        dec.frame(data, raw, &mut out)?;
        i += hdr + comp;
    }
    Ok(out)
}

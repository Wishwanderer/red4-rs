//! Constant tables shared by the encoder and decoder.

/// Number of extra (footer) bits per position slot.
pub const EXTRA_BITS: [u8; 51] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13, 14, 14, 15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
];

/// Formatted-offset base for every position slot.
pub const fn position_base() -> [u32; 51] {
    let mut t = [0u32; 51];
    let mut i = 1;
    while i < 51 {
        t[i] = t[i - 1] + (1 << EXTRA_BITS[i - 1]);
        i += 1;
    }
    t
}
pub const POSITION_BASE: [u32; 51] = position_base();

/// Number of position slots needed for a window of `window_size` bytes, computed the same
/// way the reference encoder does (start at slot 4 with 4 positions covered).
pub fn num_position_slots(window_size: u32) -> u32 {
    let mut covered = 4u32;
    let mut slot = 4u32;
    loop {
        covered += 1 << EXTRA_BITS[slot as usize];
        slot += 1;
        if covered >= window_size {
            return slot;
        }
    }
}

/// Bit length of a 0..=255 value (used by the block splitter's histogram metric).
pub const fn bit_len_table() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 1;
    while i < 256 {
        let mut v = i;
        let mut n = 0;
        while v != 0 {
            n += 1;
            v >>= 1;
        }
        t[i] = n;
        i += 1;
    }
    t
}
pub const BIT_LEN: [u8; 256] = bit_len_table();

/// Pre-tree delta symbol for `prev - cur` (index offset by 16).
pub fn pretree_delta(prev: u8, cur: u8) -> u8 {
    ((prev as i32 - cur as i32 + 17) % 17) as u8
}

pub const MIN_MATCH: u32 = 2;
pub const MAX_MATCH: u32 = 257;
pub const NUM_CHARS: usize = 256;
pub const NUM_PRIMARY_LENGTHS: u32 = 7;
pub const NUM_SECONDARY_LENGTHS: usize = 249;
pub const PRETREE_NUM: usize = 20;
pub const ALIGNED_NUM: usize = 8;

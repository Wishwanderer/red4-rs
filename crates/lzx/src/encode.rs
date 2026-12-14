//! Bit-exact reimplementation of the LZX encoder statically linked into `cls-red4.dll`
//! (Microsoft XMemCompress, codec LZX, window 128 KiB, partition 512 KiB).
//!
//! The plugin's "unpack" direction recompresses every chunk with this encoder, and the
//! original game data must be reproduced byte for byte, so this module mirrors the reference
//! algorithm step by step: the binary-tree match finder, the cost-based optimal parser and
//! its restart heuristics, the histogram block splitter, block type selection and the
//! pre-tree run coding. It was derived from the disassembly of the shipped binary and is
//! validated against it by differential tests (see `crates/oracle`).
//!
//! Positions are absolute "window positions" (the first input byte is at `window_size`),
//! exactly like the reference, so that all arithmetic (including deliberate quirks) carries
//! over unchanged.

use crate::huffman::TreeScratch;
use crate::tables::*;

const OUT_CAP: usize = 0x97c0;
const PARSE_ENTRIES: usize = 0x100e;
const LIT_CAP: usize = 0x10000;
const DIST_CAP: usize = 0x8000;
const BITMAP_CAP: usize = 0x2000;

#[derive(Clone, Copy, Default)]
struct ParseEntry {
    dist: u32,
    link: u32,
    r: [u32; 3],
    cost: u32,
}

/// Where a binary-tree child link lives.
#[derive(Clone, Copy)]
enum Link {
    Hash(usize),
    Left(u32),
    Right(u32),
}

/// Parameters of an XMem LZX compression context.
#[derive(Clone, Copy, Debug)]
pub struct EncoderParams {
    pub window_size: u32,
    pub partition_size: u32,
}

impl Default for EncoderParams {
    fn default() -> Self {
        EncoderParams {
            window_size: 0x20000,
            partition_size: 0x80000,
        }
    }
}

pub struct Encoder {
    wsize: u32,
    partition: u32,
    num_slots: u32,

    win: Vec<u8>,
    win_off: i64,
    left: Vec<u32>,
    right: Vec<u32>,
    hash: Vec<u32>,

    bitbuf: u32,
    bitcount: i8,
    overflow: bool,

    items: u32,
    ndist: u32,
    dist: Vec<u32>,
    lit: Vec<u8>,
    bitmap: Vec<u8>,
    out_r: [u32; 3],
    r: [u32; 3],
    mtab: [u32; 262],
    slot_tab: [u8; 0x400],
    bufpos: u32,

    out: Vec<u8>,
    out_ptr: usize,
    raw_in_frame: u32,
    last_block_pos: u32,
    split_count: u8,
    popcount: [u8; 256],
    first_block_pending: bool,
    tally_from_scratch: bool,
    first_call: bool,
    parsed_end: u32,
    block_start: u32,

    main_freq: Vec<u16>,
    len_freq: Vec<u16>,
    aligned_freq: Vec<u16>,
    main_len: Vec<u8>,
    len_len: Vec<u8>,
    aligned_len: Vec<u8>,
    main_code: Vec<u16>,
    len_code: Vec<u16>,
    aligned_code: Vec<u16>,
    prev_main: Vec<u8>,
    prev_len: Vec<u8>,
    tree: TreeScratch,

    split_threshold: u32,
    tallied_items: u32,
    tallied_dists: u32,
    parse: Vec<ParseEntry>,

    frames: Vec<(Vec<u8>, u32)>,
}

#[inline]
fn slot_of(tab: &[u8; 0x400], d: u32) -> u32 {
    if d < 0x400 {
        tab[d as usize] as u32
    } else if d < 0x80000 {
        (tab[(d >> 9) as usize].wrapping_add(0x12)) as u32
    } else {
        ((d >> 17) as u8).wrapping_add(0x22) as u32
    }
}

impl Encoder {
    pub fn new(p: EncoderParams) -> Encoder {
        let wsize = p.window_size;
        let partition = p.partition_size;
        let num_slots = num_position_slots(wsize);
        let span = (wsize + 0x1101 + partition) as usize;
        let nmain = 0x100 + num_slots as usize * 8;

        let mut slot_tab = [0u8; 0x400];
        slot_tab[..4].copy_from_slice(&[0, 1, 2, 3]);
        let (mut n, mut at, mut v) = (2usize, 4usize, 4u8);
        while at < 0x400 {
            for _ in 0..n {
                slot_tab[at] = v;
                at += 1;
            }
            for _ in 0..n {
                slot_tab[at] = v + 1;
                at += 1;
            }
            v += 2;
            n <<= 1;
        }
        let mut popcount = [0u8; 256];
        for (i, p) in popcount.iter_mut().enumerate() {
            *p = (i as u32).count_ones() as u8;
        }

        let mut e = Encoder {
            wsize,
            partition,
            num_slots,
            win: vec![0; span + 0x200],
            win_off: -(wsize as i64),
            left: vec![0; span],
            right: vec![0; span],
            hash: vec![0; 0x10000],
            bitbuf: 0,
            bitcount: 0x20,
            overflow: false,
            items: 0,
            ndist: 0,
            dist: vec![0; DIST_CAP],
            lit: vec![0; LIT_CAP],
            bitmap: vec![0; BITMAP_CAP],
            out_r: [1; 3],
            r: [1; 3],
            mtab: [0; 262],
            slot_tab,
            bufpos: wsize,
            out: vec![0; OUT_CAP + 0x20],
            out_ptr: 0,
            raw_in_frame: 0,
            last_block_pos: wsize,
            split_count: 0,
            popcount,
            first_block_pending: true,
            tally_from_scratch: true,
            first_call: true,
            parsed_end: wsize,
            block_start: wsize,
            main_freq: vec![0; 1400],
            len_freq: vec![0; 498],
            aligned_freq: vec![0; 16],
            main_len: vec![0; nmain + 1],
            len_len: vec![0; NUM_SECONDARY_LENGTHS + 1],
            aligned_len: vec![0; ALIGNED_NUM],
            main_code: vec![0; nmain],
            len_code: vec![0; NUM_SECONDARY_LENGTHS],
            aligned_code: vec![0; ALIGNED_NUM],
            prev_main: vec![0; nmain],
            prev_len: vec![0; NUM_SECONDARY_LENGTHS],
            tree: TreeScratch::default(),
            split_threshold: 0,
            tallied_items: 0,
            tallied_dists: 0,
            parse: vec![ParseEntry::default(); PARSE_ENTRIES],
            frames: Vec::new(),
        };
        e.reset();
        e
    }

    /// Context reset performed at the start of every non-streaming XMemCompress call.
    fn reset(&mut self) {
        self.hash.iter_mut().for_each(|x| *x = 0);
        self.win_off = -(self.wsize as i64);
        self.bufpos = self.wsize;
        self.last_block_pos = self.wsize;
        self.bitcount = 0x20;
        self.overflow = false;
        self.r = [1; 3];
        self.out_r = [1; 3];
        self.first_block_pending = true;
        self.tally_from_scratch = true;
        self.bitbuf = 0;
        let nmain = self.main_len.len() - 1;
        self.prev_main.iter_mut().for_each(|x| *x = 0);
        self.prev_len.iter_mut().for_each(|x| *x = 0);
        self.main_len[..256].iter_mut().for_each(|x| *x = 8);
        self.main_len[256..nmain].iter_mut().for_each(|x| *x = 9);
        self.len_len[..NUM_SECONDARY_LENGTHS]
            .iter_mut()
            .for_each(|x| *x = 6);
        self.aligned_len.iter_mut().for_each(|x| *x = 3);
        self.cap_far_slots();
        self.parsed_end = self.bufpos;
        self.block_start = self.bufpos;
        self.raw_in_frame = 0;
        self.first_call = true;
        self.bitmap.iter_mut().for_each(|x| *x = 0);
        self.items = 0;
        self.ndist = 0;
        self.split_count = 0;
        self.r = [1; 3];
        self.out_r = [1; 3];
        self.out_ptr = 0;
        self.split_threshold = 0;
        self.main_freq.iter_mut().for_each(|x| *x = 0);
        self.len_freq.iter_mut().for_each(|x| *x = 0);
        self.aligned_freq.iter_mut().for_each(|x| *x = 0);
        self.win.iter_mut().for_each(|x| *x = 0);
    }

    // ------------------------------------------------------------------ helpers

    #[inline]
    fn wi(&self, pos: u32) -> usize {
        (pos as i64 + self.win_off) as usize
    }
    #[inline]
    fn wb(&self, pos: u32) -> u8 {
        self.win[self.wi(pos)]
    }
    #[inline]
    fn ti(&self, pos: u32) -> usize {
        (pos as i64 + self.win_off) as usize
    }
    #[inline]
    fn l(&self, pos: u32) -> u32 {
        self.left[self.ti(pos)]
    }
    #[inline]
    fn rr(&self, pos: u32) -> u32 {
        self.right[self.ti(pos)]
    }
    fn set_link(&mut self, link: Link, v: u32) {
        match link {
            Link::Hash(h) => self.hash[h] = v,
            Link::Left(p) => {
                let i = self.ti(p);
                self.left[i] = v
            }
            Link::Right(p) => {
                let i = self.ti(p);
                self.right[i] = v
            }
        }
    }
    #[inline]
    fn hash_of(&self, pos: u32) -> usize {
        let i = self.wi(pos);
        u16::from_le_bytes([self.win[i], self.win[i + 1]]) as usize
    }
    #[inline]
    fn slot(&self, d: u32) -> u32 {
        slot_of(&self.slot_tab, d)
    }

    /// Lengths of match headers for slots that cannot occur in this window are made
    /// prohibitively expensive for the parser.
    fn cap_far_slots(&mut self) {
        let first = self.slot_tab[0x100] as u32 + 0x12;
        let mut s = first;
        while s < self.num_slots {
            self.main_len[0x100 + s as usize * 8] = 100;
            s += 1;
        }
    }

    fn put_bits(&mut self, n: i32, v: u32) {
        let sh = (self.bitcount as i32 - n) & 31;
        self.bitbuf |= v.wrapping_shl(sh as u32);
        self.bitcount = (self.bitcount as i32 - n) as i8;
        while self.bitcount < 17 {
            if self.out_ptr >= OUT_CAP {
                self.overflow = true;
                self.out_ptr = 0;
            }
            self.out[self.out_ptr] = (self.bitbuf >> 16) as u8;
            self.out[self.out_ptr + 1] = (self.bitbuf >> 24) as u8;
            self.out_ptr += 2;
            self.bitbuf <<= 16;
            self.bitcount += 16;
        }
    }

    fn flush_frame(&mut self) {
        if self.raw_in_frame != 0 {
            if self.bitcount < 32 {
                self.put_bits(self.bitcount as i32 - 16, 0);
            }
            if self.out_ptr > 0 {
                self.frames
                    .push((self.out[..self.out_ptr].to_vec(), self.raw_in_frame));
            }
        }
        self.raw_in_frame = 0;
        self.bitbuf = 0;
        self.out_ptr = 0;
        self.bitcount = 0x20;
    }

    // ------------------------------------------------------------------ match finder

    /// Inserts `pos` into the binary tree and records the best offset for every length.
    fn find_match(&mut self, pos: u32) -> i32 {
        let h = self.hash_of(pos);
        let mut cand = self.hash[h];
        self.hash[h] = pos;
        let lim = pos.wrapping_sub(self.wsize).wrapping_add(4);
        if cand <= lim {
            let i = self.ti(pos);
            self.right[i] = 0;
            self.left[i] = 0;
            return 0;
        }
        let mut best: i32 = 2;
        let mut lg: i32 = 2; // longest common prefix on the "greater or equal" side
        let mut ll: i32 = 2; // ... on the "less" side
        self.mtab[2] = pos.wrapping_sub(cand).wrapping_add(2);
        let mut lc = Link::Left(pos);
        let mut rc = Link::Right(pos);
        let mut start: i32 = 2;
        let cut;
        'walk: loop {
            let mut k = start;
            let mut diff = self.wb(cand.wrapping_add(k as u32)) as i32
                - self.wb(pos.wrapping_add(k as u32)) as i32;
            let mut full = false;
            if diff == 0 {
                loop {
                    k += 1;
                    if k > 0x100 {
                        full = true;
                        break;
                    }
                    diff = self.wb(cand.wrapping_add(k as u32)) as i32
                        - self.wb(pos.wrapping_add(k as u32)) as i32;
                    if diff != 0 {
                        break;
                    }
                }
            }
            if full {
                loop {
                    best += 1;
                    self.mtab[best as usize] = pos.wrapping_sub(cand).wrapping_add(2);
                    if best >= k {
                        break;
                    }
                }
                cut = true;
                break 'walk;
            }
            if diff < 0 {
                if ll < k {
                    if best < k {
                        loop {
                            best += 1;
                            self.mtab[best as usize] = pos.wrapping_sub(cand).wrapping_add(2);
                            if best >= k {
                                break;
                            }
                        }
                        if k > 0x31 {
                            cut = true;
                            break 'walk;
                        }
                    }
                    ll = k;
                    start = if k <= lg { k } else { lg };
                }
                self.set_link(rc, cand);
                rc = Link::Left(cand);
                cand = self.l(cand);
            } else {
                if lg < k {
                    if best < k {
                        loop {
                            best += 1;
                            self.mtab[best as usize] = pos.wrapping_sub(cand).wrapping_add(2);
                            if best >= k {
                                break;
                            }
                        }
                        if k > 0x31 {
                            cut = true;
                            break 'walk;
                        }
                    }
                    lg = k;
                    start = if ll <= k { ll } else { k };
                }
                self.set_link(lc, cand);
                lc = Link::Right(cand);
                cand = self.rr(cand);
            }
            if lim >= cand {
                cut = false;
                break;
            }
        }
        if cut {
            let (a, b) = (self.l(cand), self.rr(cand));
            self.set_link(lc, a);
            self.set_link(rc, b);
        } else {
            self.set_link(lc, 0);
            self.set_link(rc, 0);
        }

        // Repeat-offset candidates (R0, R1, R2) override tree matches of equal length.
        let mut k: i32 = 0;
        let r0 = self.r[0];
        while k < best
            && self.wb(pos + k as u32) == self.wb(pos.wrapping_sub(r0).wrapping_add(k as u32))
        {
            k += 1;
        }
        let mut skip = false;
        if k > 1 {
            let mut j = k;
            loop {
                self.mtab[j as usize] = 0;
                j -= 1;
                if j <= 1 {
                    break;
                }
            }
            if k > 0x32 {
                skip = true;
            }
        }
        if !skip {
            for (ri, code) in [(1usize, 1u32), (2, 2)] {
                let rv = self.r[ri];
                let mut j: i32 = 0;
                while j < best
                    && self.wb(pos + j as u32)
                        == self.wb(pos.wrapping_sub(rv).wrapping_add(j as u32))
                {
                    j += 1;
                }
                if k < j {
                    loop {
                        k += 1;
                        self.mtab[k as usize] = code;
                        if k >= j {
                            break;
                        }
                    }
                }
            }
        }
        let room = 0x7fff - (pos & 0x7fff) as i32;
        if room < best {
            best = room;
            if room < 2 {
                best = 0;
            }
        }
        best
    }

    /// Inserts `pos` into the tree without collecting matches (compares at most 50 bytes).
    fn insert(&mut self, pos: u32, lim: i32) {
        let h = self.hash_of(pos);
        let mut cand = self.hash[h] as i32;
        self.hash[h] = pos;
        if lim < cand {
            let (mut lg, mut ll, mut start) = (2i32, 2i32, 2i32);
            let mut lc = Link::Left(pos);
            let mut rc = Link::Right(pos);
            loop {
                let mut k = start;
                let mut diff =
                    self.wb(cand as u32 + k as u32) as i32 - self.wb(pos + k as u32) as i32;
                if diff == 0 {
                    loop {
                        k += 1;
                        if k > 0x31 {
                            break;
                        }
                        diff =
                            self.wb(cand as u32 + k as u32) as i32 - self.wb(pos + k as u32) as i32;
                        if diff != 0 {
                            break;
                        }
                    }
                }
                if diff < 0 {
                    if ll < k {
                        if k > 0x31 {
                            let (a, b) = (self.l(cand as u32), self.rr(cand as u32));
                            self.set_link(lc, a);
                            self.set_link(rc, b);
                            return;
                        }
                        start = if k <= lg { k } else { lg };
                        ll = k;
                    }
                    self.set_link(rc, cand as u32);
                    rc = Link::Left(cand as u32);
                    cand = self.l(cand as u32) as i32;
                } else {
                    if lg < k {
                        if k > 0x31 {
                            let (a, b) = (self.l(cand as u32), self.rr(cand as u32));
                            self.set_link(lc, a);
                            self.set_link(rc, b);
                            return;
                        }
                        start = if ll <= k { ll } else { k };
                        lg = k;
                    }
                    self.set_link(lc, cand as u32);
                    lc = Link::Right(cand as u32);
                    cand = self.rr(cand as u32) as i32;
                }
                if !(lim < cand) {
                    break;
                }
            }
            self.set_link(lc, 0);
            self.set_link(rc, 0);
        } else {
            let i = self.ti(pos);
            self.right[i] = 0;
            self.left[i] = 0;
        }
    }

    /// Removes `pos` from the tree if it is the current root of its hash chain.
    fn remove(&mut self, pos: u32, lim: u32) {
        let h = self.hash_of(pos);
        if self.hash[h] != pos {
            return;
        }
        if lim < self.hash[h] {
            let mut slot = Link::Hash(h);
            let mut l = self.l(pos);
            if l <= lim {
                l = 0;
                let i = self.ti(pos);
                self.left[i] = 0;
            }
            let mut r = self.rr(pos);
            if r <= lim {
                r = 0;
                let i = self.ti(pos);
                self.right[i] = 0;
            }
            loop {
                if r < l {
                    if l <= lim {
                        l = 0;
                    }
                    self.set_link(slot, l);
                    if l == 0 {
                        return;
                    }
                    slot = Link::Right(l);
                    l = self.rr(l);
                } else {
                    if r <= lim {
                        r = 0;
                    }
                    self.set_link(slot, r);
                    if r == 0 {
                        return;
                    }
                    slot = Link::Left(r);
                    r = self.l(r);
                }
            }
        }
        self.hash[h] = 0;
        let i = self.ti(pos);
        self.right[i] = 0;
        self.left[i] = 0;
    }

    // ------------------------------------------------------------------ statistics

    fn sym_of(&self, item: u32, d: u32) -> usize {
        let lb = self.lit[item as usize] as u32;
        let s = self.slot(d);
        if lb < 7 {
            (0x100 + s * 8 + lb) as usize
        } else {
            (s * 8 + 0x107) as usize
        }
    }

    fn is_match(&self, item: u32) -> bool {
        self.bitmap[(item >> 3) as usize] & (1 << (item & 7)) != 0
    }

    fn tally(&mut self, mut item: u32, mut di: u32, end: u32) -> u32 {
        let mut n = 0u32;
        while item < end {
            if !self.is_match(item) {
                let b = self.lit[item as usize] as usize;
                self.main_freq[b] = self.main_freq[b].wrapping_add(1);
                n = n.wrapping_add(1);
            } else {
                let d = self.dist[di as usize];
                let lb = self.lit[item as usize] as u32;
                let s = self.slot(d);
                if lb < 7 {
                    let i = (0x100 + s * 8 + lb) as usize;
                    self.main_freq[i] = self.main_freq[i].wrapping_add(1);
                } else {
                    let i = (0x107 + s * 8) as usize;
                    self.main_freq[i] = self.main_freq[i].wrapping_add(1);
                    let j = (lb - 7) as usize;
                    self.len_freq[j] = self.len_freq[j].wrapping_add(1);
                }
                n = n.wrapping_add(2 + lb);
                di += 1;
            }
            item += 1;
        }
        n
    }

    fn tally_fresh(&mut self, item: u32, di: u32, end: u32) -> u32 {
        self.main_freq.iter_mut().for_each(|x| *x = 0);
        self.len_freq.iter_mut().for_each(|x| *x = 0);
        self.tally(item, di, end)
    }

    fn build_trees(&mut self, make_codes: bool) {
        let nmain = 0x100 + self.num_slots as usize * 8;
        self.tree.make_tree(
            nmain,
            &mut self.main_freq,
            &mut self.main_len,
            &mut self.main_code,
            make_codes,
        );
        self.tree.make_tree(
            NUM_SECONDARY_LENGTHS,
            &mut self.len_freq,
            &mut self.len_len,
            &mut self.len_code,
            make_codes,
        );
        self.tree.make_tree(
            ALIGNED_NUM,
            &mut self.aligned_freq,
            &mut self.aligned_len,
            &mut self.aligned_code,
            true,
        );
    }

    /// Gives every unused symbol a default length so the parser can still price it.
    fn fill_default_lengths(&mut self) {
        let nmain = 0x100 + self.num_slots as usize * 8;
        for (i, l) in self.main_len[..nmain].iter_mut().enumerate() {
            if *l == 0 {
                *l = if i < 0x100 { 11 } else { 12 };
            }
        }
        for l in self.len_len[..NUM_SECONDARY_LENGTHS].iter_mut() {
            if *l == 0 {
                *l = 8;
            }
        }
        self.cap_far_slots();
    }

    fn estimate_block_bits(&self) -> u32 {
        let mut est: u32 = 0x4b0;
        for i in 0..0x100 {
            est = est.wrapping_add(self.main_len[i] as u32 * self.main_freq[i] as u32);
        }
        for s in 0..self.num_slots as usize {
            for j in 0..8 {
                let i = 0x100 + s * 8 + j;
                est = est.wrapping_add(
                    (self.main_len[i] as u32 + EXTRA_BITS[s] as u32) * self.main_freq[i] as u32,
                );
            }
        }
        for i in 0..NUM_SECONDARY_LENGTHS {
            est = est.wrapping_add(self.len_len[i] as u32 * self.len_freq[i] as u32);
        }
        est.wrapping_add(7) >> 3
    }

    fn choose_verbatim_or_aligned(&mut self, ndist: u32) -> u32 {
        self.aligned_freq.iter_mut().for_each(|x| *x = 0);
        for i in 0..ndist as usize {
            let d = self.dist[i];
            if d > 15 {
                let a = (d & 7) as usize;
                self.aligned_freq[a] = self.aligned_freq[a].wrapping_add(1);
            }
        }
        let (mut max, mut total) = (0u32, 0u32);
        for i in 0..8 {
            let f = self.aligned_freq[i] as u32;
            if max < f {
                max = f;
            }
            total += f;
        }
        if total / 5 < max && ndist > 99 {
            2
        } else {
            1
        }
    }

    // ------------------------------------------------------------------ block splitting

    fn hist_distance(&self, mut a: u32, mut b: u32, mut da: u32, mut db: u32, n: u32) -> u32 {
        let nsym = ((self.num_slots + 0x20) * 8) as usize;
        if nsym >= 800 {
            return 0;
        }
        let mut ha = vec![0u16; nsym];
        let mut hb = vec![0u16; nsym];
        for _ in 0..n {
            let s = if self.is_match(a) {
                let s = self.sym_of(a, self.dist[da as usize]);
                da += 1;
                s
            } else {
                self.lit[a as usize] as usize
            };
            a += 1;
            ha[s] = ha[s].wrapping_add(1);
            let s = if self.is_match(b) {
                let s = self.sym_of(b, self.dist[db as usize]);
                db += 1;
                s
            } else {
                self.lit[b as usize] as usize
            };
            b += 1;
            hb[s] = hb[s].wrapping_add(1);
        }
        let bl = |c: u16| -> usize {
            if c < 0x100 {
                BIT_LEN[c as usize] as usize
            } else {
                BIT_LEN[(c >> 8) as usize] as usize + 8
            }
        };
        let mut acc: i32 = 0;
        for i in 0..nsym {
            let x = (bl(ha[i]) * bl(ha[i])) as i32;
            let y = (bl(hb[i]) * bl(hb[i])) as i32;
            acc = acc.wrapping_add((x - y).abs());
        }
        acc as u32
    }

    /// Looks for a point where the symbol statistics change enough to warrant a new block.
    /// Returns (items, distances) to put into the next block.
    fn find_split(&mut self, start: u32, items: u32, dists: u32) -> (u32, u32) {
        if items.wrapping_sub(start) < 0x1800 || self.split_count >= 4 {
            return (items, dists);
        }
        let mut cnt = vec![0u16; 1032];
        let mut acc: u16 = 0;
        for b in 0..(items >> 3) {
            if b & 7 == 0 {
                cnt[(b >> 3) as usize] = acc;
            }
            acc = acc.wrapping_add(self.popcount[self.bitmap[b as usize] as usize] as u16);
        }
        let c = |x: u32| cnt[(x >> 6) as usize] as u32;
        let base = start.wrapping_add(0x3f) & !0x3f;
        let mut a = base + 0x800;
        let lim = items.wrapping_sub(0x1000);
        let mut b = base + 0xc00;
        while a < lim {
            if self.hist_distance(a, b, c(a), c(b), 0x400) > 0x578
                && self.hist_distance(b - 0x800, b + 0x400, c(b - 0x800), c(b + 0x400), 0x400)
                    > 0x578
                && self.hist_distance(b - 0xc00, b + 0x800, c(b - 0xc00), c(b + 0x800), 0x400)
                    > 0x578
            {
                let (mut best, mut at) = (0u32, 0u32);
                let (mut x, mut y) = (b - 0x600, b - 0x200);
                while y < b + 0x600 {
                    let d = self.hist_distance(x, y, c(x), c(y), 0x400);
                    if best < d {
                        best = d;
                        at = y;
                    }
                    x += 0x40;
                    y += 0x40;
                }
                if best > 0x6a3 && at.wrapping_sub(base) > 0xfff {
                    self.split_count = self.split_count.wrapping_add(1);
                    return (at, c(at));
                }
            }
            a += 0x400;
            b += 0x400;
        }
        (items, dists)
    }

    // ------------------------------------------------------------------ block output

    fn write_lengths(&mut self, which: u8) {
        let (n, lens, prev): (usize, Vec<u8>, Vec<u8>) = match which {
            0 => (
                0x100,
                self.main_len[..0x101].to_vec(),
                self.prev_main[..0x100].to_vec(),
            ),
            1 => {
                let n = self.num_slots as usize * 8;
                let mut v = self.main_len[0x100..0x100 + n].to_vec();
                v.push(0);
                (n, v, self.prev_main[0x100..0x100 + n].to_vec())
            }
            _ => (
                NUM_SECONDARY_LENGTHS,
                self.len_len[..NUM_SECONDARY_LENGTHS + 1].to_vec(),
                self.prev_len.clone(),
            ),
        };
        let mut lens = lens;
        lens[n] = 0x7b;
        let mut freq = [0u16; 48];
        let run_of = |i: usize, lens: &[u8]| -> usize {
            let mut j = 0;
            while lens[i + 1 + j] == lens[i] {
                j += 1;
            }
            j
        };
        let mut i = 0usize;
        while i < n {
            let r = run_of(i, &lens);
            if r >= 4 {
                if lens[i] == 0 {
                    let r = r.min(0x33);
                    freq[if r < 0x14 { 17 } else { 18 }] += 1;
                    i += r;
                } else {
                    let r = r.min(5);
                    freq[pretree_delta(prev[i], lens[i]) as usize] += 1;
                    freq[19] += 1;
                    i += r;
                }
            } else {
                freq[pretree_delta(prev[i], lens[i]) as usize] += 1;
                i += 1;
            }
        }
        let mut pt_len = [0u8; 24];
        let mut pt_code = [0u16; 24];
        self.tree
            .make_tree(PRETREE_NUM, &mut freq, &mut pt_len, &mut pt_code, true);
        for k in 0..PRETREE_NUM {
            self.put_bits(4, pt_len[k] as u32);
        }
        let mut i = 0usize;
        while i < n {
            let r = run_of(i, &lens);
            let mut run = 1usize;
            let sym = if r >= 4 {
                if lens[i] == 0 {
                    run = r.min(0x33);
                    if run >= 0x14 {
                        18
                    } else {
                        17
                    }
                } else {
                    run = r.min(5);
                    19
                }
            } else {
                pretree_delta(prev[i], lens[i]) as usize
            };
            self.put_bits(pt_len[sym] as i32, pt_code[sym] as u32);
            match sym {
                17 => self.put_bits(4, (run - 4) as u32),
                18 => self.put_bits(5, (run - 0x14) as u32),
                19 => {
                    self.put_bits(1, (run - 4) as u32);
                    let d = pretree_delta(prev[i], lens[i]) as usize;
                    self.put_bits(pt_len[d] as i32, pt_code[d] as u32);
                }
                _ => {}
            }
            i += run;
        }
        match which {
            0 => self.prev_main[..0x100].copy_from_slice(&lens[..0x100]),
            1 => {
                let n = self.num_slots as usize * 8;
                self.prev_main[0x100..0x100 + n].copy_from_slice(&lens[..n]);
            }
            _ => self
                .prev_len
                .copy_from_slice(&lens[..NUM_SECONDARY_LENGTHS]),
        }
    }

    fn emit_items(&mut self, n: u32, aligned: bool) {
        let mut di = 0usize;
        for item in 0..n {
            if !self.is_match(item) {
                let b = self.lit[item as usize] as usize;
                self.put_bits(self.main_len[b] as i32, self.main_code[b] as u32);
                self.raw_in_frame += 1;
            } else {
                let lb = self.lit[item as usize] as u32;
                let d = self.dist[di];
                di += 1;
                let s = self.slot(d);
                if lb < 7 {
                    let sym = (0x100 + s * 8 + lb) as usize;
                    self.put_bits(self.main_len[sym] as i32, self.main_code[sym] as u32);
                } else {
                    let sym = (0x107 + s * 8) as usize;
                    self.put_bits(self.main_len[sym] as i32, self.main_code[sym] as u32);
                    let ls = (lb - 7) as usize;
                    self.put_bits(self.len_len[ls] as i32, self.len_code[ls] as u32);
                }
                let eb = EXTRA_BITS[s as usize] as i32;
                if !aligned || eb < 3 {
                    if eb != 0 {
                        self.put_bits(eb, d & ((1u32 << eb) - 1));
                    }
                } else {
                    if eb > 3 {
                        self.put_bits(eb - 3, ((1u32 << (eb - 3)) - 1) & (d >> 3));
                    }
                    let a = (d & 7) as usize;
                    self.put_bits(self.aligned_len[a] as i32, self.aligned_code[a] as u32);
                }
                self.raw_in_frame += lb + 2;
            }
            if self.raw_in_frame == 0x8000 {
                self.flush_frame();
                self.split_count = 0;
            }
        }
    }

    fn update_out_r(&mut self, ndist: u32) {
        for i in 0..ndist as usize {
            let d = self.dist[i];
            if d != 0 {
                if d < 3 {
                    self.out_r.swap(0, d as usize);
                } else {
                    self.out_r[2] = self.out_r[1];
                    self.out_r[1] = self.out_r[0];
                    self.out_r[0] = d - 2;
                }
            }
        }
    }

    fn emit_uncompressed(&mut self, mut src: u32, size: u32) {
        self.put_bits(self.bitcount as i32 - 16, 0);
        for k in 0..3 {
            let v = self.out_r[k].to_le_bytes();
            self.out[self.out_ptr..self.out_ptr + 4].copy_from_slice(&v);
            self.out_ptr += 4;
        }
        for _ in 0..size {
            self.out[self.out_ptr] = self.wb(src);
            self.out_ptr += 1;
            src += 1;
            self.raw_in_frame += 1;
            if self.raw_in_frame == 0x8000 {
                self.flush_frame();
                self.split_count = 0;
            }
        }
        self.bitbuf = 0;
        self.bitcount = 0x20;
    }

    fn do_block_output(&mut self, nitems: u32, ndist: u32) {
        let size = self.tally_fresh(0, 0, nitems);
        let mut btype = self.choose_verbatim_or_aligned(ndist);
        self.build_trees(true);
        let est = self.estimate_block_bits();
        if est >= size && self.block_start >= self.parsed_end {
            btype = 3;
        }
        self.put_bits(3, btype & 0xff);
        self.put_bits(8, (size >> 16) & 0xff);
        self.put_bits(8, (size >> 8) & 0xff);
        self.put_bits(8, size & 0xff);
        match btype {
            1 => {
                self.write_lengths(0);
                self.write_lengths(1);
                self.write_lengths(2);
                self.emit_items(nitems, false);
                self.update_out_r(ndist);
            }
            2 => {
                self.tree.make_tree(
                    ALIGNED_NUM,
                    &mut self.aligned_freq,
                    &mut self.aligned_len,
                    &mut self.aligned_code,
                    true,
                );
                for k in 0..ALIGNED_NUM {
                    self.put_bits(3, self.aligned_len[k] as u32);
                }
                self.write_lengths(0);
                self.write_lengths(1);
                self.write_lengths(2);
                self.emit_items(nitems, true);
                self.update_out_r(ndist);
            }
            _ => {
                self.update_out_r(ndist);
                self.emit_uncompressed(self.block_start, size);
            }
        }
        self.block_start = self.block_start.wrapping_add(size);
    }

    fn output_block(&mut self) {
        self.first_block_pending = false;
        let (n, nd) = self.find_split(0, self.items, self.ndist);
        self.do_block_output(n, nd);
        if n == self.items {
            self.bitmap.iter_mut().for_each(|x| *x = 0);
            self.items = 0;
            self.ndist = 0;
        } else {
            let from = (n >> 3) as usize;
            let len = ((self.items >> 3) - (n >> 3) + 1) as usize;
            self.bitmap.copy_within(from..from + len, 0);
            let rem = ((self.items - n) >> 3) as usize;
            for x in self.bitmap[rem + 1..rem + 1 + (0x1fff - rem)].iter_mut() {
                *x = 0;
            }
            self.lit.copy_within(n as usize..self.items as usize, 0);
            self.dist.copy_within(nd as usize..self.ndist as usize, 0);
            self.items -= n;
            self.ndist -= nd;
        }
        self.fill_default_lengths();
    }

    fn force_block(&mut self, pos: u32) {
        self.first_block_pending = false;
        self.tally_from_scratch = true;
        self.output_block();
        self.split_threshold = if self.items < 0x1000 {
            0x1000
        } else {
            self.items + 0x1000
        };
        self.last_block_pos = pos;
    }

    fn refresh_stats(&mut self) {
        if self.items != 0 {
            if self.tally_from_scratch {
                self.tally_fresh(0, 0, self.items);
                self.tally_from_scratch = false;
            } else {
                self.tally(self.tallied_items, self.tallied_dists, self.items);
            }
            self.build_trees(false);
            self.fill_default_lengths();
            self.tallied_items = self.items;
            self.tallied_dists = self.ndist;
        }
    }

    /// Before the first block has been written the encoder may throw its parse away and
    /// restart from the last block boundary, now with statistics learned from the data.
    fn try_restart(&mut self, pos: &mut u32) -> bool {
        let w = self.wsize;
        let last = self.last_block_pos;
        self.first_block_pending = false;
        let mut m = w;
        if last.wrapping_sub(w) < w {
            m = last.wrapping_sub(w);
        }
        let thresh = pos.wrapping_sub(last).wrapping_add(m);
        if (self.wi(*pos) as i32) < thresh as i32 {
            return false;
        }
        let (n, _) = self.find_split(0, self.items, self.ndist);
        self.tally_fresh(0, 0, n);
        self.build_trees(false);
        self.fill_default_lengths();
        self.hash.iter_mut().for_each(|x| *x = 0);
        self.bitmap.iter_mut().for_each(|x| *x = 0);
        self.raw_in_frame = 0;
        self.items = 0;
        self.ndist = 0;
        self.split_threshold = n;
        self.r = [1; 3];
        self.out_r = [1; 3];
        self.tally_from_scratch = true;
        *pos = last;
        true
    }

    // ------------------------------------------------------------------ parser

    fn push_literal_at(&mut self, pos: u32) {
        let i = self.items as usize;
        self.lit[i] = self.wb(pos);
        self.items += 1;
    }

    fn push_match(&mut self, len: u32, code: u32) {
        let i = self.items as usize;
        self.bitmap[i >> 3] |= 1 << (i & 7);
        self.lit[i] = (len - 2) as u8;
        self.items += 1;
        self.dist[self.ndist as usize] = code;
        self.ndist += 1;
    }

    fn apply_r(&mut self, code: u32) {
        if code < 3 {
            if code != 0 {
                self.r.swap(0, code as usize);
            }
        } else {
            self.r[2] = self.r[1];
            self.r[1] = self.r[0];
            self.r[0] = code - 2;
        }
    }

    fn insert_after_match(&mut self, at: u32, len: u32, code: u32) {
        let w = self.wsize as i32;
        if code == 3 && len > 16 {
            self.insert(at + 1, at as i32 + 5 - w);
        } else {
            for i in 1..len {
                self.insert(at + i, (at + i) as i32 + 4 - w);
            }
        }
    }

    fn match_cost(&self, len: u32, code: u32) -> u32 {
        let s = self.slot(code) as usize;
        let base = 0x100 + s * 8;
        let c = if len < 9 {
            self.main_len[base + (len - 2) as usize] as u32
        } else {
            self.main_len[base + 7] as u32 + self.len_len[(len - 9) as usize] as u32
        };
        c + EXTRA_BITS[s] as u32
    }

    fn parse(&mut self, n: u32) {
        let mut pos = self.bufpos;
        let end = pos + n;
        let w = self.wsize;
        if !self.first_call {
            let lim = pos as i32 + 4 - w as i32;
            for k in (1..=50u32).rev() {
                self.insert(pos - k, lim);
            }
        } else {
            self.first_call = false;
            self.split_threshold = 10000;
            self.put_bits(1, 0);
        }

        'restart: loop {
            'outer: loop {
                let mut limit_base = pos.wrapping_add(0x8000);
                loop {
                    if pos >= end {
                        break 'outer;
                    }
                    let mut bound = limit_base & !0x7fff;
                    if end < bound {
                        bound = end;
                    }
                    let mut len = self.find_match(pos);
                    let lit = len < 2
                        || (bound < pos + len as u32 && {
                            len = (bound - pos) as i32;
                            len < 2
                        });
                    if lit {
                        self.push_literal_at(pos);
                        pos += 1;
                        limit_base = limit_base.wrapping_add(1);
                        if self.items > 0xfff7 {
                            self.force_block(pos);
                        }
                        continue;
                    }
                    if len < 0x32 {
                        pos = self.optimal_parse(pos, len as u32, bound);
                        continue 'outer;
                    }
                    // Long match at the current position: take it greedily.
                    let len = len as u32;
                    let code = self.mtab[len as usize];
                    self.insert_after_match(pos, len, code);
                    self.push_match(len, code);
                    self.apply_r(code);
                    pos += len;
                    if self.items > 0xfff7 || self.ndist > 0x7ff7 {
                        self.force_block(pos);
                    }
                    continue 'outer;
                }
            }

            self.parsed_end = pos.wrapping_sub(w);
            if n > 0x7fff {
                let lim = pos.wrapping_sub(w).wrapping_add(0x36);
                for k in 1..=50u32 {
                    self.remove(pos - k, lim);
                }
                if (self.wi(pos) as u32) < self.partition.wrapping_add(w) {
                    break 'restart;
                }
                if self.first_block_pending && self.try_restart(&mut pos) {
                    continue 'restart;
                }
                // Slide the window by one partition.
                let p = self.partition as usize;
                let wl = w as usize;
                self.win.copy_within(p..p + wl, 0);
                self.left.copy_within(p..p + wl, 0);
                self.right.copy_within(p..p + wl, 0);
                self.parsed_end = pos.wrapping_sub(w);
                self.win_off -= self.partition as i64;
                break 'restart;
            }
            if self.first_block_pending && self.try_restart(&mut pos) {
                continue 'restart;
            }
            break 'restart;
        }
        self.bufpos = pos;
    }

    /// Cost-based lookahead parse starting with a match of `len` (< 50) at `pos0`.
    /// Returns the position after the emitted path.
    fn optimal_parse(&mut self, pos0: u32, len: u32, bound: u32) -> u32 {
        let w = self.wsize;
        let e = |p: u32| (p - pos0) as usize;
        let mut look_end = pos0 + len;
        self.parse[1].cost = self.main_len[self.wb(pos0) as usize] as u32;
        self.parse[1].link = pos0;
        for l in 2..=len {
            let code = self.mtab[l as usize];
            let c = self.match_cost(l, code);
            let ent = &mut self.parse[l as usize];
            ent.cost = c;
            ent.link = pos0;
            ent.dist = code;
        }
        self.parse[0].cost = 0;
        self.parse[0].r = self.r;

        let mut p = pos0;
        let mut remaining = bound.wrapping_sub(pos0) as i32;
        let tail;
        loop {
            let q = p + 1;
            remaining -= 1;
            // Repeat-offset state on arrival at q.
            let eq = self.parse[e(q)];
            if eq.link != p {
                let from = self.parse[e(eq.link)].r;
                let code = eq.dist;
                self.r = match code {
                    0 => from,
                    1 => [from[1], from[0], from[2]],
                    2 => [from[2], from[1], from[0]],
                    c => [c - 2, from[0], from[1]],
                };
            }
            self.parse[e(q)].r = self.r;
            if look_end == q {
                tail = q;
                break;
            }
            let mut ml = self.find_match(q);
            if bound < q + ml as u32 {
                ml = remaining;
                if remaining < 2 {
                    ml = 0;
                }
            }
            if ml > 0x32 || pos0 + 0xefd <= q + ml as u32 {
                // A long match ends the lookahead.
                let ml = ml as u32;
                let code = self.mtab[ml as usize];
                let t = q + ml;
                self.parse[e(t)].dist = code;
                self.parse[e(t)].link = q;
                if code == 3 && ml > 16 {
                    self.insert(p + 2, q as i32 + 5 - w as i32);
                } else {
                    for i in 1..ml {
                        self.insert(q + i, (q + i) as i32 + 4 - w as i32);
                    }
                }
                self.apply_r(code);
                tail = t;
                break;
            }
            if (ml > 2 || (ml == 2 && self.mtab[2] < 0x800)) && look_end < q + ml as u32 {
                let mut hi = q + ml as u32 - pos0;
                if hi >= 0xefc {
                    hi = 0xefc;
                }
                let lo = look_end + 1 - pos0;
                if lo as i32 <= hi as i32 {
                    for k in lo..=hi {
                        self.parse[k as usize].cost = 0xffff_ffff;
                    }
                }
                look_end = q + ml as u32;
            }
            let base_cost = self.parse[e(q)].cost;
            let lc = self.main_len[self.wb(q) as usize] as u32 + base_cost;
            if lc < self.parse[e(q) + 1].cost {
                self.parse[e(q) + 1].cost = lc;
                self.parse[e(q) + 1].link = q;
            }
            if ml > 1 {
                for l in 2..=ml as u32 {
                    let code = self.mtab[l as usize];
                    let c = self.match_cost(l, code).wrapping_add(base_cost);
                    let ent = &mut self.parse[e(q) + l as usize];
                    if c < ent.cost {
                        ent.cost = c;
                        ent.link = q;
                        ent.dist = code;
                    }
                }
            }
            p = q;
        }

        // Reverse the back-links into forward links and count the steps.
        let mut steps = 0u32;
        let mut cur = tail;
        let mut prev = self.parse[e(cur)].link;
        loop {
            let node = prev;
            steps += 1;
            prev = self.parse[e(node)].link;
            self.parse[e(node)].link = cur;
            cur = node;
            if node == pos0 {
                break;
            }
        }
        while self.items + steps > 0xfff7 || self.ndist + steps > 0x7ff7 {
            self.force_block(pos0);
        }
        let mut at = pos0;
        for _ in 0..steps {
            let to = self.parse[e(at)].link;
            if at + 1 < to {
                let code = self.parse[e(to)].dist;
                self.push_match(to - at, code);
                at = to;
            } else {
                self.push_literal_at(at);
                at += 1;
            }
        }
        if self.split_threshold <= self.items {
            self.refresh_stats();
            self.split_threshold = self.split_threshold.wrapping_add(0x1000);
        }
        if self.first_block_pending && (self.items > 0xfdff || self.ndist > 0x7dff) {
            let mut np = at;
            if self.try_restart(&mut np) {
                return np;
            }
            self.force_block(at);
        }
        at
    }

    // ------------------------------------------------------------------ driver

    fn feed(&mut self, piece: &[u8]) {
        let at = self.wi(self.bufpos);
        self.win[at..at + piece.len()].copy_from_slice(piece);
        if !piece.is_empty() {
            self.parse(piece.len() as u32);
        }
        if !self.overflow {
            self.build_trees(false);
            let _ = self.estimate_block_bits();
            self.fill_default_lengths();
        }
    }

    fn finish(&mut self) {
        while self.items != 0 {
            self.output_block();
        }
        self.flush_frame();
    }
}

/// Error returned by [`compress`].
#[derive(Debug, PartialEq, Eq)]
pub enum CompressError {
    /// The internal 38 KiB per-frame output buffer overflowed (reference: E_FAIL).
    Overflow,
}

/// Equivalent of `XMemCompress` with an LZX context created with window 128 KiB and
/// partition 512 KiB (the parameters used by cls-red4). Returns the framed output.
pub fn compress(src: &[u8]) -> Result<Vec<u8>, CompressError> {
    compress_with(src, EncoderParams::default())
}

pub fn compress_with(src: &[u8], params: EncoderParams) -> Result<Vec<u8>, CompressError> {
    if src.is_empty() {
        return Ok(Vec::new());
    }
    let mut enc = Encoder::new(params);
    for piece in src.chunks(0x8000) {
        enc.feed(piece);
    }
    enc.finish();
    if enc.overflow {
        return Err(CompressError::Overflow);
    }
    let pieces = src.len().div_ceil(0x8000);
    let mut out = Vec::with_capacity(src.len() / 2 + 64);
    for (i, (data, raw)) in enc.frames.iter().enumerate() {
        let comp = data.len() as u32;
        if i + 1 == pieces {
            out.extend_from_slice(&[
                0xff,
                (raw >> 8) as u8,
                *raw as u8,
                (comp >> 8) as u8,
                comp as u8,
            ]);
            out.extend_from_slice(data);
            out.extend_from_slice(&[0; 5]);
        } else {
            out.extend_from_slice(&[(comp >> 8) as u8, comp as u8]);
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

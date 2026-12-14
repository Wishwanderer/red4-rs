//! Length-limited Huffman construction, reproducing the reference encoder exactly.
//!
//! The reference uses the classic heap + "count lengths, then fix up overflow" scheme with a
//! maximum code length of 16. Tie-breaking, the order in which symbols receive lengths, and
//! the in-place frequency fix-up for single-symbol alphabets all influence the produced
//! bitstream, so they are reproduced verbatim (including 16-bit wrapping arithmetic).

pub struct TreeScratch {
    heap: Vec<i16>,
    left: Vec<i16>,
    right: Vec<i16>,
    len_cnt: [u16; 17],
    heapsize: i16,
    depth: i8,
}

impl Default for TreeScratch {
    fn default() -> Self {
        TreeScratch {
            heap: vec![0; 2048],
            left: vec![0; 4096],
            right: vec![0; 4096],
            len_cnt: [0; 17],
            heapsize: 0,
            depth: 0,
        }
    }
}

impl TreeScratch {
    /// Builds code lengths (and optionally canonical codes) for `n` symbols.
    ///
    /// `freq` must hold at least `2 * n` entries: internal node weights are stored after the
    /// leaves. It may be modified (single-symbol alphabets get a dummy second symbol), which
    /// the reference relies on.
    pub fn make_tree(
        &mut self,
        n: usize,
        freq: &mut [u16],
        lens: &mut [u8],
        codes: &mut [u16],
        make_codes: bool,
    ) {
        loop {
            self.heapsize = 0;
            self.heap[1] = 0;
            for i in 0..n {
                lens[i] = 0;
                if freq[i] != 0 {
                    self.heapsize += 1;
                    self.heap[self.heapsize as usize] = i as i16;
                }
            }
            if self.heapsize > 1 {
                self.make_tree2(n, freq, lens, codes);
                if !make_codes {
                    return;
                }
                let mut start = [0i16; 18];
                for i in 1..17 {
                    start[i + 1] = start[i]
                        .wrapping_add(self.len_cnt[i] as i16)
                        .wrapping_mul(2);
                }
                for i in 0..n {
                    let l = lens[i] as usize;
                    codes[i] = start[l] as u16;
                    start[l] = start[l].wrapping_add(1);
                }
                return;
            }
            if self.heapsize == 0 {
                break;
            }
            if self.heap[1] == 0 {
                freq[1] = 1;
            } else {
                freq[0] = 1;
            }
        }
        codes[self.heap[1] as usize] = 0;
    }

    fn downheap(&mut self, freq: &[u16], mut i: i16) {
        let k = self.heap[i as usize];
        let mut j = i * 2;
        while j <= self.heapsize {
            if j < self.heapsize
                && freq[self.heap[j as usize + 1] as usize] < freq[self.heap[j as usize] as usize]
            {
                j += 1;
            }
            let hj = self.heap[j as usize];
            if freq[k as usize] <= freq[hj as usize] {
                break;
            }
            self.heap[i as usize] = hj;
            i = j;
            j = i << 1;
        }
        self.heap[i as usize] = k;
    }

    fn make_tree2(&mut self, n: usize, freq: &mut [u16], lens: &mut [u8], sort: &mut [u16]) {
        let mut i = self.heapsize >> 1;
        while i > 0 {
            self.downheap(freq, i);
            i -= 1;
        }
        let mut sp = 0usize;
        let mut avail = n as i16;
        let mut k;
        loop {
            let a = self.heap[1];
            if (a as i32) < n as i32 {
                sort[sp] = a as u16;
                sp += 1;
            }
            self.heap[1] = self.heap[self.heapsize as usize];
            self.heapsize -= 1;
            self.downheap(freq, 1);
            let b = self.heap[1];
            if (b as i32) < n as i32 {
                sort[sp] = b as u16;
                sp += 1;
            }
            k = avail;
            freq[k as usize] = freq[b as usize].wrapping_add(freq[a as usize]);
            self.heap[1] = k;
            self.downheap(freq, 1);
            self.left[k as usize] = a;
            self.right[k as usize] = b;
            avail += 1;
            if self.heapsize <= 1 {
                break;
            }
        }
        self.make_len(n, k, lens, sort);
    }

    fn count_len(&mut self, n: usize, i: i16) {
        if (i as i32) < n as i32 {
            let d = if self.depth < 16 {
                self.depth as usize
            } else {
                16
            };
            self.len_cnt[d] = self.len_cnt[d].wrapping_add(1);
        } else {
            self.depth += 1;
            self.count_len(n, self.left[i as usize]);
            self.count_len(n, self.right[i as usize]);
            self.depth -= 1;
        }
    }

    fn make_len(&mut self, n: usize, root: i16, lens: &mut [u8], sort: &[u16]) {
        self.len_cnt = [0; 17];
        self.count_len(n, root);
        let mut cum: u16 = 0;
        for b in 0..16u32 {
            cum = cum.wrapping_add(self.len_cnt[16 - b as usize].wrapping_shl(b));
        }
        let mut c = cum as u32;
        while c != 0 {
            self.len_cnt[16] = self.len_cnt[16].wrapping_sub(1);
            for i in (1..=15).rev() {
                if self.len_cnt[i] != 0 {
                    self.len_cnt[i] -= 1;
                    self.len_cnt[i + 1] = self.len_cnt[i + 1].wrapping_add(2);
                    break;
                }
            }
            c -= 1;
        }
        let mut sp = 0usize;
        for l in (1..=16u8).rev() {
            let cnt = self.len_cnt[l as usize];
            if (cnt.wrapping_sub(1) as i16) >= 0 {
                for _ in 0..cnt {
                    lens[sort[sp] as usize] = l;
                    sp += 1;
                }
            }
        }
    }
}

# red4 stream format

Everything here was established from `cls-red4.dll` v21.11.08 rev.1 (32-bit, built
2021-11-08, exports only `ClsMain`) and confirmed by differential tests against it.
All integers are little endian unless noted.

## 1. Input: RDLX containers

The plugin does not parse any particular file format. It scans its whole input byte by byte
for an RDLX container header:

| offset | size | field |
|-------:|-----:|-------|
| 0x00 | 4 | magic, the bytes `RDLX` |
| 0x04 | 4 | `0xFEEEBAAA` |
| 0x08 | 4 | `size`; the container is only used if `size >= ms` (unsigned) |
| 0x0C | 4 | unknown, copied verbatim |
| 0x10 | 4 | `n`, number of chunks |
| 0x14 | 8·n | chunk table |

A header is only recognised if **at least 0x400 bytes of input remain** from its first byte
(the scanner keeps a 1 KiB lookahead and gives up on the final < 1 KiB).

Chunk table entry:

| offset | size | field |
|-------:|-----:|-------|
| 0 | 2 | `comp`: compressed size; values `< 0x20` mean `comp + 0x10000` |
| 2 | 2 | `raw`: uncompressed size; `0` means `0x10000` |
| 4 | 4 | `off`: chunk position, relative to container start, minus 0x13 |

Chunks are processed in table order. A cursor `pos` starts at `0x14 + 8·n` (relative to the
container start). For each entry:

```
gap  = off + 0x13 - pos          (u32 arithmetic; must not be negative)
pos += gap + comp
copy `gap` bytes verbatim
if comp == raw: copy the chunk verbatim (stored chunk)
else:           the chunk is `comp` bytes of XMem LZX (see 3), decoding to `raw` bytes
```

After the last chunk, scanning continues right after it. Bytes not inside a recognised
container pass through unchanged.

## 2. Packed stream (CLS output)

```
0x00  "REFX"
0x04  u32 ms      minimum container size used while packing
0x08  24 zero bytes
0x20  body
```

The body is the input with every LZX chunk replaced by its decompressed bytes. Container
headers, tables, gaps and stored chunks are unchanged. Unpacking runs the same scanner over
the body, with the `ms` from the header. For every non-stored chunk it reads `raw` bytes and
writes `XMemCompress(raw)`. Because the table is untouched, the restored container is
identical only if the encoder reproduces the original compressed bytes exactly. That is
why `red4-lzx` is a bit-exact clone of the encoder.

The 1 KiB end rule is evaluated on whichever stream is being scanned. The original plugin
never checks that a chunk round-trips. `red4` re-encodes every chunk while packing and fails
rather than produce a stream that would restore incorrectly (`verify`, on by default).

## 3. XMem LZX framing

Produced by `XMemCompress` with codec LZX, window 128 KiB, partition 512 KiB, no flags:

```
frame      := BE16 comp_size, comp_size bytes          (32768 output bytes)
last frame := 0xFF, BE16 raw_size, BE16 comp_size, comp_size bytes, 5 zero bytes
```

The input is cut into 32 KiB pieces, giving one frame per piece. The frame for the last
piece uses the `0xFF` form, even when it holds a full 32 KiB. Inside the frames is a single
LZX bitstream (16-bit little-endian words, MSB first). Its block structure and Huffman
state carry across frames, but each frame is padded to 16 bits and starts a fresh bit
buffer. Matches never cross a 32 KiB boundary.

LZX details specific to this encoder:

* Stream header: a single `0` bit (no E8 translation).
* Block header: 3-bit type (1 verbatim, 2 aligned, 3 uncompressed) and 24-bit size, written
  as three 8-bit fields.
* Uncompressed blocks: 1–16 padding bits to a 16-bit boundary (16 if already aligned), then
  R0, R1, R2 (u32 LE), then the raw bytes. No pad byte follows an odd-length block; the
  next block header starts at the next byte.
* Pretree run coding encodes runs of `k + 1` equal lengths as a code for `k` elements
  (symbol 17: 4–19 zeros, 18: 20–51 zeros, 19: 4–5 equal values). The last element of each
  run is coded separately.

## 4. The encoder (summary of `crates/lzx/src/encode.rs`)

* 64K-entry hash on the first two bytes, feeding a binary search tree per hash bucket.
  Match search compares up to 257 bytes. Insert-only updates compare up to 50.
* The repeat offsets R0–R2 are checked after the tree search and override tree matches of
  equal length.
* Optimal parse with a 0xEFC-byte lookahead. Prices come from the current Huffman code
  lengths. Matches longer than 50 are taken greedily.
* Statistics are retallied and trees rebuilt every 0x1000 items, and after each 32 KiB input
  piece.
* Before the first block is written, the encoder may discard its parse and restart from the
  block start with the learned statistics. For inputs under 32 KiB this always happens, so
  everything is parsed twice.
* A block splitter compares symbol histograms of 1 KiB item windows (bit-length-squared
  metric) to find a statistics change. There are at most 4 splits per 32 KiB frame.
* Block type: aligned if the most common low-3-bit pattern of real offsets accounts for more
  than 1/5 of them and there are at least 100 offsets. Otherwise verbatim. Uncompressed if
  the estimated size is at least the raw size.
* Huffman trees are built by a heap-based algorithm with a 16-bit length limit. A
  single-used-symbol alphabet gets a dummy second symbol (frequency 1) written into the
  frequency table, which later estimates then see.

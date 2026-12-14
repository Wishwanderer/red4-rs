//! `red4`: precompressor for RDLX containers (chunked XMem LZX), stream-compatible with the
//! FreeArc plugin `cls-red4.dll` v21.11.08 rev.1.
//!
//! * **pack** (CLS_COMPRESS) scans arbitrary input for RDLX containers and replaces every
//!   LZX-compressed chunk with its decompressed bytes, so a stronger compressor can see
//!   the raw data.
//! * **unpack** (CLS_DECOMPRESS) scans the packed stream the same way and recompresses those
//!   chunks with a bit-exact XMemCompress clone, restoring the original bytes.
//!
//! See `docs/FORMAT.md` for the byte layout.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// Packed stream header magic, "REFX".
pub const REFX_MAGIC: [u8; 4] = *b"REFX";
/// Size of the packed stream header.
pub const REFX_HEADER_LEN: usize = 0x20;
/// Container magic, the bytes "RDLX".
pub const RDLX_MAGIC: [u8; 4] = *b"RDLX";
/// Second container magic dword (little endian 0xFEEEBAAA).
pub const RDLX_MAGIC2: u32 = 0xFEEE_BAAA;
/// Container header size (magic, magic2, size, unknown, chunk count).
pub const RDLX_HEADER_LEN: usize = 0x14;
/// A container is only recognised if at least this many input bytes remain at its start.
pub const MIN_REMAINING: usize = 0x400;
/// Default minimum container size (`ms` parameter).
pub const DEFAULT_MIN_SIZE: u32 = 1024;

const BUF_CAP: usize = 0x80_0000;
const BATCH_BYTES: usize = 64 << 20;

#[derive(Clone, Debug)]
pub struct Options {
    /// Containers whose header size field is below this value are left alone (`ms`).
    pub min_size: u32,
    /// Worker threads for chunk (de)compression.
    pub threads: usize,
    /// When packing, re-encode every decoded chunk and require the original bytes back.
    /// A chunk that does not round-trip makes packing fail instead of producing a stream
    /// that would restore incorrectly (the original plugin does not check this).
    pub verify: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            min_size: DEFAULT_MIN_SIZE,
            threads: 1,
            verify: true,
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// Input ended inside a container header or table, or a read failed.
    Read,
    /// Input ended while copying data that a container table declared.
    Truncated,
    /// The packed stream does not start with a REFX header.
    BadHeader,
    /// An LZX chunk could not be decoded.
    BadChunk {
        offset: u64,
        error: red4_lzx::DecodeError,
    },
    /// A chunk decodes but re-encoding does not reproduce it bit for bit.
    NotReproducible {
        offset: u64,
    },
}

impl Error {
    /// The FreeArc CLS error code the original plugin reports for this condition.
    pub fn cls_code(&self) -> i32 {
        match self {
            Error::Read => -4,
            Error::Io(_) | Error::Truncated => -5,
            Error::BadHeader | Error::BadChunk { .. } => -8,
            Error::NotReproducible { .. } => -1,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Read => write!(f, "unexpected end of input in a container header"),
            Error::Truncated => write!(f, "unexpected end of input inside a container"),
            Error::BadHeader => write!(f, "not a red4 packed stream (missing REFX header)"),
            Error::BadChunk { offset, error } => {
                write!(f, "chunk at input offset {offset}: {error}")
            }
            Error::NotReproducible { offset } => write!(
                f,
                "chunk at input offset {offset} does not recompress to identical bytes; \
                 it cannot be precompressed losslessly"
            ),
        }
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub containers: u64,
    pub chunks_transformed: u64,
    pub chunks_stored: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Pack,
    Unpack,
}

struct Input<R> {
    r: R,
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    eof: bool,
    consumed: u64, // stream offset of buf[0]
}

impl<R: Read> Input<R> {
    fn new(r: R) -> Self {
        Input {
            r,
            buf: vec![0; BUF_CAP],
            pos: 0,
            end: 0,
            eof: false,
            consumed: 0,
        }
    }
    fn avail(&self) -> usize {
        self.end - self.pos
    }
    fn offset(&self) -> u64 {
        self.consumed + self.pos as u64
    }
    fn read_stream(&mut self, dst: &mut [u8]) -> Result<usize> {
        let mut n = 0;
        while n < dst.len() {
            match self.r.read(&mut dst[n..]) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(n)
    }
    fn refill(&mut self) -> Result<()> {
        self.buf.copy_within(self.pos..self.end, 0);
        self.consumed += self.pos as u64;
        self.end -= self.pos;
        self.pos = 0;
        if !self.eof {
            let mut tmp = std::mem::take(&mut self.buf);
            let n = self.read_stream(&mut tmp[self.end..]);
            self.buf = tmp;
            self.end += n?;
        }
        Ok(())
    }
    /// Reads exactly `n` bytes (from the buffer, then the stream).
    fn take(&mut self, n: usize, err: Error) -> Result<Vec<u8>> {
        let mut v = vec![0u8; n];
        let from_buf = n.min(self.avail());
        v[..from_buf].copy_from_slice(&self.buf[self.pos..self.pos + from_buf]);
        self.pos += from_buf;
        if from_buf < n {
            let got = self.read_stream(&mut v[from_buf..])?;
            self.consumed += got as u64;
            if from_buf + got < n {
                return Err(err);
            }
        }
        Ok(v)
    }
    /// Copies `n` bytes straight to `out`.
    fn copy<W: Write>(&mut self, mut n: u64, out: &mut W) -> Result<u64> {
        let total = n;
        while n > 0 {
            if self.avail() == 0 {
                self.refill()?;
                if self.avail() == 0 {
                    return Err(Error::Truncated);
                }
            }
            let k = (n as usize).min(self.avail());
            out.write_all(&self.buf[self.pos..self.pos + k])?;
            self.pos += k;
            n -= k as u64;
        }
        Ok(total)
    }
}

fn is_container(b: &[u8], min_size: u32) -> bool {
    b[..4] == RDLX_MAGIC
        && u32::from_le_bytes(b[4..8].try_into().unwrap()) == RDLX_MAGIC2
        && u32::from_le_bytes(b[8..12].try_into().unwrap()) >= min_size
}

/// Pieces of output belonging to one batch of a container, in stream order.
enum Seg {
    Raw(Vec<u8>),
    Job {
        offset: u64,
        data: Vec<u8>,
        expect: usize,
    },
}

struct Ctx<'a, W: Write> {
    out: &'a mut W,
    mode: Mode,
    opts: &'a Options,
    stats: Stats,
}

impl<W: Write> Ctx<'_, W> {
    fn emit(&mut self, b: &[u8]) -> Result<()> {
        self.out.write_all(b)?;
        self.stats.bytes_out += b.len() as u64;
        Ok(())
    }

    fn run_batch(&mut self, segs: &mut Vec<Seg>) -> Result<()> {
        let jobs: Vec<usize> = segs
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s, Seg::Job { .. }))
            .map(|(i, _)| i)
            .collect();
        let results: Vec<Mutex<Option<Result<Vec<u8>>>>> =
            jobs.iter().map(|_| Mutex::new(None)).collect();
        let next = AtomicUsize::new(0);
        let threads = self.opts.threads.max(1).min(jobs.len().max(1));
        let (mode, verify) = (self.mode, self.opts.verify);
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| loop {
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    if k >= jobs.len() {
                        break;
                    }
                    let Seg::Job {
                        offset,
                        data,
                        expect,
                    } = &segs[jobs[k]]
                    else {
                        unreachable!()
                    };
                    let r = transform(mode, verify, *offset, data, *expect);
                    *results[k].lock().unwrap() = Some(r);
                });
            }
        });
        let mut ri = results.into_iter();
        for seg in segs.drain(..) {
            match seg {
                Seg::Raw(b) => self.emit(&b)?,
                Seg::Job { .. } => {
                    let r = ri.next().unwrap().into_inner().unwrap().unwrap()?;
                    self.emit(&r)?;
                    self.stats.chunks_transformed += 1;
                }
            }
        }
        Ok(())
    }

    fn container<R: Read>(&mut self, inp: &mut Input<R>) -> Result<()> {
        let hdr = inp.take(RDLX_HEADER_LEN, Error::Read)?;
        self.emit(&hdr)?;
        let n = u32::from_le_bytes(hdr[16..20].try_into().unwrap());
        let table_len = n.wrapping_shl(3);
        let table = inp.take(table_len as usize, Error::Read)?;
        self.emit(&table)?;
        self.stats.containers += 1;
        let mut rel = table_len.wrapping_add(RDLX_HEADER_LEN as u32);
        let mut segs: Vec<Seg> = Vec::new();
        let mut pending = 0usize;
        for e in table.chunks_exact(8).take(n as usize) {
            let comp_raw = u16::from_le_bytes([e[0], e[1]]) as u32;
            let uncomp_raw = u16::from_le_bytes([e[2], e[3]]) as u32;
            let off = u32::from_le_bytes(e[4..8].try_into().unwrap());
            let comp = if comp_raw < 0x20 {
                comp_raw + 0x10000
            } else {
                comp_raw
            };
            let uncomp = if uncomp_raw == 0 { 0x10000 } else { uncomp_raw };
            let gap = off.wrapping_sub(rel).wrapping_add(0x13);
            rel = rel.wrapping_add(comp.wrapping_add(gap));
            if gap != 0 {
                if (gap as i32) < 0 {
                    return Err(Error::Truncated);
                }
                if gap as usize > 1 << 20 {
                    self.run_batch(&mut segs)?;
                    pending = 0;
                    let k = inp.copy(gap as u64, self.out)?;
                    self.stats.bytes_out += k;
                } else {
                    segs.push(Seg::Raw(inp.take(gap as usize, Error::Truncated)?));
                }
            }
            if comp == uncomp {
                segs.push(Seg::Raw(inp.take(comp as usize, Error::Truncated)?));
                self.stats.chunks_stored += 1;
            } else {
                let offset = inp.offset();
                let (len, expect) = match self.mode {
                    Mode::Pack => (comp, uncomp),
                    Mode::Unpack => (uncomp, comp),
                };
                let data = inp.take(len as usize, Error::Read)?;
                pending += data.len();
                segs.push(Seg::Job {
                    offset,
                    data,
                    expect: expect as usize,
                });
            }
            if pending >= BATCH_BYTES {
                self.run_batch(&mut segs)?;
                pending = 0;
            }
        }
        self.run_batch(&mut segs)
    }
}

fn transform(mode: Mode, verify: bool, offset: u64, data: &[u8], expect: usize) -> Result<Vec<u8>> {
    match mode {
        Mode::Pack => {
            let raw = red4_lzx::decompress(data, Some(expect))
                .map_err(|error| Error::BadChunk { offset, error })?;
            if raw.len() != expect {
                return Err(Error::NotReproducible { offset });
            }
            if verify && red4_lzx::compress(&raw).ok().as_deref() != Some(data) {
                return Err(Error::NotReproducible { offset });
            }
            Ok(raw)
        }
        // Like the original, emit whatever the encoder produces.
        Mode::Unpack => Ok(red4_lzx::compress(data).unwrap_or_default()),
    }
}

fn scan<R: Read, W: Write>(inp: &mut Input<R>, ctx: &mut Ctx<W>, min_size: u32) -> Result<()> {
    let mut raw_start = inp.pos;
    loop {
        if inp.avail() <= MIN_REMAINING {
            ctx.emit(&inp.buf[raw_start..inp.pos])?;
            inp.refill()?;
            raw_start = inp.pos;
        }
        if inp.eof && inp.avail() < MIN_REMAINING {
            break;
        }
        // Last position that may be examined without refilling first.
        let last = if inp.eof {
            inp.end - MIN_REMAINING
        } else {
            inp.end - MIN_REMAINING - 1
        };
        let window = &inp.buf[inp.pos..last + 12];
        let mut found = None;
        let mut i = 0;
        while i + inp.pos <= last {
            match window[i..].iter().position(|&c| c == b'R') {
                Some(k) if i + k + inp.pos <= last => {
                    let p = i + k;
                    if is_container(&window[p..p + 12], min_size) {
                        found = Some(inp.pos + p);
                        break;
                    }
                    i = p + 1;
                }
                _ => break,
            }
        }
        match found {
            Some(p) => {
                ctx.emit(&inp.buf[raw_start..p])?;
                inp.pos = p;
                ctx.container(inp)?;
                raw_start = inp.pos;
            }
            None => inp.pos = last + 1,
        }
    }
    ctx.emit(&inp.buf[raw_start..inp.end])?;
    inp.pos = inp.end;
    Ok(())
}

/// Precompresses `input` into `output` (FreeArc CLS_COMPRESS direction).
pub fn pack<R: Read, W: Write>(input: R, output: &mut W, opts: &Options) -> Result<Stats> {
    let mut inp = Input::new(input);
    let mut ctx = Ctx {
        out: output,
        mode: Mode::Pack,
        opts,
        stats: Stats::default(),
    };
    let mut hdr = [0u8; REFX_HEADER_LEN];
    hdr[..4].copy_from_slice(&REFX_MAGIC);
    hdr[4..8].copy_from_slice(&opts.min_size.to_le_bytes());
    ctx.emit(&hdr)?;
    scan(&mut inp, &mut ctx, opts.min_size)?;
    ctx.stats.bytes_in = inp.consumed + inp.pos as u64;
    ctx.out.flush()?;
    Ok(ctx.stats)
}

/// Restores the original data from a packed stream (FreeArc CLS_DECOMPRESS direction).
/// The `min_size` stored in the stream header is used; `opts.min_size` is ignored.
pub fn unpack<R: Read, W: Write>(input: R, output: &mut W, opts: &Options) -> Result<Stats> {
    let mut inp = Input::new(input);
    let hdr = inp.take(REFX_HEADER_LEN, Error::Read)?;
    if hdr[..4] != REFX_MAGIC {
        return Err(Error::BadHeader);
    }
    let min_size = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
    let mut ctx = Ctx {
        out: output,
        mode: Mode::Unpack,
        opts,
        stats: Stats::default(),
    };
    scan(&mut inp, &mut ctx, min_size)?;
    ctx.stats.bytes_in = inp.consumed + inp.pos as u64;
    ctx.out.flush()?;
    Ok(ctx.stats)
}

//! FreeArc CLS plugin exposing `ClsMain`, a drop-in replacement for `cls-red4.dll`.
//!
//! Method parameters (as in `arc a -m=red4:t4:ms64k`):
//! * `t<N>`   worker threads (default 1).
//! * `ms<N>`  minimum container size, with optional `k`/`kb`/`m`/`mb`/`g`/`gb` multiplier
//!   (default 1024). Stored in the packed stream and reused when unpacking.
//!
//! A `cls.ini` in the current directory with `[red4] ThreadCount=N` overrides `t`.
//! Extra parameter (not in the original): `nv` disables round-trip verification when packing.

use std::ffi::c_void;
use std::io::{self, Read, Write};

pub type ClsCallback = unsafe extern "C" fn(*mut c_void, i32, *mut c_void, i32) -> i32;

pub const CLS_COMPRESS: i32 = 3;
pub const CLS_DECOMPRESS: i32 = 4;
pub const CLS_GET_PARAMSTR: i32 = 3;
pub const CLS_FULL_READ: i32 = 4096;
pub const CLS_FULL_WRITE: i32 = 6144;
pub const CLS_ERROR_NOT_IMPLEMENTED: i32 = -2;
/// Returned by a host write when it has all the output it needs (FreeArc does this on the
/// final write of an extraction); the codec should stop and report success.
pub const CLS_ERROR_NO_MORE_DATA_REQUIRED: i32 = -9;
/// Returned by the original when its parameters are invalid.
pub const CLS_ERROR_BAD_PARAMS: i32 = -15;

/// Parses a decimal integer the way C `sscanf("%d%s")` does: leading whitespace, optional
/// sign, digits. Returns the value and the unparsed suffix, or `None` without digits.
fn scan_int(s: &str) -> Option<(i32, &str)> {
    let t = s.trim_start();
    let b = t.as_bytes();
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let digits_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == digits_start {
        return None;
    }
    let mut v: i32 = 0;
    for &c in &b[digits_start..i] {
        v = v.wrapping_mul(10).wrapping_add((c - b'0') as i32);
    }
    if b[0] == b'-' {
        v = v.wrapping_neg();
    }
    Some((v, &t[i..]))
}

/// Value with an optional size multiplier; an unknown suffix counts as 1.
fn scan_size(s: &str) -> i32 {
    match scan_int(s) {
        None => 0,
        Some((v, rest)) => {
            let m: i32 = match rest.trim().to_ascii_lowercase().as_str() {
                "g" | "gb" => 1 << 30,
                "m" | "mb" => 1 << 20,
                "k" | "kb" => 1 << 10,
                _ => 1,
            };
            v.wrapping_mul(m)
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Params {
    pub threads: usize,
    pub min_size: u32,
    pub verify: bool,
}

/// Parses a CLS parameter string (`:`-separated tokens). Returns `None` where the original
/// plugin rejects the parameters (a zero or unparsable `ms`).
pub fn parse_params(s: &str) -> Option<Params> {
    let mut p = Params {
        threads: 1,
        min_size: red4::DEFAULT_MIN_SIZE,
        verify: true,
    };
    for tok in s.split(':') {
        if tok == "nv" {
            p.verify = false;
        } else if let Some(v) = tok.strip_prefix("ms") {
            let v = scan_size(v.strip_prefix('=').unwrap_or(v));
            if v == 0 {
                return None;
            }
            p.min_size = v as u32;
        } else if let Some(v) = tok.strip_prefix('t') {
            let v = scan_size(v.strip_prefix('=').unwrap_or(v));
            p.threads = v.max(1) as usize;
        }
    }
    if let Some(n) = ini_thread_count() {
        p.threads = n;
    }
    Some(p)
}

fn ini_thread_count() -> Option<usize> {
    let text = std::fs::read_to_string(std::env::current_dir().ok()?.join("cls.ini")).ok()?;
    let mut in_section = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_section = line
                .trim_matches(|c| c == '[' || c == ']')
                .eq_ignore_ascii_case("red4");
        } else if in_section {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim().eq_ignore_ascii_case("ThreadCount") {
                    return Some(scan_size(v.trim()).max(1) as usize);
                }
            }
        }
    }
    None
}

struct ClsIo<'a> {
    cb: ClsCallback,
    inst: *mut c_void,
    /// First negative code returned by the host, reported back from ClsMain.
    host_err: &'a std::cell::Cell<i32>,
}

/// Debug aid: set RED4_CLS_LOG=<file> to log every host callback.
fn log(op: i32, n: i32, r: i32) {
    if let Some(p) = std::env::var_os("RED4_CLS_LOG") {
        use std::io::Write as _;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
        {
            let _ = writeln!(f, "op={op} n={n} -> {r}");
        }
    }
}

impl Read for ClsIo<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(i32::MAX as usize) as i32;
        let r = unsafe { (self.cb)(self.inst, CLS_FULL_READ, buf.as_mut_ptr() as *mut c_void, n) };
        log(CLS_FULL_READ, n, r);
        if r < 0 {
            self.host_err.set(r);
            return Err(io::Error::other(format!("CLS read failed ({r})")));
        }
        Ok(r as usize)
    }
}

impl Write for ClsIo<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_all(buf)?;
        Ok(buf.len())
    }
    fn write_all(&mut self, mut buf: &[u8]) -> io::Result<()> {
        while !buf.is_empty() {
            let n = buf.len().min(1 << 30);
            let r = unsafe {
                (self.cb)(
                    self.inst,
                    CLS_FULL_WRITE,
                    buf.as_ptr() as *mut c_void,
                    n as i32,
                )
            };
            log(CLS_FULL_WRITE, n as i32, r);
            if r < 0 {
                self.host_err.set(r);
                return Err(io::Error::other(format!("CLS write failed ({r})")));
            }
            buf = &buf[n..];
        }
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn run(op: i32, cb: ClsCallback, inst: *mut c_void) -> i32 {
    let mut pbuf = [0u8; 256];
    let rc = unsafe {
        cb(
            inst,
            CLS_GET_PARAMSTR,
            pbuf.as_mut_ptr() as *mut c_void,
            pbuf.len() as i32,
        )
    };
    let pstr = if rc < 0 {
        String::new()
    } else {
        let end = pbuf.iter().position(|&c| c == 0).unwrap_or(pbuf.len());
        String::from_utf8_lossy(&pbuf[..end]).into_owned()
    };
    let Some(p) = parse_params(&pstr) else {
        return CLS_ERROR_BAD_PARAMS;
    };
    let opts = red4::Options {
        min_size: p.min_size,
        threads: p.threads,
        verify: p.verify,
    };
    let host_err = std::cell::Cell::new(0);
    let r = ClsIo {
        cb,
        inst,
        host_err: &host_err,
    };
    let mut w = ClsIo {
        cb,
        inst,
        host_err: &host_err,
    };
    let res = if op == CLS_COMPRESS {
        red4::pack(r, &mut w, &opts)
    } else {
        red4::unpack(r, &mut w, &opts)
    };
    let rc = match (&res, host_err.get()) {
        (Ok(_), _) => 0,
        // The host said it has everything it needs: a normal end of decompression.
        (Err(_), CLS_ERROR_NO_MORE_DATA_REQUIRED) => 0,
        // Pass the host's own failure code back unchanged.
        (Err(_), h) if h < 0 => h,
        (Err(e), _) => e.cls_code(),
    };
    if let Err(e) = &res {
        log(-1000, 0, rc);
        if let Some(p) = std::env::var_os("RED4_CLS_LOG") {
            let _ = std::fs::write(
                std::path::PathBuf::from(p).with_extension("err"),
                e.to_string(),
            );
        }
    }
    rc
}

/// CLS entry point.
///
/// # Safety
/// `callback` and `instance` must be valid as defined by the FreeArc CLS API.
#[no_mangle]
pub unsafe extern "C" fn ClsMain(op: i32, callback: ClsCallback, instance: *mut c_void) -> i32 {
    log(-op, 0, 0);
    match op {
        CLS_COMPRESS | CLS_DECOMPRESS => {
            std::panic::catch_unwind(|| run(op, callback, instance)).unwrap_or(-1)
        }
        _ => CLS_ERROR_NOT_IMPLEMENTED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ms(s: &str) -> Option<u32> {
        parse_params(s).map(|p| p.min_size)
    }

    #[test]
    fn params_match_original() {
        // Observed behaviour of cls-red4.dll v21.11.08 rev.1.
        assert_eq!(ms(""), Some(1024));
        assert_eq!(ms("ms100"), Some(100));
        assert_eq!(ms("ms=100"), Some(100));
        assert_eq!(ms("ms-100"), Some(-100i32 as u32));
        assert_eq!(ms("ms64k"), Some(65536));
        assert_eq!(ms("ms64kb"), Some(65536));
        assert_eq!(ms("ms64K"), Some(65536));
        assert_eq!(ms("ms2m"), Some(2 << 20));
        assert_eq!(ms("ms4mb"), Some(4 << 20));
        assert_eq!(ms("ms1g"), Some(1 << 30));
        assert_eq!(ms("ms12k3"), Some(12));
        assert_eq!(ms("ms1.5k"), Some(1));
        assert_eq!(ms("ms+5"), Some(5));
        assert_eq!(ms("ms 100"), Some(100));
        assert_eq!(ms("ms00012"), Some(12));
        assert_eq!(ms("ms100:ms200"), Some(200));
        assert_eq!(ms("red4:ms100"), Some(100));
        assert_eq!(ms("MS100"), Some(1024));
        assert_eq!(ms("foo:t4"), Some(1024));
        assert_eq!(ms("msx"), None);
        assert_eq!(ms("ms0"), None);
        assert_eq!(ms("ms"), None);
        assert_eq!(ms("ms=0x10"), None);
    }
}

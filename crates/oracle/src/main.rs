//! Oracle harness for differential testing against the original `cls-red4.dll`.
//!
//! The original plugin is a 32-bit MSVC DLL, so this tool only works when built for
//! `i686-pc-windows-msvc`. It is never shipped; it exists so that every piece of the Rust
//! port can be compared byte-for-byte with the reference implementation.
//!
//! The DLL path is taken from `RED4_ORACLE_DLL` (default: `cls-red4.dll` in the current dir).
//!
//! Commands:
//!   xcompress   <in> <out>               XMemCompress (LZX, window 128K, partition 512K)
//!   xdecompress <in> <out> <raw_size>    XMem stream decompression, as the plugin does it
//!   cls <pack|unpack> <params> <in> <out>  run ClsMain end to end
//!   serve                                 line protocol on stdin/stdout for bulk fuzzing

#[cfg(not(all(windows, target_arch = "x86")))]
fn main() {
    eprintln!("red4-oracle must be built for i686-pc-windows-msvc (the original DLL is 32-bit)");
    std::process::exit(2);
}

#[cfg(all(windows, target_arch = "x86"))]
fn main() {
    imp::main()
}

#[cfg(all(windows, target_arch = "x86"))]
mod imp {
    use std::ffi::{c_void, CString};
    use std::io::{Read, Write};

    extern "system" {
        fn LoadLibraryA(name: *const u8) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    }

    // RVAs of the statically linked XMem entry points inside cls-red4.dll v21.11.08 rev.1
    // (image base 0x10000000). Found by tracing the plugin's worker routines.
    const RVA_CREATE_COMPRESSION_CONTEXT: usize = 0x11aa;
    const RVA_COMPRESS: usize = 0x113a;
    const RVA_DESTROY_COMPRESSION_CONTEXT: usize = 0x1186;
    const RVA_CREATE_DECOMPRESSION_CONTEXT: usize = 0x10d3;
    const RVA_DECOMPRESS_STREAM: usize = 0x1037;
    const RVA_RESET_DECOMPRESSION_CONTEXT: usize = 0x101f;
    const RVA_DESTROY_DECOMPRESSION_CONTEXT: usize = 0x10af;
    const RVA_CLSMAIN: usize = 0x232a0;

    #[repr(C)]
    struct LzxParams {
        flags: u32,
        window_size: u32,
        partition_size: u32,
    }

    type CreateCtx =
        unsafe extern "stdcall" fn(u32, *const LzxParams, u32, *mut *mut c_void) -> i32;
    type Compress =
        unsafe extern "stdcall" fn(*mut c_void, *mut u8, *mut u32, *const u8, u32) -> i32;
    type DecompressStream =
        unsafe extern "stdcall" fn(*mut c_void, *mut u8, *mut u32, *const u8, *mut u32) -> i32;
    type CtxOp = unsafe extern "stdcall" fn(*mut c_void) -> i32;
    type ClsCallback = unsafe extern "C" fn(*mut c_void, i32, *mut c_void, i32) -> i32;
    type ClsMain = unsafe extern "C" fn(i32, ClsCallback, *mut c_void) -> i32;

    pub struct Dll {
        base: usize,
        export_main: usize,
    }

    impl Dll {
        pub fn load() -> Dll {
            let path = std::env::var("RED4_ORACLE_DLL").unwrap_or_else(|_| "cls-red4.dll".into());
            let c = CString::new(path.clone()).unwrap();
            let h = unsafe { LoadLibraryA(c.as_ptr() as *const u8) };
            if h.is_null() {
                eprintln!("cannot load {path}");
                std::process::exit(3);
            }
            // RED4_ORACLE_EXPORT=1: use the exported ClsMain (for testing other builds of the plugin).
            let export_main = if std::env::var_os("RED4_ORACLE_EXPORT").is_some() {
                unsafe { GetProcAddress(h, b"ClsMain\0".as_ptr()) as usize }
            } else {
                0
            };
            Dll {
                base: h as usize,
                export_main,
            }
        }
        unsafe fn f<T: Copy>(&self, rva: usize) -> T {
            let p = self.base + rva;
            std::mem::transmute_copy(&p)
        }

        pub fn xcompress(&self, src: &[u8]) -> Result<Vec<u8>, i32> {
            unsafe {
                let create: CreateCtx = self.f(RVA_CREATE_COMPRESSION_CONTEXT);
                let compress: Compress = self.f(RVA_COMPRESS);
                let destroy: CtxOp = self.f(RVA_DESTROY_COMPRESSION_CONTEXT);
                let params = LzxParams {
                    flags: 0,
                    window_size: 0x20000,
                    partition_size: 0x80000,
                };
                let mut ctx = std::ptr::null_mut();
                let hr = create(0, &params, 0, &mut ctx);
                if hr < 0 {
                    return Err(hr);
                }
                let mut out = vec![0u8; src.len() + src.len() / 2 + 0x1000];
                let mut out_len = out.len() as u32;
                let hr = compress(
                    ctx,
                    out.as_mut_ptr(),
                    &mut out_len,
                    src.as_ptr(),
                    src.len() as u32,
                );
                destroy(ctx);
                if hr < 0 {
                    return Err(hr);
                }
                out.truncate(out_len as usize);
                Ok(out)
            }
        }

        /// Mirrors the plugin's chunk decoder: stream-mode context, 32 KiB output steps,
        /// stop when a call consumes no input.
        pub fn xdecompress(&self, src: &[u8], cap: usize) -> Result<Vec<u8>, i32> {
            unsafe {
                let create: CreateCtx = self.f(RVA_CREATE_DECOMPRESSION_CONTEXT);
                let dec: DecompressStream = self.f(RVA_DECOMPRESS_STREAM);
                let _reset: CtxOp = self.f(RVA_RESET_DECOMPRESSION_CONTEXT);
                let destroy: CtxOp = self.f(RVA_DESTROY_DECOMPRESSION_CONTEXT);
                let params = LzxParams {
                    flags: 0,
                    window_size: 0x20000,
                    partition_size: 0,
                };
                let mut ctx = std::ptr::null_mut();
                let hr = create(0, &params, 1, &mut ctx);
                if hr < 0 {
                    return Err(hr);
                }
                let mut out = Vec::with_capacity(cap);
                let mut buf = vec![0u8; 0x8000];
                let mut pos = 0usize;
                let mut last = 0;
                loop {
                    let mut olen = 0x8000u32;
                    let mut ilen = (src.len() - pos) as u32;
                    last = dec(
                        ctx,
                        buf.as_mut_ptr(),
                        &mut olen,
                        src.as_ptr().add(pos),
                        &mut ilen,
                    );
                    out.extend_from_slice(&buf[..olen as usize]);
                    pos += ilen as usize;
                    if ilen == 0 || last < 0 {
                        break;
                    }
                }
                destroy(ctx);
                if last < 0 && out.is_empty() {
                    return Err(last);
                }
                Ok(out)
            }
        }

        pub fn cls(&self, pack: bool, params: &str, input: &[u8]) -> (i32, Vec<u8>) {
            struct Io<'a> {
                input: &'a [u8],
                pos: usize,
                out: Vec<u8>,
                params: CString,
                partial: bool,
            }
            unsafe extern "C" fn cb(inst: *mut c_void, op: i32, ptr: *mut c_void, n: i32) -> i32 {
                let io = &mut *(inst as *mut Io);
                match op {
                    3 => {
                        // CLS_GET_PARAMSTR
                        let b = io.params.as_bytes_with_nul();
                        if (n as usize) < b.len() {
                            return -1;
                        }
                        std::ptr::copy_nonoverlapping(b.as_ptr(), ptr as *mut u8, b.len());
                        0
                    }
                    4096..=6143 => {
                        let mut n = (n as usize).min(io.input.len() - io.pos);
                        if io.partial && n > 1 {
                            // emulate a host that delivers data in odd-sized pieces
                            n = 1 + (io.pos * 7919 + 13) % n;
                        }
                        std::ptr::copy_nonoverlapping(
                            io.input.as_ptr().add(io.pos),
                            ptr as *mut u8,
                            n,
                        );
                        io.pos += n;
                        n as i32
                    }
                    6144..=8191 => {
                        io.out.extend_from_slice(std::slice::from_raw_parts(
                            ptr as *const u8,
                            n as usize,
                        ));
                        n
                    }
                    _ => -2,
                }
            }
            let mut io = Io {
                input,
                pos: 0,
                out: Vec::new(),
                params: CString::new(params).unwrap(),
                partial: std::env::var_os("RED4_ORACLE_PARTIAL").is_some(),
            };
            let main: ClsMain = if self.export_main != 0 {
                unsafe { std::mem::transmute::<usize, ClsMain>(self.export_main) }
            } else {
                unsafe { self.f(RVA_CLSMAIN) }
            };
            let rc = unsafe {
                main(
                    if pack { 3 } else { 4 },
                    cb,
                    &mut io as *mut Io as *mut c_void,
                )
            };
            (rc, io.out)
        }
    }

    fn read(p: &str) -> Vec<u8> {
        std::fs::read(p).unwrap_or_else(|e| panic!("{p}: {e}"))
    }

    pub fn main() {
        let a: Vec<String> = std::env::args().collect();
        let dll = Dll::load();
        match a.get(1).map(String::as_str) {
            Some("xcompress") => {
                let out = dll.xcompress(&read(&a[2])).expect("XMemCompress failed");
                std::fs::write(&a[3], out).unwrap();
            }
            Some("xdecompress") => {
                let cap: usize = a[4].parse().unwrap();
                let out = dll
                    .xdecompress(&read(&a[2]), cap)
                    .expect("decompress failed");
                std::fs::write(&a[3], out).unwrap();
            }
            Some("cls") => {
                let (rc, out) = dll.cls(a[2] == "pack", &a[3], &read(&a[4]));
                std::fs::write(&a[5], out).unwrap();
                println!("rc={rc}");
                std::process::exit(if rc == 0 { 0 } else { 1 });
            }
            Some("serve") => serve(&dll),
            _ => {
                eprintln!("usage: red4-oracle xcompress|xdecompress|cls|serve ...");
                std::process::exit(2);
            }
        }
    }

    /// Binary request/response protocol for fuzzers:
    /// request  = op:u8 (1=xcompress, 2=xdecompress, 3=cls pack, 4=cls unpack) len:u32 payload
    ///            (for 3/4 payload = paramlen:u32 params bytes data)
    /// response = rc:i32 len:u32 payload
    fn serve(dll: &Dll) {
        let mut stdin = std::io::stdin().lock();
        let mut stdout = std::io::stdout().lock();
        loop {
            let mut hdr = [0u8; 5];
            if stdin.read_exact(&mut hdr).is_err() {
                return;
            }
            let len = u32::from_le_bytes(hdr[1..5].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; len];
            stdin.read_exact(&mut payload).unwrap();
            let (rc, out) = match hdr[0] {
                1 => match dll.xcompress(&payload) {
                    Ok(o) => (0, o),
                    Err(e) => (e, vec![]),
                },
                2 => match dll.xdecompress(&payload, 0x10000) {
                    Ok(o) => (0, o),
                    Err(e) => (e, vec![]),
                },
                3 | 4 => {
                    let pl = u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize;
                    let params = String::from_utf8_lossy(&payload[4..4 + pl]).into_owned();
                    dll.cls(hdr[0] == 3, &params, &payload[4 + pl..])
                }
                _ => (-2, vec![]),
            };
            stdout.write_all(&rc.to_le_bytes()).unwrap();
            stdout.write_all(&(out.len() as u32).to_le_bytes()).unwrap();
            stdout.write_all(&out).unwrap();
            stdout.flush().unwrap();
        }
    }
}

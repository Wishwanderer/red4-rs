//! Differential tester: compares the Rust port with the original DLL (through `red4-oracle
//! serve`, which must be built for i686 and pointed at the DLL with RED4_ORACLE_DLL).
//!
//! usage: red4-difftest lzx <oracle.exe> <iterations> [seed] [corpus files...]

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};

struct Oracle {
    child: Child,
}

impl Oracle {
    fn spawn(path: &str) -> Oracle {
        let child = Command::new(path)
            .arg("serve")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn oracle");
        Oracle { child }
    }
    fn call(&mut self, op: u8, payload: &[u8]) -> (i32, Vec<u8>) {
        let stdin = self.child.stdin.as_mut().unwrap();
        stdin.write_all(&[op]).unwrap();
        stdin
            .write_all(&(payload.len() as u32).to_le_bytes())
            .unwrap();
        stdin.write_all(payload).unwrap();
        stdin.flush().unwrap();
        let out = self.child.stdout.as_mut().unwrap();
        let mut h = [0u8; 8];
        out.read_exact(&mut h).unwrap();
        let rc = i32::from_le_bytes(h[..4].try_into().unwrap());
        let n = u32::from_le_bytes(h[4..].try_into().unwrap()) as usize;
        let mut v = vec![0; n];
        out.read_exact(&mut v).unwrap();
        (rc, v)
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
}

fn gen(r: &mut Rng, corpus: &[Vec<u8>]) -> Vec<u8> {
    let size = match r.below(10) {
        0 => r.below(64) as usize + 1,
        1 => r.below(4096) as usize + 1,
        2 => 0x8000 + r.below(3) as usize - 1,
        3 => 0x10000 - r.below(2) as usize,
        4 => r.below(0x30000) as usize + 1,
        _ => r.below(0x10000) as usize + 1,
    };
    let kind = r.below(6);
    let mut v = Vec::with_capacity(size);
    match kind {
        0 => (0..size).for_each(|_| v.push(r.next() as u8)),
        1 => {
            let alpha = r.below(16) + 1;
            (0..size).for_each(|_| v.push(b'a' + r.below(alpha) as u8));
        }
        2 | 3 if !corpus.is_empty() => {
            let f = &corpus[r.below(corpus.len() as u64) as usize];
            if f.len() > size {
                let at = r.below((f.len() - size) as u64) as usize;
                v.extend_from_slice(&f[at..at + size]);
            } else {
                v.extend_from_slice(f);
            }
        }
        _ => {
            // LZ-friendly: copies from earlier data at assorted distances, with noise.
            while v.len() < size {
                if v.len() > 8 && r.below(3) != 0 {
                    let far = if r.below(2) == 0 { 64 } else { 0x20000 };
                    let d = 1 + r.below(v.len().min(far) as u64) as usize;
                    let lmax = if r.below(4) == 0 { 300 } else { 12 };
                    let l = 2 + r.below(lmax) as usize;
                    for _ in 0..l {
                        let c = v[v.len() - d];
                        v.push(c);
                    }
                } else {
                    v.push(r.next() as u8 & if r.below(2) == 0 { 0x0f } else { 0xff });
                }
            }
            v.truncate(size);
        }
    }
    v
}

fn rdlx(r: &mut Rng, corpus: &[Vec<u8>], ms: u32) -> Vec<u8> {
    let nmax = if r.below(4) == 0 { 40 } else { 6 };
    let n = 1 + r.below(nmax) as usize;
    let mut chunks: Vec<(u32, u32, Vec<u8>, u32)> = Vec::new(); // (comp, uncomp, bytes, gap)
    let mut total = 0u32;
    for _ in 0..n {
        let mut raw = gen(r, corpus);
        let full = r.below(4) == 0;
        if full {
            raw.resize(0x10000, 0x41);
        }
        raw.truncate(0x10000);
        let gap = if r.below(5) == 0 {
            r.below(40) as u32
        } else {
            0
        };
        let stored = r.below(6) == 0;
        let comp = if stored {
            raw.clone()
        } else {
            red4_lzx::compress(&raw).unwrap()
        };
        let ok = |c: usize| (0x20..0x10000).contains(&c) || (0x10000..0x10020).contains(&c);
        if !ok(comp.len()) {
            continue;
        }
        if stored && raw.len() < 0x20 {
            continue;
        }
        total += raw.len() as u32;
        chunks.push((comp.len() as u32, raw.len() as u32, comp, gap));
    }
    let size = match r.below(4) {
        0 => ms.saturating_sub(1 + r.below(10) as u32),
        1 => ms,
        _ => total.max(ms),
    };
    let mut v = Vec::new();
    v.extend_from_slice(b"RDLX");
    v.extend_from_slice(&0xFEEEBAAAu32.to_le_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(&(r.next() as u32).to_le_bytes());
    v.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
    let mut rel = 0x14 + 8 * chunks.len() as u32;
    let mut body = Vec::new();
    for (comp, uncomp, bytes, gap) in &chunks {
        for _ in 0..*gap {
            body.push(r.next() as u8);
        }
        rel += gap;
        let off = rel - 0x13;
        v.extend_from_slice(&((comp & 0xffff) as u16).to_le_bytes());
        v.extend_from_slice(&((uncomp & 0xffff) as u16).to_le_bytes());
        v.extend_from_slice(&off.to_le_bytes());
        body.extend_from_slice(bytes);
        rel += comp;
    }
    v.extend_from_slice(&body);
    v
}

fn stream(r: &mut Rng, corpus: &[Vec<u8>], ms: u32) -> Vec<u8> {
    let mut v = Vec::new();
    let parts = 1 + r.below(5);
    for _ in 0..parts {
        match r.below(5) {
            0 => {
                let g = gen(r, corpus);
                v.extend_from_slice(&g[..g.len().min(5000)]);
            }
            1 => {
                v.extend_from_slice(b"RDLX");
                v.extend_from_slice(&(r.next() as u32).to_le_bytes());
            }
            _ => v.extend(rdlx(r, corpus, ms)),
        }
        if r.below(3) == 0 {
            for _ in 0..r.below(3000) {
                v.push(r.next() as u8);
            }
        }
    }
    if r.below(4) == 0 {
        // container that starts inside the last KiB (never recognised)
        let c = rdlx(r, corpus, ms);
        v.extend_from_slice(&c[..c.len().min(0x3ff)]);
    }
    v
}

fn with_params(params: &str, data: &[u8]) -> Vec<u8> {
    let mut p = (params.len() as u32).to_le_bytes().to_vec();
    p.extend_from_slice(params.as_bytes());
    p.extend_from_slice(data);
    p
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("lzx") => {
            let mut o = Oracle::spawn(&a[2]);
            let iters: u64 = a[3].parse().unwrap();
            let seed: u64 = a
                .get(4)
                .map(|s| s.parse().unwrap())
                .unwrap_or(0x9e3779b97f4a7c15);
            let corpus: Vec<Vec<u8>> = a
                .iter()
                .skip(5)
                .filter_map(|p| std::fs::read(p).ok())
                .collect();
            let mut r = Rng(seed | 1);
            let (mut ok, mut bad) = (0, 0);
            let big = std::env::var_os("RED4_BIG").is_some();
            for it in 0..iters {
                let mut input = gen(&mut r, &corpus);
                if big {
                    // > partition size: exercises the window slide
                    while input.len() < 0x90000 + (it as usize * 0x11111) % 0x100000 {
                        let more = gen(&mut r, &corpus);
                        input.extend_from_slice(&more);
                    }
                }
                let (rc, want) = o.call(1, &input);
                let got = red4_lzx::compress(&input);
                let same = rc >= 0 && got.as_deref() == Ok(&want[..]);
                if same {
                    ok += 1
                } else {
                    bad += 1;
                    let name = format!("fail_{it}.bin");
                    std::fs::write(&name, &input).unwrap();
                    let g = got.unwrap_or_default();
                    let first = g.iter().zip(&want).position(|(x, y)| x != y);
                    eprintln!(
                        "MISMATCH it={it} len={} want={} got={} first_diff={first:?} saved {name}",
                        input.len(),
                        want.len(),
                        g.len()
                    );
                }
                // decoder check against the original's output
                match red4_lzx::decompress(&want, None) {
                    Ok(d) if d == input => {}
                    Ok(d) => {
                        eprintln!(
                            "DECODE MISMATCH it={it} len={} got={}",
                            input.len(),
                            d.len()
                        );
                    }
                    Err(e) => {
                        eprintln!("DECODE ERROR it={it} len={}: {e}", input.len());
                    }
                }
                if bad > 10 {
                    break;
                }
            }
            println!("lzx: {ok} identical, {bad} mismatches");
            if bad > 0 {
                std::process::exit(1);
            }
        }

        Some("mkstream") => {
            // mkstream <seed> <out> [corpus...]: write one synthetic stream with containers
            let seed: u64 = a[2].parse().unwrap();
            let corpus: Vec<Vec<u8>> = a
                .iter()
                .skip(4)
                .filter_map(|p| std::fs::read(p).ok())
                .collect();
            let mut r = Rng(seed | 1);
            let mut v = Vec::new();
            for _ in 0..3 {
                v.extend(stream(&mut r, &corpus, 1024));
                v.extend(rdlx(&mut r, &corpus, 1024));
            }
            v.extend(std::iter::repeat_n(0u8, 2048));
            std::fs::write(&a[3], v).unwrap();
        }

        Some("mkvectors") => {
            // mkvectors <oracle.exe> <dir>: deterministic inputs + the original DLL's outputs
            let mut o = Oracle::spawn(&a[2]);
            let dir = std::path::Path::new(&a[3]);
            std::fs::create_dir_all(dir.join("lzx")).unwrap();
            std::fs::create_dir_all(dir.join("red4")).unwrap();
            let mut r = Rng(0x5eed);
            let text: Vec<u8> = {
                let words = [
                    "the", "quick", "archive", "chunk", "window", "offset", "lzx", "block", "tree",
                    "length",
                ];
                let mut v = Vec::new();
                while v.len() < 9000 {
                    v.extend_from_slice(words[r.below(10) as usize].as_bytes());
                    v.push(if r.below(9) == 0 { b'\n' } else { b' ' });
                }
                v
            };
            let mut cases: Vec<(&str, Vec<u8>)> =
                vec![("one_byte", b"a".to_vec()), ("text_9k", text.clone())];
            let rnd = |r: &mut Rng, n: usize| (0..n).map(|_| r.next() as u8).collect::<Vec<u8>>();
            cases.push(("random_32768", rnd(&mut r, 32768)));
            cases.push(("random_32769", rnd(&mut r, 32769)));
            cases.push(("random_101", rnd(&mut r, 101)));
            let mut lz = Vec::new();
            while lz.len() < 70000 {
                lz.extend(gen(&mut r, std::slice::from_ref(&text)));
            }
            lz.truncate(70000);
            cases.push(("mixed_70000", lz));
            let mut z = vec![0u8; 65536];
            z[100] = 1;
            z[40000] = 7;
            cases.push(("sparse_65536", z));
            for (name, data) in &cases {
                let (rc, out) = o.call(1, data);
                assert_eq!(rc, 0);
                std::fs::write(dir.join("lzx").join(format!("{name}.raw")), data).unwrap();
                std::fs::write(dir.join("lzx").join(format!("{name}.lzx")), &out).unwrap();
            }
            let mut r = Rng(0xc0ffee);
            let mut s = Vec::new();
            s.extend_from_slice(&text[..3000]);
            for _ in 0..3 {
                s.extend(rdlx(&mut r, std::slice::from_ref(&text), 1024));
                s.extend_from_slice(&text[..777]);
            }
            s.extend(vec![0u8; 1500]);
            let (rc, packed) = o.call(3, &with_params("ms1024", &s));
            assert_eq!(rc, 0);
            std::fs::write(dir.join("red4").join("stream.raw"), &s).unwrap();
            std::fs::write(dir.join("red4").join("stream.packed"), &packed).unwrap();
            println!("vectors written");
        }
        Some("cls") => {
            let mut o = Oracle::spawn(&a[2]);
            let iters: u64 = a[3].parse().unwrap();
            let seed: u64 = a.get(4).map(|s| s.parse().unwrap()).unwrap_or(7);
            let corpus: Vec<Vec<u8>> = a
                .iter()
                .skip(5)
                .filter_map(|p| std::fs::read(p).ok())
                .collect();
            let mut r = Rng(seed | 1);
            let (mut ok, mut bad) = (0, 0);
            for it in 0..iters {
                let ms = [1024u32, 1, 65536, 300][r.below(4) as usize];
                let params = format!("t{}:ms{}", 1 + r.below(4), ms);
                let input = stream(&mut r, &corpus, ms);
                let opts = red4::Options {
                    min_size: ms,
                    threads: 1 + r.below(4) as usize,
                    verify: true,
                };
                let (orc, opack) = o.call(3, &with_params(&params, &input));
                let mut mpack = Vec::new();
                let mres = red4::pack(&input[..], &mut mpack, &opts);
                let mut fails = Vec::new();
                if orc != 0 || mres.is_err() {
                    if !(orc != 0 && mres.is_err()) {
                        fails.push(format!("pack rc differ: orig {orc} ours {:?}", mres.err()));
                    }
                } else {
                    if opack != mpack {
                        fails.push(format!(
                            "pack output differs ({} vs {})",
                            opack.len(),
                            mpack.len()
                        ));
                    }
                    let (urc, ounpack) = o.call(4, &with_params("", &mpack));
                    if urc != 0 || ounpack != input {
                        fails.push(format!(
                            "original unpack of ours rc={urc} same={}",
                            ounpack == input
                        ));
                    }
                    let mut mun = Vec::new();
                    let res = red4::unpack(&opack[..], &mut mun, &opts);
                    if res.is_err() || mun != input {
                        fails.push(format!(
                            "our unpack of original: {:?} same={}",
                            res.err(),
                            mun == input
                        ));
                    }
                }
                if fails.is_empty() {
                    ok += 1
                } else {
                    bad += 1;
                    let name = format!("clsfail_{it}.bin");
                    std::fs::write(&name, &input).unwrap();
                    eprintln!(
                        "FAIL it={it} params={params} len={} saved {name}: {}",
                        input.len(),
                        fails.join("; ")
                    );
                }
                if bad > 5 {
                    break;
                }
            }
            println!("cls: {ok} identical, {bad} failing");
            if bad > 0 {
                std::process::exit(1);
            }
        }
        _ => eprintln!("usage: red4-difftest lzx <oracle.exe> <iterations> [seed] [corpus...]"),
    }
}

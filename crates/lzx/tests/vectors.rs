//! Golden vectors: `.lzx` files are the output of the original cls-red4.dll encoder for the
//! matching `.raw` inputs (generated with `red4-difftest mkvectors`).

use std::path::PathBuf;

fn vectors() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/lzx");
    let mut v = Vec::new();
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "raw") {
            let raw = std::fs::read(&p).unwrap();
            let lzx = std::fs::read(p.with_extension("lzx")).unwrap();
            v.push((
                p.file_stem().unwrap().to_string_lossy().into_owned(),
                raw,
                lzx,
            ));
        }
    }
    assert!(v.len() >= 7);
    v
}

#[test]
fn encoder_matches_original() {
    for (name, raw, lzx) in vectors() {
        assert_eq!(red4_lzx::compress(&raw).unwrap(), lzx, "{name}");
    }
}

#[test]
fn decoder_reads_original() {
    for (name, raw, lzx) in vectors() {
        assert_eq!(red4_lzx::decompress(&lzx, None).unwrap(), raw, "{name}");
        assert_eq!(
            red4_lzx::decompress(&lzx, Some(raw.len())).unwrap(),
            raw,
            "{name}"
        );
    }
}

#[test]
fn roundtrip_assorted() {
    let mut x: u64 = 0x1234_5678;
    for n in [
        0usize, 1, 2, 3, 31, 32, 255, 4096, 32767, 32768, 32769, 65535, 65536, 100_000,
    ] {
        let data: Vec<u8> = (0..n)
            .map(|i| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if i % 3 == 0 {
                    x as u8
                } else {
                    (i / 7) as u8
                }
            })
            .collect();
        let c = red4_lzx::compress(&data).unwrap();
        assert_eq!(red4_lzx::decompress(&c, None).unwrap(), data, "n={n}");
    }
}

#[test]
fn decoder_rejects_garbage() {
    assert!(red4_lzx::decompress(&[0x00, 0x10, 0xff, 0xff], None).is_err());
    let lzx = red4_lzx::compress(b"hello hello hello hello").unwrap();
    assert!(red4_lzx::decompress(&lzx[..lzx.len() - 9], None).is_err());
}

//! Container-level tests. `stream.packed` is the original plugin's output for `stream.raw`.

use std::path::PathBuf;

fn td(name: &str) -> Vec<u8> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/red4")
            .join(name),
    )
    .unwrap()
}

fn pack(data: &[u8], opts: &red4::Options) -> red4::Result<Vec<u8>> {
    let mut out = Vec::new();
    red4::pack(data, &mut out, opts).map(|_| out)
}

fn unpack(data: &[u8], threads: usize) -> red4::Result<Vec<u8>> {
    let mut out = Vec::new();
    let opts = red4::Options {
        threads,
        ..Default::default()
    };
    red4::unpack(data, &mut out, &opts).map(|_| out)
}

#[test]
fn pack_matches_original() {
    let raw = td("stream.raw");
    for threads in [1, 4] {
        let opts = red4::Options {
            threads,
            ..Default::default()
        };
        assert_eq!(pack(&raw, &opts).unwrap(), td("stream.packed"));
    }
}

#[test]
fn unpack_original_stream() {
    for threads in [1, 3] {
        assert_eq!(
            unpack(&td("stream.packed"), threads).unwrap(),
            td("stream.raw")
        );
    }
}

#[test]
fn passthrough_without_containers() {
    let data: Vec<u8> = (0..50_000u32).map(|i| (i * 31 % 251) as u8).collect();
    let p = pack(&data, &Default::default()).unwrap();
    assert_eq!(&p[..4], b"REFX");
    assert_eq!(&p[0x20..], &data[..]);
    assert_eq!(unpack(&p, 1).unwrap(), data);
    let empty = pack(&[], &Default::default()).unwrap();
    assert_eq!(empty.len(), 0x20);
    assert!(unpack(&empty, 1).unwrap().is_empty());
}

fn container(chunks: &[&[u8]], size: u32) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(b"RDLX");
    v.extend_from_slice(&0xFEEE_BAAAu32.to_le_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes());
    v.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
    let mut rel = 0x14 + 8 * chunks.len() as u32;
    let mut body = Vec::new();
    for c in chunks {
        let z = red4_lzx::compress(c).unwrap();
        v.extend_from_slice(&(z.len() as u16).to_le_bytes());
        v.extend_from_slice(&(c.len() as u16).to_le_bytes());
        v.extend_from_slice(&(rel - 0x13).to_le_bytes());
        rel += z.len() as u32;
        body.extend_from_slice(&z);
    }
    v.extend_from_slice(&body);
    v
}

#[test]
fn container_roundtrip_and_rules() {
    let a = vec![b'x'; 5000];
    let b: Vec<u8> = (0..20_000u32).map(|i| (i % 97) as u8).collect();
    let c = container(&[&a, &b], 25_000);
    let mut data = b"prefix".to_vec();
    data.extend_from_slice(&c);
    data.extend(vec![0u8; 2000]);
    let p = pack(&data, &Default::default()).unwrap();
    // both chunks were expanded
    assert_eq!(p.len(), 0x20 + data.len() - (c.len() - 0x14 - 16) + 25_000);
    assert_eq!(unpack(&p, 2).unwrap(), data);

    // header size below `ms`: left untouched
    let small = red4::Options {
        min_size: 25_001,
        ..Default::default()
    };
    assert_eq!(&pack(&data, &small).unwrap()[0x20..], &data[..]);

    // a container starting within the last KiB is never recognised
    let mut tail = vec![7u8; 10];
    tail.extend_from_slice(&c[..0x3ff.min(c.len())]);
    assert_eq!(
        &pack(&tail, &Default::default()).unwrap()[0x20..],
        &tail[..]
    );
}

#[test]
fn errors() {
    assert!(matches!(
        unpack(b"NOPE and more bytes, 32 at least...", 1),
        Err(red4::Error::BadHeader)
    ));
    // a container whose table promises more data than exists
    let a = vec![b'q'; 3000];
    let mut c = container(&[&a], 3000);
    c.truncate(c.len() - 1);
    c.extend(vec![0u8; 0x400]);
    let mut bad = c.clone();
    bad.truncate(0x14 + 8 + 4);
    bad.extend(vec![1u8; 0x400]);
    assert!(pack(&bad, &Default::default()).is_err());
}

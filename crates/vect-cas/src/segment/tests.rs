use super::*;

pub(crate) fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join("vect-cas-tests").join(format!(
        "{name}-{}-{:x}",
        std::process::id(),
        crate::now_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("a scratch dir");
    dir
}

fn head(count: u32) -> Header {
    Header { tag: tag("cfg"), version: 3, count, epoch: [7; 32], cost_ms: 42 }
}

fn values() -> Vec<(u64, Stored)> {
    vec![
        (30, Stored::of(&[1u8; 300]).unwrap()),
        (10, Stored::of(b"short").unwrap()),
        (20, Stored::of(&(0..=255u8).cycle().take(5000).collect::<Vec<_>>()).unwrap()),
        (10, Stored::of(b"second ten is dropped").unwrap()),
    ]
}

#[test]
fn a_written_segment_reads_back_every_value_and_its_header() {
    let dir = scratch("roundtrip");
    let path = dir.join("cfg-1-1.vseg");
    let mut v = values();
    write(&path, head(0), &mut v).unwrap();
    let s = Segment::open(&path).unwrap();
    assert_eq!(s.header.count, 3);
    assert_eq!((s.header.version, s.header.cost_ms, s.header.epoch), (3, 42, [7; 32]));
    assert_eq!(s.keys().collect::<Vec<_>>(), [10, 20, 30]);
    assert_eq!(s.value(s.find(10).unwrap()).unwrap(), b"short");
    assert_eq!(s.value(s.find(30).unwrap()).unwrap(), vec![1u8; 300]);
    assert_eq!(s.value(s.find(20).unwrap()).unwrap().len(), 5000);
    assert!(s.find(11).is_none());
    // Повтор `10` — первое значение (сортировка устойчива).
    assert!(!dir.join("cfg-1-1.tmp").exists());
}

#[test]
fn every_single_byte_flip_is_a_refusal_not_a_wrong_value() {
    let dir = scratch("flips");
    let path = dir.join("cfg-1-2.vseg");
    let mut v = values();
    write(&path, head(0), &mut v).unwrap();
    let good = std::fs::read(&path).unwrap();
    let truth: Vec<(u64, Vec<u8>)> = {
        let s = Segment::open(&path).unwrap();
        s.keys()
            .collect::<Vec<_>>()
            .into_iter()
            .map(|k| (k, s.value(s.find(k).unwrap()).unwrap()))
            .collect()
    };
    for at in 0..good.len() {
        for bit in [0x01u8, 0x80] {
            let mut bad = good.clone();
            bad[at] ^= bit;
            let p = dir.join(format!("flip-{at}-{bit}.vseg"));
            std::fs::write(&p, &bad).unwrap();
            if let Ok(s) = Segment::open(&p) {
                for (k, want) in &truth {
                    if let Some(e) = s.find(*k)
                        && let Ok(got) = s.value(e)
                    {
                        assert_eq!(&got, want, "byte {at} bit {bit:#x}: a wrong value for {k}");
                    }
                }
            }
            std::fs::remove_file(&p).unwrap();
        }
    }
}

#[test]
fn a_truncated_or_foreign_file_does_not_open() {
    let dir = scratch("short");
    let path = dir.join("cfg-1-3.vseg");
    let mut v = values();
    write(&path, head(0), &mut v).unwrap();
    let good = std::fs::read(&path).unwrap();
    for cut in [0, 10, HEADER - 1, HEADER + 5] {
        let p = dir.join(format!("cut-{cut}.vseg"));
        std::fs::write(&p, &good[..cut]).unwrap();
        assert!(matches!(Segment::open(&p), Err(OpenFailure::Corrupt(_))), "cut at {cut}");
    }
    let p = dir.join("text.vseg");
    std::fs::write(&p, "not a segment at all, but long enough to hold a header of eighty bytes …")
        .unwrap();
    assert!(matches!(Segment::open(&p), Err(OpenFailure::Corrupt(_))));
}

#[test]
fn values_too_large_or_empty_are_not_stored() {
    assert!(Stored::of(&[]).is_none());
    assert!(Stored::of(&vec![0u8; MAX_VALUE + 1]).is_none());
    // Сжимаемое — сжато, несжимаемое короткое — как есть.
    assert!(Stored::of(&[0u8; 4096]).unwrap().raw_len == 4096);
    assert_eq!(Stored::of(b"abc").unwrap().raw_len, 0);
}

#[test]
fn tags_are_short_ascii_names() {
    assert_eq!(tag_name(&tag("sig")), "sig");
    assert_eq!(tag_name(&tag("decomp_c")), "decomp_c");
}

//! RGN-3: страницы кода образа, чьи байты читаются окнами (файл сырого
//! региона, папка дампа), нарезаются без чтения: шов на границе окна —
//! копия при первом чтении страницы, не при открытии; байты шва — те же,
//! что у образа.

use vect_analysis::CodeSource as _;
use vect_db::PageSource;

#[test]
fn opening_a_code_region_reads_nothing_and_seams_read_the_same_bytes() {
    let dir = std::env::temp_dir().join(format!("vect-db-rgn3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // 3 окна по 256 КиБ, байты — номер позиции (шов виден).
    let len = 3 * (256 << 10);
    let bytes: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    let path = dir.join(format!("region_0000000010000000_{len:08X}_RX.bin"));
    std::fs::write(&path, &bytes).unwrap();
    let (db, img) =
        vect_db::open_path_with_sidecar(&path, &vect_image::Cancel::none()).expect("opens");
    let image = img.parsed(&db);
    assert_eq!(image.snapshot_bytes_read(), Some(0), "nothing read at open");
    let source = PageSource::new(&db, img);
    let seam = 0x1000_0000 + (256 << 10) - 4;
    let got = source.bytes_at(seam, 15).expect("the seam's bytes");
    assert_eq!(&got[..], &bytes[(256 << 10) - 4..(256 << 10) + 11]);
    let read = image.snapshot_bytes_read().unwrap();
    assert!(read > 0 && read < len as u64, "only the windows around the seam: {read}");
    let _ = std::fs::remove_dir_all(&dir);
}

use super::*;

fn header() -> Vec<u8> {
    let mut bytes = vec![0; HEADER];
    bytes[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    bytes[OPTIONAL_SIZE..OPTIONAL_SIZE + 4].copy_from_slice(&22u32.to_le_bytes());
    bytes[24..28].copy_from_slice(&4u32.to_le_bytes());
    bytes[52..56].copy_from_slice(&2u32.to_le_bytes());
    bytes.resize(HEADER + 6 + 22, 0xff);
    bytes[HEADER + 16..HEADER + 18].copy_from_slice(&6u16.to_le_bytes());
    bytes
}

#[test]
fn rejects_omap_even_if_only_one_stream_is_present() {
    let bytes = header();
    assert!(require_native(&bytes).is_ok());
    for slot in [3, 4, 10] {
        let mut bytes = bytes.clone();
        bytes[HEADER + 6 + 2 * slot] = 0;
        assert!(matches!(require_native(&bytes), Err(Error::UnimplementedFeature(_))));
    }
}

#[test]
fn truncated_debug_table_is_not_a_native_map() {
    let mut bytes = header();
    bytes.pop();
    assert!(matches!(require_native(&bytes), Err(Error::UnexpectedEof)));
}

use super::json::{hex_u64, parse, relation};
use crate::record::{Body, Family};

#[test]
fn each_family_line_parses_and_demangled_is_dropped() {
    let raw = r#"{"name":"f","demangled":"void f()","kind":"function","aliases":[],"object":"a.obj","section":".text$mn","size":3,"align":16,"bytes":"kJDD","relocs":[],"callees":[],"flags":["tiny"]}"#;
    let r = parse(Family::Raw, 7, raw).unwrap();
    assert_eq!((r.pack, r.name.as_str(), r.flags.as_slice()), (7, "f", &["tiny".to_owned()][..]));
    assert!(matches!(&r.body, Body::Raw { bytes, size: 3, .. } if bytes == &[0x90, 0x90, 0xc3]));

    let flirt = r#"{"name":"P","demangled":null,"pattern":"8bc8..83","pattern_len":4,"crc_len":0,"crc16":"0x2F6C","total_len":16,"tail":[{"off":40,"byte":"0x8b"}],"publics":[{"name":"P","off":0}],"refs":[],"flags":[]}"#;
    let Body::Flirt { pattern, mask, crc16, tail, .. } =
        parse(Family::Flirt, 0, flirt).unwrap().body
    else {
        panic!("a flirt body")
    };
    assert_eq!(
        (pattern, mask, crc16, tail),
        (vec![0x8b, 0xc8, 0, 0x83], vec![true, true, false, true], 0x2f6c, vec![(40, 0x8b)])
    );

    let bn = r#"{"name":"B","demangled":null,"pattern":"8b00","mask":"ff00","pattern_offset":0,"callees":[{"name":"c","off":4}],"is_bridge":false,"flags":[]}"#;
    assert!(matches!(parse(Family::Bnsig, 0, bn).unwrap().body, Body::Bnsig { .. }));

    let fid = r#"{"name":"g","demangled":null,"code_unit_size":10,"full_hash":"0x8ba3e47b52bfd55b","specific_hash":"0x0000000000000001","specific_hash_additional_size":7,"parent_hashes":["0x02"],"child_hashes":[],"library":{"family":"VS","version":"2019","variant":null},"domain_path":"x.obj","flags":["has_terminator"]}"#;
    let Body::GhidraFid { full_hash, specific_hash, parent_hashes, .. } =
        parse(Family::GhidraFid, 0, fid).unwrap().body
    else {
        panic!("a fid body")
    };
    assert_eq!((full_hash, specific_hash, parent_hashes), (0x8ba3_e47b_52bf_d55b, 1, vec![2]));
}

#[test]
fn a_line_that_does_not_fit_its_schema_is_refused_with_a_reason() {
    let unknown = r#"{"name":"f","demangled":null,"kind":"function","aliases":[],"object":null,"section":null,"size":1,"align":null,"bytes":"kA==","relocs":[],"callees":[],"flags":[],"extra":1}"#;
    assert!(parse(Family::Raw, 0, unknown).unwrap_err().contains("extra"));
    let short = r#"{"name":"f","demangled":null,"kind":"function","aliases":[],"object":null,"section":null,"size":2,"align":null,"bytes":"kA==","relocs":[],"callees":[],"flags":[]}"#;
    assert!(parse(Family::Raw, 0, short).unwrap_err().contains("size"));
    let empty = r#"{"name":"","demangled":null,"pattern":"8b","mask":"ff","pattern_offset":0,"callees":[],"is_bridge":false,"flags":[]}"#;
    assert!(parse(Family::Bnsig, 0, empty).is_err());
    let flirt = r#"{"name":"P","demangled":null,"pattern":"8bc8","pattern_len":3,"crc_len":0,"crc16":"0x0","total_len":1,"tail":[],"publics":[],"refs":[],"flags":[]}"#;
    assert!(parse(Family::Flirt, 0, flirt).is_err());
    assert!(hex_u64("12").is_err());
    assert_eq!(relation(r#"{"kind":"superior","key":"0x10"}"#), Ok((true, 16)));
    assert!(relation(r#"{"kind":"sideways","key":"0x10"}"#).is_err());
}

//! Canonical, versioned Q0 type ratchet rows. No filesystem access.

use super::type_score::{Census, Id, TypeRow};

const HEADER: &str = "# Q0 1.5 type accuracy v1";

pub(super) fn encode(census: &Census) -> Result<String, String> {
    let mut text = String::from(HEADER);
    text.push('\n');
    for (offset, row) in census.rows().iter().enumerate() {
        let line = serde_json::to_string(&row)
            .map_err(|error| format!("type record line {}: {error}", offset + 2))?;
        text.push_str(&line);
        text.push('\n');
    }
    Ok(text)
}

pub(super) fn decode(text: &str) -> Result<Census, String> {
    let text = text
        .strip_suffix('\n')
        .filter(|text| !text.contains('\r'))
        .ok_or("type record must use LF and end in LF")?;
    let mut lines = text.split('\n');
    if lines.next() != Some(HEADER) {
        return Err(format!("expected type record header {HEADER:?}"));
    }
    let mut census = Census::default();
    for (offset, line) in lines.enumerate() {
        let number = offset + 2;
        let (id, row): (Id, TypeRow) = serde_json::from_str(line)
            .map_err(|error| format!("type record line {number}: {error}"))?;
        let canonical = serde_json::to_string(&(&id, &row))
            .map_err(|error| format!("type record line {number}: {error}"))?;
        if line != canonical {
            return Err(format!("type record line {number}: noncanonical JSON tuple"));
        }
        if census.rows().last_key_value().is_some_and(|(previous, _)| previous > &id) {
            return Err(format!("type record line {number}: identity out of order: {id:?}"));
        }
        census.insert(id, row).map_err(|error| format!("type record line {number}: {error}"))?;
    }
    Ok(census)
}

#[cfg(test)]
mod tests {
    use super::super::type_score::{
        Category, Census, Class, Evidence, Id, Mode, TypeRow, check, summarize,
    };
    use super::{decode, encode};

    const PREFIX: &str = "# Q0 1.5 type accuracy v1\n";
    const LINE: &str = concat!(
        "[{\"profile\":\"x64-Od\",\"image\":\"fixture-x64-Od\",",
        "\"source\":\"fixture.c\",\"module\":3,\"procedure\":2,\"rva\":4096,",
        "\"function\":\"proof\",\"category\":\"Param\",\"variable\":\"é\",\"slot\":\"abi:0\"},",
        "{\"truth\":{\"Known\":{\"Int\":{\"signed\":true,\"bits\":32}}},\"truth_id\":\"TPI=0x74\",",
        "\"inferred\":{\"Known\":{\"Int\":{\"signed\":true,\"bits\":32}}},\"inferred_id\":null}]\n",
    );
    const I32: Evidence = Evidence::Known(Class::Int { signed: true, bits: 32 });

    fn id(procedure: u32) -> Id {
        Id {
            profile: "x64-Od".into(),
            image: "fixture-x64-Od".into(),
            source: "fixture.c".into(),
            module: 3,
            procedure,
            rva: 4096,
            function: "proof".into(),
            category: Category::Param,
            variable: "é".into(),
            slot: "abi:0".into(),
        }
    }

    fn row(inferred_id: Option<&str>) -> TypeRow {
        TypeRow {
            truth: I32,
            truth_id: "TPI=0x74".into(),
            inferred: I32,
            inferred_id: inferred_id.map(str::to_owned),
        }
    }

    #[test]
    fn canonical_format_uses_native_id_order_and_preserves_binding() {
        let mut census = Census::default();
        census.insert(id(10), row(Some("PC:[0x1000,0x100c);RCX"))).unwrap();
        census.insert(id(2), row(None)).unwrap();
        let second = LINE
            .replace("\"procedure\":2,", "\"procedure\":10,")
            .replace("null", "\"PC:[0x1000,0x100c);RCX\"");
        let expected = format!("{PREFIX}{LINE}{second}");
        assert_eq!(encode(&census).unwrap(), expected);
        assert_eq!(decode(&expected).unwrap().rows(), census.rows());
        assert_eq!(encode(&decode(PREFIX).unwrap()).unwrap(), PREFIX);
    }

    #[test]
    fn rejects_wrong_version_layout_order_and_duplicate_identity() {
        let good = format!("{PREFIX}{LINE}");
        let second = LINE.replace("\"procedure\":2,", "\"procedure\":10,");
        for bad in [
            String::new(),
            good.replace("accuracy v1", "accuracy v2"),
            good.replace("\n", "\r\n"),
            good.trim_end_matches('\n').to_owned(),
            format!("{good}\n"),
            format!("{PREFIX}{LINE}{LINE}"),
            format!("{PREFIX}{second}{LINE}"),
            good.replace("é", "\\u00e9"),
            good.replace(",\"image\"", ", \"image\""),
            good.replace("\"module\":3,\"procedure\":2", "\"procedure\":2,\"module\":3"),
        ] {
            assert!(decode(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn rejects_extra_duplicate_missing_and_invalid_fields_at_any_level() {
        let good = format!("{PREFIX}{LINE}");
        for bad in [
            good.replace("\"module\":3,", "\"module\":3,\"module\":3,"),
            good.replace("\"module\":3,", "\"module\":3,\"hidden\":7,"),
            good.replace("\"truth_id\":\"TPI=0x74\",", "\"truth_id\":\"TPI=0x74\",\"hidden\":7,"),
            good.replace("\"bits\":32", "\"bits\":32,\"hidden\":8"),
            good.replace("\"bits\":32", "\"bits\":32,\"bits\":32"),
            good.replace("\"bits\":32", "\"bits\":0"),
            good.replace(",\"inferred_id\":null", ""),
            good.replace("null", "\" \""),
            good.replace("\"TPI=0x74\"", "\"\""),
            good.replace("\"inferred_id\":null", "\"inferred_id\":null,\"inferred_id\":null"),
        ] {
            assert!(decode(&bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn same_class_observed_binding_change_requires_strict_record_refresh() {
        let mut before = Census::default();
        let mut after = Census::default();
        before.insert(id(2), row(Some("PC:0x1000;RCX"))).unwrap();
        after.insert(id(2), row(Some("PC:0x1010;RCX"))).unwrap();
        assert_eq!(summarize(&before), summarize(&after));
        assert_ne!(encode(&before).unwrap(), encode(&after).unwrap());
        let note = check(&before, &after, Mode::Strict).unwrap_err();
        assert!(note.contains("PC:0x1000;RCX") && note.contains("PC:0x1010;RCX"), "{note}");
        assert!(check(&before, &after, Mode::Refresh).is_ok());
        let recovered = decode(&encode(&after).unwrap()).unwrap();
        assert!(check(&after, &recovered, Mode::Strict).is_ok());
    }
}

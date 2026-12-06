use super::*;
use crate::c_diff::snapshot;

const HEADER: &str = "образ                 функций  с C   done  done+чт  part+чт";

#[test]
fn rejects_partial_reports_and_capture_drift() {
    let report = format!("{HEADER}\ncase-x64-O2.exe 2 1 1 0 0\nитого 2 1 1 0 0");
    let count = read_report(&report).unwrap()["case-x64-O2"];
    let exact = snapshot::parse_export(
        "//@ 0x10 done=true\nint a;\n//@ 0x20 done=false\n//! Deferred 0x20: body absent\n",
    )
    .unwrap();
    confirm("case-x64-O2", count, &exact).unwrap();
    let truncated = snapshot::parse_export("//@ 0x10 done=true\nint a;\n").unwrap();
    assert!(confirm("case-x64-O2", count, &truncated).is_err());
    let wrong =
        snapshot::parse_export("//@ 0x10 done=false\nint a;\n//@ 0x20 done=false\n").unwrap();
    assert!(confirm("case-x64-O2", count, &wrong).is_err());
    for bad in [
        format!("{HEADER}\ncase-x64-O2.exe 2 1 1 0 0"),
        format!("{HEADER}\ncase-x64-O2.exe 2 1 1 0 0\nитого 1 1 1 0 0"),
        format!("{HEADER}\ncase.exe 2 1 1\ncase.exe 2 1 1\nитого 4 2 2"),
        format!("{HEADER}\ncase.exe 2 3 1\nитого 2 3 1"),
        format!("{HEADER}\ncase.exe 0 0 0\nитого 0 0 0"),
    ] {
        assert!(read_report(&bad).is_err(), "{bad}");
    }
}

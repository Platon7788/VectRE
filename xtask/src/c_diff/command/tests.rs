use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;

use super::*;

fn capture_sides() -> [Side<'static>; 2] {
    [
        Side {
            source: Path::new("D:/DIFF archive/revision checkout"),
            target: Path::new("D:/DIFF archive/cargo artifact"),
            build: Path::new("D:/DIFF archive/cargo build"),
            tmp: Path::new("D:/DIFF archive/tmp"),
            app: Path::new("D:/DIFF archive/app"),
            text: Path::new("D:/DIFF archive/C text"),
        },
        Side {
            source: Path::new("E:/DIFF текущее/source checkout"),
            target: Path::new("E:/DIFF текущее/cargo artifact"),
            build: Path::new("E:/DIFF текущее/cargo build"),
            tmp: Path::new("E:/DIFF текущее/tmp"),
            app: Path::new("E:/DIFF текущее/app"),
            text: Path::new("E:/DIFF текущее/C text"),
        },
    ]
}

fn env(cmd: &Command) -> BTreeMap<&OsStr, Option<&OsStr>> {
    cmd.get_envs().collect()
}

#[test]
fn exact_host_gate_invocation_is_not_a_shell_or_a_rebuild_of_fixtures() {
    let cargo = OsStr::new("D:/Pinned toolchain/bin/cargo.exe");
    let cargo_home = Path::new("D:/Shared dependency cache");
    let xipc = Path::new("D:/Workspace xhook/ipc");
    let expected = [
        "test",
        "--offline",
        "--locked",
        "--workspace",
        "--release",
        "--test",
        "c_honesty_gate",
        "printed_c_reads_only_defined_values",
        "--",
        "--exact",
        "--nocapture",
    ];
    for side in capture_sides() {
        let cmd = cargo_child(cargo, &side, cargo_home, xipc);
        assert_eq!(cmd.get_program(), cargo);
        assert_eq!(cmd.get_args().collect::<Vec<_>>(), expected.map(OsStr::new));
        assert_eq!(cmd.get_current_dir(), Some(side.source));
    }
}

#[test]
fn each_side_has_its_own_outputs_and_all_tmp_and_app_locations() {
    let [base, current] = capture_sides();
    let cargo_home = Path::new("D:/Shared dependency cache");
    let xipc = Path::new("D:/Workspace xhook/ipc");
    let cmd_base = cargo_child(OsStr::new("cargo"), &base, cargo_home, xipc);
    let cmd_current = cargo_child(OsStr::new("cargo"), &current, cargo_home, xipc);
    let a = env(&cmd_base);
    let b = env(&cmd_current);
    for (name, left, right) in [
        ("CARGO_TARGET_DIR", base.target, current.target),
        ("CARGO_BUILD_BUILD_DIR", base.build, current.build),
        ("VECTRE_HONESTY_TEXT", base.text, current.text),
        ("TMP", base.tmp, current.tmp),
        ("TEMP", base.tmp, current.tmp),
        ("TMPDIR", base.tmp, current.tmp),
        ("VECTRE_APP_DIR", base.app, current.app),
    ] {
        assert_ne!(left, right, "test fixture isolation for {name}");
        assert_eq!(a[OsStr::new(name)], Some(left.as_os_str()));
        assert_eq!(b[OsStr::new(name)], Some(right.as_os_str()));
    }
    assert_ne!(base.target, base.build);
    assert_ne!(current.target, current.build);
    for map in [&a, &b] {
        assert_eq!(map[OsStr::new("CARGO_HOME")], Some(cargo_home.as_os_str()));
        assert_eq!(map[OsStr::new("XIPC_SOURCE_DIR")], Some(xipc.as_os_str()));
        assert_eq!(map[OsStr::new("VECTRE_GATES_STRICT")], Some(OsStr::new("1")));
        assert_eq!(map[OsStr::new("LC_ALL")], Some(OsStr::new("C")));
        assert_eq!(map[OsStr::new("LANG")], Some(OsStr::new("C.UTF-8")));
    }
}

#[test]
fn strips_alternate_fixtures_outputs_and_targets_but_not_ordinary_toolchain_settings() {
    let [base, _current] = capture_sides();
    let cmd = cargo_child(OsStr::new("cargo"), &base, Path::new("D:/cache"), Path::new("D:/ipc"));
    let env = env(&cmd);
    for name in [
        "VECTRE_HONESTY_IMAGES",
        "VECTRE_HONESTY_OUT",
        "XIPC_SDK_PREFIX",
        "CARGO_BUILD_TARGET",
        "CARGO_BUILD_TARGET_DIR",
    ] {
        assert_eq!(env.get(OsStr::new(name)), Some(&None), "{name} must be removed");
    }
    for name in ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC", "RUSTUP_TOOLCHAIN", "PATH"] {
        assert!(!env.contains_key(OsStr::new(name)), "{name} must be inherited");
    }
    assert_eq!(env.len(), 17, "12 exact overrides and five exact removals");
}

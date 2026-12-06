//! EMU-2: a selected function in an authored PE, never a native guest process.

#[path = "../../vect-image/tests/pe_fixture/mod.rs"]
mod pe_fixture;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use vect_perf::app_dir::{APP_DIR_ENV, for_tests};

const X86: u64 = pe_fixture::PREFERRED_BASE_32 + pe_fixture::TEXT_RVA as u64;
const X64: u64 = pe_fixture::PREFERRED_BASE_64 + pe_fixture::TEXT_RVA as u64;

// unsigned add(unsigned a, unsigned b), compiled into the fixture's .text.
// x86 cdecl: mov eax,[esp+4]; add eax,[esp+8]; ret.
const ADD_X86: &[u8] = &[0x8b, 0x44, 0x24, 4, 0x03, 0x44, 0x24, 8, 0xc3];
// Win64: mov eax,ecx; add eax,edx; ret.
const ADD_X64: &[u8] = &[0x8b, 0xc1, 0x03, 0xc2, 0xc3];

struct Scratch {
    dir: PathBuf,
    image: PathBuf,
    app: PathBuf,
    bytes: Vec<u8>,
}

impl Scratch {
    fn new(bytes: Vec<u8>) -> Self {
        let dir = for_tests();
        let image = dir.join("fixture.exe");
        let app = dir.join("app");
        fs::write(&image, &bytes).unwrap();
        fs::create_dir(&app).unwrap();
        Self { dir, image, app, bytes }
    }

    fn invoke(&self, va: u64, args: &[&str]) -> Output {
        let before_dir = entries(&self.dir);
        let before_app = entries(&self.app);
        let out = Command::new(env!("CARGO_BIN_EXE_vectre"))
            .current_dir(&self.dir)
            .env(APP_DIR_ENV, &self.app)
            .arg("emulate")
            .arg(&self.image)
            .arg(format!("{va:#x}"))
            .args(args)
            .output()
            .expect("run our VectRE binary, not the PE fixture");
        assert_eq!(fs::read(&self.image).unwrap(), self.bytes, "image bytes changed");
        assert_eq!(entries(&self.dir), before_dir, "files appeared beside the selected image");
        assert_eq!(entries(&self.app), before_app, "the CLI changed its app directory");
        out
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Clean only the files and directories created by the test. The app
        // dir helper's stale sweep handles unexpected leftovers on failure.
        let _ = fs::remove_file(&self.image);
        let _ = fs::remove_dir(&self.app);
        let _ = fs::remove_dir(&self.dir);
    }
}

fn entries(dir: &Path) -> Vec<OsString> {
    let mut names: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name()).collect();
    names.sort_unstable();
    names
}

fn stdout(out: &Output) -> &str {
    std::str::from_utf8(&out.stdout).expect("UTF-8 CLI output")
}

fn returned(out: &Output, observed: &str) {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let first = stdout(out).lines().next().unwrap();
    assert!(first.starts_with("returned "), "{first}");
    assert!(first.split_whitespace().any(|field| field == observed), "{first}");
}

fn budget_stop(out: &Output) {
    let text = stdout(out);
    let first = text.lines().next().unwrap_or_default();
    assert!(
        first.starts_with("stopped "),
        "stdout: {text}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(first.split_whitespace().any(|field| field == "reason=instruction_limit"), "{first}");
    assert!(
        ["returned ", "rax=", "eax=", "result=", "buffer arg="]
            .iter()
            .all(|unexpected| !text.contains(unexpected)),
        "budget stop is not a result: {text}",
    );
}

#[test]
fn scalar_calls_return_on_both_abis_and_do_not_return_at_the_step_limit() {
    for (pe, va, abi, register) in [
        (pe_fixture::x86().with_text(ADD_X86.to_vec()), X86, "cdecl", "eax=0x2a"),
        (pe_fixture::x64().with_text(ADD_X64.to_vec()), X64, "win64", "rax=0x2a"),
    ] {
        let fixture = Scratch::new(pe.build());
        let mut args = vec!["--abi", abi, "--arg", "19", "--arg", "0x17"];
        returned(&fixture.invoke(va, &args), register);

        // Both guest instructions already computed 42, but the ret itself
        // has not run. The same register is not a function result yet.
        args.extend(["--steps", "2"]);
        budget_stop(&fixture.invoke(va, &args));
    }
}

#[test]
fn output_buffers_are_reported_only_after_return() {
    // uint32_t f(uint32_t *out, const uint32_t *in) { return *out = *in + 1; }
    // mov eax,[rdx]; add eax,1; mov [rcx],eax; ret.
    let body = vec![0x8b, 0x02, 0x83, 0xc0, 1, 0x89, 0x01, 0xc3];
    let fixture = Scratch::new(pe_fixture::x64().with_text(body).build());
    let mut args = vec!["--abi", "win64", "--arg", "out:4", "--arg", "hex:29000000"];
    let out = fixture.invoke(X64, &args);
    returned(&out, "rax=0x2a");
    assert!(
        stdout(&out).lines().any(|line| line.starts_with("buffer arg=1 hex=2a000000")),
        "{}",
        stdout(&out)
    );

    // The guest did write its buffer before hitting the limit, but neither
    // the buffer nor the register may look like a returned result.
    args.extend(["--steps", "3"]);
    budget_stop(&fixture.invoke(X64, &args));
}

fn refused(out: &Output, case: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{case}: {}", stdout(out));
    assert!(out.stdout.is_empty(), "{case}: {}", stdout(out));
    assert!(!stderr.trim().is_empty() && !stderr.contains("panicked"), "{case}: {stderr}");
}

#[test]
fn rejects_invalid_requests_and_never_uses_other_commands_disk_options() {
    let fixture = Scratch::new(pe_fixture::x64().with_text(ADD_X64.to_vec()).build());
    refused(&fixture.invoke(0, &[]), "unmapped VA");
    let headers = pe_fixture::PREFERRED_BASE_64;
    refused(&fixture.invoke(headers, &[]), "mapped but non-executable VA");

    for (case, args) in [
        ("wrong ABI", &["--abi", "cdecl"][..]),
        ("invalid decimal", &["--arg", "2a"]),
        ("invalid hex bytes", &["--arg", "hex:1"]),
        ("invalid step budget", &["--steps", "0"]),
        ("above the default step ceiling", &["--steps", "1000001"]),
        ("disk profile", &["--prof", "profile.prof"]),
        ("extra measurement read", &["--perf"]),
        ("module search", &["--module-files"]),
        ("raw-region settings", &["--base", "0x400000", "--bits", "64"]),
    ] {
        refused(&fixture.invoke(X64, args), case);
    }
    let not_pe = Scratch::new(b"not a PE".to_vec());
    refused(&not_pe.invoke(X64, &[]), "non-PE");
}

#[test]
fn explicit_operation_budgets_are_admitted_or_refused_by_resource() {
    let fixture = Scratch::new(pe_fixture::x64().with_text(ADD_X64.to_vec()).build());
    returned(
        &fixture
            .invoke(X64, &["--arg", "19", "--arg", "23", "--wall-ms", "4999", "--api-calls", "1"]),
        "rax=0x2a",
    );
    let lowered = fixture.invoke(X64, &["--host-payload-bytes", "1"]);
    refused(&lowered, "host backing limit at environment setup");
    assert!(
        String::from_utf8_lossy(&lowered.stderr)
            .contains("reason=host_memory_limit stage=environment_setup limit=1")
    );

    let not_pe = Scratch::new(b"not a PE".to_vec());
    for (flag, value, reason) in [
        ("--wall-ms", "0", "wall_ms: requested zero"),
        ("--api-calls", "1025", "api_calls: requested 1025 exceeds the host ceiling 1024"),
        (
            "--host-payload-bytes",
            "536870913",
            "host_payload_bytes: requested 536870913 exceeds the host ceiling 536870912",
        ),
    ] {
        let out = not_pe.invoke(X64, &[flag, value]);
        refused(&out, flag);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(reason) && !stderr.contains("not_pe"), "{stderr}");
    }
}

#[cfg(windows)]
#[test]
fn emulate_does_not_harvest_existing_app_breadcrumbs() {
    let fixture = Scratch::new(pe_fixture::x64().with_text(ADD_X64.to_vec()).build());
    let crumbs = fixture.app.join("crumbs");
    fs::create_dir(&crumbs).unwrap();
    // See app_dir_test.rs: this pid is outside the Windows process-id range.
    let crumb = crumbs.join("4000000001");
    let bytes = b"exe=planted.exe\npid=4000000001\ncreated=1\nused=1048576\n\
                  ceiling=4294967296\nroot=emulation-test-sentinel\n";
    fs::write(&crumb, bytes).unwrap();

    let out = fixture.invoke(X64, &["--abi", "win64", "--arg", "19", "--arg", "23"]);
    returned(&out, "rax=0x2a");
    assert_eq!(fs::read(&crumb).unwrap(), bytes);
    assert!(!String::from_utf8_lossy(&out.stderr).contains("emulation-test-sentinel"));

    fs::remove_file(crumb).unwrap();
    fs::remove_dir(crumbs).unwrap();
}

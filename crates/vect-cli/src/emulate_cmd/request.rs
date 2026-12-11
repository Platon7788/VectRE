//! Explicit CLI inputs for one selected PE function call.

use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use clap::builder::TypedValueParser;
use clap::error::ErrorKind;
use clap::{Args, ValueEnum};
use vect_image::emulate::budget::{LimitError, RequestedLimits, ValidatedLimits};
use vect_image::emulate::{
    Argument, Convention, DEFAULT_STEPS, MAX_STEPS, Request, parse_argument,
};

const MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Args)]
pub(crate) struct Options {
    /// Path to the PE file, a minidump or a dump folder. A dump runs the
    /// function in its process: its modules, memory, heaps and a thread's TEB.
    pub(super) path: PathBuf,
    /// Absolute function address (hexadecimal, not an RVA).
    #[arg(value_parser = crate::parse_addr)]
    pub(super) entry: u64,
    /// Calling convention (defaults to win64 for x64 and cdecl for x86).
    #[arg(long, value_enum)]
    pub(super) abi: Option<CliConvention>,
    /// One argument; repeat in order. Use decimal, 0xHEX, hex:, text:, utf16:, or out:.
    #[arg(long = "arg", value_name = "VALUE", value_parser = ArgumentValue)]
    pub(super) args: Vec<Argument>,
    /// Maximum guest instructions for the call.
    #[arg(long, default_value_t = DEFAULT_STEPS, value_parser = clap::value_parser!(u64).range(1..=MAX_STEPS))]
    pub(super) steps: u64,
    /// Guest execution wall-time limit in milliseconds; default 5000.
    #[arg(long)]
    wall_ms: Option<u64>,
    /// Maximum emulated API calls; default 1024.
    #[arg(long)]
    api_calls: Option<u64>,
    /// Host backing bytes charged by the guest engine; default 512 MiB.
    #[arg(long)]
    host_payload_bytes: Option<u64>,
    /// A dump only: the thread whose TEB the guest sees (`vectre threads`);
    /// default: the first thread with a proven TEB.
    #[arg(long)]
    pub(super) thread: Option<u32>,
    /// A dump only: stop at an import no model answers, as a PE does.
    /// Default: the call runs the dump's own code, the target the import
    /// slot held when the process was dumped (calls `captured`).
    #[arg(long)]
    pub(super) stop_at_unmodelled: bool,
}

impl Options {
    pub(super) fn into_request(
        self,
    ) -> std::result::Result<(PathBuf, Request, ValidatedLimits), LimitError> {
        let limits = RequestedLimits {
            instructions: Some(self.steps),
            wall_ms: self.wall_ms,
            api_calls: self.api_calls,
            host_payload_bytes: self.host_payload_bytes,
        }
        .validate()?;
        let request = Request {
            entry: self.entry,
            abi: self.abi.map(Into::into),
            args: self.args,
            steps: limits.instructions(),
        };
        Ok((self.path, request, limits))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(super) enum CliConvention {
    Win64,
    Cdecl,
    Stdcall,
    Fastcall,
    Thiscall,
}

impl From<CliConvention> for Convention {
    fn from(abi: CliConvention) -> Self {
        match abi {
            CliConvention::Win64 => Self::Win64,
            CliConvention::Cdecl => Self::Cdecl,
            CliConvention::Stdcall => Self::Stdcall,
            CliConvention::Fastcall => Self::Fastcall,
            CliConvention::Thiscall => Self::Thiscall,
        }
    }
}

#[derive(Clone)]
struct ArgumentValue;

impl TypedValueParser for ArgumentValue {
    type Value = Argument;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        _arg: Option<&clap::Arg>,
        value: &OsStr,
    ) -> std::result::Result<Argument, clap::Error> {
        // The default function parser puts the supplied value into its error.
        // Do not copy input bytes or text back into diagnostics.
        value.to_str().ok_or("argument must be valid Unicode").and_then(parse_argument).map_err(
            |why| {
                clap::Error::raw(ErrorKind::ValueValidation, format!("invalid --arg: {why}"))
                    .with_cmd(cmd)
            },
        )
    }
}

pub(super) fn open_file(path: &Path) -> Result<Vec<u8>> {
    #[cfg(windows)]
    ensure!(ordinary_spelling(path), "PE input must be an ordinary file path, not a device");
    // Refuse special file kinds before reading, and recheck the actual handle.
    // User-selected paths may still name ordinary files on a share.
    let selected = std::fs::metadata(path).context("checking the selected PE input")?;
    ensure!(selected.is_file(), "PE input must be a regular file");
    ensure!(selected.len() <= MAX_FILE_BYTES, "PE file exceeds the 256 MiB limit");
    let file = File::open(path).context("opening the PE input file")?;
    let metadata = file.metadata().context("reading PE file metadata")?;
    ensure!(metadata.is_file(), "PE input must be a regular file");
    read_bounded(file, metadata.len(), MAX_FILE_BYTES)
}

#[cfg(windows)]
pub(super) fn ordinary_spelling(path: &Path) -> bool {
    use std::path::{Component, Prefix};
    path.components().all(|component| match component {
        Component::Prefix(prefix) => match prefix.kind() {
            Prefix::DeviceNS(_) | Prefix::Verbatim(_) => false,
            Prefix::UNC(_, share) | Prefix::VerbatimUNC(_, share) => {
                // A Windows IPC namespace can also have UNC spelling. Do not
                // ask the host to resolve it as part of the ordinary file check.
                let share = share.to_string_lossy();
                let share = share.trim_end_matches(['.', ' ']);
                !["pipe", "mailslot", "IPC$"].iter().any(|name| share.eq_ignore_ascii_case(name))
            }
            _ => true,
        },
        Component::Normal(name) => {
            vect_perf::recorded_path::plain_file_name(&name.to_string_lossy()).is_some()
        }
        _ => true,
    })
}

fn read_bounded(reader: impl Read, reported_len: u64, limit: u64) -> Result<Vec<u8>> {
    ensure!(reported_len <= limit, "PE file exceeds the 256 MiB limit");
    let mut bytes = Vec::new();
    // Read one extra byte so a file that grows after the metadata check is
    // refused, rather than accepted with its tail silently ignored.
    reader.take(limit + 1).read_to_end(&mut bytes).context("reading the PE input file")?;
    ensure!(bytes.len() as u64 <= limit, "PE file exceeds the 256 MiB limit");
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[cfg(windows)]
    #[test]
    fn special_windows_device_paths_are_refused_before_open() {
        for path in [
            r"\\.\PIPE\vectre-pe-test",
            r"\\server\pipe\ordinary.exe",
            r"\\server\MailSlot\ordinary.exe",
            r"\\server\IPC$\ordinary.exe",
            r"\\?\UNC\server\PiPe\ordinary.exe",
            r"\\server\pipe.\ordinary.exe",
            r"\??\C:\test.exe",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\test.exe",
            r"C:\fixtures\NUL.exe",
        ] {
            assert!(!ordinary_spelling(Path::new(path)), "{path}");
        }
        for path in [r"..\fixtures\own.exe", r"\\server\share\own.exe", r"\\?\D:\fixtures\own.exe"]
        {
            assert!(ordinary_spelling(Path::new(path)), "{path}");
        }
    }
    #[derive(Debug, Parser)]
    struct Cli {
        #[command(flatten)]
        emu: Options,
    }

    #[test]
    fn arguments_keep_their_order_and_encoding() {
        let cli = Cli::try_parse_from([
            "vectre",
            "fixture.exe",
            "0x401000",
            "--abi",
            "cdecl",
            "--arg",
            "10",
            "--arg",
            "0XFF",
            "--arg",
            "hex:2aF0",
            "--arg",
            "text:é",
            "--arg",
            "utf16:😀",
            "--arg",
            "out:4",
        ])
        .unwrap()
        .emu;
        assert_eq!(cli.path, PathBuf::from("fixture.exe"));
        assert_eq!(cli.entry, 0x401000);
        assert_eq!(cli.abi, Some(CliConvention::Cdecl));
        assert_eq!(cli.steps, DEFAULT_STEPS);
        assert_eq!(
            cli.args,
            [
                Argument::Word(10),
                Argument::Word(255),
                Argument::Buffer(vec![0x2a, 0xf0]),
                Argument::Buffer(vec![0xc3, 0xa9, 0]),
                Argument::Buffer(vec![0x3d, 0xd8, 0, 0xde, 0, 0]),
                Argument::Out(4),
            ]
        );
        cli.into_request().unwrap().1.validate().unwrap();
    }

    #[test]
    fn invalid_arguments_do_not_echo_the_value() {
        for value in ["@private-name", "hex:a", "hex:q0", "out:-1", "0x", "+2", "-1"] {
            let token = format!("--arg={value}");
            let error = Cli::try_parse_from(["vectre", "fixture.exe", "401000", &token])
                .unwrap_err()
                .to_string();
            assert!(!error.contains(&token), "{error}");
            assert!(!error.contains("private-name"), "{error}");
        }
        for steps in ["0", "10000001"] {
            assert!(
                Cli::try_parse_from(["vectre", "fixture.exe", "401000", "--steps", steps]).is_err()
            );
        }
    }

    #[test]
    fn read_checks_the_actual_length_and_refuses_a_directory() {
        assert_eq!(read_bounded(&b"1234"[..], 4, 4).unwrap(), b"1234");
        assert!(read_bounded(&b"12345"[..], 4, 4).is_err());
        assert!(read_bounded(&b"1234"[..], 5, 4).is_err());
        assert!(open_file(Path::new(".")).is_err());
    }
}

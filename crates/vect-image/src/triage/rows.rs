//! Сводка строками: один вид для MCP, GUI и CLI (как отчёт прогона).

use std::fmt::Write as _;

use super::{Checksum, Clr, Field, Finding, Hashes, Header, Overlay, Rich, Triage};

/// Группа строк, в порядке показа.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Section {
    Identity,
    Build,
    Structure,
    Mitigations,
    Findings,
}

impl Section {
    pub const ALL: [Section; 5] =
        [Self::Identity, Self::Build, Self::Structure, Self::Mitigations, Self::Findings];

    pub fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Build => "build",
            Self::Structure => "structure",
            Self::Mitigations => "mitigations",
            Self::Findings => "findings",
        }
    }
}

/// Значение строки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Count(u64),
    Hex(u64),
    Flag(bool),
    /// Текст VectRE; строки из файла в нём прошли `GuestText`.
    Text(String),
    /// Этого в файле нет (overlay, Rich header, импорты…).
    Absent,
    /// rdex отказался прочесть: его причина.
    Refused(String),
}

impl Value {
    /// Значение, как его печатают CLI и GUI.
    pub fn display(&self) -> String {
        match self {
            Self::Count(n) => n.to_string(),
            Self::Hex(n) => format!("{n:#x}"),
            Self::Flag(b) => b.to_string(),
            Self::Text(t) => t.clone(),
            Self::Absent => "none".to_owned(),
            Self::Refused(why) => format!("refused: {why}"),
        }
    }
}

/// Строка сводки.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub section: Section,
    /// Устойчивое имя (`identity.sha256`); элементы списка повторяют своё.
    pub key: &'static str,
    pub value: Value,
}

/// Строки текстом: `[section]`, затем `  key value` — то, что печатает
/// `vectre triage` и что MCP `triage` отдаёт в `content`.
pub fn render(rows: &[Row]) -> String {
    let mut text = String::new();
    let mut section = None;
    for r in rows {
        if section != Some(r.section) {
            section = Some(r.section);
            let _ = writeln!(text, "[{}]", r.section.name());
        }
        let _ = writeln!(text, "  {:<34} {}", r.key, r.value.display());
    }
    text
}

struct Rows(Vec<Row>);

impl Rows {
    fn push(&mut self, section: Section, key: &'static str, value: Value) {
        self.0.push(Row { section, key, value });
    }
    fn field<T>(&mut self, s: Section, key: &'static str, f: &Field<T>, v: impl Fn(&T) -> Value) {
        let value = match f {
            Ok(t) => v(t),
            Err(why) => Value::Refused(why.clone()),
        };
        self.push(s, key, value);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// `0x5f5e1000 (2020-09-13 12:26:40 UTC)`; ноль — «не задан».
fn stamp(t: u32) -> String {
    if t == 0 {
        return "0 (unset)".to_owned();
    }
    let days = i64::from(t / 86_400);
    let secs = t % 86_400;
    // Гражданская дата из дней с 1970-01-01 (Howard Hinnant, `civil_from_days`).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{t:#x} ({year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC)",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

impl Triage {
    /// Каждая строка сводки, в порядке показа.
    pub fn rows(&self) -> Vec<Row> {
        let Triage { hashes, header, rich, clr, overlay, checksum, security, dvrt, anomalies } =
            self;
        let mut r = Rows(Vec::new());
        identity(&mut r, hashes, *header);
        build(&mut r, rich.as_ref());
        structure(&mut r, clr, overlay, checksum, dvrt);
        let m = Section::Mitigations;
        match security {
            Err(why) => r.push(m, "mitigations", Value::Refused(why.clone())),
            Ok(s) => {
                for (key, on) in [
                    ("mitigations.aslr", s.aslr),
                    ("mitigations.high_entropy_va", s.high_entropy_va),
                    ("mitigations.dep", s.dep),
                    ("mitigations.cfg", s.cfg),
                    ("mitigations.xfg", s.xfg),
                    ("mitigations.cet_compat", s.cet_compat),
                    ("mitigations.eh_continuation", s.eh_continuation),
                    ("mitigations.gs_cookie", s.gs_cookie),
                    ("mitigations.no_seh", s.no_seh),
                    ("mitigations.force_integrity", s.force_integrity),
                    ("mitigations.app_container", s.app_container),
                    ("mitigations.relocations_stripped", s.relocations_stripped),
                    ("mitigations.authenticode_present", s.authenticode_present),
                ] {
                    r.push(m, key, Value::Flag(on));
                }
                r.push(m, "mitigations.safe_seh", s.safe_seh.map_or(Value::Absent, Value::Flag));
            }
        }
        findings(&mut r, anomalies);
        r.0
    }
}

fn identity(r: &mut Rows, h: &Hashes, hd: Header) {
    let Hashes { file_len, sha256, authentihash_sha256, imphash, rich_hash } = h;
    let Header { machine, bits, time_date_stamp, subsystem, dll } = hd;
    let s = Section::Identity;
    r.push(s, "identity.file_len", Value::Count(*file_len));
    r.push(s, "identity.sha256", Value::Text(hex(sha256)));
    r.field(s, "identity.authentihash_sha256", authentihash_sha256, |d| Value::Text(hex(d)));
    r.field(s, "identity.imphash", imphash, |h| h.map_or(Value::Absent, |h| Value::Text(hex(&h))));
    r.push(s, "identity.rich_hash", rich_hash.map_or(Value::Absent, |h| Value::Text(hex(&h))));
    r.push(s, "identity.machine", Value::Hex(u64::from(machine)));
    r.push(s, "identity.bits", Value::Count(u64::from(bits)));
    r.push(s, "identity.time_date_stamp", Value::Text(stamp(time_date_stamp)));
    r.push(s, "identity.subsystem", Value::Text(subsystem_name(subsystem)));
    r.push(s, "identity.dll", Value::Flag(dll));
}

/// `IMAGE_SUBSYSTEM_*` числом и именем.
fn subsystem_name(n: u16) -> String {
    let name = match n {
        1 => "native",
        2 => "windows_gui",
        3 => "windows_console",
        5 => "os2_console",
        7 => "posix_console",
        9 => "windows_ce_gui",
        10 => "efi_application",
        11 => "efi_boot_service_driver",
        12 => "efi_runtime_driver",
        13 => "efi_rom",
        14 => "xbox",
        16 => "windows_boot_application",
        _ => "unknown",
    };
    format!("{n} ({name})")
}

fn build(r: &mut Rows, rich: Option<&Rich>) {
    let s = Section::Build;
    let Some(Rich { checksum_ok, linker, entries }) = rich else {
        r.push(s, "build.rich", Value::Absent);
        return;
    };
    r.push(s, "build.rich_checksum_ok", Value::Flag(*checksum_ok));
    r.push(s, "build.linker", linker.clone().map_or(Value::Absent, Value::Text));
    for e in entries {
        let text =
            format!("{} tool={:#06x} build={} count={}", e.kind, e.tool_id, e.build, e.count);
        r.push(s, "build.rich_entry", Value::Text(text));
    }
}

fn structure(
    r: &mut Rows,
    clr: &Field<Option<Clr>>,
    overlay: &Field<Option<Overlay>>,
    checksum: &Field<Checksum>,
    dvrt: &Field<Option<usize>>,
) {
    let s = Section::Structure;
    r.field(s, "structure.clr", clr, |c| {
        c.map_or(Value::Absent, |Clr { runtime: (major, minor), flags }| {
            Value::Text(format!("runtime {major}.{minor} flags {flags:#x}"))
        })
    });
    r.field(s, "structure.overlay", overlay, |o| {
        o.map_or(Value::Absent, |Overlay { offset, len }| {
            Value::Text(format!("{len} bytes at file offset {offset:#x}"))
        })
    });
    r.field(s, "structure.checksum_computed", checksum, |c| Value::Hex(u64::from(c.computed)));
    r.field(s, "structure.checksum_matches", checksum, |c| {
        c.matches.map_or(Value::Absent, Value::Flag)
    });
    r.field(s, "structure.dvrt_relocations", dvrt, |d| {
        d.map_or(Value::Absent, |n| Value::Count(n as u64))
    });
}

fn findings(r: &mut Rows, anomalies: &[Finding]) {
    let s = Section::Findings;
    if anomalies.is_empty() {
        r.push(s, "findings", Value::Absent);
    }
    for Finding { code, text } in anomalies {
        r.push(s, "findings.finding", Value::Text(format!("{code} {}", text.display())));
    }
}

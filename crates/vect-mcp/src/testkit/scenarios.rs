//! Сценарии зеркала (MG-2 шаг 5): «инструмент + аргументы + подкоманда
//! `vectre`» на образе — один список для трёх проверок:
//!
//! - `mirror_test` (vect-mcp): ответ отдельного сервера == stdout `vectre`
//!   на пяти образах [`SAMPLES`];
//! - `gui_backend_test` (vect-mcp): ответ GUI-бэкенда на поддельном GUI ==
//!   ответ отдельного сервера;
//! - `gui_mirror_test` (vect-ui, MG-3): ответ GUI-хоста на настоящем GUI ==
//!   ответ отдельного сервера.
//!
//! Сценарий не знает, как его зовут и с чем сверяют: он — данные.

use serde_json::{Value, json};

/// Пять образов зеркала — те же, что у ворот
/// `vect-db/tests/incremental_gate.rs`.
pub const SAMPLES: &[&str] = &[
    r"C:\Windows\System32\notepad.exe",
    r"C:\Windows\System32\kernel32.dll",
    r"C:\Windows\System32\wintrust.dll",
    r"C:\Windows\SysWOW64\wintrust.dll",
    r"C:\Windows\SysWOW64\notepad.exe",
];

/// Образцы [`SAMPLES`], которые есть на этом хосте (отсутствующий —
/// отмечается и пропускается, как у ворот).
pub fn present_samples() -> Vec<&'static str> {
    SAMPLES
        .iter()
        .copied()
        .filter(|p| {
            let here = std::path::Path::new(p).exists();
            if !here {
                vect_image::test_input::missing(format_args!("{p}: not present on this host"));
            }
            here
        })
        .collect()
}

/// Открытый образ — то, от чего зависят аргументы сценариев.
#[derive(Debug, Clone)]
pub struct Probe {
    /// Идентификатор образа из `open` (имя файла).
    pub image: String,
    /// Путь, как его дали `open` и `vectre`.
    pub path: String,
    /// Точка входа (ответ `entry`).
    pub entry: u64,
    /// База образа (ответ `open`): заголовок DOS, не код.
    pub base: u64,
}

/// Группа сценариев — по тесту `mirror_test`, который их гоняет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// `functions` одной страницей.
    Functions,
    /// `signature` … `types` точки входа.
    Entry,
    /// `cfg`, `vir`, `ssa` точки входа.
    Lowering,
    /// `census` (две формы).
    Census,
    /// `ssa_census`.
    SsaCensus,
    /// Адрес вне кода (база образа).
    NotCode,
}

/// Как текст `vectre` сравнивается с ответом.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliText {
    /// Байт в байт.
    Exact,
    /// Без строки `время …` (у сервера времени нет).
    WithoutTimeLine,
}

/// Что сценарий обязан получить.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// Ответ, не отказ.
    Answer,
    /// Отказ (`is_error`).
    Refusal,
    /// Что угодно — сверяется текст (SSA может отказать).
    Either,
}

/// Сценарий зеркала.
#[derive(Debug, Clone)]
pub struct Scenario {
    pub group: Group,
    pub tool: &'static str,
    pub args: Value,
    /// Подкоманда `vectre` с тем же текстом, если она есть.
    pub cli: Option<Vec<String>>,
    pub cli_text: CliText,
    pub expect: Expect,
    /// Точный текст ответа, если он известен заранее.
    pub text: Option<String>,
}

impl Scenario {
    fn new(group: Group, tool: &'static str, args: Value) -> Self {
        Self {
            group,
            tool,
            args,
            cli: None,
            cli_text: CliText::Exact,
            expect: Expect::Answer,
            text: None,
        }
    }

    fn cli(mut self, args: &[&str]) -> Self {
        self.cli = Some(args.iter().map(|s| (*s).to_owned()).collect());
        self
    }

    fn expect(mut self, expect: Expect) -> Self {
        self.expect = expect;
        self
    }

    fn text(mut self, text: String) -> Self {
        self.text = Some(text);
        self
    }

    /// Аргументы подкоманды `vectre` как `&str`.
    pub fn cli_args(&self) -> Option<Vec<&str>> {
        self.cli.as_ref().map(|c| c.iter().map(String::as_str).collect())
    }
}

/// Все сценарии зеркала на образе `p`, по группам.
pub fn scenarios(p: &Probe) -> Vec<Scenario> {
    use Group::{Census, Entry, Functions, Lowering, NotCode, SsaCensus};
    let (image, path) = (p.image.as_str(), p.path.as_str());
    let at = json!({ "image": image, "addr": p.entry });
    let entry = format!("{:#x}", p.entry);
    let entry = entry.as_str();
    let mut out = vec![
        // Одной страницей: `limit` больше любого образа корпуса.
        Scenario::new(
            Functions,
            "functions",
            json!({ "image": image, "limit": crate::tools::MAX_LIMIT }),
        )
        .cli(&["functions", path]),
    ];
    for tool in ["signature", "frame", "high", "structure", "decompile", "deobf", "types"] {
        out.push(Scenario::new(Entry, tool, at.clone()).cli(&[tool, path, entry]));
    }
    out.push(Scenario::new(Lowering, "cfg", at.clone()).cli(&["cfg", path, entry]));
    out.push(Scenario::new(Lowering, "vir", at.clone()).cli(&["vir", path, entry]));
    // SSA точки входа может и отказать (функция поднята не целиком) —
    // тогда зеркалом служит отказ.
    out.push(
        Scenario::new(Lowering, "ssa", at.clone())
            .cli(&["ssa", path, entry])
            .expect(Expect::Either),
    );
    out.push(
        Scenario::new(Lowering, "ssa", json!({ "image": image, "addr": p.entry, "raw": true }))
            .cli(&["ssa", path, entry, "--raw"])
            .expect(Expect::Either),
    );
    out.push(Scenario::new(Census, "census", json!({ "image": image })).cli(&["census", path]));
    out.push(
        Scenario::new(Census, "census", json!({ "image": image, "top": 5, "intrinsics": true }))
            .cli(&["census", path, "--top", "5", "--intrinsics"]),
    );
    let mut ssa_census =
        Scenario::new(SsaCensus, "ssa_census", json!({ "image": image, "states": 2 })).cli(&[
            "ssa-census",
            path,
            "--states",
            "2",
        ]);
    ssa_census.cli_text = CliText::WithoutTimeLine;
    out.push(ssa_census);

    // База образа — заголовок DOS, не код.
    let base = format!("{:#x}", p.base);
    let at_base = json!({ "image": image, "addr": p.base });
    let not_code = format!("{base} is not executable code in {path}");
    for tool in ["cfg", "ssa", "function", "disasm", "vir"] {
        let mut s = Scenario::new(NotCode, tool, at_base.clone()).expect(Expect::Refusal);
        if matches!(tool, "cfg" | "ssa" | "vir") {
            s = s.cli(&[tool, path, &base]);
        }
        if tool != "vir" {
            s = s.text(not_code.clone());
        }
        out.push(s);
    }
    for tool in ["callers", "callees", "xrefs"] {
        out.push(
            Scenario::new(NotCode, tool, at_base.clone())
                .expect(Expect::Refusal)
                .text(format!("{base} is not a function in {path}")),
        );
    }
    out
}

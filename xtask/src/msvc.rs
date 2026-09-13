//! Поиск MSVC на хосте и его среда.
//!
//! `cl.exe` без `INCLUDE`/`LIB`/`PATH` не соберёт и `int main(){}`; эти
//! переменные умеет выставлять только `vcvarsall.bat`. Здесь он запускается
//! один раз на архитектуру — `cmd /c "vcvarsall.bat <arch> >nul && set"` — и
//! его вывод `KEY=VALUE` становится средой дочерних процессов. Сам
//! `vcvarsall.bat` ищется через `vswhere.exe` (установщик Visual Studio
//! кладёт его по фиксированному пути), а если `vswhere` нет — по известному
//! пути этой машины.
//!
//! Нет `vcvarsall.bat` или он не выставил `INCLUDE` — [`find_msvc`] отвечает
//! `None`: у корпуса тогда нет компилятора, и `xtask corpus` честно говорит
//! об этом вместо падения.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Целевая архитектура сборки.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    X86,
    X64,
}

impl Arch {
    /// Имя в файлах корпуса: `cond-x64-Od.exe`.
    pub fn name(self) -> &'static str {
        match self {
            Arch::X86 => "x86",
            Arch::X64 => "x64",
        }
    }

    /// Аргумент `vcvarsall.bat`. Для x86 — кросс-компилятор с 64-битного
    /// хоста (`Hostx64\x86`): тот же набор инструментов, что и для x64.
    fn vcvars_arg(self) -> &'static str {
        match self {
            Arch::X86 => "x64_x86",
            Arch::X64 => "x64",
        }
    }
}

/// Найденный компилятор: полный путь к `cl.exe` и среда, в которой его звать.
#[derive(Clone, Debug)]
pub struct Msvc {
    pub cl: PathBuf,
    pub env: HashMap<String, String>,
}

impl Msvc {
    /// `Command` на `cl.exe` с чистой средой из `vcvarsall`: ни одной
    /// переменной родителя, чтобы `Path` и `PATH` не оказались двумя ключами.
    pub fn cl_command(&self) -> Command {
        self.tool_command(&self.cl)
    }

    /// `Command` на другой инструмент из каталога `cl.exe` — `ml64.exe`
    /// (x64) или `ml.exe` (x86) лежат рядом с ним, в той же среде.
    pub fn sibling(&self, exe: &str) -> PathBuf {
        self.cl.parent().map(|d| d.join(exe)).unwrap_or_else(|| PathBuf::from(exe))
    }

    /// `Command` на `tool` с чистой средой из `vcvarsall` (см. `cl_command`).
    pub fn tool_command(&self, tool: &Path) -> Command {
        let mut cmd = Command::new(tool);
        cmd.env_clear().envs(&self.env);
        cmd
    }
}

/// Полный путь `vswhere.exe` — установщик Visual Studio кладёт его сюда всегда.
const VSWHERE: &str = r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe";

/// Запасной путь к `vcvarsall.bat`, если `vswhere` не нашёлся.
const VCVARSALL_FALLBACK: &str =
    r"C:\Program Files\Microsoft Visual Studio\18\Professional\VC\Auxiliary\Build\vcvarsall.bat";

/// Найти `vcvarsall.bat`: через `vswhere -latest`, иначе по запасному пути.
pub fn find_vcvarsall() -> Option<PathBuf> {
    if let Ok(out) =
        Command::new(VSWHERE).args(["-latest", "-property", "installationPath"]).output()
        && out.status.success()
    {
        let root = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !root.is_empty() {
            let candidate = Path::new(&root).join(r"VC\Auxiliary\Build\vcvarsall.bat");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let fallback = PathBuf::from(VCVARSALL_FALLBACK);
    fallback.is_file().then_some(fallback)
}

/// Среда MSVC для архитектуры: вывод `set` после `vcvarsall.bat <arch>`.
/// `None` — нет `vcvarsall.bat`, он упал, или не выставил `INCLUDE`.
pub fn msvc_env(arch: Arch) -> Option<HashMap<String, String>> {
    let vcvarsall = find_vcvarsall()?;
    let out = run_vcvars_and_set(&vcvarsall, arch.vcvars_arg())?;
    if !out.status.success() {
        return None;
    }
    let env = parse_set_output(&String::from_utf8_lossy(&out.stdout));
    env.keys().any(|k| k.eq_ignore_ascii_case("INCLUDE")).then_some(env)
}

/// `cmd /S /C ""<vcvarsall>" <arch> >nul && set"`. Строка отдаётся `cmd`
/// как есть (`raw_arg`): стандартное экранирование Rust превратило бы
/// внутренние кавычки в `\"`, которых `cmd` не понимает, а `/S` велит ему
/// снять ровно внешнюю пару и не гадать по числу кавычек.
#[cfg(windows)]
fn run_vcvars_and_set(vcvarsall: &Path, arch: &str) -> Option<std::process::Output> {
    use std::os::windows::process::CommandExt;
    let script = format!("/S /C \"\"{}\" {arch} >nul && set\"", vcvarsall.display());
    Command::new("cmd").raw_arg(script).output().ok()
}

/// Не Windows — не MSVC.
#[cfg(not(windows))]
fn run_vcvars_and_set(_vcvarsall: &Path, _arch: &str) -> Option<std::process::Output> {
    None
}

/// Разобрать вывод `set`: по строке `KEY=VALUE`; строки без `=` (баннеры,
/// пустые) пропускаются. Ключи оставлены как есть — Windows сравнивает их
/// без учёта регистра, и дочерний процесс получит именно эти имена.
pub fn parse_set_output(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim_end_matches('\r');
            let (k, v) = line.split_once('=')?;
            (!k.is_empty()).then(|| (k.to_string(), v.to_string()))
        })
        .collect()
}

/// Найти `cl.exe` для архитектуры вместе со средой. Полный путь берётся из
/// `PATH` среды `vcvarsall` — первого каталога, где `cl.exe` лежит.
pub fn find_msvc(arch: Arch) -> Option<Msvc> {
    let env = msvc_env(arch)?;
    let path = env.iter().find(|(k, _)| k.eq_ignore_ascii_case("PATH")).map(|(_, v)| v.as_str())?;
    let cl = path.split(';').map(|dir| Path::new(dir).join("cl.exe")).find(|p| p.is_file())?;
    Some(Msvc { cl, env })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_output_becomes_a_map_and_banners_are_dropped() {
        let text = "**********************************************************************\r\n\
                    ** Visual Studio 2026 Developer Command Prompt v18.0\r\n\
                    INCLUDE=C:\\a;C:\\b\r\nLIB=C:\\lib\r\nPath=C:\\bin;C:\\Windows\r\n\
                    VSCMD_VER=18.0\r\n\r\n";
        let env = parse_set_output(text);
        assert_eq!(env.len(), 4);
        assert_eq!(env["INCLUDE"], "C:\\a;C:\\b");
        assert_eq!(env["Path"], "C:\\bin;C:\\Windows");
        assert_eq!(env["VSCMD_VER"], "18.0");
    }

    #[test]
    fn a_value_with_an_equals_sign_keeps_its_tail() {
        let env = parse_set_output("X=a=b=c\n");
        assert_eq!(env["X"], "a=b=c");
    }

    #[test]
    fn arch_names_match_the_corpus_file_names() {
        assert_eq!(Arch::X86.name(), "x86");
        assert_eq!(Arch::X64.name(), "x64");
        assert_eq!(Arch::X86.vcvars_arg(), "x64_x86");
        assert_eq!(Arch::X64.vcvars_arg(), "x64");
    }
}

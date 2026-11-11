//! UI-6 (UIB-3): граница «цвета — только из темы». В коде `vect-ui` вне
//! `theme.rs` нет ни цветовых литералов, ни прямого `NXT_DARK`: каждый цвет
//! — токен палитры ([`super::tokens`]), смысловой цвет ([`super::sem`]) или
//! тема виджета из объекта темы. Тесты (файлы `tests*.rs`, каталоги
//! `tests/`, модули `#[cfg(test)] mod …` — и в конце файла, и отдельным
//! файлом) — вне границы: им можно строить свои палитры.

use std::path::{Path, PathBuf};

/// Что запрещено в рабочем коде.
const FORBIDDEN: &[&str] = &[
    "Color32::from_rgb(",
    "Color32::from_rgba_unmultiplied(",
    "Color32::from_rgba_premultiplied(",
    "Color32::from_gray(",
    "Color32::from_black_alpha(",
    "Color32::from_white_alpha(",
    "Color32::WHITE",
    "Color32::GRAY",
    "Color32::LIGHT_GRAY",
    "Color32::DARK_GRAY",
    "Color32::RED",
    "Color32::GREEN",
    "Color32::YELLOW",
    "Color32::BLUE",
    "Color32::GOLD",
    "Color32::KHAKI",
    "Color32::BROWN",
    "Color32::ORANGE",
    "Color32::LIGHT_BLUE",
    "Color32::LIGHT_RED",
    "Color32::LIGHT_GREEN",
    "Color32::LIGHT_YELLOW",
    "Color32::DARK_RED",
    "Color32::DARK_BLUE",
    "Color32::DARK_GREEN",
    "NXT_DARK",
];

/// Файлы, где цвета задаются по праву: сам объект темы.
const OWNERS: &[&str] = &["theme.rs"];

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "tests") {
                continue;
            }
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Имена модулей, объявленных как `#[cfg(test)] mod имя;` где-либо в
/// крейте: их файлы — тесты.
fn test_modules(files: &[PathBuf]) -> Vec<String> {
    let mut names = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(f).unwrap_or_default();
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        for w in lines.windows(2) {
            let decl = w[1].strip_prefix("pub(crate) ").unwrap_or(w[1]);
            if w[0] == "#[cfg(test)]"
                && let Some(name) = decl.strip_prefix("mod ").and_then(|r| r.strip_suffix(';'))
            {
                names.push(name.to_owned());
            }
        }
    }
    names
}

fn is_test_file(p: &Path, test_mods: &[String]) -> bool {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let stem = name.strip_suffix(".rs").unwrap_or(name);
    name.starts_with("tests") || name.ends_with("_test.rs") || test_mods.iter().any(|m| m == stem)
}

/// Рабочая часть файла: до первого `#[cfg(test)]`, за которым идёт `mod`.
fn working_part(text: &str) -> &str {
    let mut at = 0;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    for (i, line) in lines.iter().enumerate() {
        if line.trim() == "#[cfg(test)]"
            && lines.get(i + 1).is_some_and(|n| n.trim_start().starts_with("mod "))
        {
            return &text[..at];
        }
        at += line.len();
    }
    text
}

#[test]
fn no_colour_literals_outside_the_theme() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rs_files(&root, &mut files);
    assert!(files.len() > 50, "the walk found the sources: {}", files.len());
    let test_mods = test_modules(&files);
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap_or(&f).to_string_lossy().replace('\\', "/");
        if OWNERS.contains(&rel.as_str()) || is_test_file(&f, &test_mods) {
            continue;
        }
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        for (n, line) in working_part(&text).lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for pat in FORBIDDEN {
                if code.contains(pat) {
                    hits.push(format!("{rel}:{}: {pat}", n + 1));
                }
            }
        }
    }
    assert!(hits.is_empty(), "colour literals outside the theme:\n{}", hits.join("\n"));
}

/// SET-1: каждая модалка программы берёт тему из [`super::modal_theme`] —
/// с ней приходит компактный заголовок «как у окна»
/// (`ModalHeader::Window`); модалка без `.theme(…)` рисовала бы карточный
/// заголовок крейта и выбивалась бы из ряда.
#[test]
fn every_modal_takes_the_theme_with_the_window_header() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rs_files(&root, &mut files);
    let test_mods = test_modules(&files);
    let mut modals = 0;
    let mut bare = Vec::new();
    for f in files {
        if is_test_file(&f, &test_mods) {
            continue;
        }
        let rel = f.strip_prefix(&root).unwrap_or(&f).to_string_lossy().replace('\\', "/");
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        let lines: Vec<&str> = working_part(&text).lines().collect();
        for (n, line) in lines.iter().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if !code.contains("Modal::new(") {
                continue;
            }
            modals += 1;
            // Цепочка билдера — до `.show(`: тема в ней обязательна.
            let chain: Vec<&str> =
                lines[n..].iter().take_while(|l| !l.contains(".show(")).copied().collect();
            if !chain.iter().any(|l| l.contains(".theme(crate::theme::modal_theme())")) {
                bare.push(format!("{rel}:{}", n + 1));
            }
        }
    }
    assert!(modals >= 6, "the walk found the modals: {modals}");
    assert!(bare.is_empty(), "modals without the theme:\n{}", bare.join("\n"));
    assert_eq!(super::modal_theme().header, egui_modal::ModalHeader::Window);
}

/// UI-POP: всплывающие слои — только через `crate::overlay` (скин оверлеев:
/// меню у точки и под кнопкой, подсказки `egui-hint`). Штатный попап egui со
/// стилем `menu_style` или подсказка `on_hover_text` рисовались бы в виде
/// egui, а не в общем скине, — так и разошлись прежние шесть меню.
#[test]
fn popups_and_tips_go_through_the_overlay_module() {
    const RAW: &[&str] = &[
        "Popup::new(",
        "Popup::menu(",
        "Popup::context_menu(",
        "containers::menu::menu_style",
        ".on_hover_text(",
        ".on_hover_ui(",
        ".on_disabled_hover_text(",
        ".on_disabled_hover_ui(",
        "Tooltip::",
    ];
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rs_files(&root, &mut files);
    let test_mods = test_modules(&files);
    let mut hits = Vec::new();
    for f in files {
        let rel = f.strip_prefix(&root).unwrap_or(&f).to_string_lossy().replace('\\', "/");
        if rel == "overlay.rs" || rel == "theme/guard.rs" || is_test_file(&f, &test_mods) {
            continue;
        }
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        for (n, line) in working_part(&text).lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for pat in RAW {
                if code.contains(pat) {
                    hits.push(format!("{rel}:{}: {pat}", n + 1));
                }
            }
        }
    }
    assert!(hits.is_empty(), "popups and tips outside crate::overlay:\n{}", hits.join("\n"));
}

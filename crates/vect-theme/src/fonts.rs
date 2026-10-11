//! Embedded UI fonts (Noto family, SIL Open Font License) plus **system
//! fallbacks** loaded in the background.
//!
//! egui's stock faces (`Ubuntu-Light` / `Hack`) are thin on non-Latin coverage
//! and look dated next to a modern shell. We install Noto as the primary
//! proportional and monospace families:
//!
//! - **Noto Sans** — Latin / Greek / Cyrillic UI text
//! - **Noto Sans Arabic** — Arabic (and related) fallback for RTL scripts
//! - **Noto Sans Mono** — listing, hex, console
//! - **Noto Sans SemiBold** — optional `FontFamily::Name("ui-strong")` for titles
//!
//! # One mechanism (THM-2)
//!
//! [`install`] touches **embedded fonts only** — zero file reads — so the
//! first frame never waits on the disk. Everything else comes from the host
//! through one declarative table, [`SYSTEM_FALLBACKS`]: one row per script or
//! purpose (symbols, emoji, CJK, Hangul, Hebrew, Devanagari, Thai…), each
//! with per-OS candidate paths, first readable-and-parsable candidate wins.
//! [`spawn_fallback_fonts`] reads the table on a background thread and hands
//! every found face to egui in one burst of `Context::add_font` calls, then
//! asks for one repaint. Adding a script is adding a row.
//!
//! Resulting fallback order for `Proportional` (and likewise `Monospace`):
//!
//! 1. Noto Sans (Mono), Noto Sans Arabic — embedded, from [`install`];
//! 2. egui's built-ins — `Ubuntu-Light`/`Hack`, `NotoEmoji-Regular`,
//!    `emoji-icon-font` (from `FontDefinitions::default()`);
//! 3. Material icons (`egui_material_icons::initialize`, called after
//!    [`install`]);
//! 4. system fallbacks in table order (and `bundled-cjk`, if built with it).
//!
//! **Emoji.** epaint rasterizes outlines only (no COLR/CPAL layers, no
//! sbix/CBDT bitmaps). Segoe UI Emoji ships monochrome `glyf` outlines under
//! its colour layers, and epaint renders them (checked: non-empty glyph rects
//! for 😀🚀🦀🧠🪐🫠); it adds ~290 emoji of Unicode 9+ (U+1F900–1F9FF,
//! U+1FA70–1FAFF, part of U+1F6xx) that neither egui's built-in NotoEmoji nor
//! Segoe UI Symbol map — without it those draw as the replacement box. So it
//! stays, but only in the background loader. Apple Color Emoji (sbix) and
//! Noto Color Emoji (CBDT) are bitmap-only: epaint would map the code point
//! and draw nothing, so they are **not** candidates — the monochrome
//! `NotoEmoji-Regular` of the distro is.
//!
//! **Linux CJK note.** The probe list is broad — Noto CJK first, then WenQuanYi
//! Micro Hei / Zen Hei, VLGothic, IPA Gothic, Sazanami Gothic, AR PL UMing.
//! If none are installed and the distribution needs bundled coverage, build
//! with the `bundled-cjk` feature and `VECTRE_CJK_FONT_PATH=/abs/path/to/font.ttf`
//! — the face gets included at compile time and joins the very end of the
//! tail (system fonts still win when present).
//!
//! Call [`install`] once at startup **before** `egui_material_icons::initialize`,
//! so icon glyphs stay a lower-priority fallback and never steal Cyrillic /
//! Latin codepoints; call [`spawn_fallback_fonts`] after both.

use egui::epaint::text::{FontInsert, FontPriority, InsertFontFamily};
use egui::{FontData, FontDefinitions, FontFamily};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const NOTO_SANS: &[u8] = include_bytes!("../assets/fonts/NotoSans-Regular.ttf");
const NOTO_SANS_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/NotoSans-SemiBold.ttf");
const NOTO_SANS_ARABIC: &[u8] = include_bytes!("../assets/fonts/NotoSansArabic-Regular.ttf");
const NOTO_SANS_MONO: &[u8] = include_bytes!("../assets/fonts/NotoSansMono-Regular.ttf");

/// Bundled CJK-fallback (см. док модуля). Значение — байты шрифта,
/// указанного `VECTRE_CJK_FONT_PATH` при сборке. Только под фичей
/// `bundled-cjk`: без фичи — крейт не тянет ни байтов, ни env-var'а.
///
/// Компилируется при отсутствии env-var'а с внятным сообщением
/// (`env!` — compile error, а не silent-fail): если фича включена,
/// путь ОБЯЗАН быть задан.
#[cfg(feature = "bundled-cjk")]
const CJK_BUNDLED: &[u8] = include_bytes!(env!(
    "VECTRE_CJK_FONT_PATH",
    "feature `bundled-cjk` requires VECTRE_CJK_FONT_PATH env var pointing at a CJK-covering .ttf/.otf"
));

/// Named family for emphasized UI labels (modal titles, section headers).
pub const UI_STRONG: &str = "ui-strong";

/// Install the embedded fonts as the app's primary faces. Reads no files.
/// Safe to call more than once per `Context`.
pub fn install(ctx: &egui::Context) {
    ctx.set_fonts(embedded_definitions());
}

/// egui's defaults with Noto spliced in front: Noto, then Arabic, then the
/// built-ins (Ubuntu/Hack, NotoEmoji, emoji-icon-font) as the tail.
fn embedded_definitions() -> FontDefinitions {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert("NotoSans".to_owned(), Arc::new(FontData::from_static(NOTO_SANS)));
    fonts
        .font_data
        .insert("NotoSansSemiBold".to_owned(), Arc::new(FontData::from_static(NOTO_SANS_SEMIBOLD)));
    fonts
        .font_data
        .insert("NotoSansArabic".to_owned(), Arc::new(FontData::from_static(NOTO_SANS_ARABIC)));
    fonts
        .font_data
        .insert("NotoSansMono".to_owned(), Arc::new(FontData::from_static(NOTO_SANS_MONO)));

    {
        let prop = fonts.families.entry(FontFamily::Proportional).or_default();
        prop.insert(0, "NotoSansArabic".to_owned());
        prop.insert(0, "NotoSans".to_owned());
    }
    fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "NotoSansMono".to_owned());

    fonts.families.insert(
        FontFamily::Name(UI_STRONG.into()),
        vec!["NotoSansSemiBold".to_owned(), "NotoSans".to_owned(), "NotoSansArabic".to_owned()],
    );
    fonts
}

/// One row of the fallback table: a script or purpose and where each OS
/// keeps a face for it. The first candidate that exists **and** parses wins;
/// the rest of the row is not read (no point holding two 15 MB CJK faces for
/// the same script).
#[derive(Debug, Clone, Copy)]
pub struct SystemFallback {
    /// `font_data` key the face is registered under. Unique in the table.
    pub slot: &'static str,
    /// What the row is for (documentation / diagnostics).
    pub purpose: &'static str,
    /// File names under `%SystemRoot%\Fonts`.
    pub windows: &'static [&'static str],
    /// Absolute paths.
    pub macos: &'static [&'static str],
    /// Absolute paths (Debian/Ubuntu, Arch and Fedora layouts).
    pub linux: &'static [&'static str],
}

/// The fallback table, in priority order (earlier rows win a code point two
/// rows both map). Face index 0 of a `.ttc` is used throughout.
pub const SYSTEM_FALLBACKS: &[SystemFallback] = &[
    SystemFallback {
        slot: "SysSymbol",
        purpose: "arrows, box-drawing, math, misc symbols, dingbats",
        windows: &["seguisym.ttf"],
        macos: &["/System/Library/Fonts/Apple Symbols.ttf"],
        linux: &[
            "/usr/share/fonts/truetype/noto/NotoSansSymbols2-Regular.ttf",
            "/usr/share/fonts/noto/NotoSansSymbols2-Regular.ttf",
            "/usr/share/fonts/google-noto/NotoSansSymbols2-Regular.ttf",
            "/usr/share/fonts/truetype/noto/NotoSansSymbols-Regular.ttf",
            "/usr/share/fonts/noto/NotoSansSymbols-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
            "/usr/share/fonts/TTF/DejaVuSans.ttf",
            "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
        ],
    },
    SystemFallback {
        slot: "SysEmoji",
        purpose: "emoji newer than egui's built-in NotoEmoji (monochrome outlines only)",
        // Segoe UI Emoji: COLR over monochrome glyf — epaint draws the glyf.
        windows: &["seguiemj.ttf"],
        // Apple Color Emoji is sbix (bitmaps only) — nothing epaint can draw.
        macos: &[],
        // Monochrome Noto Emoji; Noto *Color* Emoji is CBDT bitmaps — skipped.
        linux: &[
            "/usr/share/fonts/truetype/noto/NotoEmoji-Regular.ttf",
            "/usr/share/fonts/noto/NotoEmoji-Regular.ttf",
            "/usr/share/fonts/google-noto-emoji/NotoEmoji-Regular.ttf",
        ],
    },
    SystemFallback {
        slot: "SysCjkJp",
        purpose: "CJK: Japanese kana + kanji, CJK punctuation",
        windows: &["YuGothM.ttc", "meiryo.ttc", "msgothic.ttc"],
        macos: &[
            "/System/Library/Fonts/ヒラギノ角ゴシック W3.ttc",
            "/System/Library/Fonts/Hiragino Sans GB.ttc",
        ],
        // Первое найденное CJK-семейство покрывает и японский, и китайский.
        // Пакеты: fonts-noto-cjk, fonts-wqy-microhei/zenhei, fonts-vlgothic,
        // fonts-ipafont-gothic, fonts-sazanami-gothic, fonts-arphic-uming.
        linux: &[
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/OTF/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
            "/usr/share/fonts/wenquanyi/wqy-microhei/wqy-microhei.ttc",
            "/usr/share/fonts/wenquanyi/wqy-zenhei/wqy-zenhei.ttc",
            "/usr/share/fonts/truetype/vlgothic/VL-Gothic-Regular.ttf",
            "/usr/share/fonts/vlgothic/VL-Gothic-Regular.ttf",
            "/usr/share/fonts/truetype/fonts-japanese-gothic.ttf",
            "/usr/share/fonts/truetype/sazanami/sazanami-gothic.ttf",
            "/usr/share/fonts/opentype/ipafont-gothic/ipag.ttf",
            "/usr/share/fonts/arphic/uming.ttc",
            "/usr/share/fonts/truetype/arphic/uming.ttc",
        ],
    },
    SystemFallback {
        slot: "SysCjkSc",
        purpose: "CJK: Simplified Chinese ideographs beyond the Japanese face",
        windows: &["msyh.ttc", "simsun.ttc"],
        macos: &["/System/Library/Fonts/PingFang.ttc"],
        linux: &[],
    },
    SystemFallback {
        slot: "SysHangul",
        purpose: "Korean Hangul",
        windows: &["malgun.ttf"],
        macos: &["/System/Library/Fonts/AppleSDGothicNeo.ttc"],
        // Noto Sans CJK (SysCjkJp) already carries Hangul.
        linux: &[
            "/usr/share/fonts/truetype/nanum/NanumGothic.ttf",
            "/usr/share/fonts/nanum/NanumGothic.ttf",
        ],
    },
    SystemFallback {
        slot: "SysHebrew",
        purpose: "Hebrew",
        windows: &["segoeui.ttf", "arial.ttf"],
        macos: &["/System/Library/Fonts/ArialHB.ttc"],
        linux: &[
            "/usr/share/fonts/truetype/noto/NotoSansHebrew-Regular.ttf",
            "/usr/share/fonts/noto/NotoSansHebrew-Regular.ttf",
            "/usr/share/fonts/google-noto/NotoSansHebrew-Regular.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ],
    },
    SystemFallback {
        slot: "SysIndic",
        purpose: "Devanagari and other Indic scripts",
        windows: &["Nirmala.ttc", "Nirmala.ttf", "mangal.ttf"],
        macos: &["/System/Library/Fonts/Kohinoor.ttc"],
        linux: &[
            "/usr/share/fonts/truetype/noto/NotoSansDevanagari-Regular.ttf",
            "/usr/share/fonts/noto/NotoSansDevanagari-Regular.ttf",
            "/usr/share/fonts/google-noto/NotoSansDevanagari-Regular.ttf",
            "/usr/share/fonts/truetype/lohit-devanagari/Lohit-Devanagari.ttf",
        ],
    },
    SystemFallback {
        slot: "SysThai",
        purpose: "Thai",
        windows: &["LeelawUI.ttf", "tahoma.ttf"],
        macos: &["/System/Library/Fonts/Thonburi.ttc"],
        linux: &[
            "/usr/share/fonts/truetype/noto/NotoSansThai-Regular.ttf",
            "/usr/share/fonts/noto/NotoSansThai-Regular.ttf",
            "/usr/share/fonts/google-noto/NotoSansThai-Regular.ttf",
            "/usr/share/fonts/truetype/tlwg/Garuda.ttf",
        ],
    },
];

impl SystemFallback {
    /// Candidate paths for the OS we run on, in probe order.
    pub fn candidates(&self) -> Vec<PathBuf> {
        #[cfg(target_os = "windows")]
        {
            let dir = windows_fonts_dir();
            self.windows.iter().map(|f| dir.join(f)).collect()
        }
        #[cfg(target_os = "macos")]
        {
            self.macos.iter().map(PathBuf::from).collect()
        }
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            self.linux.iter().map(PathBuf::from).collect()
        }
    }
}

/// Whether epaint will accept `bytes` as face `index`: the same
/// `skrifa::FontRef::from_index` its `FontFace::new` calls.
fn is_parsable_font(bytes: &[u8], index: u32) -> bool {
    skrifa::FontRef::from_index(bytes, index).is_ok()
}

/// `%SystemRoot%\Fonts` (THM-2): Windows is not always on `C:`. Falls back to
/// `%WINDIR%`, then to `C:\Windows`.
#[cfg(target_os = "windows")]
fn windows_fonts_dir() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .filter(|r| !r.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:/Windows"));
    root.join("Fonts")
}

/// Read `path` and check face `ttc_index` with the parser epaint uses
/// (THM-1): epaint's `FontFace::new` **panics** on a file it cannot parse,
/// so one truncated or replaced system font would otherwise crash the app.
/// `None` — no such file, or not a font.
fn read_font(path: &Path, ttc_index: u32) -> Option<FontData> {
    let bytes = std::fs::read(path).ok()?;
    if !is_parsable_font(&bytes, ttc_index) {
        return None;
    }
    let mut data = FontData::from_owned(bytes);
    data.index = ttc_index;
    Some(data)
}

/// Resolve rows `(slot, candidates)` to faces: per row, the first candidate
/// that reads and parses; rows with none are dropped. Output keeps row order.
fn load_rows<I>(rows: I) -> Vec<(&'static str, FontData)>
where
    I: IntoIterator<Item = (&'static str, Vec<PathBuf>)>,
{
    rows.into_iter()
        .filter_map(|(slot, paths)| {
            paths.iter().find_map(|p| read_font(p, 0)).map(|data| (slot, data))
        })
        .collect()
}

/// Every system fallback this host has, in [`SYSTEM_FALLBACKS`] order, then
/// the `bundled-cjk` face (if built with it). Blocking file I/O — tens of MB
/// on a CJK-capable Windows — so it runs in [`spawn_fallback_fonts`].
pub fn load_system_fallbacks() -> Vec<(&'static str, FontData)> {
    #[allow(unused_mut)]
    let mut out = load_rows(SYSTEM_FALLBACKS.iter().map(|row| (row.slot, row.candidates())));
    // Bundled-cjk: в самый хвост, чтобы системные шрифты при их наличии
    // побеждали (качество лучше, версии свежее, subset шире).
    #[cfg(feature = "bundled-cjk")]
    out.push(("BundledCjk", FontData::from_static(CJK_BUNDLED)));
    out
}

/// Append `faces` to the tails of `Proportional` and `Monospace` (box-drawing
/// in the listing and console glyphs live in Monospace too), in order.
///
/// All inserts are queued back to back and egui applies its queue at the start
/// of the next pass, rebuilding the font set once. (`add_font` takes the
/// context lock per call, so a pass that starts in the middle of the burst
/// sees part of it and the rest lands one pass later — same order, one extra
/// rebuild; harmless.) Names already registered are skipped by egui.
fn add_fallbacks(ctx: &egui::Context, faces: Vec<(&'static str, FontData)>) {
    for (name, data) in faces {
        ctx.add_font(FontInsert::new(
            name,
            data,
            [FontFamily::Proportional, FontFamily::Monospace]
                .into_iter()
                .map(|family| InsertFontFamily { family, priority: FontPriority::Lowest })
                .collect(),
        ));
    }
}

/// Read the system fallbacks on a background thread and append them to the
/// family tails when ready, with a single repaint (THM-2). Call after
/// [`install`] and `egui_material_icons::initialize`, and after the repaint
/// callback is set, so the finished load wakes the event loop.
///
/// Text laid out with a missing script before the faces arrive is re-laid
/// out on the rebuild — the first frames show replacement boxes, never a
/// stall. A thread that fails to start just means no system fallbacks.
pub fn spawn_fallback_fonts(ctx: &egui::Context) -> std::io::Result<std::thread::JoinHandle<()>> {
    let ctx = ctx.clone();
    std::thread::Builder::new().name("vectre-fallback-fonts".to_owned()).spawn(move || {
        let faces = load_system_fallbacks();
        if faces.is_empty() {
            return;
        }
        add_fallbacks(&ctx, faces);
        ctx.request_repaint();
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn run_pass(ctx: &egui::Context) {
        ctx.run_ui(Default::default(), |_| {}).textures_delta.clear();
    }

    fn family(ctx: &egui::Context, family: FontFamily) -> Vec<String> {
        ctx.fonts(|f| f.definitions().families[&family].clone())
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("vect-theme-{tag}-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn noto_is_proportional_and_monospace_primary() {
        let fonts = embedded_definitions();
        let prop = &fonts.families[&FontFamily::Proportional];
        assert_eq!(prop[..2], ["NotoSans", "NotoSansArabic"]);
        // egui's built-ins stay as the tail, emoji included.
        assert!(prop.iter().any(|n| n == "NotoEmoji-Regular"), "{prop:?}");
        let mono = &fonts.families[&FontFamily::Monospace];
        assert_eq!(mono[0], "NotoSansMono");
    }

    /// THM-2: startup installs embedded faces only — no system slot is in
    /// the definitions before the background load.
    #[test]
    fn install_registers_no_system_face() {
        let fonts = embedded_definitions();
        for row in SYSTEM_FALLBACKS {
            assert!(!fonts.font_data.contains_key(row.slot), "{} at startup", row.slot);
        }
        assert!(fonts.font_data.values().all(|d| matches!(d.font, std::borrow::Cow::Borrowed(_))));
    }

    #[test]
    fn fallback_table_is_well_formed() {
        let builtin = embedded_definitions();
        let mut slots = HashSet::new();
        for row in SYSTEM_FALLBACKS {
            assert!(slots.insert(row.slot), "duplicate slot {}", row.slot);
            assert!(!builtin.font_data.contains_key(row.slot), "{} shadows a built-in", row.slot);
            assert!(!row.windows.is_empty(), "{}: no Windows candidate", row.slot);
            for p in row.macos.iter().chain(row.linux) {
                assert!(p.starts_with('/'), "{}: {p} is not absolute", row.slot);
            }
            for f in row.windows {
                assert!(!f.contains(['/', '\\']), "{}: {f} is not a bare file name", row.slot);
            }
        }
        // The scripts the table promises.
        for slot in ["SysSymbol", "SysEmoji", "SysCjkJp", "SysHebrew", "SysIndic", "SysThai"] {
            assert!(slots.contains(slot), "{slot} missing");
        }
        // Symbols before emoji before CJK (old behaviour kept).
        let pos = |s: &str| SYSTEM_FALLBACKS.iter().position(|r| r.slot == s).unwrap();
        assert!(pos("SysSymbol") < pos("SysEmoji") && pos("SysEmoji") < pos("SysCjkJp"));
    }

    /// Missing and unparsable candidates are skipped without panicking; the
    /// first good candidate of a row wins; row order is kept; a row with
    /// nothing usable is dropped.
    #[test]
    fn loader_skips_bad_candidates_and_keeps_row_order() {
        let dir = TempDir::new("fallback-rows");
        let junk = dir.0.join("junk.ttf");
        std::fs::write(&junk, b"<html>this is not a font file</html>").unwrap();
        let sans = dir.0.join("sans.ttf");
        std::fs::write(&sans, NOTO_SANS).unwrap();
        let mono = dir.0.join("mono.ttf");
        std::fs::write(&mono, NOTO_SANS_MONO).unwrap();
        let missing = dir.0.join("missing.ttf");

        let got = load_rows([
            ("B", vec![missing.clone(), junk.clone(), mono.clone(), sans.clone()]),
            ("Nothing", vec![missing.clone(), junk.clone()]),
            ("Empty", vec![]),
            ("A", vec![sans.clone()]),
        ]);
        let names: Vec<&str> = got.iter().map(|(n, _)| *n).collect();
        assert_eq!(names, ["B", "A"]);
        assert_eq!(&*got[0].1.font, NOTO_SANS_MONO, "first parsable candidate wins");
        assert_eq!(&*got[1].1.font, NOTO_SANS);
    }

    /// THM-1: a valid font asked for a TTC face it does not have is refused.
    #[test]
    fn a_missing_ttc_face_is_refused() {
        let dir = TempDir::new("ttc-index");
        let good = dir.0.join("good.ttf");
        std::fs::write(&good, NOTO_SANS).unwrap();
        assert!(read_font(&good, 7).is_none());
        assert!(read_font(&good, 0).is_some());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_candidates_live_in_the_fonts_dir() {
        assert!(windows_fonts_dir().ends_with("Fonts"));
        for row in SYSTEM_FALLBACKS {
            for p in row.candidates() {
                assert!(p.parent().unwrap().ends_with("Fonts"), "{p:?}");
            }
        }
    }

    /// Order after the whole startup sequence: Noto, Arabic, egui built-ins,
    /// icons (stand-in `Icons`), then the loaded fallbacks in table order.
    #[test]
    fn fallbacks_join_after_builtins_and_icons_in_order() {
        let dir = TempDir::new("fallback-order");
        let sans = dir.0.join("sans.ttf");
        std::fs::write(&sans, NOTO_SANS).unwrap();

        let ctx = egui::Context::default();
        install(&ctx);
        add_fallbacks(&ctx, vec![("Icons", FontData::from_static(NOTO_SANS_MONO))]);
        run_pass(&ctx);
        let faces = load_rows([
            ("SysOne", vec![sans.clone()]),
            ("SysMissing", vec![dir.0.join("nope.ttf")]),
            ("SysTwo", vec![sans.clone()]),
        ]);
        add_fallbacks(&ctx, faces);
        run_pass(&ctx);

        let prop = family(&ctx, FontFamily::Proportional);
        assert_eq!(
            prop,
            [
                "NotoSans",
                "NotoSansArabic",
                "Ubuntu-Light",
                "NotoEmoji-Regular",
                "emoji-icon-font",
                "Icons",
                "SysOne",
                "SysTwo"
            ]
        );
        let mono = family(&ctx, FontFamily::Monospace);
        assert_eq!(mono[0], "NotoSansMono");
        assert_eq!(mono[mono.len() - 3..], ["Icons", "SysOne", "SysTwo"]);
    }

    /// The real loader on this host: whatever it finds lands at the end of
    /// both families, in table order, and the pass after it does not panic.
    #[test]
    fn background_load_appends_system_faces_in_table_order() {
        let ctx = egui::Context::default();
        install(&ctx);
        run_pass(&ctx);
        let before = family(&ctx, FontFamily::Proportional);
        assert!(!before.iter().any(|n| n.starts_with("Sys")), "{before:?}");

        let expected: Vec<&str> = load_system_fallbacks().into_iter().map(|(n, _)| n).collect();
        let table: Vec<&str> = SYSTEM_FALLBACKS.iter().map(|r| r.slot).collect();
        let mut in_table = expected.iter().filter(|n| table.contains(n));
        assert!(table.iter().filter(|s| expected.contains(s)).all(|s| in_table.next() == Some(s)));

        spawn_fallback_fonts(&ctx).expect("spawn").join().expect("no panic");
        ctx.run_ui(Default::default(), |ui| {
            ui.label("カタカナ 汉字 한글 עברית देवनागरी ไทย ⇒ ┼ 😀 🦀");
        })
        .textures_delta
        .clear();
        for fam in [FontFamily::Proportional, FontFamily::Monospace] {
            let after = family(&ctx, fam.clone());
            let tail: Vec<&str> =
                after[after.len() - expected.len()..].iter().map(String::as_str).collect();
            assert_eq!(tail, expected, "{fam:?}: {after:?}");
        }
    }

    /// UI-2: подпись баннера листинга (`vect-ui` `worker/banner.rs`) —
    /// каждый знак есть в моноширинной цепочке после фонового догруза:
    /// `┻┳══━ ∀` — во встроенном Noto Sans Mono, `︻ 一 シ` — в японском
    /// CJK-ряду (`SysCjkJp`: Yu Gothic, иначе MS Gothic; у MS Gothic нет
    /// U+FE3B — его тогда даёт `SysCjkSc`, Microsoft YaHei). Шрифт не
    /// вшивается: на хосте без CJK-рядов тест проверять нечего.
    #[test]
    fn the_listing_banner_signature_has_every_glyph_once_fallbacks_load() {
        const SIGNATURE: &str =
            "\u{FE3B}\u{253B}\u{2533}\u{2550}\u{2550}\u{2501}\u{4E00} Pl\u{2200}ton\u{30B7}";
        let faces = load_system_fallbacks();
        let loaded: Vec<&str> = faces.iter().map(|(n, _)| *n).collect();
        if !loaded.iter().any(|n| n.starts_with("SysCjk")) {
            return;
        }
        // По cmap граней цепочки: `Fonts::has_glyph` epaint ложно
        // отрицательный для знаков грани, где лежит знак замены (Noto Mono).
        use skrifa::MetadataProvider;
        let mut chain = vec![FontData::from_static(NOTO_SANS_MONO)];
        chain.extend(faces.iter().map(|(_, d)| d.clone()));
        let covered = |c: char| {
            chain.iter().any(|d| {
                skrifa::FontRef::from_index(&d.font, d.index)
                    .is_ok_and(|f| f.charmap().map(c).is_some())
            })
        };
        let missing: Vec<char> = SIGNATURE.chars().filter(|&c| c != ' ' && !covered(c)).collect();
        assert!(missing.is_empty(), "no face for {missing:?} (loaded: {loaded:?})");
    }

    /// Валидатор и epaint — один и тот же skrifa (THM-1, версия в
    /// `Cargo.toml` закреплена за epaint); тест дополнительно проводит
    /// каждого принятого кандидата через настоящий layout epaint: отдельное
    /// семейство содержит только его, без встроенного fallback.
    #[test]
    fn accepted_fonts_layout_as_the_only_face_in_the_renderer() {
        let mut candidates = vec![
            ("EmbeddedSans", FontData::from_static(NOTO_SANS)),
            ("EmbeddedMono", FontData::from_static(NOTO_SANS_MONO)),
        ];
        candidates.extend(load_system_fallbacks());
        let sample = "HÅЖ ⇒ ┼ カタカナ 汉字 한글 עברית देवनागरी ไทย 😀";
        for (name, data) in candidates {
            assert!(is_parsable_font(&data.font, data.index), "{name}: preliminary validator");
            let mut definitions = FontDefinitions::default();
            definitions.font_data.clear();
            definitions.font_data.insert(name.to_owned(), std::sync::Arc::new(data));
            for faces in definitions.families.values_mut() {
                *faces = vec![name.to_owned()];
            }
            let family = FontFamily::Name("ParserCompatibility".into());
            definitions.families.insert(family.clone(), vec![name.to_owned()]);
            let ctx = egui::Context::default();
            ctx.set_fonts(definitions);
            let mut actual = None;
            let mut output = ctx.run_ui(Default::default(), |ui| {
                actual = Some(ui.painter().layout_no_wrap(
                    sample.to_owned(),
                    egui::FontId::new(16.0, family.clone()),
                    egui::Color32::WHITE,
                ));
            });
            // Проверки только после очистки: assert не паникует при Drop дельт.
            output.textures_delta.clear();
            let galley = actual.expect("layout was called");
            assert_eq!(galley.text(), sample, "{name}: source text is intact");
            assert!(!galley.rows.is_empty(), "{name}: actual renderer rows");
            assert!(
                galley.rect.is_finite() && galley.rect.width() > 0.0,
                "{name}: finite visible glyph geometry: {:?}",
                galley.rect
            );
            let registered = ctx.fonts(|fonts| {
                fonts.definitions().families[&FontFamily::Name("ParserCompatibility".into())]
                    .clone()
            });
            assert_eq!(registered, [name], "no fallback can bypass the candidate");
        }
    }

    #[test]
    fn install_is_idempotent_on_a_context() {
        let ctx = egui::Context::default();
        install(&ctx);
        install(&ctx);
        run_pass(&ctx);
    }
}

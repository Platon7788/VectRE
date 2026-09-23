//! Embedded UI fonts (Noto family, SIL Open Font License) plus **system-loaded
//! fallbacks** for CJK / symbols / emoji.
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
//! Bundled Noto does **not** carry CJK glyphs or emoji (that would add ~15 MB
//! per face). Instead we probe the host for standard fallbacks at startup:
//! Segoe UI Symbol / Emoji and Yu Gothic on Windows; Apple's CJK / Emoji on
//! macOS; Noto CJK / Emoji at their typical Linux paths. What we find joins
//! the family tail so a modern shell can render katakana, box-drawing and
//! emoji glyphs without shipping a heavy font pack.
//!
//! **Linux CJK note.** The probe list is broad — Noto CJK first, then WenQuanYi
//! Micro Hei / Zen Hei, VLGothic, IPA Gothic, Sazanami Gothic, AR PL UMing.
//! Any of them makes CJK strings render (imported symbol name from a PDB,
//! utf-16 string in `.rdata`, user comment). If none are installed and the
//! distribution needs bundled coverage, build with the `bundled-cjk` feature
//! and `VECTRE_CJK_FONT_PATH=/abs/path/to/font.ttf` — a compact face (Sarasa
//! Gothic Regular ≈ 5 MB, or a subsetted Noto Sans CJK) gets included at
//! compile time and joins the fallback tail (system fonts still win when
//! present).
//!
//! Call [`install`] once at startup **before** `egui_material_icons::initialize`,
//! so icon glyphs stay a lowest-priority Proportional fallback and never steal
//! Cyrillic / Latin codepoints.
//!
//! **CJK is lazy (THM-2).** The CJK collections are tens of megabytes; [`install`]
//! registers only Noto and the small symbol / emoji faces. The app then calls
//! [`spawn_cjk_fallback`], which reads the CJK faces on a background thread and
//! appends them to the family tails (after the icons) when ready.

use egui::epaint::text::{FontInsert, FontPriority, InsertFontFamily};
use egui::{FontData, FontDefinitions, FontFamily};
use std::path::Path;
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

/// Install Noto as the app's primary fonts. Safe to call once per `Context`.
pub fn install(ctx: &egui::Context) {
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

    // Register any system fallbacks we can read, and remember their family
    // lists — we splice them in after our own faces below.
    let SystemFallbacks { prop_tail, mono_tail } = load_system_fallbacks(&mut fonts);

    // Try Noto Sans first; Arabic file covers scripts the LGC cut lacks;
    // system CJK/symbols/emoji join at the tail so ASCII shape stays ours.
    {
        let prop = fonts.families.entry(FontFamily::Proportional).or_default();
        prop.insert(0, "NotoSansArabic".to_owned());
        prop.insert(0, "NotoSans".to_owned());
        prop.extend(prop_tail);
    }
    {
        let mono = fonts.families.entry(FontFamily::Monospace).or_default();
        mono.insert(0, "NotoSansMono".to_owned());
        // Monospace also benefits from CJK/symbols coverage — box-drawing
        // in the listing and console glyphs both live there.
        mono.extend(mono_tail);
    }

    fonts.families.insert(
        FontFamily::Name(UI_STRONG.into()),
        vec!["NotoSansSemiBold".to_owned(), "NotoSans".to_owned(), "NotoSansArabic".to_owned()],
    );

    ctx.set_fonts(fonts);
}

/// Names of the system faces we registered, in the order they should join
/// each family's fallback tail (most-specific first).
struct SystemFallbacks {
    prop_tail: Vec<String>,
    mono_tail: Vec<String>,
}

/// Best-effort read of one system font file into `fonts` under `name`, with
/// the given TTC index (0 for a plain `.ttf`). Returns `Some(name)` on
/// success so the caller can splice it into a family list. Any I/O or parse
/// failure is silent — a missing fallback is not a crash.
///
/// THM-1: the bytes are parsed here with `skrifa` — the parser epaint uses —
/// before egui sees them. epaint's `FontFace::new` **panics** on a file it
/// cannot parse (`Error parsing … TTF/OTF font file`), and it does so at
/// startup, so one truncated or replaced system font would stop the app from
/// opening at all.
fn try_register(
    fonts: &mut FontDefinitions,
    name: &str,
    path: &Path,
    ttc_index: u32,
) -> Option<String> {
    let data = read_font(path, ttc_index)?;
    fonts.font_data.insert(name.to_owned(), Arc::new(data));
    Some(name.to_owned())
}

/// Whether epaint will accept `bytes` as face `index`: the same
/// `skrifa::FontRef::from_index` its `FontFace::new` calls.
fn is_parsable_font(bytes: &[u8], index: u32) -> bool {
    skrifa::FontRef::from_index(bytes, index).is_ok()
}

/// `%SystemRoot%\Fonts` (THM-2): Windows is not always on `C:`. Falls back to
/// `%WINDIR%`, then to `C:\Windows`.
#[cfg(target_os = "windows")]
fn windows_fonts_dir() -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .filter(|r| !r.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("C:/Windows"));
    root.join("Fonts")
}

/// Probe standard system font paths for symbol and emoji coverage. CJK is
/// not here: it joins later, after these, from [`spawn_cjk_fallback`].
fn load_system_fallbacks(fonts: &mut FontDefinitions) -> SystemFallbacks {
    let mut prop_tail: Vec<String> = Vec::new();
    let mut mono_tail: Vec<String> = Vec::new();

    #[cfg(target_os = "windows")]
    {
        let win_fonts = windows_fonts_dir();
        // Segoe UI Symbol — arrows, box-drawing, mathematical, misc symbols.
        if let Some(n) = try_register(fonts, "SysSymbol", &win_fonts.join("seguisym.ttf"), 0) {
            prop_tail.push(n.clone());
            mono_tail.push(n);
        }
        // Segoe UI Emoji — colour emoji glyphs (falls back to monochrome
        // outlines under egui, but shapes render).
        if let Some(n) = try_register(fonts, "SysEmoji", &win_fonts.join("seguiemj.ttf"), 0) {
            prop_tail.push(n.clone());
            mono_tail.push(n);
        }
    }

    #[cfg(target_os = "macos")]
    {
        let sys = Path::new("/System/Library/Fonts");
        if let Some(n) = try_register(fonts, "SysEmoji", &sys.join("Apple Color Emoji.ttc"), 0) {
            prop_tail.push(n.clone());
            mono_tail.push(n);
        }
    }

    #[cfg(target_os = "linux")]
    {
        // Порядок: symbols (мало) → emoji (мало); CJK — позже и в фоне
        // ([`spawn_cjk_fallback`]). Каждая пара — «внутренний slot-name,
        // абсолютный путь». Пропуски — молчаливые: отсутствие пакета не
        // ошибка.
        for (name, path) in [
            ("SysSymbol", "/usr/share/fonts/truetype/noto/NotoSansSymbols-Regular.ttf"),
            ("SysEmoji", "/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf"),
        ] {
            if let Some(n) = try_register(fonts, name, Path::new(path), 0) {
                prop_tail.push(n.clone());
                mono_tail.push(n);
            }
        }
    }

    SystemFallbacks { prop_tail, mono_tail }
}

/// Прочитать `path` и проверить лицо `ttc_index` тем же парсером, что у
/// epaint (THM-1). `None` — файла нет или он не шрифт.
fn read_font(path: &Path, ttc_index: u32) -> Option<FontData> {
    let bytes = std::fs::read(path).ok()?;
    if !is_parsable_font(&bytes, ttc_index) {
        return None;
    }
    let mut data = FontData::from_owned(bytes);
    data.index = ttc_index;
    Some(data)
}

/// CJK-хвост: `(slot-name, данные)` в порядке приоритета. Большие файлы
/// (Yu Gothic ≈ 14 МБ, YaHei ≈ 20 МБ) — поэтому читаются не на старте, а в
/// [`spawn_cjk_fallback`] (THM-2).
fn load_cjk_fallbacks() -> Vec<(&'static str, FontData)> {
    let mut out: Vec<(&'static str, FontData)> = Vec::new();

    #[cfg(target_os = "windows")]
    {
        let win_fonts = windows_fonts_dir();
        // Yu Gothic Medium (index 0 of the TTC) — Japanese kana + kanji,
        // covers the CJK box-drawing / punctuation blocks Noto Latin lacks.
        if let Some(d) = read_font(&win_fonts.join("YuGothM.ttc"), 0) {
            out.push(("SysCjkJp", d));
        }
        // Microsoft YaHei (index 0) — Simplified Chinese; broadens CJK
        // coverage beyond what YuGothic ships.
        if let Some(d) = read_font(&win_fonts.join("msyh.ttc"), 0) {
            out.push(("SysCjkSc", d));
        }
    }

    #[cfg(target_os = "macos")]
    {
        let sys = Path::new("/System/Library/Fonts");
        if let Some(d) = read_font(&sys.join("ヒラギノ角ゴシック W3.ttc"), 0)
            .or_else(|| read_font(&sys.join("Hiragino Sans GB.ttc"), 0))
        {
            out.push(("SysCjkJp", d));
        }
    }

    #[cfg(target_os = "linux")]
    {
        // CJK-семейства: первое найденное побеждает, чтобы не тащить в
        // память несколько 15-мегабайтных `.ttc`.
        //
        // Список — с наиболее популярных пакетов Debian/Ubuntu, Arch
        // и Fedora: `fonts-noto-cjk`, `fonts-wqy-microhei`,
        // `fonts-wqy-zenhei`, `fonts-vlgothic`, `fonts-ipafont-gothic`,
        // `fonts-sazanami-gothic`, `fonts-arphic-uming`.
        const LINUX_CJK: &[&str] = &[
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/OTF/NotoSansCJK-Regular.ttc",
            "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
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
        ];
        for path in LINUX_CJK {
            if let Some(d) = read_font(Path::new(path), 0) {
                out.push(("SysCjk", d));
                // Одного CJK-семейства достаточно; следующие только
                // раздувают RAM без пользы для покрытия.
                break;
            }
        }
    }

    // Bundled-cjk (feature-gated): в самый хвост, чтобы system-fonts из
    // probe выше — при их наличии — всегда побеждали (у них качество лучше,
    // версии свежее, subset шире).
    #[cfg(feature = "bundled-cjk")]
    out.push(("BundledCjk", FontData::from_static(CJK_BUNDLED)));

    out
}

/// Подгрузить CJK-хвост в фоне и добавить его в `ctx`, когда прочитан
/// (THM-2: десятки мегабайт системных `.ttc` на старте каждого запуска).
///
/// Зовётся после [`install`] (и после `egui_material_icons::initialize`):
/// лица встают в конец `Proportional` и `Monospace` — за Noto, системными
/// symbol/emoji и иконками. `Context::add_font` пересобирает шрифты в начале
/// следующего прохода, так что разложенный до этого текст с CJK
/// переразмечается, а не остаётся квадратиками. До прихода шрифтов CJK
/// рисуется заменителем — это первые кадры старта.
pub fn spawn_cjk_fallback(ctx: &egui::Context) -> std::io::Result<std::thread::JoinHandle<()>> {
    let ctx = ctx.clone();
    std::thread::Builder::new().name("vectre-cjk-fonts".to_owned()).spawn(move || {
        let fonts = load_cjk_fallbacks();
        if fonts.is_empty() {
            return;
        }
        for (name, data) in fonts {
            ctx.add_font(FontInsert::new(
                name,
                data,
                [FontFamily::Proportional, FontFamily::Monospace]
                    .into_iter()
                    .map(|family| InsertFontFamily { family, priority: FontPriority::Lowest })
                    .collect(),
            ));
        }
        ctx.request_repaint();
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definitions_with_noto() -> FontDefinitions {
        let mut fonts = FontDefinitions::default();
        fonts.font_data.insert("NotoSans".to_owned(), Arc::new(FontData::from_static(NOTO_SANS)));
        fonts
            .font_data
            .insert("NotoSansArabic".to_owned(), Arc::new(FontData::from_static(NOTO_SANS_ARABIC)));
        fonts
            .font_data
            .insert("NotoSansMono".to_owned(), Arc::new(FontData::from_static(NOTO_SANS_MONO)));
        let prop = fonts.families.entry(FontFamily::Proportional).or_default();
        prop.insert(0, "NotoSansArabic".to_owned());
        prop.insert(0, "NotoSans".to_owned());
        let mono = fonts.families.entry(FontFamily::Monospace).or_default();
        mono.insert(0, "NotoSansMono".to_owned());
        fonts
    }

    #[test]
    fn noto_is_proportional_and_monospace_primary() {
        let fonts = definitions_with_noto();
        let prop = &fonts.families[&FontFamily::Proportional];
        assert_eq!(prop[0], "NotoSans");
        assert_eq!(prop[1], "NotoSansArabic");
        let mono = &fonts.families[&FontFamily::Monospace];
        assert_eq!(mono[0], "NotoSansMono");
    }

    /// THM-1: a system "font" that epaint cannot parse is skipped, not
    /// handed to egui (where `set_fonts` would panic at startup).
    #[test]
    fn an_unparsable_font_file_is_skipped_and_a_valid_one_registered() {
        let dir = std::env::temp_dir().join(format!("vect-theme-fonts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let junk = dir.join("junk.ttf");
        std::fs::write(&junk, b"<html>this is not a font file</html>").unwrap();
        let good = dir.join("good.ttf");
        std::fs::write(&good, NOTO_SANS).unwrap();

        let mut fonts = definitions_with_noto();
        assert_eq!(try_register(&mut fonts, "Junk", &junk, 0), None);
        assert!(!fonts.font_data.contains_key("Junk"));
        // A valid .ttf asked for a TTC face it does not have — also refused.
        assert_eq!(try_register(&mut fonts, "BadIndex", &good, 7), None);
        assert_eq!(try_register(&mut fonts, "Good", &good, 0).as_deref(), Some("Good"));
        fonts.families.get_mut(&FontFamily::Proportional).unwrap().push("Good".to_owned());

        // egui accepts what was registered without panicking.
        let ctx = egui::Context::default();
        ctx.set_fonts(fonts);
        let mut out = ctx.run_ui(Default::default(), |_| {});
        out.textures_delta.clear();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn windows_fonts_dir_ends_in_fonts() {
        assert!(windows_fonts_dir().ends_with("Fonts"));
    }

    /// THM-2: `install` does not read the CJK collections; the background
    /// load adds them to the end of both families on the next pass.
    #[test]
    fn cjk_joins_the_family_tails_after_the_background_load() {
        let ctx = egui::Context::default();
        install(&ctx);
        ctx.run_ui(Default::default(), |_| {}).textures_delta.clear();
        let names = |ctx: &egui::Context, family: FontFamily| {
            ctx.fonts(|f| f.definitions().families[&family].clone())
        };
        let before = names(&ctx, FontFamily::Proportional);
        assert!(!before.iter().any(|n| n.starts_with("SysCjk")), "{before:?}");

        let expected: Vec<&str> = load_cjk_fallbacks().into_iter().map(|(n, _)| n).collect();
        spawn_cjk_fallback(&ctx).expect("spawn").join().expect("no panic");
        ctx.run_ui(Default::default(), |_| {}).textures_delta.clear();
        for family in [FontFamily::Proportional, FontFamily::Monospace] {
            let after = names(&ctx, family.clone());
            let tail: Vec<&str> =
                after[after.len() - expected.len()..].iter().map(String::as_str).collect();
            assert_eq!(tail, expected, "{family:?}: {after:?}");
        }
    }

    #[test]
    fn install_is_idempotent_on_a_context() {
        let ctx = egui::Context::default();
        install(&ctx);
        install(&ctx);
    }
}

# VectRE UI fonts

Embedded Noto fonts (SIL Open Font License 1.1 — see `OFL.txt`).

| File | Role |
|------|------|
| `NotoSans-Regular.ttf` | Primary proportional (Latin, Greek, Cyrillic) |
| `NotoSans-SemiBold.ttf` | `FontFamily::Name("ui-strong")` |
| `NotoSansArabic-Regular.ttf` | Arabic / RTL fallback |
| `NotoSansMono-Regular.ttf` | Monospace (listing, hex, console) |

Source: [google/fonts](https://github.com/google/fonts) OFL packages.

## CJK / emoji / symbols

CJK, emoji и большие символьные блоки — не в бандле (каждый — +10-40 MB).
`crates/vect-theme/src/fonts.rs` подхватывает их с системы: Segoe / Yu
Gothic на Windows, Hiragino / Apple CJK на macOS, широкий probe-список
на Linux (Noto CJK → WenQuanYi Micro/Zen Hei → VLGothic → IPA Gothic
→ Sazanami → AR PL UMing). Пропустится молча, если пакета нет.

### Bundled CJK (distribution builds)

Опциональная фича `bundled-cjk` вплавляет CJK-шрифт в бинарник:

```
cargo build --release --features vect-theme/bundled-cjk \
    VECTRE_CJK_FONT_PATH=/absolute/path/to/CjkFont.ttf
```

Шрифт должен покрывать CJK Unified Ideographs (U+4E00–U+9FFF).
Рекомендуемые компактные варианты:

- **Sarasa Gothic Regular** (~5 MB) — CJK monospace + prop.
- **WenQuanYi Micro Hei** (~2 MB) — CJK sans-serif, PL license.
- **DroidSansFallback** (~3.7 MB, AOSP Apache-2.0) — CJK basic + SC.
- **Noto Sans CJK subset** (собрать через `pyftsubset` из полного
  ~40 MB `NotoSansCJK-Regular.ttc` под нужный подсет по частотке).

Бандл идёт в конец fallback-цепи: system-шрифт при его наличии
побеждает (свежее версия, шире subset).

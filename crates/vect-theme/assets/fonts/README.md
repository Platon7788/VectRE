# VectRE UI fonts

Embedded Noto fonts (SIL Open Font License 1.1 — see `OFL.txt`) that the
`egui-fonts` catalog does not carry; the set itself is `vect-theme::fonts`.

| File | Role |
|------|------|
| `NotoSans-SemiBold.ttf` | heading family (`vect_theme::ui_strong`) |
| `NotoSansMono-Regular.ttf` | Monospace (listing, hex, console) |

Noto Sans (Regular) and Noto Sans Arabic come from the `egui-fonts` catalog
(features `ui-noto-sans`, `script-arabic`), Material icons from `egui-icons`.

Source: [google/fonts](https://github.com/google/fonts) OFL packages.

## CJK / emoji / symbols

CJK, emoji and large symbol blocks are not bundled (each is +10-40 MB): the
window finds them on the system on demand (`FontSet::system_fallback`, egui's
font provider), installed by `egui-host` before the first frame
(`HostConfig::fonts`).

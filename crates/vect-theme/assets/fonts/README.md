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

CJK, emoji и большие символьные блоки — не в бандле (каждый — +10-40 MB):
их находит на системе по требованию официальный провайдер egui 0.37
(`egui_host::fonts::install` в окне VectRE, EGUI-37). Своей таблицы
системных шрифтов и фоновой загрузки у `vect-theme` больше нет.


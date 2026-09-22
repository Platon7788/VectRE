# corpus/packed

Samples for the navigator packer colour (`MapStatus::Packed` /
`is_packed_section`). Collected 2026-09-22. No malware.

## hello-upx.exe — real UPX

Rustc hello (`fn main() { println!("hello vectre packed sample"); }`,
edition 2024, `-C opt-level=2`) packed with official UPX 5.0.2
`--best` (`upx-5.0.2-win64.zip` from the UPX GitHub release).

- sha256: `B5B41845931E960B3108AC9ECEC08C9A04D00E2434912F002B4C2AB74F7B2D58`
- size: 62464 bytes
- sections: `UPX0` (exec), `UPX1` (exec), `UPX2`
- `xtask functions-audit` (release xtask built 2026-09-22 14:07):
  `pdata=0 ours=3 missing_pdata=0 dangling=0`

`Image::open_path` also reports that the exception directory is not
sorted (`entry 1 begins at RVA 0xa08ee4e8`). UPX leaves `.pdata` bytes
that are not a real table.

## hello-mpress.exe — real MPRESS 2.19

Same rustc hello, packed with MATCODE MPRESS 2.19 (`mpress -q`).
The zip is the ScoopInstaller binary mirror
`mpress-2.19.zip`, sha256
`19ffee93706dff67f83d9ef48c0c794dea761d4459b11c37f9bc65b04af736c5`
(matches the Scoop manifest).

- sha256: `3891A74BB0F5E4C73F19CB398B64697D34022D5AA7A5499BE435C1B686D340A8`
- size: 57856 bytes (128.0 KiB → 56.12 KiB, ratio 44.1%)
- sections: `.MPRESS1` exec VA `0x1000` vsize `0x22000`, `.MPRESS2` exec VA `0x23000` vsize `0xE69`
- `xtask functions-audit`: `pdata=0 ours=2 missing_pdata=0 dangling=0`
- navigator: magenta bar across both sections (`nav-mpress.png`)

## Name-only fixtures — not real protectors

Themida was skipped. MPRESS 2.19 (`http://www.matcode.com/mpress.219.zip`)
returned 404, and the autohotkey.com mirrors returned 403. LLVM 22
`llvm-objcopy --rename-section` does not support COFF.

These three files are the same unpacked rustc hello with the `.text`
section name patched in the PE section header (8-byte name only):

| File | Section | sha256 | bytes | audit |
|---|---|---|---|---|
| `hello-vmp-name.exe` | `.vmp0` | `C0A07F75DC592FC0495B4893C24F096532336E709DBA5A916A1CA908BA80A5D6` | 131072 | pdata=331 ours=446 dangling=0 |
| `hello-aaz-name.exe` | `.aaz0` | `A763184761A1AEE5C6B67FA7FAC8EF94EF07EC8B041B40B1F8A6B92F28564279` | 131072 | pdata=331 ours=446 dangling=0 |
| `hello-mpress-name.exe` | `.mpress1` | `82FCABB7177D10C781693E0F74FDE33B6CB200B1ADDFF5E510D187DB3DDB1BC3` | 131072 | pdata=331 ours=446 dangling=0 |

`missing_pdata=0` on all three. They exist so the navigator heuristic
can be looked at. They are not VMProtect, Themida, or MPRESS.

## Real `.aaz*` image, not copied here

`C:/Users/Platon/Desktop/Clmods/r_clmods.dll` — PE32, 21661696 bytes
(20.66 MB). Sections include `.aaz0` (exec), `.aaz1`, `.aaz2` (exec).
Left on the desktop: third-party binary, not a sample we packed.

sha256 `54c28ec4108d3fa061b2a7709f869cb4ac5525b0ac15285492f06c6b369bea6a`
(shown in the VectRE banner). Navigator tint waits until the function
list is ready, and `Loading` from autoanalyze outranks `Packed`, so the
magenta ribbon is not drawn while autoanalyze is running
(`nav-r-clmods-auto.png`: 29739 functions, autoanalyze 1565/29739).

`xtask functions-audit` on that file (same 14:07 release xtask):

```
pdata=0 ours=29739 missing_pdata=0 data_pointer_targets_without_function=381 (preceded by padding: 117)
```

First dangling addresses: `0x10001215`, `0x100011F3`, `0x100011E7`,
`0x11111212`, `0x10101011`, `0x10DA7A5A`, `0x11010B5C`, `0x113F9804`,
`0x110B070A`, `0x10050312`.

## Navigator

`is_packed_section` paints the navigator magenta (`0xA050E0`) only after
the function list is `Ready`. Confirmed on `hello-vmp-name.exe` (`.vmp0`)
and `hello-aaz-name.exe` (`.aaz0`): see `nav-vmp-name-esc.png` and
`nav-aaz-name-esc.png`. `hello-upx.exe` stays on the «Образ открыт»
dialog until that dialog is dismissed, so its ribbon was not in the
frame (`nav-upx.png` shows sections `UPX0`, `UPX1`, `UPX2`).

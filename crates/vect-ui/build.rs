//! Windows: embed `app/VectRE.ico` + VERSIONINFO + asInvoker manifest.
//! Task Manager, Explorer, and the taskbar read the exe resource. Also the
//! build commit for the timing report (LOG-1).

fn main() {
    // LOG-1: коммит сборки (`VECTRE_COMMIT`) для отчёта о времени анализа.
    vect_perf::stamp::emit();
    vect_perf::link_own_libraries_only();
    let ico = std::path::Path::new("../../app/VectRE.ico");
    let manifest = std::path::Path::new("../../app/VectRE.manifest");
    println!("cargo:rerun-if-changed={}", ico.display());
    println!("cargo:rerun-if-changed={}", manifest.display());

    // HOST-1: стек главного потока — 8 МиБ, а не 1 МиБ Windows по умолчанию.
    // На нём живут цикл `egui-host` и весь кадр UI; отладочная сборка с
    // хостом переполняла 1 МиБ на первом кадре с открытым образом (2 МиБ —
    // уже хватало). Резерв адресов, не выделенная память: страницы
    // занимаются по мере роста. Только для бинаря окна (MSVC `/STACK`).
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bin=vect-ui=/STACK:8388608");
    }

    #[cfg(target_os = "windows")]
    {
        let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".into());
        let parts: Vec<&str> = version.split('.').collect();
        let major = parts.first().copied().unwrap_or("0");
        let minor = parts.get(1).copied().unwrap_or("0");
        let patch = parts.get(2).copied().unwrap_or("0");
        let rc = format!(
            r#"#include <winver.h>

1 24 "../../app/VectRE.manifest"
1 ICON "../../app/VectRE.ico"

1 VERSIONINFO
FILEVERSION    {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEFLAGSMASK  VS_FFI_FILEFLAGSMASK
FILEFLAGS      0x0L
FILEOS         VOS_NT_WINDOWS32
FILETYPE       VFT_APP
FILESUBTYPE    VFT2_UNKNOWN
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName",      "VectRE\0"
            VALUE "FileDescription",  "VectRE\0"
            VALUE "FileVersion",      "{version}\0"
            VALUE "InternalName",     "vect-ui\0"
            VALUE "OriginalFilename", "vect-ui.exe\0"
            VALUE "ProductName",      "VectRE\0"
            VALUE "ProductVersion",   "{version}\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
        );
        let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("VectRE.rc");
        std::fs::write(&out, rc).expect("write VectRE.rc");
        let _ = embed_resource::compile(&out, embed_resource::NONE);
    }
}

//! LST-4 на настоящем `App` без окна (`vect_ui::harness`): при открытии
//! образа воркер отвечает диагностиками группами — теми же, что
//! `vect_db::image_diagnostic_groups` над тем же файлом; поток `PE1011` на
//! каждую секцию (случай владельца) — одна группа уровня info; чип
//! «Диагностики» открывает окно **текущей** вкладки; без вкладки чип
//! ничего не делает.

mod common;

use common::{HANG, corpus};
use vect_ui::harness::{GuiHarness, HarnessOptions};

/// Копия образа, у каждой секции которой `SizeOfRawData` на байт меньше —
/// не кратен сектору (`PE1011` на секцию, загрузчик округляет вверх).
fn with_odd_raw_sizes(path: &std::path::Path) -> (std::path::PathBuf, usize) {
    let mut f = std::fs::read(path).unwrap();
    let rd16 = |f: &[u8], at: usize| usize::from(u16::from_le_bytes([f[at], f[at + 1]]));
    let pe = u32::from_le_bytes(f[0x3C..0x40].try_into().unwrap()) as usize;
    let sections = rd16(&f, pe + 6);
    let table = pe + 24 + rd16(&f, pe + 20);
    let mut odd = 0;
    for i in 0..sections {
        let at = table + 40 * i + 16;
        let size = u32::from_le_bytes(f[at..at + 4].try_into().unwrap());
        if size >= 512 {
            f[at..at + 4].copy_from_slice(&(size - 1).to_le_bytes());
            odd += 1;
        }
    }
    let out = std::env::temp_dir().join(format!("vectre-lst4-pe1011-{}.exe", std::process::id()));
    std::fs::write(&out, f).unwrap();
    (out, odd)
}

#[test]
fn the_diagnostics_chip_opens_the_tabs_window_with_the_workers_groups() {
    let (Some(a), Some(b)) = (corpus("strings-x64-Od.exe"), corpus("calls-x86-O2.exe")) else {
        return;
    };
    let (b, odd) = with_odd_raw_sizes(&b);
    assert!(odd >= 3, "{odd} sections");
    let h = GuiHarness::start_with(HarnessOptions { host: false, ..HarnessOptions::default() });
    assert!(!h.click_diagnostics(), "no sample tab — the chip does nothing");
    h.open(&a);
    let ta = h.wait_tab(&a, HANG).expect("tab A").image_id;
    h.open(&b);
    let tb = h.wait_tab(&b, HANG).expect("tab B").image_id;

    for (path, tab) in [(&a, ta), (&b, tb)] {
        let probe = h.wait_diagnostics(tab, HANG).expect("the worker answers");
        let got = probe.groups.unwrap().expect("groups, not a refusal");
        let file = std::fs::read(path).unwrap();
        let (db, img) = vect_db::open(&file).unwrap();
        let want: Vec<String> = vect_db::image_diagnostic_groups(&db, img)
            .iter()
            .map(vect_db::DiagGroup::summary)
            .collect();
        assert_eq!(got, want, "{}", path.display());
        assert!(!probe.open, "nothing opens the window on its own");
    }
    // Поток `PE1011` — одна группа с числом секций, уровень info.
    let groups = h.diagnostics(tb).unwrap().groups.unwrap().unwrap();
    let flood: Vec<&String> = groups.iter().filter(|g| g.starts_with("PE1011")).collect();
    assert_eq!(flood.len(), 1, "{groups:#?}");
    assert!(flood[0].starts_with(&format!("PE1011 ×{odd} (image load): ")), "{}", flood[0]);

    h.select_tab(ta);
    assert!(h.click_diagnostics());
    assert!(h.diagnostics(ta).unwrap().open);
    assert!(!h.diagnostics(tb).unwrap().open, "B's window is its own");
    // Повторное нажатие поднимает окно, а не закрывает его.
    assert!(h.click_diagnostics());
    assert!(h.diagnostics(ta).unwrap().open);
    h.close_tab(ta);
    assert!(h.diagnostics(ta).is_none_or(|p| !p.open && p.groups.is_none()));
    assert!(h.shutdown());
    let _ = std::fs::remove_file(&b);
}

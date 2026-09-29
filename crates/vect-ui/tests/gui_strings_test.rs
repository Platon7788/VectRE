//! STR-UI на настоящем `App` без окна (`vect_ui::harness`): чип «Строки»
//! открывает окно строк **текущей** вкладки и загружает строки её образа;
//! у каждой вкладки своё окно (открыто ли, фильтр); закрытие вкладки
//! закрывает её окно; без вкладки чип ничего не делает.

mod common;

use common::{HANG, corpus};
use vect_ui::harness::{GuiHarness, HarnessOptions};

fn harness() -> GuiHarness {
    GuiHarness::start_with(HarnessOptions { host: false, ..HarnessOptions::default() })
}

#[test]
fn the_strings_chip_opens_a_window_per_sample_tab() {
    let (Some(a), Some(b)) = (corpus("strings-x64-Od.exe"), corpus("calls-x64-O2.exe")) else {
        return;
    };
    let h = harness();
    assert!(!h.click_strings(), "no sample tab — the chip does nothing");

    h.open(&a);
    let ta = h.wait_tab(&a, HANG).expect("tab A").image_id;
    h.open(&b);
    let tb = h.wait_tab(&b, HANG).expect("tab B").image_id;
    assert_ne!(ta, tb);

    // Кнопка — для текущей вкладки: B открыта последней.
    h.select_tab(ta);
    assert_eq!(h.current_tab(), Some(ta));
    assert!(h.click_strings());
    let sa = h.wait_strings(ta, HANG).expect("A's strings load");
    assert!(sa.open);
    let rows_a = sa.rows.unwrap();
    assert!(rows_a > 0, "the strings corpus sample has strings");
    assert!(h.strings(tb).is_none_or(|p| !p.open), "B's window is not opened by A's click");

    // Своё окно у B: свой набор строк и свой фильтр.
    h.select_tab(tb);
    assert!(h.click_strings());
    let sb = h.wait_strings(tb, HANG).expect("B's strings load");
    assert!(sb.open);
    h.set_strings_filter(ta, "hello");
    assert_eq!(h.strings(ta).unwrap().filter, "hello");
    assert_eq!(h.strings(tb).unwrap().filter, "", "filters are per tab");
    assert_eq!(h.strings(ta).unwrap().rows, Some(rows_a), "A keeps its own rows");

    // Повторное нажатие поднимает окно, а не закрывает его.
    assert!(h.click_strings());
    assert!(h.strings(tb).unwrap().open);

    // Закрытие вкладки закрывает её окно; окно другой вкладки остаётся.
    h.close_tab(ta);
    assert!(h.strings(ta).is_none(), "the closed tab's window is gone");
    assert!(h.strings(tb).unwrap().open);
    assert!(h.shutdown());
}

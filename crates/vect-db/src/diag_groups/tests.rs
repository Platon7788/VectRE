use super::*;

fn lines(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

/// Владелец (2026-10-02): `PE1011` на каждую секцию — одна группа с числом,
/// именами секций и смыслом, уровень — info.
#[test]
fn a_flood_of_one_code_is_one_info_group() {
    let sections = [".text", ".rdata", ".data", ".rsrc", ".reloc", ".ncg0", ".tls", ".idata"];
    let mut v: Vec<String> = sections
        .iter()
        .map(|s| {
            format!(
                "image load: PE1011: section `{s}` declares SizeOfRawData 0x1234, not a multiple \
                 of the 512-byte sector; 0x1400 bytes were copied"
            )
        })
        .collect();
    v.push("export directory: PE0016: read from a truncated tail".to_owned());
    let groups = group_diagnostics(&v);
    assert_eq!(groups.len(), 2, "{groups:#?}");
    // Warn выше info.
    assert_eq!(groups[0].code.as_deref(), Some("PE0016"));
    assert_eq!(groups[0].level, DiagLevel::Warn);
    let g = &groups[1];
    assert_eq!(
        (g.level, g.code.as_deref(), g.context.as_str()),
        (DiagLevel::Info, Some("PE1011"), "image load")
    );
    assert_eq!(g.count(), 8);
    assert_eq!(g.subjects, sections.map(str::to_owned).to_vec());
    let s = g.summary();
    assert!(
        s.starts_with(
            "PE1011 ×8 (image load): .text, .rdata, .data, .rsrc, .reloc, .ncg0, … +2 — "
        ),
        "{s}"
    );
    assert!(s.contains("analysis unaffected"), "{s}");
    let c = diagnostic_counts(&groups);
    assert_eq!((c.info, c.warn, c.error, c.groups), (8, 1, 0, 2));
    assert_eq!(c.worst(), Some(DiagLevel::Warn));
    assert_eq!(c.text(), "9 in 2 group(s): 1 warn, 8 info");
}

/// Группа — по «где + код»: тот же код у двух модулей дампа — две группы.
#[test]
fn groups_are_per_place_and_code() {
    let v = lines(&[
        "relocation directory of a.dll at 0x10000000: PE1001: block 1 odd size",
        "relocation directory of b.dll at 0x20000000: PE1001: block 3 odd size",
        "relocation directory of a.dll at 0x10000000: PE1001: block 7 odd size",
    ]);
    let groups = group_diagnostics(&v);
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].context, "relocation directory of a.dll at 0x10000000");
    assert_eq!(groups[0].count(), 2);
    assert_eq!(groups[1].count(), 1);
    // Одиночная группа — сама строка.
    assert_eq!(groups[1].summary(), v[1]);
}

/// Уровни по реестру rdex: `Note` — info, `Refused` — error, смешанное и
/// `Degraded` — warn; код не в форме `код:` — группа по коду без «где»;
/// строка без кода — warn, кроме своей таблицы.
#[test]
fn levels_follow_the_rdex_registry_and_own_table() {
    // PE0014 — Note (Dynamic Value Relocation Table).
    assert_eq!(diagnostic_level("image load: PE0014: DVRT declared"), DiagLevel::Info);
    // PE0007 — только Refused.
    assert_eq!(diagnostic_level("seeds: PE0007: not a PE"), DiagLevel::Error);
    // PE0002 — Refused / Degraded.
    assert_eq!(diagnostic_level("PE0002: directory 12 past image"), DiagLevel::Warn);
    // PE0134 — потолок обхода, Degraded.
    assert_eq!(diagnostic_level("relocation directory: PE0134: capped"), DiagLevel::Warn);
    // Код посреди фразы.
    let l = "no file on this machine matches the dump's record of x.dll (PE0070; searched: c:\\x)";
    let g = &group_diagnostics(&lines(&[l, l]))[0];
    assert_eq!((g.code.as_deref(), g.context.as_str(), g.count()), (Some("PE0070"), "", 2));
    // Не код: часть слова, мало цифр.
    assert_eq!(group_diagnostics(&lines(&["XPE1011: y", "PE10: z"]))[0].code, None);
    assert_eq!(
        diagnostic_level("rdex discarded the exception table VectRE read: x"),
        DiagLevel::Warn
    );
    assert_eq!(
        diagnostic_level("3 module(s) read from their image on disk — the dump holds no page"),
        DiagLevel::Info
    );
    assert_eq!(
        diagnostic_level(
            "debug directory: the payload of debug directory entry 1 (type 2) is only in the \
             file (34 bytes at file offset 0x1234): not mapped, not read"
        ),
        DiagLevel::Info,
        "R30.2 FileOnly"
    );
    // Код, которого реестр не знает, — warn.
    assert_eq!(diagnostic_level("x: PE0999: future"), DiagLevel::Warn);
}

#[test]
fn no_diagnostics_no_groups() {
    let groups = group_diagnostics(&[]);
    assert!(groups.is_empty());
    assert_eq!(diagnostic_counts(&groups).worst(), None);
}

/// F22: `PE0046` в диагностике — только записи `Degraded` (сводки `Note`
/// отброшены), и они — Warn, хотя реестр rdex зовёт код только `Note`;
/// директория, которую rdex не читает для машины модуля, — Info.
#[test]
fn f22_levels_of_type_recovery_and_machine_lines() {
    assert_eq!(
        diagnostic_level(
            "type recovery of a.dll at 0x10000: PE0046: RVA 0x5000+0x1000 of section `.rdata` \
             is not in the memory: nothing in it was read"
        ),
        DiagLevel::Warn
    );
    let line = format!(
        "exception directory of a.dll at 0x10000: {} 0xaa64 (.pdata is read for AMD64 modules \
         only; function bounds come from the code)",
        vect_image::NOT_THIS_MACHINE
    );
    assert_eq!(diagnostic_level(&line), DiagLevel::Info);
}

/// Q1 (владелец 2026-12-02): `PE0032` (rdex `Degraded`) — предупреждение
/// «покрытие C++-обработчиков неизвестно», не отказ.
#[test]
fn unknown_cxx_handler_coverage_is_a_warning_not_a_refusal() {
    let l = "PE0032: 2 handler(s) used by 5 function(s) were not classified";
    assert_eq!(diagnostic_level(l), DiagLevel::Warn);
    let groups = group_diagnostics(&lines(&[l, l]));
    assert_eq!(groups[0].level, DiagLevel::Warn);
    assert_eq!((groups[0].code.as_deref(), groups[0].count()), (Some("PE0032"), 2));
    let c = diagnostic_counts(&groups);
    assert_eq!((c.info, c.warn, c.error), (0, 2, 0));
}

/// Уровень группы — самой громкой строки, в любом порядке строк.
#[test]
fn a_group_is_as_loud_as_its_loudest_line() {
    let degraded = "unread tail (PE0002)".to_owned();
    let refused = format!("loader table {} (PE0002)", vect_image::SEEDS_REFUSED);
    assert_eq!(diagnostic_level(&degraded), DiagLevel::Warn);
    assert_eq!(diagnostic_level(&refused), DiagLevel::Error);
    for v in [[&degraded, &refused], [&refused, &degraded]] {
        let groups = group_diagnostics(&v.map(Clone::clone));
        assert_eq!(groups.len(), 1, "{groups:?}");
        assert_eq!(groups[0].level, DiagLevel::Error, "{groups:?}");
    }
}

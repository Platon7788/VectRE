//! Выход посреди долгого discovery: пул завершается в срок.

use std::time::Instant;

use super::*;
use crate::analysis::AnalysisPhase;

/// PE32 x86 с одной секцией `.text`: `text` по RVA 0x1000, вход — её
/// начало. Ровно столько заголовка, сколько читает `vect-image`.
fn pe32_with_text(text: &[u8]) -> Vec<u8> {
    const FILE_ALIGN: u32 = 0x200;
    const SECT_ALIGN: u32 = 0x1000;
    let raw_len = (text.len() as u32).div_ceil(FILE_ALIGN) * FILE_ALIGN;
    let virt_len = (text.len() as u32).div_ceil(SECT_ALIGN) * SECT_ALIGN;
    let mut f = vec![0u8; 0x400 + raw_len as usize];
    let w16 = |f: &mut [u8], at: usize, v: u16| f[at..at + 2].copy_from_slice(&v.to_le_bytes());
    let w32 = |f: &mut [u8], at: usize, v: u32| f[at..at + 4].copy_from_slice(&v.to_le_bytes());
    f[0..2].copy_from_slice(b"MZ");
    w32(&mut f, 0x3C, 0x80);
    f[0x80..0x84].copy_from_slice(b"PE\0\0");
    let fh = 0x84;
    w16(&mut f, fh, 0x014C);
    w16(&mut f, fh + 2, 1);
    w16(&mut f, fh + 16, 0xE0);
    w16(&mut f, fh + 18, 0x0102);
    let oh = fh + 20;
    w16(&mut f, oh, 0x010B);
    w32(&mut f, oh + 0x04, raw_len);
    w32(&mut f, oh + 0x10, 0x1000);
    w32(&mut f, oh + 0x14, 0x1000);
    w32(&mut f, oh + 0x1C, 0x40_0000);
    w32(&mut f, oh + 0x20, SECT_ALIGN);
    w32(&mut f, oh + 0x24, FILE_ALIGN);
    w16(&mut f, oh + 0x28, 6);
    w16(&mut f, oh + 0x30, 6);
    w32(&mut f, oh + 0x38, 0x1000 + virt_len);
    w32(&mut f, oh + 0x3C, 0x400);
    w16(&mut f, oh + 0x44, 3);
    w32(&mut f, oh + 0x5C, 16);
    let sh = oh + 0xE0;
    f[sh..sh + 5].copy_from_slice(b".text");
    w32(&mut f, sh + 8, virt_len);
    w32(&mut f, sh + 12, 0x1000);
    w32(&mut f, sh + 16, raw_len);
    w32(&mut f, sh + 20, 0x400);
    w32(&mut f, sh + 36, 0x6000_0020);
    f[0x400..0x400 + text.len()].copy_from_slice(text);
    f
}

/// Баг владельца: выход во время discovery большого образа. Одна функция
/// на 16 миллионов `nop` — обход одного корня идёт секунды; флаг отмены
/// прежде смотрели раз в 64 корня, и `shutdown` ждал свои 5 с, а поток
/// оставался крутиться. Теперь пул выходит за доли секунды.
///
/// Синхронизация — по сигналу, не по часам (RV-A): выход зовётся, когда
/// heartbeat discovery доложил стадию «code drain» (спуск по функции идёт),
/// а после выхода проверяется, что discovery так и не кончилась — иначе
/// тест проверил бы выход из простаивающего пула. Граница времени одна —
/// рабочая: `shutdown` сам ждёт пул не дольше `POOL_EXIT_WAIT` и
/// отсоединяет его (`false`), так что `joined` и есть «быстро».
#[test]
fn shutdown_during_a_long_discovery_returns_quickly_and_joins_the_pool() {
    let mut text = vec![0x90u8; 16 * 1024 * 1024];
    text.push(0xC3);
    let n = std::process::id();
    let path = std::env::temp_dir().join(format!("vect-ui-exit-sled-{n}.exe"));
    std::fs::write(&path, pe32_with_text(&text)).expect("write sample");

    let mut worker = Worker::spawn(|| {});
    worker.send_tagged(
        3,
        Job::LoadFunctions {
            image_id: SCRATCH_IMAGE_ID,
            path: path.clone(),
            pdb: None,
            overlay: BTreeMap::new(),
            project: None,
            sha: None,
            identity: None,
        },
    );
    // Ждать не время, а доклад heartbeat: discovery внутри спуска по
    // огромной функции. Предел в 120 с — только против зависания.
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        match worker.recv_tagged_within(deadline.saturating_duration_since(Instant::now())) {
            Some((_, Msg::Progress { phase: AnalysisPhase::Functions, detail, .. }))
                if detail.starts_with("code drain") =>
            {
                break;
            }
            Some((_, Msg::Functions { .. })) => panic!("discovery finished before the exit"),
            Some(_) => {}
            None => panic!("discovery never reported its code drain"),
        }
    }

    let t = Instant::now();
    let joined = worker.shutdown(Duration::from_secs(5));
    let took = t.elapsed();
    let _ = std::fs::remove_file(&path);
    let finished = std::iter::from_fn(|| worker.try_recv_tagged())
        .any(|(_, m)| matches!(m, Msg::Functions { .. }));
    assert!(!finished, "discovery finished before the exit took effect — enlarge the sample");
    assert!(joined, "the pool did not end within POOL_EXIT_WAIT (took {took:?})");
}

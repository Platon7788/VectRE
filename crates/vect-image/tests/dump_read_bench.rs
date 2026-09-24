//! R5 (план rdex-интеграции §6, P5): масштабируемость чтения байтов дампа
//! на **нашем** горячем пути — `Image::bytes_at` → `DumpImage::bytes_at` →
//! `VmMemory::find_region` (это `MinidumpMemory` rdex напрямую, без
//! `remu64::CowMemory`: остаток STATUS row 46 нас не касается).
//!
//! ```text
//! cargo test -p vect-image --release --test dump_read_bench -- --ignored --nocapture
//! ```
//!
//! Синтетические дампы из 10³, 10⁴, 10⁵ захваченных диапазонов с дырами
//! между ними; 10⁷ чтений по 16 байт по случайным захваченным адресам
//! (SplitMix64, фиксированное зерно, адреса заранее в векторе), на одном
//! потоке и на восьми над одним `Arc<Image>`. Печать: нс на чтение и
//! отношение 10⁵/10³ (O(log n) — отношение ≪ 100). Аллокаций на чтении
//! нет по построению: `bytes_at` отдаёт срез в отображение дампа
//! (`find_region` — заём); счётчик `GlobalAlloc` здесь невозможен —
//! `unsafe_code = "forbid"` на весь workspace.
//!
//! Диапазон — 512 байт с шагом 4 КиБ, а не 4 КиБ целиком: цена поиска
//! зависит от числа регионов, а не от их длины, а 10⁵ страниц по 4 КиБ —
//! 400 МБ временного файла.
//! Замер, не гейт: числа — в `docs/handoff/2026-09-23-remu64-requests.md`.

mod common;

use std::sync::Arc;
use std::time::Instant;

use common::minidump::{DumpFile, minidump_with_ranges};
use vect_image::Image;

const RANGE: usize = 512;
const STRIDE: u64 = 0x1000;
const BASE: u64 = 0x0000_0100_0000_0000;
const READS: usize = 10_000_000;
const THREADS: usize = 8;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Нс на чтение: первый проход одним потоком, второй одним, восемью.
fn measure(ranges: usize) -> (f64, f64, f64) {
    let payload = vec![0x5Au8; RANGE];
    let list: Vec<(u64, &[u8])> =
        (0..ranges as u64).map(|i| (BASE + i * STRIDE, payload.as_slice())).collect();
    let dump = DumpFile::write(&minidump_with_ranges(&list, BASE, 0x1000, r"C:\bench.exe"));
    let image = Arc::new(Image::open_path(&dump.0).expect("rdex must accept the bench dump"));
    let mut rng = SplitMix64(0x5EED);
    let addrs: Vec<u64> = (0..READS)
        .map(|_| {
            let range = rng.next() % ranges as u64;
            let off = rng.next() % (RANGE as u64 - 16);
            BASE + range * STRIDE + off
        })
        .collect();

    // Два прохода: первый ещё платит за первое касание страниц отображения
    // (ошибки страниц ОС), второй — только поиск региона и кэши.
    let pass = || {
        let started = Instant::now();
        let mut sum = 0u64;
        for &a in &addrs {
            sum = sum.wrapping_add(u64::from(image.bytes_at(a, 16).expect("captured")[0]));
        }
        assert_eq!(sum, 0x5A * READS as u64);
        started.elapsed().as_nanos() as f64 / READS as f64
    };
    let cold = pass();
    let one = pass();

    let addrs = Arc::new(addrs);
    let started = Instant::now();
    let workers: Vec<_> = (0..THREADS)
        .map(|t| {
            let (image, addrs) = (Arc::clone(&image), Arc::clone(&addrs));
            std::thread::spawn(move || {
                let chunk = READS / THREADS;
                let mut sum = 0u64;
                for &a in &addrs[t * chunk..(t + 1) * chunk] {
                    sum = sum.wrapping_add(u64::from(image.bytes_at(a, 16).expect("captured")[0]));
                }
                sum
            })
        })
        .collect();
    let total: u64 = workers.into_iter().map(|w| w.join().expect("worker")).sum();
    let eight = started.elapsed().as_nanos() as f64 / READS as f64;
    assert_eq!(total, 0x5A * READS as u64);
    (cold, one, eight)
}

#[test]
#[ignore = "R5 measurement; run explicitly in release (see module docs)"]
fn dump_reads_scale_with_the_log_of_the_captured_ranges() {
    let mut rows = Vec::new();
    for ranges in [1_000, 10_000, 100_000] {
        let (cold, one, eight) = measure(ranges);
        eprintln!(
            "{ranges:>7} ranges: {cold:6.1} ns/read first pass, {one:6.1} ns/read warm (1 thread), {eight:6.1} ns/read wall ({THREADS} threads)"
        );
        rows.push((one, eight));
    }
    let ratio = rows[2].0 / rows[0].0;
    eprintln!("10^5 / 10^3 (1 thread, warm): {ratio:.2}x");
}

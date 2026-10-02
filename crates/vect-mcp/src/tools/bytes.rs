//! Чтение байт для `bytes`: страницы с патчами, образ, дырки.

use vect_db::{Database, Db as _, ImageInput};

use super::args::SpanOut;

/// Байты `[addr, addr + len)` по одному: из страниц (с патчами), где они
/// есть, из образа — где нет; `None` — байта нет (RV-H 23: дырка между
/// захваченными диапазонами дампа или конец образа не обрывают чтение и не
/// делают его ошибкой — отсутствующие байты отмечены, чтение идёт дальше).
pub(super) fn bytes_at(db: &Database, img: ImageInput, addr: u64, len: usize) -> Vec<Option<u8>> {
    let image = img.parsed(db);
    let pages = db.pages();
    let mut out: Vec<Option<u8>> = Vec::with_capacity(len);
    while out.len() < len {
        let want = len - out.len();
        // Конец адресного пространства: дальше байт нет.
        let Some(at) = addr.checked_add(out.len() as u64) else {
            out.resize(len, None);
            break;
        };
        if let Some(page) = pages.page_at(at) {
            let bytes = page.bytes(db);
            let off = usize::try_from(at - page.start(db)).unwrap_or(usize::MAX);
            let owned = usize::try_from(page.end(db) - at).unwrap_or(usize::MAX).min(want);
            match off.checked_add(owned).and_then(|stop| bytes.get(off..stop)) {
                Some(chunk) if !chunk.is_empty() => out.extend(chunk.iter().copied().map(Some)),
                _ => out.push(None),
            }
            continue;
        }
        // Не код: образ — сплошным куском до первой страницы (у страницы
        // патчи) или конца захваченного диапазона.
        match image.bytes_from(at, want) {
            Some(run) => {
                let take = (1..run.len())
                    .find(|&k| pages.page_at(at + k as u64).is_some())
                    .unwrap_or(run.len());
                out.extend(run[..take].iter().copied().map(Some));
            }
            None => out.push(None),
        }
    }
    out
}

/// Диапазоны отсутствующих байт ответа `bytes`.
pub(super) fn missing_spans(addr: u64, bytes: &[Option<u8>]) -> Vec<SpanOut> {
    let mut spans: Vec<SpanOut> = Vec::new();
    for (i, b) in bytes.iter().enumerate() {
        if b.is_some() {
            continue;
        }
        let at = addr.wrapping_add(i as u64);
        match spans.last_mut() {
            Some(last) if last.end == at => last.end = at.wrapping_add(1),
            _ => spans.push(SpanOut { start: at, end: at.wrapping_add(1) }),
        }
    }
    spans
}

/// Байт ответа `bytes` hex-ом; нет байта — `??`.
pub(super) fn hex_or_hole(b: Option<u8>) -> String {
    b.map_or_else(|| "??".to_owned(), |b| format!("{b:02x}"))
}

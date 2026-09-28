//! `--prof <FILE>`: запись прогона в файл `.prof` (prof-core).
//!
//! RV-H 24. Прежде синк файла жил внутри профайлера, и `vectre` не видел
//! ни одной его ошибки: `Profiler::shutdown` закрывал файл, `StreamRecorder`
//! запоминал первую ошибку записи (диск кончился, файл удалили) — и
//! команда завершалась успехом с битым или пустым профилем. А паника
//! команды разматывала `main` мимо `shutdown`: установленный профайлер
//! живёт до конца процесса, его синк не закрывается никогда, и файл
//! оставался пустым (256 КиБ буфера записи так и не сбрасывались) или без
//! индекса.
//!
//! Теперь писатель — наш ([`Recording`]): синк профайлера — ссылка на него,
//! [`Recording::finish`] закрывает файл и возвращает первую ошибку записи,
//! а `Drop` (размотка паники) закрывает его сам и печатает ошибку в
//! stderr.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Context as _, Result, anyhow};
use prof_core::export::{RecorderOptions, StreamRecorder};
use prof_core::{Profiler, Sink, Snapshot};

/// Синк профайлера — общий писатель: запись идёт в него, ошибку читает
/// [`Recording`].
struct Shared<W: Write + Send>(Arc<Mutex<StreamRecorder<W>>>);

impl<W: Write + Send> Shared<W> {
    fn with<T>(&self, f: impl FnOnce(&mut StreamRecorder<W>) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl<W: Write + Send> Sink for Shared<W> {
    fn on_snapshot(&mut self, snapshot: &Snapshot) {
        self.with(|r| r.on_snapshot(snapshot));
    }

    fn on_idle(&mut self) {
        self.with(Sink::on_idle);
    }

    fn on_sleep(&mut self) {
        self.with(Sink::on_sleep);
    }

    fn on_close(&mut self) {
        self.with(Sink::on_close);
    }
}

/// Идущая запись профиля в файл.
pub struct Recording<W: Write + Send + 'static = BufWriter<File>> {
    profiler: Profiler,
    path: PathBuf,
    recorder: Arc<Mutex<StreamRecorder<W>>>,
    closed: bool,
}

impl Recording {
    /// Установить профайлер процесса (цель макросов зон) с фоновым
    /// коллектором и писать его поток в `path`.
    pub fn start(path: &Path) -> Result<Self> {
        let profiler = Profiler::builder()
            .app_name("vectre")
            .app_version(env!("CARGO_PKG_VERSION"))
            .app_info(std::env::args().skip(1).collect::<Vec<_>>().join(" "))
            .background_collector()
            .enabled(true)
            .build();
        let profiler =
            prof_core::install(profiler).map_err(|_| anyhow!("a profiler is already installed"))?;
        let file = File::create(path)
            .with_context(|| format!("--prof: cannot write {}", path.display()))?;
        Self::with_writer(profiler, path, BufWriter::with_capacity(1 << 18, file))
    }
}

impl<W: Write + Send + 'static> Recording<W> {
    /// Писать поток `profiler` в `out` (`path` — для сообщений).
    pub fn with_writer(profiler: Profiler, path: &Path, out: W) -> Result<Self> {
        let recorder =
            StreamRecorder::with_writer(out, profiler.stream_info(), RecorderOptions::default())
                .with_context(|| format!("--prof: cannot write {}", path.display()))?;
        let recorder = Arc::new(Mutex::new(recorder));
        profiler.add_sink(Box::new(Shared(Arc::clone(&recorder))));
        Ok(Self { profiler, path: path.to_owned(), recorder, closed: false })
    }

    /// Файл профиля.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Слить кольца, закрыть файл (индекс и подвал) и вернуть первую ошибку
    /// записи — не только закрытия: запись после первой ошибки
    /// останавливается, и файл тогда неполон.
    pub fn finish(mut self) -> Result<()> {
        self.close()
    }

    fn close(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        // Слить всё и закрыть синки: наш `on_close` пишет индекс и подвал.
        self.profiler.shutdown();
        let mut r = self.recorder.lock().unwrap_or_else(PoisonError::into_inner);
        // Синк могли снять мимо `shutdown` — закрыть явно (повтор — ничего).
        let closed = r.close();
        match (r.error(), closed) {
            (Some(e), _) => Err(anyhow!("--prof: writing {}: {e}", self.path.display())),
            (None, Err(e)) => Err(anyhow!("--prof: writing {}: {e}", self.path.display())),
            (None, Ok(())) => Ok(()),
        }
    }
}

/// Размотка (паника команды) или ранний выход: файл закрывается здесь, а
/// ошибка записи — в stderr (вернуть её некуда).
impl<W: Write + Send + 'static> Drop for Recording<W> {
    fn drop(&mut self) {
        if let Err(e) = self.close() {
            eprintln!("{e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn profiler() -> Profiler {
        Profiler::builder().app_name("vectre-test").enabled(true).build()
    }

    /// Писатель, у которого после `limit` байт кончается место.
    struct Full {
        limit: Arc<AtomicUsize>,
        written: Arc<AtomicUsize>,
    }

    impl Write for Full {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let so_far = self.written.load(Ordering::Relaxed);
            if so_far + buf.len() > self.limit.load(Ordering::Relaxed) {
                return Err(io::Error::other("no space left on device"));
            }
            self.written.fetch_add(buf.len(), Ordering::Relaxed);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Ошибка записи не глотается: `finish` возвращает её с путём файла.
    #[test]
    fn a_write_error_is_reported_by_finish() {
        let written = Arc::new(AtomicUsize::new(0));
        let limit = Arc::new(AtomicUsize::new(usize::MAX));
        let rec = Recording::with_writer(
            profiler(),
            Path::new("full.prof"),
            Full { limit: Arc::clone(&limit), written: Arc::clone(&written) },
        )
        .expect("the header fits");
        // Заголовок записан, а на индекс и подвал места нет.
        let header = written.load(Ordering::Relaxed);
        assert!(header > 0);
        limit.store(header, Ordering::Relaxed);
        let err = rec.finish().expect_err("a full disk must not look like success");
        let text = format!("{err:#}");
        assert!(text.contains("full.prof") && text.contains("no space left"), "{text}");
    }

    /// Паника команды не оставляет файл без индекса: размотка закрывает его.
    #[test]
    fn a_panic_still_closes_the_file() {
        let path = std::env::temp_dir().join(format!(
            "vectre-prof-panic-{}-{:?}.prof",
            std::process::id(),
            std::thread::current().id()
        ));
        let file = File::create(&path).unwrap();
        // Как у `vectre`: профайлер установлен и живёт до конца процесса —
        // его синки сами не закрываются никогда.
        let installed = profiler();
        let rec = Recording::with_writer(installed.clone(), &path, BufWriter::new(file)).unwrap();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _rec = rec;
            panic!("the command failed");
        }));
        assert!(unwound.is_err());
        let bytes = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(!bytes.is_empty(), "the buffered header never reached the file");
        prof_core::export::file_index(&bytes).expect("a closed .prof carries its index");
        drop(installed);
    }
}

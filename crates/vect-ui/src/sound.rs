//! Звуковые сигналы оболочки: mp3 из `app/` вшиты в бинарник, устройство
//! вывода открывается лениво при первом сигнале и живёт до конца сессии.
//!
//! Воспроизведение не блокирует UI-поток: декодер отдаёт кадры микшеру
//! rodio на его звуковом потоке. Без устройства (нет звука, CI) — молча
//! ничего, один `tracing::warn!` на сессию. Тесты устройство не открывают:
//! под `cfg(test)` сигналы записываются в [`Sound::played`].

use crate::i18n::Locale;

/// Событие, у которого есть звук. Файлы вшиты в бинарник (`include_bytes!`) —
/// `vect-ui.exe` не зависит от папки `app/` рядом с собой.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cue {
    /// Автоанализ образа дошёл до конца очереди.
    AutoanalysisComplete,
}

impl Cue {
    /// Байты mp3 для локали: RU — `app/vectre_autoanalysis_ru.mp3`,
    /// EN — `app/en_rex_autoanalysis_complete.mp3`.
    pub(crate) fn bytes(self, locale: Locale) -> &'static [u8] {
        match (self, locale) {
            (Self::AutoanalysisComplete, Locale::Ru) => include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../app/vectre_autoanalysis_ru.mp3"
            )),
            (Self::AutoanalysisComplete, Locale::En) => include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../app/en_rex_autoanalysis_complete.mp3"
            )),
        }
    }
}

/// Проигрыватель: устройство открывается лениво при первом сигнале и живёт
/// до конца сессии; воспроизведение не блокирует UI-поток; без устройства
/// (нет звука, CI) — молча ничего, один `tracing::warn!` на сессию.
///
/// UI-C-18 (аудит 2026-09-23): открытие устройства (`open_default_sink` —
/// десятки–сотни мс на WASAPI) и разбор mp3 — на своём потоке, UI только
/// кладёт сигнал в канал.
pub(crate) struct Sound {
    /// Канал потока звука. `None` до первого сигнала.
    #[cfg(not(test))]
    tx: Option<std::sync::mpsc::Sender<(Cue, Locale)>>,
    /// Тесты не открывают устройство: сигналы в порядке вызова.
    #[cfg(test)]
    pub(crate) played: Vec<(Cue, Locale)>,
}

impl Sound {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(not(test))]
            tx: None,
            #[cfg(test)]
            played: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn play(&mut self, cue: Cue, locale: Locale) {
        tracing::info!("sound cue {cue:?} {locale:?}");
        self.played.push((cue, locale));
    }

    #[cfg(not(test))]
    pub(crate) fn play(&mut self, cue: Cue, locale: Locale) {
        tracing::info!("sound cue {cue:?} {locale:?}");
        if self.tx.is_none() {
            self.tx = spawn_audio_thread();
        }
        if let Some(tx) = &self.tx
            && tx.send((cue, locale)).is_err()
        {
            // Поток звука завершился (нет устройства) — дальше молчим.
            self.tx = None;
        }
    }
}

/// Поток звука: открывает устройство по умолчанию и играет сигналы из
/// канала. Отказ устройства — одно предупреждение, поток выходит, и
/// следующие сигналы молчат.
#[cfg(not(test))]
fn spawn_audio_thread() -> Option<std::sync::mpsc::Sender<(Cue, Locale)>> {
    let (tx, rx) = std::sync::mpsc::channel::<(Cue, Locale)>();
    let spawned = std::thread::Builder::new().name("vect-ui-sound".into()).spawn(move || {
        let started = std::time::Instant::now();
        let mut device = match rodio::DeviceSinkBuilder::open_default_sink() {
            Ok(device) => device,
            Err(err) => {
                tracing::warn!("no audio output, sound cues are silent: {err}");
                return;
            }
        };
        // Не печатать в stderr при закрытии приложения.
        device.log_on_drop(false);
        tracing::debug!(
            elapsed_ms = started.elapsed().as_millis(),
            config = ?device.config(),
            "audio output opened"
        );
        while let Ok((cue, locale)) = rx.recv() {
            match rodio::Decoder::new(std::io::Cursor::new(cue.bytes(locale))) {
                Ok(source) => device.mixer().add(source),
                // Вшитые файлы проверяет тест `every_cue_has_a_decodable_mp3…`.
                Err(err) => tracing::warn!("cannot decode the {cue:?} {locale:?} mp3: {err}"),
            }
        }
    });
    match spawned {
        Ok(_) => Some(tx),
        Err(err) => {
            tracing::warn!("sound thread not started: {err}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rodio::Source;

    #[test]
    fn every_cue_has_a_decodable_mp3_for_both_locales() {
        for locale in [Locale::Ru, Locale::En] {
            let bytes = Cue::AutoanalysisComplete.bytes(locale);
            assert!(bytes.len() > 10_000, "{locale:?}: embedded file is empty");
            let dec = rodio::Decoder::new(std::io::Cursor::new(bytes)).expect("mp3 decodes");
            assert!(dec.total_duration().is_none_or(|d| d.as_millis() > 200));
            assert!(dec.sample_rate().get() >= 8_000, "{locale:?}: {:?}", dec.sample_rate());
        }
    }

    #[test]
    fn ru_and_en_cues_are_different_files() {
        assert_ne!(
            Cue::AutoanalysisComplete.bytes(Locale::Ru),
            Cue::AutoanalysisComplete.bytes(Locale::En)
        );
    }

    #[test]
    fn the_test_player_records_instead_of_opening_a_device() {
        let mut sound = Sound::new();
        assert!(sound.played.is_empty());
        sound.play(Cue::AutoanalysisComplete, Locale::En);
        sound.play(Cue::AutoanalysisComplete, Locale::Ru);
        assert_eq!(
            sound.played,
            vec![(Cue::AutoanalysisComplete, Locale::En), (Cue::AutoanalysisComplete, Locale::Ru)]
        );
    }
}

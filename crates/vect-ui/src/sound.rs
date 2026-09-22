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
pub(crate) struct Sound {
    /// Открытый выход (cpal-поток + микшер). `None` до первого сигнала и
    /// после отказа устройства.
    #[cfg(not(test))]
    device: Option<rodio::MixerDeviceSink>,
    /// Об отказе устройства или декодера предупреждаем один раз за сессию.
    #[cfg(not(test))]
    warned: bool,
    /// Тесты не открывают устройство: сигналы в порядке вызова.
    #[cfg(test)]
    pub(crate) played: Vec<(Cue, Locale)>,
}

impl Sound {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(not(test))]
            device: None,
            #[cfg(not(test))]
            warned: false,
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
        self.open_device_once();
        let Some(device) = &self.device else {
            return;
        };
        // Заголовок читается здесь, кадры — на звуковом потоке микшера.
        match rodio::Decoder::new(std::io::Cursor::new(cue.bytes(locale))) {
            Ok(source) => device.mixer().add(source),
            // Вшитые файлы проверяет тест `every_cue_has_a_decodable_mp3…`.
            Err(err) => tracing::warn!("cannot decode the {cue:?} {locale:?} mp3: {err}"),
        }
    }

    /// Первый сигнал открывает устройство по умолчанию; отказ — одно
    /// предупреждение за сессию, дальше сигналы молчат без повторных попыток.
    #[cfg(not(test))]
    fn open_device_once(&mut self) {
        if self.device.is_some() || self.warned {
            return;
        }
        let started = std::time::Instant::now();
        match rodio::DeviceSinkBuilder::open_default_sink() {
            Ok(mut device) => {
                // Не печатать в stderr при закрытии приложения.
                device.log_on_drop(false);
                tracing::debug!(
                    elapsed_ms = started.elapsed().as_millis(),
                    config = ?device.config(),
                    "audio output opened"
                );
                self.device = Some(device);
            }
            Err(err) => {
                self.warned = true;
                tracing::warn!("no audio output, sound cues are silent: {err}");
            }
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

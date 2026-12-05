use super::*;

#[test]
fn default_locale_is_russian() {
    assert_eq!(Locale::default(), Locale::Ru);
    assert_eq!(Locale::Ru.code(), "ru");
    assert_eq!(Locale::En.code(), "en");
}

#[test]
fn language_codes_roundtrip() {
    for &loc in Locale::all() {
        assert_eq!(Locale::from_code(loc.code()), Some(loc));
        assert!(!loc.native_name().is_empty());
    }
    assert_eq!(Locale::from_code("de"), None);
    assert_eq!(Locale::from_code(""), None);
    assert_eq!(Locale::from_code("RU"), None);
}

#[test]
fn every_key_has_non_empty_ru_and_en() {
    assert_eq!(Key::ALL.len(), 1052);
    for &key in Key::ALL {
        assert!(!key.ru().is_empty(), "{key:?} ru");
        assert!(!key.en().is_empty(), "{key:?} en");
        assert_eq!(Locale::Ru.t(key), key.ru());
        assert_eq!(Locale::En.t(key), key.en());
    }
}

#[test]
fn sample_lookups_are_not_mixed() {
    assert_eq!(Locale::En.t(Key::SymbolsHeader), "Functions");
    assert_eq!(Locale::Ru.t(Key::SymbolsHeader), "Функции");
    assert_eq!(Locale::En.t(Key::LibraryProject), "PROJECT");
    assert_eq!(Locale::Ru.t(Key::LibraryProject), "ПРОЕКТ");
    assert_eq!(Locale::En.t(Key::SearchHint), "search");
    assert_eq!(Locale::Ru.t(Key::SearchHint), "поиск");
    assert_eq!(Locale::En.t(Key::StateComputing), "computing");
    assert_eq!(Locale::Ru.t(Key::StateComputing), "считается");
    assert_eq!(Locale::En.t(Key::StateEmpty), "empty");
    assert_eq!(Locale::Ru.t(Key::StateEmpty), "пусто");
    assert_eq!(Locale::En.t(Key::StatusReady), "Ready");
    assert_eq!(Locale::Ru.t(Key::StatusReady), "Готово");
    assert_eq!(Locale::En.t(Key::SettingsTitle), "Settings");
    assert_eq!(Locale::Ru.t(Key::SettingsTitle), "Настройки");
    assert_eq!(Locale::En.t(Key::PaneListing), "Listing");
    assert_eq!(Locale::Ru.t(Key::PaneListing), "Листинг");
    assert_eq!(Locale::En.t(Key::ConfirmExitTitle), "Exit VectRE?");
    assert_eq!(Locale::Ru.t(Key::ConfirmExitTitle), "Выйти из VectRE?");
    assert_eq!(Locale::En.t(Key::SplashTagline), "DISASSEMBLY / EMULATION / ANALYSIS");
    assert_eq!(Locale::Ru.t(Key::SplashTagline), "ДИЗАССЕМБЛИРОВАНИЕ / ЭМУЛЯЦИЯ / АНАЛИЗ");
}

#[test]
fn formatted_strings_pluralize() {
    assert_eq!(Locale::En.library_images(1), "1 image · overlay");
    assert_eq!(Locale::En.library_images(2), "2 images · overlay");
    assert_eq!(Locale::Ru.library_images(1), "1 образ · overlay");
    assert_eq!(Locale::Ru.library_images(2), "2 образа · overlay");
    assert_eq!(Locale::Ru.library_images(5), "5 образов · overlay");
    assert_eq!(Locale::Ru.library_images(21), "21 образ · overlay");
    assert_eq!(Locale::Ru.library_images(12), "12 образов · overlay");

    assert_eq!(Locale::En.console_entries(1), "1 entry");
    assert_eq!(Locale::En.console_entries(4), "4 entries");
    assert_eq!(Locale::Ru.console_entries(1), "1 запись");
    assert_eq!(Locale::Ru.console_entries(3), "3 записи");
    assert_eq!(Locale::Ru.console_entries(10), "10 записей");
}

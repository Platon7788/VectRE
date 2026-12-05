//! Файлы VectRE рядом с тем, что выбрал пользователь: ссылка не проходится.
#![cfg(windows)]

use vect_perf::recorded_path::{is_own_file, open_own, read_own, read_own_text};

/// Имя рядом с выбранным файлом заняла ссылка: через неё не читают и не пишут,
/// даже на этой машине.
#[test]
fn a_file_of_our_own_is_never_opened_through_a_link() {
    let dir = std::env::temp_dir().join(format!("vect-own-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("folder");
    let (file, link) = (dir.join("p.wait"), dir.join("linked.wait"));
    std::fs::write(&file, "theirs").expect("file");
    assert_eq!(read_own_text(&file).expect("an ordinary file"), "theirs");
    if odd_link::odd_link(&file, &link) {
        let mut write = std::fs::OpenOptions::new();
        write.write(true).create(true).truncate(false);
        assert!(open_own(&link, &write).is_err() && read_own(&link).is_err());
        assert!(!is_own_file(&link));
    }
    std::fs::remove_dir_all(dir).expect("cleanup");
}

#[path = "common/odd_link.rs"]
mod odd_link;

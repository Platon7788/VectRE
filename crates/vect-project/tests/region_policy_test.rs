//! MEM-1b: решения пользователя об областях кода — в `.vectre` до SCR-1:
//! запись, повтор того же — без смены, `auto` снимает строку, чужой образ —
//! ошибка, переоткрытие помнит.

use std::path::{Path, PathBuf};

use vect_project::Project;

fn temp_vectre(tag: &str) -> PathBuf {
    let path = std::env::temp_dir()
        .join(format!("vect-project-region-{}-{tag}.vectre", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

struct Guard<'a>(&'a Path);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

#[test]
fn region_policies_round_trip_and_auto_removes_the_row() {
    let path = temp_vectre("round-trip");
    let _g = Guard(&path);
    let image = path.with_extension("a.dmp");
    std::fs::write(&image, b"MDMP\x00\x00").unwrap();
    let _gi = Guard(&image);
    let id = {
        let p = Project::create(&path).unwrap();
        let id = p.add_image(&image, None).unwrap();
        assert!(p.region_policies_of_image(id).unwrap().is_empty(), "no table yet");
        assert!(p.set_region_policy(id, 0x1000, "exclude").unwrap());
        assert!(!p.set_region_policy(id, 0x1000, "exclude").unwrap(), "the same again");
        assert!(p.set_region_policy(id, 0x5000, "include").unwrap());
        assert!(p.set_region_policy(id + 99, 0x1000, "exclude").is_err(), "no such image");
        id
    };
    let p = Project::open(&path).unwrap();
    let got = p.region_policies_of_image(id).unwrap();
    assert_eq!(got.get(&0x1000).map(String::as_str), Some("exclude"));
    assert_eq!(got.get(&0x5000).map(String::as_str), Some("include"));
    assert!(p.set_region_policy(id, 0x1000, "auto").unwrap());
    assert!(!p.set_region_policy(id, 0x1000, "auto").unwrap(), "nothing to remove");
    assert_eq!(p.region_policies_of_image(id).unwrap().len(), 1);
}

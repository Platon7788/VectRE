//! MCP-1: происхождение правок проекта — защита имён человека, `expect`,
//! отмена по происхождению, каскад при удалении образа.

use std::path::PathBuf;

use vect_project::origin::{self, HUMAN};
use vect_project::{Edit, ItemKind, Project, Refusal};

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(self.0.with_extension("bin"));
    }
}

/// Проект с одним образом (файл-заглушка с сигнатурой MZ).
fn project(tag: &str) -> (Tmp, Project, u64) {
    let dir = std::env::temp_dir();
    let base = format!("vect-project-origin-{tag}-{}", std::process::id());
    let path = dir.join(format!("{base}.vectre"));
    let image = dir.join(format!("{base}.bin"));
    let _ = std::fs::remove_file(&path);
    std::fs::write(&image, b"MZ\0\0sample").expect("image");
    let p = Project::create(&path).expect("create");
    let id = p.add_image(&image, None).expect("add image");
    (Tmp(path), p, id)
}

fn agent(name: &str) -> String {
    origin::agent(name)
}

#[test]
fn an_agent_does_not_overwrite_a_human_name_unless_allowed() {
    let (_t, p, id) = project("human");
    p.rename_function(id, 0x10, "parse_header").unwrap();
    let a = agent("claude-revr");
    let got = p.rename_function_by(id, 0x10, "sub_x", &Edit::by(&a)).unwrap();
    assert!(
        matches!(&got, Err(Refusal::HumanOwned { kind: ItemKind::Name, current, .. }) if current == "parse_header"),
        "{got:?}"
    );
    assert_eq!(p.name_of(id, 0x10).unwrap().as_deref(), Some("parse_header"), "nothing written");
    assert!(got.unwrap_err().to_string().starts_with("human_owned:"));
    // Настройка «агенты могут менять мои имена».
    let allowed = Edit { origin: &a, expect: None, over_human: true };
    p.rename_function_by(id, 0x10, "better", &allowed).unwrap().unwrap();
    assert_eq!(p.owner_of(ItemKind::Name, id, 0x10).unwrap().unwrap().origin, a);
    // Имя агента другой агент меняет; человек — всегда.
    p.rename_function_by(id, 0x10, "b2", &Edit::by(&agent("other"))).unwrap().unwrap();
    p.rename_function(id, 0x10, "mine").unwrap();
    assert_eq!(p.owner_of(ItemKind::Name, id, 0x10).unwrap().unwrap().origin, HUMAN);
}

#[test]
fn a_comment_of_the_human_is_protected_and_an_empty_slot_is_free() {
    let (_t, p, id) = project("comment");
    let a = agent("a");
    p.set_comment_by(id, 0x20, "agent note", &Edit::by(&a)).unwrap().unwrap();
    p.set_comment(id, 0x30, "human note").unwrap();
    let got = p.set_comment_by(id, 0x30, "x", &Edit::by(&a)).unwrap();
    assert!(matches!(got, Err(Refusal::HumanOwned { kind: ItemKind::Comment, .. })), "{got:?}");
    // Снять комментарий человека — тоже перезапись.
    assert!(p.set_comment_by(id, 0x30, "", &Edit::by(&a)).unwrap().is_err());
    assert_eq!(p.comments_of_image(id).unwrap().get(&0x30).map(String::as_str), Some("human note"));
}

#[test]
fn expect_refuses_a_stale_view_with_who_set_the_current_value() {
    let (_t, p, id) = project("expect");
    let a = agent("a");
    // Имени в проекте нет: текущее — имя образа (`sub_*`), его и ждали.
    let edit = Edit { origin: &a, expect: Some(("sub_10", "sub_10")), over_human: false };
    p.rename_function_by(id, 0x10, "init", &edit).unwrap().unwrap();
    // Второй агент видел ещё `sub_10`.
    let b = agent("b");
    let stale = Edit { origin: &b, expect: Some(("sub_10", "sub_10")), over_human: false };
    let got = p.rename_function_by(id, 0x10, "setup", &stale).unwrap();
    match got {
        Err(Refusal::Conflict { current, by, expected, .. }) => {
            assert_eq!(
                (current.as_str(), by.as_str(), expected.as_str()),
                ("init", a.as_str(), "sub_10")
            );
        }
        other => panic!("{other:?}"),
    }
    let fresh = Edit { origin: &b, expect: Some(("init", "sub_10")), over_human: false };
    let old = p.rename_function_by(id, 0x10, "setup", &fresh).unwrap().unwrap();
    assert_eq!(old.as_deref(), Some("init"), "the previous name of the project");
    assert_eq!(p.name_of(id, 0x10).unwrap().as_deref(), Some("setup"));
}

#[test]
fn undo_restores_the_previous_owner() {
    let (_t, p, id) = project("undo");
    let a = agent("a");
    p.rename_function_by(id, 0x10, "one", &Edit::by(&a)).unwrap().unwrap();
    p.rename_function(id, 0x10, "two").unwrap();
    assert_eq!(p.owner_of(ItemKind::Name, id, 0x10).unwrap().unwrap().origin, HUMAN);
    p.undo().unwrap();
    assert_eq!(p.name_of(id, 0x10).unwrap().as_deref(), Some("one"));
    assert_eq!(p.owner_of(ItemKind::Name, id, 0x10).unwrap().unwrap().origin, a);
    p.undo().unwrap();
    assert_eq!(p.name_of(id, 0x10).unwrap(), None);
    assert_eq!(p.owner_of(ItemKind::Name, id, 0x10).unwrap(), None);
}

#[test]
fn undo_by_origin_skips_what_someone_else_changed_later() {
    let (_t, p, id) = project("undo-origin");
    let a = agent("a");
    let b = agent("b");
    p.rename_function_by(id, 0x10, "a_one", &Edit::by(&a)).unwrap().unwrap();
    p.rename_function_by(id, 0x20, "a_two", &Edit::by(&a)).unwrap().unwrap();
    p.rename_function_by(id, 0x20, "a_two_again", &Edit::by(&a)).unwrap().unwrap();
    p.rename_function(id, 0x20, "human_two").unwrap();
    p.set_comment_by(id, 0x30, "a note", &Edit::by(&a)).unwrap().unwrap();
    p.rename_function_by(id, 0x40, "b_four", &Edit::by(&b)).unwrap().unwrap();
    assert!(p.add_user_function_by(id, 0x50, &a).unwrap());
    let origins = p.origins().unwrap();
    assert_eq!((origins[&a], origins[&b], origins[HUMAN]), (5, 1, 1));

    let report = p.undo_origin(&a).unwrap();
    assert_eq!(report.reverted, 3, "{report:?}");
    assert_eq!(report.skipped, vec![(ItemKind::Name, id, 0x20, HUMAN.to_owned())]);
    let names = p.names_of_image(id).unwrap();
    assert_eq!(names.get(&0x10), None);
    assert_eq!(names.get(&0x20).map(String::as_str), Some("human_two"));
    assert_eq!(names.get(&0x40).map(String::as_str), Some("b_four"));
    assert!(p.comments_of_image(id).unwrap().is_empty());
    assert!(p.user_functions_of_image(id).unwrap().is_empty());
    // Пропущенные правки остаются в журнале; правки a, откаченные, — нет.
    let origins = p.origins().unwrap();
    assert_eq!(origins.get(&a), Some(&2), "{origins:?}");
    // Повтор — откатывать нечего, пропуск тот же.
    let again = p.undo_origin(&a).unwrap();
    assert_eq!(again.reverted, 0);
    assert_eq!(again.skipped.len(), 1);
}

#[test]
fn removing_an_image_drops_its_owners_and_a_new_project_has_none() {
    let (_t, p, id) = project("cascade");
    assert!(p.owners_of_image(id).unwrap().is_empty(), "no table yet");
    let a = agent("a");
    p.rename_function_by(id, 0x10, "x", &Edit::by(&a)).unwrap().unwrap();
    p.set_comment(id, 0x10, "c").unwrap();
    let owners = p.owners_of_image(id).unwrap();
    assert_eq!(owners.len(), 2);
    assert_eq!(owners[&(ItemKind::Name, 0x10)].origin, a);
    assert_eq!(owners[&(ItemKind::Comment, 0x10)].origin, HUMAN);
    p.remove_image(id).unwrap();
    assert!(p.owners_of_image(id).unwrap().is_empty());
    assert!(p.origins().unwrap().is_empty(), "the journal of the image left with it");
}

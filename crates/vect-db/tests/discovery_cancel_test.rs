//! UI-C-14: отмена обнаружения функций — отмена запроса salsa, без memo.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use vect_db::catch_cancelled;
use vect_db::queries::{functions, with_discovery_cancel};

fn corpus(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/build").join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn a_cancelled_discovery_leaves_no_memo_and_the_next_call_is_complete() {
    let file = corpus("lua-x64-O2.exe");
    let (db, img) = vect_db::open(&file).unwrap();

    let flag = Arc::new(AtomicBool::new(true));
    let cancelled =
        catch_cancelled(|| with_discovery_cancel(flag.clone(), || functions(&db, img).len()));
    assert_eq!(cancelled, None, "a raised flag cancels the query");

    // Флаг снят с потока; memo не записан — список полный, как у свежей базы.
    let after = functions(&db, img).clone();
    let (fresh_db, fresh_img) = vect_db::open(&file).unwrap();
    assert_eq!(after, *functions(&fresh_db, fresh_img));
    assert!(after.len() > 700, "{}", after.len());

    // Опущенный флаг ничего не отменяет.
    let flag = Arc::new(AtomicBool::new(false));
    let (db3, img3) = vect_db::open(&file).unwrap();
    let n = catch_cancelled(|| with_discovery_cancel(flag, || functions(&db3, img3).len()));
    assert_eq!(n, Some(after.len()));
}

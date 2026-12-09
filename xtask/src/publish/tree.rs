//! Курированное дерево: временный индекс, `read-tree <источник>`, удаление
//! всего, что не в списке публикации, `write-tree`. Рабочее дерево и
//! обычный индекс не трогаются.

use std::collections::BTreeMap;
use std::path::Path;

use super::allow::PathList;
use super::git::{Git, TreeEntry};

/// Итог экспорта.
#[derive(Debug)]
pub struct Export {
    pub tree: String,
    pub kept: Vec<TreeEntry>,
    pub excluded: Vec<String>,
}

/// Строит дерево; `index` — путь временного индекса (удаляется в конце).
pub fn export(git: &Git, source: &str, allow: &PathList, index: &Path) -> anyhow::Result<Export> {
    let entries = git.ls_tree(source)?;
    let (kept, dropped): (Vec<TreeEntry>, Vec<TreeEntry>) =
        entries.into_iter().partition(|e| allow.matches(&e.path));
    let excluded: Vec<String> = dropped.into_iter().map(|e| e.path).collect();

    if let Some(dir) = index.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let _ = std::fs::remove_file(index);
    let env = [("GIT_INDEX_FILE", index)];
    let result = (|| -> anyhow::Result<String> {
        git.out_env(&["read-tree", source], &env)?;
        if !excluded.is_empty() {
            let mut input = Vec::new();
            for p in &excluded {
                input.extend_from_slice(p.as_bytes());
                input.push(0);
            }
            git.with_stdin(&["update-index", "--force-remove", "-z", "--stdin"], &env, &input)?;
        }
        git.out_env(&["write-tree"], &env)
    })();
    let _ = std::fs::remove_file(index);
    Ok(Export { tree: result?, kept, excluded })
}

/// Исключённые пути по папкам (родительский каталог → имена файлов).
pub fn group_by_folder(paths: &[String]) -> BTreeMap<String, Vec<String>> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in paths {
        let (dir, name) = match p.rsplit_once('/') {
            Some((d, n)) => (format!("{d}/"), n.to_owned()),
            None => ("./".to_owned(), p.clone()),
        };
        groups.entry(dir).or_default().push(name);
    }
    groups
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grouping_by_parent_folder() {
        let paths: Vec<String> = ["a.md", "docs/x.md", "docs/y.md", "docs/h/z.md"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let g = group_by_folder(&paths);
        assert_eq!(g["./"], ["a.md"]);
        assert_eq!(g["docs/"], ["x.md", "y.md"]);
        assert_eq!(g["docs/h/"], ["z.md"]);
    }
}

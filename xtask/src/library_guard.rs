//! Сторож: каждая программа VectRE ищет библиотеки только в своей папке и в
//! системной, и до первой загрузки по имени. Иначе `dxcompiler.dll` из папки, в
//! которой её запустили, — чужой код.

#[cfg(test)]
mod tests {
    use crate::corpus::repo_root;

    #[test]
    fn every_program_restricts_its_library_search_first() {
        for program in ["vect-ui", "vect-cli", "vect-mcp"] {
            let dir = repo_root().join("crates").join(program);
            let read = |file: &str| std::fs::read_to_string(dir.join(file)).expect(file);
            let main = read("src/main.rs");
            let body = main.split("\nfn main(").nth(1).expect("fn main");
            let first = body.lines().nth(1).expect("a statement").trim();
            assert_eq!(first, "vect_perf::own_libraries_only();", "{program}: first in main");
            assert!(read("build.rs").contains("link_own_libraries_only()"), "{program}: build.rs");
        }
    }
}

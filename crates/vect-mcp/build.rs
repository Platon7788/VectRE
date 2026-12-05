//! Коммит сборки (`VECTRE_COMMIT`) для отчёта о времени анализа (LOG-1) и
//! поиск библиотек программы.

fn main() {
    vect_perf::stamp::emit();
    vect_perf::link_own_libraries_only();
}

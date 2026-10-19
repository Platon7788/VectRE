/* literals.c — эталон строк STR-1 («истина 2», дизайн 2026-10-05 §6.2).
 *
 * Каждый глобальный массив `s_*` — одна строка известного вида; ожидаемый
 * вид и текст лежат рядом, в `literals.expected` (имя массива, вид, текст в
 * escape-записи). `strings_gate` находит адрес массива по символу PDB и
 * требует строку ровно с этого адреса, того же вида и текста.
 *
 * Собирается отдельно от корпуса (`cargo xtask corpus --strings`), в
 * `corpus/strings/build`: иначе программа вошла бы в счёт всех ворот
 * корпуса (`corpus_pairs` берёт каждый exe каталога `corpus/build`).
 *
 * Компилируется как C11 (`/std:c11`) с `/utf-8`: литералы `u8""`, `L""`,
 * `U""` в исходнике UTF-8. UTF-16BE компилятор не пишет — массив байт. */

#include <uchar.h>
#include <stdio.h>
#include <wchar.h>

/* Узкие: ASCII и UTF-8. */
const char s_ascii[] = "plain ascii string";
const char s_ascii_ctl[] = "%s\tcolumn\r\nnext line\n";
const char s_utf8_cyr[] = u8"Привет, мир";
const char s_utf8_cjk[] = u8"日本語のテキスト";
const char s_utf8_emoji[] = u8"emoji 😀 and 🚀";
const char s_utf8_mixed[] = u8"Файл: report.txt";

/* Широкие: UTF-16LE (wchar_t Windows). */
const wchar_t s_w_ascii[] = L"wide ascii string";
const wchar_t s_w_cyr[] = L"Широкая кириллица";
const wchar_t s_w_cjk[] = L"漢字かな交じり文";
const wchar_t s_w_hangul[] = L"한국어 문자열";
const wchar_t s_w_surrogate[] = L"surrogate 😀 pair";
const wchar_t s_w_path[] = L"C:\\Windows\\System32\\kernel32.dll";

/* UTF-32LE. */
const char32_t s_u32_ascii[] = U"utf32 ascii";
const char32_t s_u32_mixed[] = U"utf32 кириллица 😀";

/* UTF-16BE: байты по чётному адресу. */
__declspec(align(2)) const unsigned char s_be_ascii[] = {
    0, 'B', 0, 'i', 0, 'g', 0, ' ', 0, 'e', 0, 'n', 0, 'd', 0, 'i', 0, 'a', 0, 'n', 0, 0};

/* Не строки: таблица малых чисел (управляющие байты) — ни одной находки.
 * Короткий `"abc"` скан не берёт (меньше четырёх знаков), а ссылка из
 * таблицы `all` делает его строкой (STR-2). */
const unsigned int s_not_table[] = {1, 2, 3, 0x100, 0x7fff0000, 17, 0};
const char s_not_short[] = "abc";

/* STR-2: письменности вне прежней таблицы — скан. */
const wchar_t s_w_tamil[] = L"தமிழ் உரை";
const wchar_t s_w_hindi[] = L"हिन्दी पाठ";

/* STR-2: только по ссылке — короткая, иероглифы без каны, хангыль без
 * пробела, UTF-16BE кириллицей, строка в секции кода. */
const char s_short_r[] = "r";
const wchar_t s_w_zh_bare[] = L"中文字符串测试";
const wchar_t s_w_ko_bare[] = L"한국어문자열";
__declspec(align(2)) const unsigned char s_be_cyr[] = {
    0x04, 0x1a, 0x04, 0x38, 0x04, 0x40, 0x04, 0x38, 0x04, 0x3b, 0x04, 0x3b, 0x04, 0x38,
    0x04, 0x46, 0x04, 0x30, 0, 0};
#pragma section(".text$zz", read, execute)
__declspec(allocate(".text$zz")) const char s_in_code[] = "string in the code section";

/* Ссылки держат всё в образе под `/OPT:REF`; вывод — чтобы ничего не
 * выбросил оптимизатор. */
static const void *const all[] = {
    s_ascii,     s_ascii_ctl, s_utf8_cyr,      s_utf8_cjk,  s_utf8_emoji, s_utf8_mixed,
    s_w_ascii,   s_w_cyr,     s_w_cjk,         s_w_hangul,  s_w_surrogate, s_w_path,
    s_u32_ascii, s_u32_mixed, s_be_ascii,      s_not_table, s_not_short,
    s_w_tamil,   s_w_hindi,   s_short_r,       s_w_zh_bare, s_w_ko_bare, s_be_cyr,
    s_in_code,
};

int main(int argc, char **argv) {
    (void)argv;
    int i = argc % (int)(sizeof all / sizeof all[0]);
    printf("%p\n", all[i]);
    return 0;
}

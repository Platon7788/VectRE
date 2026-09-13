//! Уплотнение PDB: те же потоки, без пустых страниц.
//!
//! PDB — это MSF: файл из страниц, каталог потоков и сами потоки по
//! страницам. Линкер пишет его с большим запасом: у `cond-x64-Od.pdb` из
//! шести функций — 1501 страница по 4 КБ при потоках суммарно на 970 КБ, и
//! свободные страницы не пустые, а со следами прежних записей, так что и git
//! сжимает такой файл лишь до 1.3 МБ. Здесь файл переписывается заново:
//! страницы потоков подряд, каталог, карта каталога, — и получается ~1 МБ,
//! который git ужимает до ~290 КБ. Содержимое потоков, а с ним GUID, возраст
//! и всё, что читают `pdb2` и отладчики, не меняется.
//!
//! Формат (LLVM `MSFCommon.h`): суперблок — сигнатура, размер страницы,
//! номер активной карты свободных страниц (1 или 2), число страниц, размер
//! каталога, поле без назначения, номер страницы со списком страниц
//! каталога. Каталог — число потоков, их размеры, затем списки страниц.
//! Страницы `1` и `2` каждого интервала в 4096 страниц — карты свободных
//! страниц, потоки их не занимают. Размер `0xFFFF_FFFF` — пустой поток
//! (nil), он есть в каталоге, но страниц не имеет.

use anyhow::{Context, bail, ensure};

const MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
const NIL: u32 = 0xFFFF_FFFF;

/// MSF, прочитанный в память: размер страницы и потоки по номерам.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Msf {
    pub block_size: u32,
    /// `None` — nil-поток.
    pub streams: Vec<Option<Vec<u8>>>,
}

fn u32_at(bytes: &[u8], at: usize) -> anyhow::Result<u32> {
    let s = bytes.get(at..at + 4).context("msf: truncated")?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Прочитать все потоки.
pub fn read(bytes: &[u8]) -> anyhow::Result<Msf> {
    ensure!(bytes.len() >= 56 && &bytes[..32] == MAGIC, "msf: not an MSF 7.00 file");
    let block_size = u32_at(bytes, 32)?;
    ensure!(
        block_size.is_power_of_two() && (512..=8192).contains(&block_size),
        "msf: odd block size {block_size}"
    );
    let bs = block_size as usize;
    let num_blocks = u32_at(bytes, 40)? as usize;
    let dir_bytes = u32_at(bytes, 44)? as usize;
    let block_map = u32_at(bytes, 52)? as usize;
    ensure!(bytes.len() >= num_blocks * bs, "msf: file shorter than its page count");

    let block = |i: usize| -> anyhow::Result<&[u8]> {
        ensure!(i < num_blocks, "msf: page {i} beyond {num_blocks}");
        Ok(&bytes[i * bs..(i + 1) * bs])
    };
    let dir_blocks = dir_bytes.div_ceil(bs);
    ensure!(dir_blocks * 4 <= bs, "msf: directory too large for one map page");
    let map = block(block_map)?;
    let mut directory = Vec::with_capacity(dir_blocks * bs);
    for i in 0..dir_blocks {
        directory.extend_from_slice(block(u32_at(map, i * 4)? as usize)?);
    }
    directory.truncate(dir_bytes);

    let num_streams = u32_at(&directory, 0)? as usize;
    let mut sizes = Vec::with_capacity(num_streams);
    for i in 0..num_streams {
        sizes.push(u32_at(&directory, 4 + i * 4)?);
    }
    let mut off = 4 + num_streams * 4;
    let mut streams = Vec::with_capacity(num_streams);
    for size in sizes {
        if size == NIL {
            streams.push(None);
            continue;
        }
        let size = size as usize;
        let mut data = Vec::with_capacity(size.div_ceil(bs) * bs);
        for _ in 0..size.div_ceil(bs) {
            data.extend_from_slice(block(u32_at(&directory, off)? as usize)?);
            off += 4;
        }
        data.truncate(size);
        streams.push(Some(data));
    }
    Ok(Msf { block_size, streams })
}

/// Страницы `1` и `2` каждого интервала — карты свободных страниц.
fn is_fpm(block: usize, block_size: usize) -> bool {
    let r = block % block_size;
    r == 1 || r == 2
}

/// Записать MSF плотно: страницы потоков подряд с третьей, за ними каталог,
/// за ним карта каталога. Активная карта свободных страниц — 1; в ней ноль
/// у занятых страниц, единица у остальных.
pub fn write(msf: &Msf) -> anyhow::Result<Vec<u8>> {
    let bs = msf.block_size as usize;
    let mut out: Vec<u8> = vec![0; 3 * bs];
    let mut next = 3usize;
    let mut push_block = |out: &mut Vec<u8>, data: &[u8]| -> usize {
        while is_fpm(next, bs) {
            out.resize((next + 1) * bs, 0);
            next += 1;
        }
        let at = next;
        out.resize((at + 1) * bs, 0);
        out[at * bs..at * bs + data.len()].copy_from_slice(data);
        next += 1;
        at
    };

    let mut directory: Vec<u8> = Vec::new();
    directory.extend_from_slice(&(msf.streams.len() as u32).to_le_bytes());
    for s in &msf.streams {
        let size = s.as_ref().map_or(NIL, |d| d.len() as u32);
        directory.extend_from_slice(&size.to_le_bytes());
    }
    for data in msf.streams.iter().flatten() {
        for chunk in data.chunks(bs) {
            let at = push_block(&mut out, chunk);
            directory.extend_from_slice(&(at as u32).to_le_bytes());
        }
    }
    let mut map: Vec<u8> = Vec::new();
    for chunk in directory.chunks(bs) {
        let at = push_block(&mut out, chunk);
        map.extend_from_slice(&(at as u32).to_le_bytes());
    }
    ensure!(map.len() <= bs, "msf: directory needs more than one map page");
    let block_map = push_block(&mut out, &map);
    let num_blocks = next;

    let sb = &mut out[..bs];
    sb[..32].copy_from_slice(MAGIC);
    sb[32..36].copy_from_slice(&msf.block_size.to_le_bytes());
    sb[36..40].copy_from_slice(&1u32.to_le_bytes());
    sb[40..44].copy_from_slice(&(num_blocks as u32).to_le_bytes());
    sb[44..48].copy_from_slice(&(directory.len() as u32).to_le_bytes());
    sb[48..52].copy_from_slice(&0u32.to_le_bytes());
    sb[52..56].copy_from_slice(&(block_map as u32).to_le_bytes());

    // Карта свободных страниц: бит = 1 — свободна. Занято всё до num_blocks.
    let fpm = &mut out[bs..2 * bs];
    fpm.fill(0xFF);
    for b in 0..num_blocks {
        if b / 8 < fpm.len() {
            fpm[b / 8] &= !(1 << (b % 8));
        }
    }
    Ok(out)
}

/// Прочитать и переписать плотно.
pub fn compact(bytes: &[u8]) -> anyhow::Result<Vec<u8>> {
    let msf = read(bytes)?;
    if msf.streams.is_empty() {
        bail!("msf: no streams");
    }
    write(&msf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Msf {
        let big: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        Msf {
            block_size: 4096,
            streams: vec![
                Some(vec![1, 2, 3]),
                None,
                Some(big),
                Some(Vec::new()),
                Some(vec![9; 4096]),
            ],
        }
    }

    #[test]
    fn what_is_written_is_read_back() {
        let msf = sample();
        let bytes = write(&msf).unwrap();
        assert_eq!(bytes.len() % 4096, 0);
        assert_eq!(read(&bytes).unwrap(), msf);
    }

    #[test]
    fn compaction_is_idempotent_and_skips_the_free_page_maps() {
        let bytes = write(&sample()).unwrap();
        assert_eq!(compact(&bytes).unwrap(), bytes);
        // Страницы 1 и 2 — карты, потоки начинаются с третьей.
        let first_stream_page = &bytes[3 * 4096..3 * 4096 + 3];
        assert_eq!(first_stream_page, &[1, 2, 3]);
        // Занято 10 страниц: 0..2 служебные, 3..7 потоки, 8 каталог, 9 карта.
        assert_eq!(&bytes[4096..4098], &[0b0000_0000, 0b1111_1100]);
    }

    #[test]
    fn garbage_is_refused_without_a_panic() {
        assert!(read(b"not a pdb").is_err());
        let mut bytes = write(&sample()).unwrap();
        bytes.truncate(5 * 4096);
        assert!(read(&bytes).is_err());
    }

    #[test]
    fn the_corpus_pdb_survives_compaction_with_its_streams_intact() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../corpus/build/cond-x64-Od.pdb");
        let Ok(bytes) = std::fs::read(path) else {
            eprintln!("skipping: no corpus/build/cond-x64-Od.pdb");
            return;
        };
        let before = read(&bytes).unwrap();
        let packed = compact(&bytes).unwrap();
        assert!(packed.len() <= bytes.len());
        assert_eq!(read(&packed).unwrap(), before);
    }
}

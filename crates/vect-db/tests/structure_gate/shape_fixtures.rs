//! Q0 fixture I/O is limited to fixed names in the repository checkout.
use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;

pub(super) fn check_dir(path: &Path) -> io::Result<()> {
    let parents: Vec<_> = path.ancestors().collect();
    for parent in parents.into_iter().rev() {
        let info = fs::symlink_metadata(parent)?;
        if !info.is_dir() || link(&info) {
            return Err(invalid(parent));
        }
    }
    Ok(())
}

pub(super) fn read(path: &Path) -> io::Result<Vec<u8>> {
    let parent = path.parent().ok_or_else(|| invalid(path))?;
    check_dir(parent)?;
    let info = fs::symlink_metadata(path)?;
    if !info.is_file() || link(&info) {
        return Err(invalid(path));
    }
    vect_perf::recorded_path::read_own(path)
}

pub(super) fn replace_record(path: &Path, text: &str) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| invalid(path))?;
    check_dir(parent)?;
    match fs::symlink_metadata(path) {
        Ok(info) if info.is_file() && !link(&info) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Ok(_) => return Err(invalid(path)),
        Err(e) => return Err(e),
    }
    // Rename a fresh sibling, never open an existing destination for write.
    // In particular a hardlink cannot redirect our write to its other name.
    let tmp = parent.join(format!(".q0-shape-{}.part", std::process::id()));
    let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    let result = file.write_all(text.as_bytes()).and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub(super) fn link(info: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        info.is_symlink() || (info.file_attributes() & 0x400 != 0)
    }
    #[cfg(not(windows))]
    info.is_symlink()
}

fn invalid(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("not a plain Q0 fixture path: {}", path.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacing_record_does_not_change_the_other_name_of_an_old_inode() {
        let root = std::env::temp_dir().join(format!("vectre-q0-record-{}", std::process::id()));
        fs::create_dir(&root).expect("new throwaway fixture directory");
        let guard = TempDir(root);
        let original = guard.0.join("original");
        let record = guard.0.join("shape.recorded");
        fs::write(&original, b"outside original bytes").unwrap();
        fs::hard_link(&original, &record).expect("give the old inode a second name");
        replace_record(&record, "new record\n").expect("atomic replacement of this name");
        assert_eq!(read(&record).unwrap(), b"new record\n");
        assert_eq!(read(&original).unwrap(), b"outside original bytes");
    }

    struct TempDir(std::path::PathBuf);

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.join("shape.recorded"));
            let _ = fs::remove_file(self.0.join("original"));
            let _ = fs::remove_dir(&self.0);
        }
    }
}
